package io.github.wzgrx.dexadapt.apk

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.io.FileOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class Arm64AotSignatureScannerTest {

    /**
     * 构造一个最小真实 64 位 AArch64 ELF（含 `.dynsym` / `.dynstr`、只读数据段与可执行段）：
     * - 只读段 `vaddr = 0x1000`（文件偏移 `0x1000`）：包含 Dart AOT 快照头（magic `0xdcdcf5f5` + 32 字节 hash）及锚点字符串 `"vip_unlock_anchor\u0000"`；
     * - 可执行段 `vaddr = 0x2000`（文件偏移 `0x2000`）：
     *   - 函数 A `0x2000`：`STP X29, X30, [SP, #-0x20]!` -> `ADRP X0, 0x1000` -> `ADD X0, X0, #strOff` -> `MOV W0, #1` -> `RET`；
     *   - 函数 B `0x2020`：`PACIASP` -> `STP X29, X30, [SP, #-0x10]!` -> `BL 0x2000` -> `CBZ W0, +8` -> `RET`；
     *   - 重复特征点 `0x2040` 与 `0x2048`：两处完全相同的 `D280F9C0` 用于验证多命中严格 fail-closed（`Ambiguous`）。
     */
    private fun buildSyntheticFlutterArm64Elf(): ByteArray {
        val totalSize = 0x3000
        val bytes = ByteArray(totalSize)
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)

        // 1. ELF64 Header (64 bytes)
        bytes[0] = 0x7F
        bytes[1] = 'E'.code.toByte()
        bytes[2] = 'L'.code.toByte()
        bytes[3] = 'F'.code.toByte()
        bytes[4] = 2 // ELFCLASS64
        bytes[5] = 1 // ELFDATA2LSB
        bytes[6] = 1 // EV_CURRENT
        buf.putShort(16, 3) // ET_DYN
        buf.putShort(18, 183) // EM_AARCH64
        buf.putInt(20, 1)
        buf.putLong(32, 0x40L) // e_phoff
        buf.putLong(40, 0x200L) // e_shoff
        buf.putShort(52, 64)
        buf.putShort(54, 56) // e_phentsize
        buf.putShort(56, 2) // e_phnum (2 PT_LOADs)
        buf.putShort(58, 64) // e_shentsize
        buf.putShort(60, 3) // e_shnum (NULL, .dynstr, .dynsym)

        // 2. Program Headers: PT_LOAD #0 (RO, 0x1000, size 0x800), PT_LOAD #1 (RX, 0x2000, size 0x800)
        fun writePhdr(idx: Int, flags: Int, offset: Long, vaddr: Long, size: Long) {
            val p = 0x40 + idx * 56
            buf.putInt(p, 1) // PT_LOAD
            buf.putInt(p + 4, flags)
            buf.putLong(p + 8, offset)
            buf.putLong(p + 16, vaddr)
            buf.putLong(p + 24, vaddr)
            buf.putLong(p + 32, size)
            buf.putLong(p + 40, size)
            buf.putLong(p + 48, 0x1000L)
        }
        writePhdr(0, 0x4, 0x1000L, 0x1000L, 0x800L) // PF_R
        writePhdr(1, 0x5, 0x2000L, 0x2000L, 0x800L) // PF_R | PF_X

        // 3. .dynstr at 0x400, .dynsym at 0x600
        val dynstrOff = 0x400
        var strCursor = 1 // byte 0 is NUL
        fun putCString(s: String): Int {
            val start = strCursor
            val raw = s.toByteArray(Charsets.UTF_8)
            System.arraycopy(raw, 0, bytes, dynstrOff + strCursor, raw.size)
            strCursor += raw.size + 1
            return start
        }
        val nameVmData = putCString(Arm64AotSignatureScanner.SYM_VM_DATA)
        val nameIsoData = putCString(Arm64AotSignatureScanner.SYM_ISOLATE_DATA)
        val nameIsoInstr = putCString(Arm64AotSignatureScanner.SYM_ISOLATE_INSTRUCTIONS)

        val dynsymOff = 0x600
        fun writeSym(idx: Int, nameOff: Int, shndx: Int, value: Long, size: Long) {
            val b = dynsymOff + idx * 24
            buf.putInt(b, nameOff)
            bytes[b + 4] = 0x12 // STB_GLOBAL | STT_OBJECT/FUNC
            buf.putShort(b + 6, shndx.toShort())
            buf.putLong(b + 8, value)
            buf.putLong(b + 16, size)
        }
        writeSym(1, nameVmData, 1, 0x1000L, 0x100L)
        writeSym(2, nameIsoData, 1, 0x1100L, 0x100L)
        writeSym(3, nameIsoInstr, 2, 0x2000L, 0x200L)

        // Section Headers at 0x200: [0]=NULL, [1]=.dynstr, [2]=.dynsym
        fun writeShdr(idx: Int, shType: Int, shOff: Long, shSize: Long, shLink: Int, entSize: Long) {
            val s = 0x200 + idx * 64
            buf.putInt(s + 4, shType)
            buf.putLong(s + 24, shOff)
            buf.putLong(s + 32, shSize)
            buf.putInt(s + 40, shLink)
            buf.putLong(s + 56, entSize)
        }
        writeShdr(1, 3, dynstrOff.toLong(), strCursor.toLong(), 0, 0L) // SHT_STRTAB
        writeShdr(2, 11, dynsymOff.toLong(), (4 * 24).toLong(), 1, 24L) // SHT_DYNSYM

        // 4. Dart Snapshot header at 0x1000 (Snapshot::kMagicValue = 0xdcdcf5f5, little-endian bytes F5 F5 DC DC) + anchor string at 0x1200
        buf.putInt(0x1000, 0xdcdcf5f5.toInt())
        buf.putLong(0x1004, 0x80L)
        buf.putLong(0x100C, 3L) // FullAOT
        val hashBytes = "0123456789abcdef0123456789abcdef".toByteArray(Charsets.US_ASCII)
        System.arraycopy(hashBytes, 0, bytes, 0x1000 + 20, 32)
        val featBytes = "product no-code_comments\u0000".toByteArray(Charsets.UTF_8)
        System.arraycopy(featBytes, 0, bytes, 0x1000 + 52, featBytes.size)

        val anchor = "vip_unlock_anchor\u0000".toByteArray(Charsets.UTF_8)
        System.arraycopy(anchor, 0, bytes, 0x1200, anchor.size)

        // 5. ARM64 instructions at 0x2000
        // Fn A @ 0x2000:
        //   0x2000: STP X29, X30, [SP, #-0x20]! -> 0xA9BE7BFD
        //   0x2004: ADRP X0, 0x1000 (from page 0x2000 -> -1 page: imm = -1 -> immlo=3, immhi=0x7FFFF) -> 0xF0FFFFE0
        //   0x2008: ADD X0, X0, #0x200 -> 0x91080000
        //   0x200C: MOV W0, #1 -> 0x52800020
        //   0x2010: RET -> 0xD65F03C0
        buf.putInt(0x2000, 0xA9BE7BFD.toInt())
        buf.putInt(0x2004, 0xF0FFFFE0.toInt())
        buf.putInt(0x2008, 0x91080000.toInt())
        buf.putInt(0x200C, 0x52800020)
        buf.putInt(0x2010, 0xD65F03C0.toInt())

        // Fn B @ 0x2020:
        //   0x2020: PACIASP -> 0xD503233F
        //   0x2024: STP X29, X30, [SP, #-0x10]! -> 0xA9BF7BFD
        //   0x2028: BL 0x2000 (offset = -0x28 = -10 insns -> imm26 = 0x3FFFFF6) -> 0x97FFFFF6
        //   0x202C: CBZ W0, +8 -> 0x34000040
        //   0x2030: RET -> 0xD65F03C0
        buf.putInt(0x2020, 0xD503233F.toInt())
        buf.putInt(0x2024, 0xA9BF7BFD.toInt())
        buf.putInt(0x2028, 0x97FFFFF6.toInt())
        buf.putInt(0x202C, 0x34000040)
        buf.putInt(0x2030, 0xD65F03C0.toInt())

        // Duplicate instructions for ambiguity fail-closed test:
        buf.putInt(0x2040, 0xD280F9C0.toInt())
        buf.putInt(0x2048, 0xD280F9C0.toInt())

        return bytes
    }

    @Test
    fun locatesUniquePatternAndRodataBlCallerWhileFailingClosedOnAmbiguity() {
        val elfBytes = buildSyntheticFlutterArm64Elf()
        val tempApk = File.createTempFile("dexadapt-flutter-aot-", ".apk")
        try {
            ZipOutputStream(FileOutputStream(tempApk)).use { zos ->
                zos.putNextEntry(ZipEntry("lib/arm64-v8a/libapp.so"))
                zos.write(elfBytes)
                zos.closeEntry()
            }

            val report = Arm64AotSignatureScanner.scanApkFiles(
                apkFiles = listOf(tempApk),
                patternQueries = listOf(
                    Arm64AotSignatureScanner.AotPatternQuery(
                        id = "unique_cbz_after_bl",
                        pattern = "?? ?? FF 97 40 00 00 34",
                        targetByteDelta = 4,
                        expectedInsnMask = 0xFF000000.toInt(),
                        expectedInsnValue = 0x34000000,
                        resolveFunctionEntry = true,
                    ),
                    Arm64AotSignatureScanner.AotPatternQuery(
                        id = "ambiguous_mov",
                        pattern = "C0 F9 80 D2",
                    ),
                    Arm64AotSignatureScanner.AotPatternQuery(
                        id = "missing_pattern",
                        pattern = "1F 20 03 D5 1F 20 03 D5 1F 20 03 D5",
                    ),
                ),
                xrefQueries = listOf(
                    Arm64AotSignatureScanner.RodataStringXrefQuery(
                        id = "vip_fn",
                        text = "vip_unlock_anchor",
                        requireNullTerminated = true,
                        resolveFunctionEntry = true,
                        followUniqueBlCaller = false,
                    ),
                    Arm64AotSignatureScanner.RodataStringXrefQuery(
                        id = "vip_caller",
                        text = "vip_unlock_anchor",
                        requireNullTerminated = true,
                        resolveFunctionEntry = true,
                        followUniqueBlCaller = true,
                    ),
                ),
            )
            assertNotNull(report)
            val r = report!!
            assertTrue(r.isArm64Elf)
            assertTrue(r.isValidFlutterAot)
            assertEquals("0123456789abcdef0123456789abcdef", r.dartSnapshotHash)

            val uniquePat = r.uniqueOrNull("unique_cbz_after_bl")
            assertNotNull(uniquePat)
            assertEquals(0x202CL, uniquePat!!.vaddr)
            assertEquals(0x2020L, uniquePat.functionEntryVaddr)
            assertEquals(0x34000040, uniquePat.insnWord)

            // 多重命中严格拒绝（uniqueOrNull 返回 null，结果显式标为 Ambiguous）
            assertNull(r.uniqueOrNull("ambiguous_mov"))
            val amb = r.results["ambiguous_mov"]
            assertTrue(amb is Arm64AotSignatureScanner.Resolution.Ambiguous)
            assertEquals(2, (amb as Arm64AotSignatureScanner.Resolution.Ambiguous).candidateCount)

            assertNull(r.uniqueOrNull("missing_pattern"))
            assertTrue(r.results["missing_pattern"] is Arm64AotSignatureScanner.Resolution.Missing)

            val vipFn = r.uniqueOrNull("vip_fn")
            assertNotNull(vipFn)
            assertEquals(0x2008L, vipFn!!.vaddr)
            assertEquals(0x2000L, vipFn.functionEntryVaddr)

            val vipCaller = r.uniqueOrNull("vip_caller")
            assertNotNull(vipCaller)
            assertEquals(0x2028L, vipCaller!!.vaddr)
            assertEquals(0x2020L, vipCaller.functionEntryVaddr)

            // maxBacktrackInsns = Int.MAX_VALUE 不得发生 Int*4 回绕导致跳过函数序言回溯
            val maxBackReport = Arm64AotSignatureScanner.scanElfBytes(
                bytes = elfBytes,
                patternQueries = listOf(
                    Arm64AotSignatureScanner.AotPatternQuery(
                        id = "int_max_backtrack",
                        pattern = "?? ?? FF 97 40 00 00 34",
                        targetByteDelta = 4,
                        resolveFunctionEntry = true,
                        maxBacktrackInsns = Int.MAX_VALUE,
                    ),
                ),
            )
            assertEquals(0x2020L, maxBackReport.uniqueOrNull("int_max_backtrack")?.functionEntryVaddr)
        } finally {
            val _ = tempApk.delete()
        }
    }

    @Test
    fun handlesElf64OverflowZeroSizeSymbolDuplicateIdsAndTruncationFailClosed() {
        // 1. 重复查询 ID 必须立即抛出 IllegalArgumentException，拒绝静默覆盖
        val baseElf = buildSyntheticFlutterArm64Elf()
        var duplicateRejected = false
        try {
            Arm64AotSignatureScanner.scanElfBytes(
                bytes = baseElf,
                patternQueries = listOf(Arm64AotSignatureScanner.AotPatternQuery(id = "dup", pattern = "C0 03 5F D6")),
                xrefQueries = listOf(Arm64AotSignatureScanner.RodataStringXrefQuery(id = "dup", text = "vip_unlock_anchor")),
            )
        } catch (_: IllegalArgumentException) {
            duplicateRejected = true
        }
        assertTrue(duplicateRejected)

        // 2. e_phoff / e_shoff 触发 Long 加法溢出的畸形 ELF64 不得抛越界异常，且必须按截断/损坏 fail-closed 拒绝
        val overflowElf = baseElf.copyOf()
        val obuf = ByteBuffer.wrap(overflowElf).order(ByteOrder.LITTLE_ENDIAN)
        obuf.putLong(32, Long.MAX_VALUE - 8L) // e_phoff + phentsize*phnum wraps if unchecked
        obuf.putLong(40, Long.MAX_VALUE - 8L) // e_shoff + shentsize*shnum wraps if unchecked
        val overflowReport = Arm64AotSignatureScanner.scanElfBytes(
            bytes = overflowElf,
            patternQueries = listOf(Arm64AotSignatureScanner.AotPatternQuery(id = "p1", pattern = "C0 03 5F D6")),
        )
        assertTrue(!overflowReport.isArm64Elf)
        assertNull(overflowReport.uniqueOrNull("p1"))

        // 3. _kDartIsolateSnapshotInstructions 长度为 0 + 全空格 32 字节伪快照哈希必须严格拒绝且 isValidFlutterAot = false
        val zeroSymElf = baseElf.copyOf()
        val zbuf = ByteBuffer.wrap(zeroSymElf).order(ByteOrder.LITTLE_ENDIAN)
        // sym #3 (_kDartIsolateSnapshotInstructions) at 0x600 + 3*24 + 16 = st_size
        zbuf.putLong(0x600 + 3 * 24 + 16, 0L)
        val zeroInstrOnlyReport = Arm64AotSignatureScanner.scanElfBytes(zeroSymElf)
        assertTrue(!zeroInstrOnlyReport.isValidFlutterAot)
        // VM & Isolate snapshot hash 改写为 32 个空格
        val spaces = " ".repeat(32).toByteArray(Charsets.US_ASCII)
        System.arraycopy(spaces, 0, zeroSymElf, 0x1000 + 20, 32)
        val zeroSymReport = Arm64AotSignatureScanner.scanElfBytes(
            bytes = zeroSymElf,
            patternQueries = listOf(
                Arm64AotSignatureScanner.AotPatternQuery(
                    id = "zero_sym_pat",
                    pattern = "?? ?? FF 97 40 00 00 34",
                ),
            ),
        )
        assertNull("全空格不得被误判为有效 Dart snapshotHash", zeroSymReport.dartSnapshotHash)
        val zeroMissing = zeroSymReport.results["zero_sym_pat"]
        assertTrue(zeroMissing is Arm64AotSignatureScanner.Resolution.Missing)
        assertEquals("unknown_isolate_instructions_size", (zeroMissing as Arm64AotSignatureScanner.Resolution.Missing).reason)

        // 4. P1-05: 两个重复候选点（0x2040 与 0x2048）之间发生文件截断（裁到 0x2046）时，EXECUTABLE_SEGMENTS 查询绝不得误报 Unique！
        val truncatedBetweenDuplicates = baseElf.copyOf(0x2046)
        val midTruncReport = Arm64AotSignatureScanner.scanElfBytes(
            bytes = truncatedBetweenDuplicates,
            patternQueries = listOf(
                Arm64AotSignatureScanner.AotPatternQuery(
                    id = "ambiguous_mov_truncated",
                    pattern = "C0 F9 80 D2",
                    scope = Arm64AotSignatureScanner.ScanScope.EXECUTABLE_SEGMENTS,
                ),
            ),
        )
        assertTrue(!midTruncReport.isArm64Elf)
        assertNull("截断 ELF64 绝不得把原本多重命中的特征误判为 Unique", midTruncReport.uniqueOrNull("ambiguous_mov_truncated"))
        assertTrue(midTruncReport.results["ambiguous_mov_truncated"] is Arm64AotSignatureScanner.Resolution.Missing)

        // 5. P1-06: 存在虚拟地址重叠的畸形 PT_LOAD 段必须直接拒绝
        val overlapElf = baseElf.copyOf()
        val ovBuf = ByteBuffer.wrap(overlapElf).order(ByteOrder.LITTLE_ENDIAN)
        // 将 PT_LOAD #1 的 vaddr 改为 0x1400（与 PT_LOAD #0 [0x1000, 0x1800) 重叠）
        ovBuf.putLong(0x40 + 56 + 16, 0x1400L)
        val overlapReport = Arm64AotSignatureScanner.scanElfBytes(
            bytes = overlapElf,
            patternQueries = listOf(
                Arm64AotSignatureScanner.AotPatternQuery(
                    id = "ov_pat",
                    pattern = "C0 03 5F D6",
                    scope = Arm64AotSignatureScanner.ScanScope.EXECUTABLE_SEGMENTS,
                ),
            ),
        )
        assertTrue(!overlapReport.isArm64Elf)
        assertNull(overlapReport.uniqueOrNull("ov_pat"))

        // 5b. Round-3 P1-03 & P2-02: p_memsz 补零区重叠（p_filesz 不重叠）以及非法 sh_entsize / 非整除 symtab 必须直接拒绝
        val bssOverlapElf = baseElf.copyOf()
        val bssBuf = ByteBuffer.wrap(bssOverlapElf).order(ByteOrder.LITTLE_ENDIAN)
        // PT_LOAD #0 p_filesz 仍为 0x800，但 p_memsz 扩到 0x1200 -> [0x1000, 0x2200) 与 PT_LOAD #1 [0x2000, 0x2800) 在虚拟内存重叠
        bssBuf.putLong(0x40 + 40, 0x1200L)
        assertTrue(!Arm64AotSignatureScanner.scanElfBytes(bssOverlapElf).isArm64Elf)

        val badEntSizeElf = baseElf.copyOf()
        val entBuf = ByteBuffer.wrap(badEntSizeElf).order(ByteOrder.LITTLE_ENDIAN)
        // SHT_DYNSYM sh_entsize 设为非法值 16 (< 24)
        entBuf.putLong(0x200 + 2 * 64 + 56, 16L)
        assertTrue(!Arm64AotSignatureScanner.scanElfBytes(badEntSizeElf).isArm64Elf)

        // 6. P2-03: 0x1200 处原本唯一被引用的字符串 "vip_unlock_anchor" 在只读段内被额外复制 >64 份触发候选集截断时，必须返回 Ambiguous 而非 Unique
        val manyStrElf = baseElf.copyOf()
        val repeatedAnchor = "vip_unlock_anchor\u0000".toByteArray(Charsets.UTF_8)
        for (i in 0 until 66) {
            System.arraycopy(repeatedAnchor, 0, manyStrElf, 0x1220 + i * 20, repeatedAnchor.size)
        }
        val truncReport = Arm64AotSignatureScanner.scanElfBytes(
            bytes = manyStrElf,
            xrefQueries = listOf(
                Arm64AotSignatureScanner.RodataStringXrefQuery(
                    id = "truncated_str",
                    text = "vip_unlock_anchor",
                    requireNullTerminated = true,
                ),
            ),
        )
        assertNull(truncReport.uniqueOrNull("truncated_str"))
        val truncRes = truncReport.results["truncated_str"]
        assertTrue(truncRes is Arm64AotSignatureScanner.Resolution.Ambiguous)
        assertEquals("rodata_string_truncated", (truncRes as Arm64AotSignatureScanner.Resolution.Ambiguous).stage)
    }
}
