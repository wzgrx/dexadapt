package io.github.wzgrx.dexadapt.apk

import io.github.wzgrx.dexadapt.NativeQuery
import io.github.wzgrx.dexadapt.NativeSymbol
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.channels.SeekableByteChannel
import java.util.zip.CRC32
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class StreamingElfAndFlutterTest {
    @get:Rule
    val temp = TemporaryFolder()

    private data class SymSpec(
        val name: String,
        val value: Long,
        val size: Long,
        val type: Int = 2, // STT_FUNC
        val binding: Int = 1, // STB_GLOBAL
        val shndx: Int = 1, // 0 = UNDEF
    )

    /** 构造合法的 64 位 stripped ELF（无节头，支持选择 SysV `DT_HASH` 或 `DT_GNU_HASH` + BuildId + 可选负载段）。 */
    private fun buildStrippedElf64(
        soname: String? = "libtest.so",
        needed: List<String> = listOf("libc.so", "liblog.so"),
        syms: List<SymSpec>,
        useSysvHashOnly: Boolean = false,
        buildIdBytes: ByteArray? = byteArrayOf(0xde.toByte(), 0xad.toByte(), 0xbe.toByte(), 0xef.toByte(), 0x12, 0x34, 0x56, 0x78),
        extraPayloadOffset: Int = 0x2000,
        extraPayload: ByteArray = ByteArray(0),
    ): ByteArray {
        val strOut = ByteArrayOutputStream().apply { write(0) }
        fun addStr(s: String): Int {
            val off = strOut.size()
            strOut.write(s.toByteArray(Charsets.UTF_8))
            strOut.write(0)
            return off
        }
        val sonameOff = soname?.let(::addStr)
        val neededOffs = needed.map(::addStr)
        val symNameOffs = syms.map { addStr(it.name) }
        val strtab = strOut.toByteArray()

        // 布局（identity mapped PT_LOAD vaddr == file offset）：
        // 0x0000: ELF64 header (64B)
        // 0x0040: Program Headers (3 * 56 = 168B: PT_LOAD, PT_DYNAMIC, PT_NOTE)
        // 0x0200: .note.gnu.build-id
        // 0x0300: .dynstr
        // 0x0800: .dynsym (entry 0 is STN_UNDEF + syms)
        // 0x1000: .hash (DT_HASH) or .gnu.hash
        // 0x1400: .dynamic
        // extraPayloadOffset: extra payload (e.g. Flutter snapshot data)
        val noteOff = 0x0200
        val strOff = 0x0300
        val symOff = 0x0800
        val hashOff = 0x1000
        val dynOff = 0x1400
        val totalSize = maxOf(0x2000, extraPayloadOffset + extraPayload.size + 64)
        val bytes = ByteArray(totalSize)
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)

        // ELF64 header
        bytes[0] = 0x7f; bytes[1] = 'E'.code.toByte(); bytes[2] = 'L'.code.toByte(); bytes[3] = 'F'.code.toByte()
        bytes[4] = 2 // ELFCLASS64
        bytes[5] = 1 // ELFDATA2LSB
        bytes[6] = 1 // EV_CURRENT
        buf.putShort(0x10, 3) // ET_DYN
        buf.putShort(0x12, 183) // EM_AARCH64
        buf.putInt(0x14, 1)
        buf.putLong(0x20, 0x40L) // e_phoff
        buf.putLong(0x28, 0L) // e_shoff = 0 (stripped!)
        buf.putShort(0x34, 64) // e_ehsize
        buf.putShort(0x36, 56) // e_phentsize
        buf.putShort(0x38, if (buildIdBytes != null) 3 else 2) // e_phnum

        // Note payload
        var noteLen = 0
        if (buildIdBytes != null) {
            buf.putInt(noteOff, 4) // namesz ("GNU\0")
            buf.putInt(noteOff + 4, buildIdBytes.size)
            buf.putInt(noteOff + 8, 3) // NT_GNU_BUILD_ID
            bytes[noteOff + 12] = 'G'.code.toByte()
            bytes[noteOff + 13] = 'N'.code.toByte()
            bytes[noteOff + 14] = 'U'.code.toByte()
            bytes[noteOff + 15] = 0
            System.arraycopy(buildIdBytes, 0, bytes, noteOff + 16, buildIdBytes.size)
            noteLen = 16 + ((buildIdBytes.size + 3) and 3.inv())
        }

        // .dynstr
        System.arraycopy(strtab, 0, bytes, strOff, strtab.size)

        // .dynsym (entry 0 is zeroed null symbol)
        val totalSyms = syms.size + 1
        syms.forEachIndexed { idx, s ->
            val p = symOff + (idx + 1) * 24
            buf.putInt(p, symNameOffs[idx])
            bytes[p + 4] = ((s.binding shl 4) or (s.type and 0xf)).toByte()
            bytes[p + 5] = 0
            buf.putShort(p + 6, s.shndx.toShort())
            buf.putLong(p + 8, s.value)
            buf.putLong(p + 16, s.size)
        }

        // Hash table
        if (useSysvHashOnly) {
            buf.putInt(hashOff, 1) // nbucket
            buf.putInt(hashOff + 4, totalSyms) // nchain == total dynsym count!
        } else {
            // DT_GNU_HASH: nbuckets=1, symoffset=1, bloom_size=1, bloom_shift=1
            buf.putInt(hashOff, 1)
            buf.putInt(hashOff + 4, 1)
            buf.putInt(hashOff + 8, 1)
            buf.putInt(hashOff + 12, 1)
            buf.putLong(hashOff + 16, 0L) // bloom[0]
            buf.putInt(hashOff + 24, 1) // bucket[0] = 1
            for (k in 0 until syms.size) {
                val isLast = k == syms.lastIndex
                buf.putInt(hashOff + 28 + k * 4, if (isLast) 1 else 0)
            }
        }

        // .dynamic
        val dynEntries = ArrayList<Pair<Long, Long>>()
        sonameOff?.let { dynEntries += 14L to it.toLong() } // DT_SONAME
        neededOffs.forEach { dynEntries += 1L to it.toLong() } // DT_NEEDED
        dynEntries += 5L to strOff.toLong() // DT_STRTAB
        dynEntries += 10L to strtab.size.toLong() // DT_STRSZ
        dynEntries += 6L to symOff.toLong() // DT_SYMTAB
        if (useSysvHashOnly) dynEntries += 4L to hashOff.toLong() // DT_HASH
        else dynEntries += 0x6ffffef5L to hashOff.toLong() // DT_GNU_HASH
        dynEntries += 0L to 0L // DT_NULL

        dynEntries.forEachIndexed { idx, (tag, v) ->
            val p = dynOff + idx * 16
            buf.putLong(p, tag)
            buf.putLong(p + 8, v)
        }
        val dynSize = (dynEntries.size * 16).toLong()

        // Program Headers
        fun putPhdr(index: Int, type: Int, off: Long, vaddr: Long, filesz: Long) {
            val p = 0x40 + index * 56
            buf.putInt(p, type)
            buf.putInt(p + 4, 5) // PF_R | PF_X
            buf.putLong(p + 8, off)
            buf.putLong(p + 16, vaddr)
            buf.putLong(p + 24, vaddr)
            buf.putLong(p + 32, filesz)
            buf.putLong(p + 40, filesz)
            buf.putLong(p + 48, 0x1000L)
        }
        putPhdr(0, 1, 0L, 0L, totalSize.toLong()) // PT_LOAD
        putPhdr(1, 2, dynOff.toLong(), dynOff.toLong(), dynSize) // PT_DYNAMIC
        if (buildIdBytes != null) putPhdr(2, 4, noteOff.toLong(), noteOff.toLong(), noteLen.toLong()) // PT_NOTE

        if (extraPayload.isNotEmpty()) {
            System.arraycopy(extraPayload, 0, bytes, extraPayloadOffset, extraPayload.size)
        }
        return bytes
    }

    @Test
    fun `ARM64 分支按有符号偏移解码并跨块去重限额`() {
        val bytes = buildStrippedElf64(syms = emptyList(), extraPayload = ByteArray(0x20000))
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        val target = 0x20000L
        // 用第一个 PT_LOAD 覆盖 PT_NOTE，验证不同段重复命中时按调用点去重。
        bytes.copyInto(bytes, 64 + 2 * 56, 64, 64 + 56)
        val _ = buf.putInt(0x1fffc, 0x94000001.toInt()) // BL +4
        val _ = buf.putInt(0x20004, 0x97ffffff.toInt()) // BL -4
        val _ = buf.putInt(0x20008, 0x17fffffe) // B -8
        val _ = buf.putInt(0x2000c, 0x14000001) // B +4
        val _ = buf.putInt(0x20010, 0x54000000) // B.cond，忽略
        val targets = setOf(target, 0x20010L)
        val refs = Arm64XrefScanner.scanBranchXrefs(bytes, targets)
        assertEquals(listOf(0x1fffcL, 0x20004L, 0x20008L), refs.getValue(target).map { it.callerVaddr })
        assertEquals(listOf(true, true, false), refs.getValue(target).map { it.isLink })
        assertEquals(0x2000cL, refs.getValue(0x20010L).single().callerVaddr)
        val calls = Arm64XrefScanner.scanBranchXrefs(bytes, targets, includeUnconditionalJump = false)
        assertEquals(setOf(target), calls.keys)
        assertEquals(refs.getValue(target).take(2), calls.getValue(target))
        val limited = Arm64XrefScanner.scanBranchXrefs(bytes, targets, maxRefsPerTarget = 1)
        assertEquals(0x1fffcL, limited.getValue(target).single().callerVaddr)
        assertEquals(2, limited.size)
        assertTrue(Arm64XrefScanner.scanBranchXrefs(bytes, targets, maxRefsPerTarget = 0).isEmpty())
        assertTrue(Arm64XrefScanner.scanBranchXrefs(bytes, emptySet()).isEmpty())
        val elf = Elf.parse(bytes)
        Arm64XrefScanner.ByteArrayChannel(ByteArray(13) + bytes).use { ch ->
            assertEquals(refs, Arm64XrefScanner.scanBranchXrefs(elf, ch, 13, bytes.size.toLong(), targets))
            val clipped = Arm64XrefScanner.scanBranchXrefs(elf, ch, 13, 0x20007, targets)
            assertEquals(0x1fffcL, clipped.getValue(target).single().callerVaddr)
        }
    }

    @Test
    fun `ARM64 已定义函数优先且符号区间右端排除`() {
        val bytes = buildStrippedElf64(
            syms = listOf(
                SymSpec("entry", 0x2000, 32), SymSpec("other", 0x2004, 32, type = 1),
                SymSpec("imported", 0x2008, 32, shndx = 0), SymSpec("zero", 0x200c, 0),
            ),
        )
        val _ = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN).putInt(0x2010, 0xA9BF7BFD.toInt())
        assertEquals(0x2000L, Arm64XrefScanner.findEnclosingFunctionEntry(bytes, 0x2000))
        assertEquals(0x2000L, Arm64XrefScanner.findEnclosingFunctionEntry(bytes, 0x201c, 0))
        assertEquals(0x2010L, Arm64XrefScanner.findEnclosingFunctionEntry(bytes, 0x2020))
    }

    @Test
    fun `ARM64 序言回溯覆盖 PAC 和 BTI 前缀及两类栈帧`() {
        val bytes = buildStrippedElf64(syms = emptyList(), extraPayload = ByteArray(0x100))
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        val _ = buf.putInt(0x2000, 0xD503245F.toInt()) // BTI c
        val _ = buf.putInt(0x2004, 0xD503233F.toInt()) // PACIASP
        val _ = buf.putInt(0x2008, 0xA9BF7BFD.toInt()) // STP X29, X30, [SP, #-16]!
        val _ = buf.putInt(0x2020, 0xD503237F.toInt()) // PACIBSP
        val _ = buf.putInt(0x2024, 0xA9BE7BFD.toInt())
        val _ = buf.putInt(0x2040, 0xD50324DF.toInt()) // BTI jc
        val _ = buf.putInt(0x2044, 0xD10103FF.toInt()) // SUB SP, SP, #64
        val _ = buf.putInt(0x2054, 0xA9037BFD.toInt()) // 第四条保存 FP/LR
        val _ = buf.putInt(0x2080, 0xD10103FF.toInt())
        val _ = buf.putInt(0x2094, 0xA9037BFD.toInt()) // 第五条，超出窗口
        assertEquals(0x2000L, Arm64XrefScanner.findEnclosingFunctionEntry(bytes, 0x2010))
        assertEquals(0x2020L, Arm64XrefScanner.findEnclosingFunctionEntry(bytes, 0x2030))
        assertEquals(0x2040L, Arm64XrefScanner.findEnclosingFunctionEntry(bytes, 0x2040))
        assertEquals(0x2040L, Arm64XrefScanner.findEnclosingFunctionEntry(bytes, 0x2060, 8))
        assertNull(Arm64XrefScanner.findEnclosingFunctionEntry(bytes, 0x2098, 8))
        assertNull(Arm64XrefScanner.findEnclosingFunctionEntry(bytes, 0x2010, 1))
        assertNull(Arm64XrefScanner.findEnclosingFunctionEntry(bytes, 0x2011))
        assertNull(Arm64XrefScanner.findEnclosingFunctionEntry(bytes, 0x3000))
        val elf = Elf.parse(bytes)
        Arm64XrefScanner.ByteArrayChannel(ByteArray(7) + bytes).use { ch ->
            assertEquals(0x2040L, Arm64XrefScanner.findEnclosingFunctionEntry(elf, ch, 7, bytes.size.toLong(), 0x2060))
        }
    }

    @Test
    fun `映射虚拟地址时忽略非执行段和其他架构`() {
        val bytes = buildStrippedElf64(syms = emptyList())
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        val _ = buf.putLong(64 + 16, 0x4000L)
        val _ = buf.putInt(0x2000, 0xA9BF7BFD.toInt())
        val _ = buf.putInt(0x2004, 0x97ffffff.toInt())
        assertEquals(0x6000L, Arm64XrefScanner.findEnclosingFunctionEntry(bytes, 0x6004))
        assertEquals(0x6004L, Arm64XrefScanner.scanBranchXrefs(bytes, setOf(0x6000L)).getValue(0x6000L).single().callerVaddr)
        val _ = buf.putInt(68, Elf.PF_R)
        assertNull(Arm64XrefScanner.findEnclosingFunctionEntry(bytes, 0x6004))
        assertTrue(Arm64XrefScanner.scanBranchXrefs(bytes, setOf(0x6000L)).isEmpty())
        val _ = buf.putInt(68, Elf.PF_R or Elf.PF_X)
        val _ = buf.putShort(18, Elf.EM_X86_64.toShort())
        assertNull(Arm64XrefScanner.findEnclosingFunctionEntry(bytes, 0x6004))
        assertTrue(Arm64XrefScanner.scanBranchXrefs(bytes, setOf(0x6000L)).isEmpty())
    }

    private fun buildDartSnapshotPayload(hashHex32: String, features: String, strings: List<String>): ByteArray {
        val body = strings.joinToString("\u0000", prefix = "\u0000", postfix = "\u0000").toByteArray(Charsets.UTF_8)
        val featBytes = (features + "\u0000").toByteArray(Charsets.UTF_8)
        val total = 52 + featBytes.size + body.size
        val out = ByteArray(total)
        val buf = ByteBuffer.wrap(out).order(ByteOrder.LITTLE_ENDIAN)
        buf.putInt(0, FlutterSnapshotInspector.DART_SNAPSHOT_MAGIC)
        buf.putLong(4, total.toLong())
        buf.putLong(12, 3L) // FullAOT
        System.arraycopy(hashHex32.toByteArray(Charsets.US_ASCII), 0, out, 20, 32)
        System.arraycopy(featBytes, 0, out, 52, featBytes.size)
        System.arraycopy(body, 0, out, 52 + featBytes.size, body.size)
        return out
    }

    @Test
    fun `畸形 GNU 哈希计数不分配大数组也不回绕到合法桶数`() {
        val bytes = buildStrippedElf64(syms = listOf(SymSpec("demo", 0x2000, 1)))
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        // 旧的 Int 乘法会把这个桶数折回到 4 字节。
        buf.putInt(0x1000, (1 shl 30) + 1)
        assertTrue(Elf.parse(bytes).symbols.isEmpty())
        buf.putInt(0x1000, 1)
        buf.putInt(0x1008, Int.MAX_VALUE)
        assertTrue(Elf.parse(bytes).symbols.isEmpty())
        buf.putInt(0x1008, 1)
        buf.putInt(0x1018, Int.MAX_VALUE)
        assertTrue(Elf.parse(bytes).symbols.isEmpty())
    }

    @Test
    fun `动态符号表按文件内剩余的完整条目封顶`() {
        val bytes = buildStrippedElf64(syms = listOf(SymSpec("demo", 0x2000, 1)))
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        // 节头声称有 2 的 32 次方个条目，实际只剩一个。先转 Int 会把条目数截断为零。
        buf.putLong(0x28, 0x1800)
        buf.putShort(0x3a, 64)
        buf.putShort(0x3c, 1)
        buf.putInt(0x1804, 11)
        buf.putLong(0x1818, bytes.size - 24L)
        buf.putLong(0x1820, 24L shl 32)
        bytes.copyInto(bytes, bytes.size - 24, 0x818, 0x830)
        assertEquals(listOf("demo"), Elf.parse(bytes).exported)
    }

    @Test
    fun `超长注记与越界依赖名不影响其余 ELF 内容`() {
        for (sizeOffset in listOf(0x200, 0x204)) {
            val bytes = buildStrippedElf64(syms = listOf(SymSpec("demo", 0x2000, 1)))
            val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
            buf.putInt(sizeOffset, Int.MAX_VALUE)
            buf.putLong(0x1418, 0x100000001L)
            val elf = Elf.parse(bytes)
            assertNull(elf.buildId)
            assertEquals(listOf("liblog.so"), elf.needed)
            assertEquals(listOf("demo"), elf.exported)
        }
    }

    @Test
    fun `大端快照跨块匹配且只读取一次尾块`() {
        val block = 1 shl 16
        val payload = ByteArray(block + 8)
        val header = ByteBuffer.wrap(payload).order(ByteOrder.BIG_ENDIAN)
        header.putInt(0, FlutterSnapshotInspector.DART_SNAPSHOT_MAGIC)
        header.putLong(4, payload.size.toLong())
        header.putLong(12, 3L)
        "marker".toByteArray().copyInto(payload, block - 3)
        val bytes = buildStrippedElf64(
            syms = listOf(SymSpec(FlutterSnapshotInspector.SYM_VM_DATA, 0x2000, payload.size.toLong())),
            extraPayload = payload,
        )
        val elf = Elf.parse(bytes)
        val file = temp.newFile().apply { writeBytes(ByteArray(17) + bytes) }
        val offsets = mutableListOf<Long>()
        val result = file.inputStream().channel.use { channel ->
            val counted = object : SeekableByteChannel by channel {
                override fun position(newPosition: Long): SeekableByteChannel {
                    offsets += newPosition
                    channel.position(newPosition)
                    return this
                }
            }
            FlutterSnapshotInspector.inspectParsed(elf, counted, 17, bytes.size.toLong(), "arm64-v8a", listOf("marker", "absent"), true)
        }
        assertEquals(payload.size.toLong(), result.vmSnapshotData?.payloadSize)
        assertEquals("FullAOT", result.vmSnapshotData?.snapshotKind)
        assertEquals(listOf("marker"), result.matchedStrings)
        assertEquals(listOf("absent"), result.missingStrings)
        // 快照头、首块、保留 5 字节重叠的尾块。复用 ELF 后不应再定位到文件头。
        val start = 17L + 0x2000
        assertEquals(listOf(start, start, start + block - 5), offsets)
    }

    @Test
    fun `长于常规窗口的字符串仍可跨块命中`() {
        val marker = "x".repeat(65537)
        val payload = ByteArray(40000) + marker.toByteArray()
        val bytes = buildStrippedElf64(
            syms = listOf(SymSpec(FlutterSnapshotInspector.SYM_ISOLATE_DATA, 0x2000, payload.size.toLong())),
            extraPayload = payload,
        )
        val info = FlutterSnapshotInspector.inspect(bytes, requiredStrings = listOf(marker))
        assertEquals(listOf(marker), info.matchedStrings)
    }

    @Test
    fun `streaming Elf supports stripped DT_HASH, st_value, st_size, buildId and STORED plus DEFLATED zip entries`() {
        val elfBytes = buildStrippedElf64(
            soname = "libnormsg.so",
            needed = listOf("libc.so", "libdl.so"),
            syms = listOf(
                SymSpec("Java_com_demo_Native_init", value = 0x12340L, size = 256L, shndx = 1),
                SymSpec("exported_helper", value = 0x12500L, size = 64L, binding = 2, shndx = 1),
                SymSpec("dlopen", value = 0L, size = 0L, shndx = 0), // imported UNDEF
            ),
            useSysvHashOnly = true,
        )

        // 1. Direct bytes + FileChannel parse
        val fromBytes = Elf.parse(elfBytes)
        val soFile = temp.newFile("libnormsg.so").apply { writeBytes(elfBytes) }
        val fromFile = Elf.parse(soFile)

        for (elf in listOf(fromBytes, fromFile)) {
            assertTrue(elf.is64)
            assertEquals("libnormsg.so", elf.soname)
            assertEquals(listOf("libc.so", "libdl.so"), elf.needed)
            assertEquals("deadbeef12345678", elf.buildId)
            assertEquals(listOf("Java_com_demo_Native_init", "exported_helper"), elf.exported)
            assertEquals(listOf("dlopen"), elf.imported)
            val jni = elf.findSymbol("Java_com_demo_Native_init")
            assertNotNull(jni)
            assertEquals(0x12340L, jni!!.value)
            assertEquals(256L, jni.size)
        }

        // 2. STORED (uncompressed zero-copy) and DEFLATED APK entries
        val apk = temp.newFile("native.apk")
        ZipOutputStream(apk.outputStream()).use { z ->
            val storedEntry = ZipEntry("lib/arm64-v8a/libstored.so").apply {
                method = ZipEntry.STORED
                size = elfBytes.size.toLong()
                compressedSize = elfBytes.size.toLong()
                crc = CRC32().apply { update(elfBytes) }.value
            }
            z.putNextEntry(storedEntry); z.write(elfBytes); z.closeEntry()

            val deflatedEntry = ZipEntry("lib/arm64-v8a/libdeflated.so").apply {
                method = ZipEntry.DEFLATED
            }
            z.putNextEntry(deflatedEntry); z.write(elfBytes); z.closeEntry()
        }

        val storedElf = Elf.parseFromZip(apk, "lib/arm64-v8a/libstored.so")
        val deflatedElf = Elf.parseFromZip(apk, "lib/arm64-v8a/libdeflated.so")
        assertEquals(fromFile.exported, storedElf.exported)
        assertEquals(fromFile.exported, deflatedElf.exported)
        assertEquals(0x12340L, storedElf.findSymbol("Java_com_demo_Native_init")!!.value)
        assertEquals(256L, deflatedElf.findSymbol("Java_com_demo_Native_init")!!.size)
    }

    @Test
    fun `FlutterSnapshotInspector and NativeSymbolResolver inspect libapp AOT snapshots and verify NativeSymbols`() {
        val snapHash = "8ee4ef7a67df9845fba331734198a953"
        val vmSnap = buildDartSnapshotPayload(snapHash, "product no-dwarf_stack_traces_mode arm64-sysv", listOf("vm_boot_marker"))
        val isoSnap = buildDartSnapshotPayload(snapHash, "product arm64-sysv", listOf("oa.flutter.channel", "search.notifyFromFlutter"))
        val vmOff = 0x2000
        val isoOff = vmOff + vmSnap.size + 16
        val combinedPayload = ByteArray((isoOff - vmOff) + isoSnap.size)
        System.arraycopy(vmSnap, 0, combinedPayload, 0, vmSnap.size)
        System.arraycopy(isoSnap, 0, combinedPayload, isoOff - vmOff, isoSnap.size)

        val libappBytes = buildStrippedElf64(
            soname = "libapp.so",
            needed = listOf("libc.so"),
            syms = listOf(
                SymSpec(FlutterSnapshotInspector.SYM_VM_DATA, value = vmOff.toLong(), size = vmSnap.size.toLong(), type = 1),
                SymSpec(FlutterSnapshotInspector.SYM_ISOLATE_DATA, value = isoOff.toLong(), size = isoSnap.size.toLong(), type = 1),
                SymSpec(FlutterSnapshotInspector.SYM_VM_INSTRUCTIONS, value = 0x1000L, size = 128L, type = 2),
                SymSpec(FlutterSnapshotInspector.SYM_ISOLATE_INSTRUCTIONS, value = 0x1080L, size = 256L, type = 2),
            ),
            useSysvHashOnly = false,
            extraPayloadOffset = vmOff,
            extraPayload = combinedPayload,
        )

        val snap = FlutterSnapshotInspector.inspect(
            libappBytes,
            abi = "arm64-v8a",
            requiredStrings = listOf("oa.flutter.channel", "search.notifyFromFlutter", "absent.marker"),
        )
        assertTrue(snap.isValidAotSnapshot)
        assertEquals(snapHash, snap.snapshotHash)
        assertEquals("FullAOT", snap.vmSnapshotData?.snapshotKind)
        assertTrue(snap.features!!.contains("arm64-sysv"))
        assertEquals(listOf("oa.flutter.channel", "search.notifyFromFlutter"), snap.matchedStrings)
        assertEquals(listOf("absent.marker"), snap.missingStrings)

        // NativeSymbolResolver end-to-end verification on a synthetic split APK set
        val apkDir = temp.newFolder("flutter-splits")
        File(apkDir, "base.apk").also { f ->
            ZipOutputStream(f.outputStream()).use { z ->
                z.putNextEntry(ZipEntry("classes.dex")); z.write(byteArrayOf(1)); z.closeEntry()
            }
        }
        File(apkDir, "split_config.arm64_v8a.apk").also { f ->
            ZipOutputStream(f.outputStream()).use { z ->
                val e = ZipEntry("lib/arm64-v8a/libapp.so").apply {
                    method = ZipEntry.STORED
                    size = libappBytes.size.toLong()
                    compressedSize = libappBytes.size.toLong()
                    crc = CRC32().apply { update(libappBytes) }.value
                }
                z.putNextEntry(e); z.write(libappBytes); z.closeEntry()
                z.putNextEntry(ZipEntry("lib/arm64-v8a/libflutter.so")); z.write(byteArrayOf(0x7f, 'E'.code.toByte(), 'L'.code.toByte(), 'F'.code.toByte())); z.closeEntry()
            }
        }

        val apkSet = ApkSet.open(apkDir)
        val apkSnap = FlutterSnapshotInspector.inspectApk(apkSet, requiredStrings = listOf("oa.flutter.channel"))
        assertNotNull(apkSnap)
        assertTrue(apkSnap!!.libFlutterPresent)
        assertEquals(snapHash, apkSnap.snapshotHash)

        val goodSym = NativeSymbol(
            "flutter.app",
            NativeQuery(
                library = "libapp.so",
                exportedSymbols = listOf(FlutterSnapshotInspector.SYM_ISOLATE_DATA, FlutterSnapshotInspector.SYM_VM_DATA),
                neededLibs = listOf("libc.so"),
                minSymbolSize = mapOf(FlutterSnapshotInspector.SYM_ISOLATE_DATA to 64L),
                flutterSnapshotRequired = true,
                expectedSnapshotHash = snapHash,
                requiredSnapshotStrings = listOf("oa.flutter.channel"),
            ),
        )
        val badHashSym = NativeSymbol(
            "flutter.badHash",
            NativeQuery(library = "libapp.so", flutterSnapshotRequired = true, expectedSnapshotHash = "0".repeat(32)),
        )
        val verification = NativeSymbolResolver.verify(apkSet, listOf(goodSym, badHashSym))
        assertFalse(verification.ok)
        assertTrue("flutter.app" in verification.resolved)
        assertEquals(snapHash, verification.resolved.getValue("flutter.app").flutterSnapshotHash)
        assertEquals(isoSnap.size.toLong(), verification.resolved.getValue("flutter.app").resolvedExports.getValue(FlutterSnapshotInspector.SYM_ISOLATE_DATA).size)
        assertTrue(verification.missing.getValue("flutter.badHash").contains("snapshot_hash mismatch"))
    }

    @Test
    fun `流式窗口必须覆盖函数入口和完整指令且两者均须可执行`() {
        val bytes = buildStrippedElf64(syms = listOf(SymSpec("f", 0x2000, 32)))
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        val prefix = 17L
        fun query(length: Long): Long? {
            val elf = Elf.parse(bytes)
            assertEquals(0x2000L, elf.findSymbol("f")?.value)
            return Arm64XrefScanner.ByteArrayChannel(ByteArray(prefix.toInt()) + bytes).use { channel ->
                Arm64XrefScanner.findEnclosingFunctionEntry(elf, channel, prefix, length, 0x2010, 0)
            }
        }
        assertEquals(0x2000L, query(0x2014))
        assertNull(query(0x2013))
        assertNull(query(0x2010))
        val _ = buf.putInt(68, Elf.PF_R)
        assertNull(query(bytes.size.toLong()))
        // 用第三个程序头单独映射查询点，原符号起点仍在只读段内。
        val ph = 64 + 2 * 56
        val _ = buf.putInt(ph, 1)
        val _ = buf.putInt(ph + 4, Elf.PF_X or Elf.PF_R)
        val _ = buf.putLong(ph + 8, 0x2010)
        val _ = buf.putLong(ph + 16, 0x2010)
        val _ = buf.putLong(ph + 32, 16)
        val _ = buf.putLong(ph + 40, 16)
        assertNull(query(bytes.size.toLong()))
    }

    @Test
    fun `虚拟地址上限的最后四字节仍是完整指令`() {
        val bytes = buildStrippedElf64(syms = emptyList())
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        val last = Long.MAX_VALUE - 3
        val _ = buf.putLong(64 + 8, 0x2000)
        val _ = buf.putLong(64 + 16, last)
        val _ = buf.putInt(0x2000, 0x94000000.toInt())
        val _ = buf.putInt(0x2004, 0x94000000.toInt())
        for (size in listOf(4L, 8L)) {
            val _ = buf.putLong(64 + 32, size)
            val refs = Arm64XrefScanner.scanBranchXrefs(bytes, setOf(last, Long.MIN_VALUE))
            assertEquals(setOf(last), refs.keys)
            assertEquals(last, refs.getValue(last).single().callerVaddr)
        }
        val _ = buf.putInt(0x2000, 0xA9BF7BFD.toInt())
        assertEquals(last, Arm64XrefScanner.findEnclosingFunctionEntry(bytes, last))
    }

    @Test
    fun `无程序头时只扫描有文件内容的可执行节`() {
        val bytes = buildStrippedElf64(syms = emptyList())
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        val _ = buf.putShort(0x38, 0)
        val _ = buf.putLong(0x28, 0x1800)
        val _ = buf.putShort(0x3a, 64)
        val _ = buf.putShort(0x3c, 2)
        val sh = 0x1840
        val _ = buf.putLong(sh + 8, Elf.SHF_EXECINSTR)
        val _ = buf.putLong(sh + 16, 0x3000)
        val _ = buf.putLong(sh + 24, 0x2000)
        val _ = buf.putLong(sh + 32, 8)
        val _ = buf.putInt(0x2000, 0xA9BF7BFD.toInt())
        val _ = buf.putInt(0x2004, 0x97ffffff.toInt())
        val _ = buf.putInt(sh + 4, 1) // SHT_PROGBITS
        assertEquals(0x3000L, Arm64XrefScanner.findEnclosingFunctionEntry(bytes, 0x3004))
        assertEquals(0x3004L, Arm64XrefScanner.scanBranchXrefs(bytes, setOf(0x3000L)).getValue(0x3000L).single().callerVaddr)
        val _ = buf.putInt(sh + 4, 8) // SHT_NOBITS
        assertNull(Arm64XrefScanner.findEnclosingFunctionEntry(bytes, 0x3004))
        assertTrue(Arm64XrefScanner.scanBranchXrefs(bytes, setOf(0x3000L)).isEmpty())
    }
}
