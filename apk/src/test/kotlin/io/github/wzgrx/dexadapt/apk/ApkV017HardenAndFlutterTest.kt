package io.github.wzgrx.dexadapt.apk

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.zip.CRC32
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/**
 * `:apk` 模块审查修复与 DA-2.6 Flutter `X27 (PP)` / Blutter `pp.txt` 单元测试：
 * - P1-17：ZIP EOCD 非零偏移与前缀字节下的 STORED `.so` 零拷贝定位；
 * - P1-S5：Itanium C++ Demangler 首个替换/标准缩写组件不重复入表；
 * - P2-7：`BytePattern` 防御性拷贝不修改调用方数组；
 * - DA-2.6：`Arm64XrefScanner.scanDartObjectPoolLoads` 与 `BlutterPoolIndex`。
 */
class ApkV017HardenAndFlutterTest {
    @get:Rule
    val temp = TemporaryFolder()

    private fun encodeLdr64(rt: Int, rn: Int, byteOff: Int): Int =
        0xF9400000.toInt() or (((byteOff ushr 3) and 0xFFF) shl 10) or ((rn and 0x1F) shl 5) or (rt and 0x1F)

    private fun encodeLdr32(rt: Int, rn: Int, byteOff: Int): Int =
        0xB9400000.toInt() or (((byteOff ushr 2) and 0xFFF) shl 10) or ((rn and 0x1F) shl 5) or (rt and 0x1F)

    private fun encodeAddLsl12(rd: Int, rn: Int, imm12: Int): Int =
        0x91400000.toInt() or ((imm12 and 0xFFF) shl 10) or ((rn and 0x1F) shl 5) or (rd and 0x1F)

    /** 构造最小可用 64 位 ARM64 ELF，在 `instrBase` 处放置指令序列，并可选导出 `_kDartIsolateSnapshotInstructions`。 */
    private fun buildArm64DartElf(
        insns: IntArray,
        exportIsolateInstructions: Boolean = true,
    ): Pair<ByteArray, Long> {
        val strOff = 0x0400
        val symOff = 0x0600
        val hashOff = 0x0800
        val dynOff = 0x0900
        val instrOff = 0x1000
        val instrSize = insns.size * 4
        val totalSize = instrOff + maxOf(instrSize, 0x100) + 0x100
        val bytes = ByteArray(totalSize)
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)

        val dynStr = ByteArrayOutputStream().apply { write(0) }
        fun addStr(s: String): Int {
            val o = dynStr.size()
            dynStr.write(s.toByteArray(Charsets.UTF_8))
            dynStr.write(0)
            return o
        }
        val sonameOff = addStr("libapp.so")
        val isoInstrNameOff = addStr(FlutterSnapshotInspector.SYM_ISOLATE_INSTRUCTIONS)
        val helperNameOff = addStr("demo_export")
        val strBytes = dynStr.toByteArray()
        System.arraycopy(strBytes, 0, bytes, strOff, strBytes.size)

        // 写入指令流
        insns.forEachIndexed { idx, insn ->
            buf.putInt(instrOff + idx * 4, insn)
        }

        // .dynsym
        var symCount = 1 // idx 0 = UNDEF
        fun putSym(nameOff: Int, value: Long, size: Long) {
            val p = symOff + symCount * 24
            buf.putInt(p, nameOff)
            bytes[p + 4] = ((1 shl 4) or 2).toByte() // GLOBAL FUNC
            buf.putShort(p + 6, 1)
            buf.putLong(p + 8, value)
            buf.putLong(p + 16, size)
            symCount++
        }
        putSym(helperNameOff, instrOff.toLong(), 4L)
        if (exportIsolateInstructions) {
            putSym(isoInstrNameOff, instrOff.toLong(), instrSize.toLong())
        }

        // SysV DT_HASH
        buf.putInt(hashOff, 1)
        buf.putInt(hashOff + 4, symCount)

        // .dynamic
        val dynItems = listOf(
            14L to sonameOff.toLong(),
            5L to strOff.toLong(),
            10L to strBytes.size.toLong(),
            6L to symOff.toLong(),
            4L to hashOff.toLong(),
            0L to 0L,
        )
        dynItems.forEachIndexed { i, (t, v) ->
            buf.putLong(dynOff + i * 16, t)
            buf.putLong(dynOff + i * 16 + 8, v)
        }

        // ELF64 header
        bytes[0] = 0x7f; bytes[1] = 'E'.code.toByte(); bytes[2] = 'L'.code.toByte(); bytes[3] = 'F'.code.toByte()
        bytes[4] = 2; bytes[5] = 1; bytes[6] = 1
        buf.putShort(0x10, 3)
        buf.putShort(0x12, Elf.EM_AARCH64.toShort())
        buf.putInt(0x14, 1)
        buf.putLong(0x20, 0x40L)
        buf.putShort(0x34, 64)
        buf.putShort(0x36, 56)
        buf.putShort(0x38, 2)

        fun putPhdr(idx: Int, type: Int, flags: Int, off: Long, size: Long) {
            val p = 0x40 + idx * 56
            buf.putInt(p, type)
            buf.putInt(p + 4, flags)
            buf.putLong(p + 8, off)
            buf.putLong(p + 16, off)
            buf.putLong(p + 24, off)
            buf.putLong(p + 32, size)
            buf.putLong(p + 40, size)
            buf.putLong(p + 48, 0x1000L)
        }
        putPhdr(0, 1, Elf.PF_R or Elf.PF_X, 0L, totalSize.toLong())
        putPhdr(1, 2, Elf.PF_R or Elf.PF_W, dynOff.toLong(), (dynItems.size * 16).toLong())
        return bytes to instrOff.toLong()
    }

    @Test
    fun `P1-17 非零 eocdPos、ZIP 注释与前缀字节下 STORED so 命中真零拷贝路径`() {
        val (elfBytes, _) = buildArm64DartElf(intArrayOf(0xD503201F.toInt()))
        val rawZipOut = ByteArrayOutputStream()
        ZipOutputStream(rawZipOut).use { z ->
            // 先放一个前置条目，确保目标 .so 偏移与 eocdPos 均非零
            z.putNextEntry(ZipEntry("assets/padding.bin"))
            z.write(ByteArray(512) { (it and 0xff).toByte() })
            z.closeEntry()

            val stored = ZipEntry("lib/arm64-v8a/libstored.so").apply {
                method = ZipEntry.STORED
                size = elfBytes.size.toLong()
                compressedSize = elfBytes.size.toLong()
                crc = CRC32().apply { update(elfBytes) }.value
            }
            z.putNextEntry(stored)
            z.write(elfBytes)
            z.closeEntry()
            z.setComment("zip-comment-with-nonzero-eocd-tail")
        }
        val zipBytes = rawZipOut.toByteArray()

        // 1. 普通非零 eocdPos + ZIP 注释
        val apk = temp.newFile("nonzero-eocd.apk").apply { writeBytes(zipBytes) }
        val slice = Elf.findStoredEntrySlice(apk, "lib/arm64-v8a/libstored.so")
        assertNotNull("非零 eocdPos 应直接定位 STORED 切片而非回退临时文件", slice)
        val (dataOff, dataLen) = checkNotNull(slice)
        assertTrue(dataOff > 0L)
        assertEquals(elfBytes.size.toLong(), dataLen)
        val actualSliceBytes = apk.readBytes().copyOfRange(dataOff.toInt(), (dataOff + dataLen).toInt())
        assertArrayEquals(elfBytes, actualSliceBytes)

        var observedBaseOffset = -1L
        val parsed = Elf.withZipEntryChannel(apk, "lib/arm64-v8a/libstored.so") { ch, baseOff, len ->
            observedBaseOffset = baseOff
            Elf.parse(ch, baseOff, len)
        }
        assertEquals(dataOff, observedBaseOffset)
        assertEquals("libapp.so", parsed.soname)
        assertTrue("demo_export" in parsed.exported)

        // 2. 带前缀字节的 ZIP（SFX / 预置头）同样零拷贝命中
        val prefix = ByteArray(137) { 0x5A }
        val prefixedApk = temp.newFile("prefixed.apk").apply { writeBytes(prefix + zipBytes) }
        val prefixedSlice = Elf.findStoredEntrySlice(prefixedApk, "lib/arm64-v8a/libstored.so")
        assertNotNull("带前缀字节的 ZIP 同样应命中 STORED 零拷贝", prefixedSlice)
        assertEquals(dataOff + prefix.size.toLong(), prefixedSlice?.first)
        assertEquals(elfBytes.size.toLong(), prefixedSlice?.second)
        val parsedPrefixed = Elf.parseFromZip(prefixedApk, "lib/arm64-v8a/libstored.so")
        assertEquals("libapp.so", parsedPrefixed.soname)
        assertTrue("demo_export" in parsedPrefixed.exported)
    }

    @Test
    fun `P1-S5 ItaniumDemangler 正确反修饰 std 与嵌套模板符号且不偏移替换表`() {
        assertEquals("std::Bar::baz(const std::Bar&)", Elf.demangle("_ZNSt3Bar3bazERKS_"))
        assertEquals(
            "std::__1::vector<int, std::__1::allocator<int>>::push_back(const int&)",
            Elf.demangle("_ZNSt3__16vectorIiNS_9allocatorIiEEE9push_backERKi"),
        )
        assertEquals(
            "std::__1::vector<Foo, std::__1::allocator<Foo>>::push_back(const Foo&)",
            Elf.demangle("_ZNSt3__16vectorI3FooNS_9allocatorIS1_EEE9push_backERKS1_"),
        )
        assertEquals(
            "std::__1::basic_string<char, std::__1::char_traits<char>, std::__1::allocator<char>>::append(" +
                "const std::__1::basic_string<char, std::__1::char_traits<char>, std::__1::allocator<char>>&)",
            Elf.demangle("_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6appendERKS5_"),
        )
        assertEquals(
            "std::vector<int, std::allocator<int>>::push_back(const int&)",
            Elf.demangle("_ZNSt6vectorIiSaIiEE9push_backERKi"),
        )
    }

    @Test
    fun `P2-7 BytePattern 构造函数防御性拷贝数组不修改调用方原数组`() {
        val inputBytes = byteArrayOf(0x3F, 0xFF.toByte(), 0xAB.toByte())
        val inputMask = byteArrayOf(0xF0.toByte(), 0x0F, 0xFF.toByte())
        val originalBytes = inputBytes.copyOf()
        val originalMask = inputMask.copyOf()

        val pattern = BytePattern(inputBytes, inputMask)
        // 调用方原数组未被原地归一化修改
        assertArrayEquals(originalBytes, inputBytes)
        assertArrayEquals(originalMask, inputMask)

        // 构造后修改原数组也不影响已创建的 BytePattern
        inputBytes[0] = 0x00
        inputMask[0] = 0x00
        assertEquals(0x30.toByte(), pattern.bytes[0])
        assertEquals(0xF0.toByte(), pattern.mask[0])
        assertTrue(pattern.matchesAt(byteArrayOf(0x3A, 0x5F, 0xAB.toByte()), 0))
    }

    @Test
    fun `DA-2_6 Arm64XrefScanner 精准识别 X27 直址 64位 32位、大偏移双指令与覆写失效`() {
        val nop = 0xD503201F.toInt()
        val strSp = 0xF90007E0.toInt() // STR X0, [SP, #8]（不改写 X17）
        val movX16X0 = 0xAA0003F0.toInt() // ORR X16, XZR, X0（改写 X16）
        val movzX16 = 0xD2800030.toInt() // MOVZ X16, #1（改写 X16）

        val insns = intArrayOf(
            encodeLdr64(rt = 0, rn = 27, byteOff = 0x120), // [0] 64位直址 -> 0x120
            encodeLdr32(rt = 1, rn = 27, byteOff = 0x44), // [1] 32位压缩指针直址 -> 0x44
            encodeAddLsl12(rd = 16, rn = 27, imm12 = 2), // [2] X16 = PP + 0x2000
            nop, // [3] 隔 1 条 NOP
            encodeLdr64(rt = 16, rn = 16, byteOff = 0x18), // [4] 64位大偏移 -> 0x2018（随后 X16 自身被覆写）
            encodeLdr64(rt = 5, rn = 16, byteOff = 0x20), // [5] X16 已被上条 LDR 覆写，不得命中 0x2020
            encodeAddLsl12(rd = 17, rn = 27, imm12 = 3), // [6] X17 = PP + 0x3000
            strSp, // [7] STR 不影响 X17
            encodeLdr32(rt = 2, rn = 17, byteOff = 0x14), // [8] 32位大偏移 -> 0x3014
            encodeAddLsl12(rd = 16, rn = 27, imm12 = 4), // [9] X16 = PP + 0x4000
            movX16X0, // [10] MOV 改写 X16 -> 失效
            encodeLdr64(rt = 3, rn = 16, byteOff = 0x20), // [11] 不得命中 0x4020
            encodeAddLsl12(rd = 16, rn = 27, imm12 = 5), // [12] X16 = PP + 0x5000
            movzX16, // [13] MOVZ 改写 X16 -> 失效
            encodeLdr64(rt = 3, rn = 16, byteOff = 0x28), // [14] 不得命中 0x5028
            encodeAddLsl12(rd = 16, rn = 27, imm12 = 6), // [15] X16 = PP + 0x6000
            nop, // [16] 距离 1
            nop, // [17] 距离 2
            nop, // [18] 距离 3
            nop, // [19] 距离 4
            encodeLdr64(rt = 3, rn = 16, byteOff = 0x30), // [20] 距离 5 > 4，不得命中 0x6030
        )

        val (elfBytes, baseVa) = buildArm64DartElf(insns, exportIsolateInstructions = true)
        val allHits = Arm64XrefScanner.scanDartObjectPoolLoads(elfBytes)
        assertEquals(listOf(baseVa + 0L * 4L), allHits[0x120])
        assertEquals(listOf(baseVa + 1L * 4L), allHits[0x44])
        assertEquals(listOf(baseVa + 4L * 4L), allHits[0x2018])
        assertEquals(listOf(baseVa + 8L * 4L), allHits[0x3014])
        assertNull(allHits[0x2020])
        assertNull(allHits[0x4020])
        assertNull(allHits[0x5028])
        assertNull(allHits[0x6030])

        // 按目标偏移集合过滤
        val filtered = Arm64XrefScanner.scanDartObjectPoolLoads(elfBytes, targetPoolOffsets = setOf(0x120, 0x3014))
        assertEquals(setOf(0x120, 0x3014), filtered.keys)

        // 无 _kDartIsolateSnapshotInstructions 导出符号时自动回退扫描可执行段
        val (noSymElf, noSymBaseVa) = buildArm64DartElf(insns, exportIsolateInstructions = false)
        val fallbackHits = Arm64XrefScanner.scanDartObjectPoolLoads(noSymElf, targetPoolOffsets = setOf(0x120, 0x2018))
        assertEquals(listOf(noSymBaseVa + 0L * 4L), fallbackHits[0x120])
        assertEquals(listOf(noSymBaseVa + 4L * 4L), fallbackHits[0x2018])
    }

    @Test
    fun `DA-2_6 BlutterPoolIndex 解析 pp_txt 并与 scanDartObjectPoolLoads 闭环联动`() {
        val ppText = """
            # Blutter ObjectPool dump
            [pp+0x120] String: "vip_status_endpoint"
              [PP+0X2018] Function: package:demo/vip.dart::VipManager::isVip
            [pp+0x3014] Obj!VipConfig@1234 : {
              off_8: "vip_flag_inner"
            }
            [pp+0x44] String: "VIP_BANNER"
        """.trimIndent()

        val index = BlutterPoolIndex.parsePpText(ppText)
        assertEquals(4, index.entries.size)
        assertEquals("""String: "vip_status_endpoint"""", index.byOffset[0x120])
        assertEquals("Function: package:demo/vip.dart::VipManager::isVip", index.byOffset[0x2018])
        assertTrue(index.byOffset[0x3014].orEmpty().contains("vip_flag_inner"))

        assertEquals(setOf(0x120), index.findOffsets("vip_status"))
        assertEquals(setOf(0x120, 0x2018, 0x3014, 0x44), index.findOffsets("vip", ignoreCase = true))
        assertEquals(setOf(0x120, 0x2018, 0x3014), index.findOffsets("vip", ignoreCase = false))

        val batch = index.findOffsetsForAll(listOf("VipManager", "vip_flag_inner", "absent"))
        assertEquals(setOf(0x2018), batch["VipManager"])
        assertEquals(setOf(0x3014), batch["vip_flag_inner"])
        assertEquals(emptySet<Int>(), batch["absent"])

        // 文件读取入口 parsePpTxt + 与 scanDartObjectPoolLoads 联动定位
        val ppFile = temp.newFile("pp.txt").apply { writeText(ppText) }
        val fromFile = BlutterPoolIndex.parsePpTxt(ppFile)
        assertEquals(index.entries, fromFile.entries)

        val targetOffsets = fromFile.findOffsets("VipManager")
        val insns = intArrayOf(
            encodeAddLsl12(rd = 16, rn = 27, imm12 = 2),
            encodeLdr64(rt = 0, rn = 16, byteOff = 0x18), // -> 0x2018
        )
        val (elfBytes, baseVa) = buildArm64DartElf(insns)
        val xrefs = Arm64XrefScanner.scanDartObjectPoolLoads(elfBytes, targetPoolOffsets = targetOffsets)
        assertEquals(listOf(baseVa + 4L), xrefs[0x2018])
    }

    @Test
    fun `P2-06 Arm64XrefScanner 显式暴露无过滤截断语义并覆盖控制流与 FP SIMD 原子写寄存器失效`() {
        // 1. 显式截断状态验证（scanDartObjectPoolLoadsDetailed）
        val manyLoads = IntArray(6) { idx -> encodeLdr64(rt = 0, rn = 27, byteOff = (idx + 1) * 8) }
        val (truncElf, _) = buildArm64DartElf(manyLoads)
        val capped = Arm64XrefScanner.scanDartObjectPoolLoadsDetailed(truncElf, maxDistinctOffsets = 4)
        assertEquals(4, capped.hits.size)
        assertTrue("无过滤超上限必须显式标记 truncated = true", capped.truncated)
        assertEquals(2, capped.droppedHits)

        val uncapped = Arm64XrefScanner.scanDartObjectPoolLoadsDetailed(truncElf, maxDistinctOffsets = 16)
        assertEquals(6, uncapped.hits.size)
        assertFalse(uncapped.truncated)
        assertEquals(0, uncapped.droppedHits)

        val filtered = Arm64XrefScanner.scanDartObjectPoolLoadsDetailed(
            truncElf,
            targetPoolOffsets = setOf(40, 48),
            maxDistinctOffsets = 1,
        )
        assertEquals(setOf(40, 48), filtered.hits.keys)
        assertFalse("显式目标过滤扫描绝不误标截断", filtered.truncated)
        assertEquals(0, filtered.droppedHits)

        // 2. 控制流变化与通用寄存器写入保守失效验证
        val bImm = 0x14000004 // B #0x10
        val bEq = 0x54000080 // B.EQ #0x10
        val cbzX0 = 0xB4000080.toInt() // CBZ X0, #0x10
        val brX1 = 0xD61F0020.toInt() // BR X1
        val fmovX16D0 = 0x9E660010.toInt() // FMOV X16, D0（FP -> GP 写 X16）
        val umovX16V0 = 0x4E083C10 // UMOV X16, V0.D[0]（AdvSIMD -> GP 写 X16）
        val ldaddX1X16 = 0xF8210050.toInt() // LDADD X1, X16, [X2]（原子写回 X16）
        val ldxpX0X16 = 0xC87F4040.toInt() // LDXP X0, X16, [X2]（写 Rt2 = X16）
        val ld1PostX16 = 0x4CDF7200 // LD1 {V0.16B}, [X16], #16（SIMD 后变址写回基址 Rn = X16）

        val insns = intArrayOf(
            encodeAddLsl12(16, 27, 1), bImm, encodeLdr64(0, 16, 0x10), // 跨无条件 B 不得命中 0x1010
            encodeAddLsl12(16, 27, 2), bEq, encodeLdr64(0, 16, 0x10), // 跨 B.EQ 不得命中 0x2010
            encodeAddLsl12(16, 27, 3), cbzX0, encodeLdr64(0, 16, 0x10), // 跨 CBZ 不得命中 0x3010
            encodeAddLsl12(16, 27, 4), brX1, encodeLdr64(0, 16, 0x10), // 跨 BR 不得命中 0x4010
            encodeAddLsl12(16, 27, 5), fmovX16D0, encodeLdr64(0, 16, 0x10), // FMOV 改写 X16 不得命中 0x5010
            encodeAddLsl12(16, 27, 6), umovX16V0, encodeLdr64(0, 16, 0x10), // UMOV 改写 X16 不得命中 0x6010
            encodeAddLsl12(16, 27, 7), ldaddX1X16, encodeLdr64(0, 16, 0x10), // LDADD 改写 X16 不得命中 0x7010
            encodeAddLsl12(16, 27, 8), ldxpX0X16, encodeLdr64(0, 16, 0x10), // LDXP 改写 Rt2=X16 不得命中 0x8010
            encodeAddLsl12(16, 27, 9), ld1PostX16, encodeLdr64(0, 16, 0x10), // LD1 后变址写回 X16 不得命中 0x9010
            encodeAddLsl12(16, 27, 10), 0xD503201F.toInt(), encodeLdr64(0, 16, 0x10), // NOP 不影响 X16，必须命中 0xA010
        )
        val (invElf, baseVa) = buildArm64DartElf(insns)
        val res = Arm64XrefScanner.scanDartObjectPoolLoadsDetailed(invElf)
        assertEquals(setOf(0xA010), res.hits.keys)
        assertEquals(listOf(baseVa + 29L * 4L), res.hits[0xA010])
    }
}
