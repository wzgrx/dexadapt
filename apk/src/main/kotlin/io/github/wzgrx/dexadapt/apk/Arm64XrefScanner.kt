package io.github.wzgrx.dexadapt.apk

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.channels.SeekableByteChannel
import java.util.TreeMap

/**
 * ARM64 指令交叉引用（`ADRP + ADD / LDR`）与 `RegisterNatives` 静态候选表流式扫描器：
 * - 针对 AArch64（`EM_AARCH64`）原生库，先通过 [ElfPatternScanner.findRodataStrings] 定位目标字符串在
 *   `.rodata` / 只读段的虚拟地址 `targetVa`，再按 128KB 流式分块扫可执行段并逐条解码 4 字节小端指令，
 *   精确追踪 `ADRP Xd, page` 与邻近 4 条指令内的 `ADD Xd, Xn, #imm12` / `LDR Xt, [Xn, #pimm]`（以及 `ADR`），
 *   反推出引用该字符串的指令虚拟地址；
 * - 扫描数据段中连续的 `JNINativeMethod` `(namePtr, sigPtr, fnPtr)` 三元组（支持 64 位 24 字节步长与 32 位 12 字节步长，
 *   并兼容 PIE `R_AARCH64_RELATIVE` / `R_X86_64_RELATIVE` 重定位加数），静态还原 `RegisterNatives` 注册表候选。
 */
object Arm64XrefScanner {
    /** `ADRP` 后允许追踪 `ADD` / `LDR` 的最大邻近指令距离。 */
    const val ADRP_WINDOW_INSNS: Int = 4

    /** Dart ObjectPool 大偏移 `ADD Xtmp, X27, #hi, LSL #12` 后允许追踪 `LDR` 的最大邻近指令距离。 */
    const val DART_PP_ADD_WINDOW_INSNS: Int = 4

    /** 无过滤 ObjectPool 扫描默认收录的不同偏移上限（防止超大二进制内存暴涨；可通过 `scanDartObjectPoolLoadsDetailed` 感知截断或放宽）。 */
    const val DEFAULT_MAX_UNFILTERED_POOL_OFFSETS: Int = 4096

    /** 默认流式扫描块大小（128KB，4 字节对齐）。 */
    private const val CHUNK_SIZE: Int = 128 * 1024
    private const val MAX_REL_RELOCS: Int = 524_288
    private const val INVALID_INSN_INDEX: Long = -100L
    private const val R_AARCH64_RELATIVE: Int = 1027
    private const val R_X86_64_RELATIVE: Int = 8

    /** ARM64 Dart AOT ObjectPool（`X27 / PP`）加载扫描完整结果，显式暴露无过滤扫描是否触发上限截断。 */
    data class DartObjectPoolScanResult(
        /** `poolByteOffset -> 命中指令虚拟地址列表`（偏移与地址均升序去重）。 */
        val hits: Map<Int, List<Long>>,
        /** 无过滤扫描是否因触及不同偏移上限而被截断（传入非空 `targetPoolOffsets` 时恒为 `false`）。 */
        val truncated: Boolean,
        /** 因触及不同偏移上限而丢弃的加载指令命中次数（O(1) 计数，未截断时恒为 0）。 */
        val droppedHits: Int = 0,
    )

    /** 命中的 ARM64 字符串交叉引用记录。 */
    data class StringXref(
        val text: String,
        val stringVaddr: Long,
        /** `ADRP`（或 `ADR`）指令虚拟地址。 */
        val adrpVaddr: Long,
        /** 完成有效地址计算/读取的指令虚拟地址（`ADD` / `LDR` 或 `ADR`）。 */
        val refVaddr: Long,
    )

    /** 静态扫描识别出的 `JNINativeMethod` 候选条目。 */
    data class JniNativeCandidate(
        val name: String,
        val signature: String,
        val fnVaddr: Long,
        val tableVaddr: Long,
    )

    /** 直接分支交叉引用，isLink 为真表示 BL，否则为 B。 */
    data class BranchXref(val targetVaddr: Long, val callerVaddr: Long, val isLink: Boolean)

    /** 扫描内存 ELF 中指向指定虚拟地址的直接分支。 */
    fun scanBranchXrefs(
        bytes: ByteArray,
        targetVaddrs: Set<Long>,
        includeUnconditionalJump: Boolean = true,
        maxRefsPerTarget: Int = 64,
    ): Map<Long, List<BranchXref>> = ByteArrayChannel(bytes).use { channel ->
        scanBranchXrefs(Elf.parse(bytes), channel, 0L, bytes.size.toLong(), targetVaddrs, includeUnconditionalJump, maxRefsPerTarget)
    }

    /** 以 128 KiB 为单位扫描 ARM64 可执行段。每个目标仅保留地址最小的 [maxRefsPerTarget] 个不同调用点。 */
    fun scanBranchXrefs(
        elf: Elf,
        channel: SeekableByteChannel,
        baseOffset: Long,
        length: Long,
        targetVaddrs: Set<Long>,
        includeUnconditionalJump: Boolean = true,
        maxRefsPerTarget: Int = 64,
    ): Map<Long, List<BranchXref>> {
        if (elf.machine != Elf.EM_AARCH64 || targetVaddrs.isEmpty() || maxRefsPerTarget <= 0) return emptyMap()
        val hits = sortedMapOf<Long, TreeMap<Long, BranchXref>>()
        for (region in codeRegions(elf, baseOffset, length)) {
            var pos = 0L
            while (pos < region.size) {
                val count = minOf(CHUNK_SIZE.toLong(), region.size - pos).toInt()
                val bytes = ElfPatternScanner.readSlice(channel, baseOffset + region.offset + pos, count)
                val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
                while (buf.remaining() >= 4) {
                    val pc = region.vaddr + pos + buf.position()
                    val insn = buf.int
                    val link = when (insn and 0xFC000000.toInt()) {
                        0x94000000.toInt() -> true
                        0x14000000 -> if (includeUnconditionalJump) false else continue
                        else -> continue
                    }
                    val target = pc + ((insn shl 6) shr 6).toLong() * 4L
                    if (target !in targetVaddrs) continue
                    val callers = hits.getOrPut(target) { TreeMap() }
                    if (callers.size == maxRefsPerTarget && pc >= callers.lastKey()) continue
                    callers[pc] = BranchXref(target, pc, link)
                    if (callers.size > maxRefsPerTarget) {
                        val _ = callers.pollLastEntry()
                    }
                }
                if (bytes.size < count) break
                pos += count
            }
        }
        return hits.mapValues { it.value.values.toList() }
    }

    /** 查找内存 ELF 中包含 [insnVaddr] 的函数入口。无符号时返回序言推断的地址。 */
    fun findEnclosingFunctionEntry(
        bytes: ByteArray,
        insnVaddr: Long,
        maxBacktrackInsns: Int = 2048,
    ): Long? = ByteArrayChannel(bytes).use { channel ->
        findEnclosingFunctionEntry(Elf.parse(bytes), channel, 0L, bytes.size.toLong(), insnVaddr, maxBacktrackInsns)
    }

    /** 优先选择包含该指令且起点最近的已定义函数，否则只在同一可执行段内有界回溯。 */
    fun findEnclosingFunctionEntry(
        elf: Elf,
        channel: SeekableByteChannel,
        baseOffset: Long,
        length: Long,
        insnVaddr: Long,
        maxBacktrackInsns: Int = 2048,
    ): Long? {
        if (elf.machine != Elf.EM_AARCH64 || insnVaddr < 0L || insnVaddr and 3L != 0L) return null
        if (baseOffset < 0L || length < 4L || length > Long.MAX_VALUE - baseOffset) return null
        // 符号表可能来自完整 ELF，查询点和入口必须同时位于当前窗口的同一可执行映射中。
        val region = codeRegions(elf, baseOffset, length).firstOrNull {
            insnVaddr >= it.vaddr && insnVaddr - it.vaddr < it.size
        } ?: return null
        elf.symbols.asSequence().filter {
            !it.imported && it.type == Elf.Sym.Type.FUNC && it.size > 0L &&
                it.value in region.vaddr..insnVaddr && it.value and 3L == 0L && insnVaddr - it.value < it.size
        }.maxOfOrNull { it.value }?.let { return it }
        if (maxBacktrackInsns <= 0) return null

        val pos = insnVaddr - region.vaddr
        val lower = maxOf(0L, pos - maxBacktrackInsns * 4L)
        var end = pos + 4
        // 前留 BTI/PAC，后留栈帧分配及其后四条指令，保证跨块和查询点恰在 BTI 上时仍能识别。
        val prefixBytes = 2 * 4
        val lookaheadBytes = 5 * 4
        while (end > lower) {
            val start = maxOf(lower, end - (CHUNK_SIZE - prefixBytes - lookaheadBytes))
            val from = maxOf(lower, start - prefixBytes)
            val until = end + minOf(lookaheadBytes.toLong(), region.size - end)
            val count = (until - from).toInt()
            val bytes = ElfPatternScanner.readSlice(channel, baseOffset + region.offset + from, count)
            if (bytes.size != count) return null
            val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
            for (off in (end - from).toInt() - 4 downTo (start - from).toInt() step 4) {
                val insn = buf.getInt(off)
                if (isBti(insn) && off + 8 <= buf.limit()) {
                    val next = buf.getInt(off + 4)
                    if (isPac(next) || isFrameSetup(buf, off + 4, next)) return region.vaddr + from + off
                }
                if (!isPac(insn) && !isFrameSetup(buf, off, insn)) continue
                var entry = off
                if (!isPac(insn) && entry >= 4 && isPac(buf.getInt(entry - 4))) entry -= 4
                if (entry >= 4 && isBti(buf.getInt(entry - 4))) entry -= 4
                return region.vaddr + from + entry
            }
            end = start
        }
        return null
    }

    // PACIASP / PACIBSP 与 BTI c / BTI jc。
    private fun isPac(insn: Int) = insn == 0xD503233F.toInt() || insn == 0xD503237F.toInt()
    private fun isBti(insn: Int) = insn == 0xD503245F.toInt() || insn == 0xD50324DF.toInt()

    private fun isFrameSetup(buf: ByteBuffer, off: Int, insn: Int): Boolean {
        // STP X29, X30, [SP, #-imm]!，有符号 imm7 的最高位为 1。
        val pairMask = 0xFFC07FFF.toInt()
        if (insn and pairMask == 0xA9807BFD.toInt() && insn and 0x200000 != 0) return true
        // SUB SP, SP, #imm（可带 LSL #12）后四条内需要保存 FP/LR，排除普通栈调整。
        if (insn and 0xFF8003FF.toInt() != 0xD10003FF.toInt() || insn and 0x3FFC00 == 0) return false
        for (i in off + 4..minOf(off + 16, buf.limit() - 4) step 4) {
            if (buf.getInt(i) and pairMask == 0xA9007BFD.toInt()) return true
        }
        return false
    }

    private data class CodeRegion(val offset: Long, val vaddr: Long, val size: Long)

    /** 仅遍历文件中实际存在的完整指令。没有程序段表时使用可执行节，不向普通数据段回退。 */
    private fun codeRegions(elf: Elf, baseOffset: Long, length: Long): List<CodeRegion> {
        if (baseOffset < 0L || length <= 0L || length > Long.MAX_VALUE - baseOffset) return emptyList()
        fun region(offset: Long, va: Long, size: Long): CodeRegion? {
            if (offset !in 0 until length || va < 0L || size <= 0L) return null
            val skip = -va and 3L
            // 校验最后一个字节，允许恰好落在 Long.MAX_VALUE，避免计算排他上界时溢出。
            val mapped = minOf(size, length - offset)
            val available = if (mapped - 1 > Long.MAX_VALUE - va) Long.MAX_VALUE - va + 1 else mapped
            val usable = (available - skip) and -4L
            if (usable < 4L) return null
            return CodeRegion(offset + skip, va + skip, usable)
        }
        return if (elf.loads.isNotEmpty()) {
            elf.loads.filter { it.isExecutable }.mapNotNull { region(it.offset, it.vaddr, it.filesz) }
        } else {
            // SHT_NOBITS 只占用内存，不对应文件字节。
            elf.sections.filter { it.isExecutable && it.type != 8 }.mapNotNull { region(it.offset, it.vaddr, it.size) }
        }
    }

    /** 在内存 ELF 字节数组中扫描 ARM64 字符串交叉引用。 */
    fun scanStringXrefs(
        bytes: ByteArray,
        targets: List<String>,
        maxRefsPerString: Int = 32,
    ): Map<String, List<StringXref>> {
        val elf = Elf.parse(bytes)
        return ByteArrayChannel(bytes).use { ch ->
            scanStringXrefs(elf, ch, 0L, bytes.size.toLong(), targets, maxRefsPerString)
        }
    }

    /** 流式扫描 ELF 可执行段，查找引用 [targets] 的 ARM64 `ADRP + ADD/LDR` 指令地址。 */
    fun scanStringXrefs(
        elf: Elf,
        channel: SeekableByteChannel,
        baseOffset: Long,
        length: Long,
        targets: List<String>,
        maxRefsPerString: Int = 32,
    ): Map<String, List<StringXref>> {
        if (elf.machine != Elf.EM_AARCH64 || targets.isEmpty() || maxRefsPerString <= 0) return emptyMap()
        val stringAddrs = ElfPatternScanner.findRodataStrings(elf, channel, baseOffset, length, targets)
        if (stringAddrs.isEmpty()) return emptyMap()

        // 虚拟地址 → 匹配的字符串列表（同一个地址可能对应后缀共享等场景）
        val vaToStrings = HashMap<Long, MutableList<String>>(stringAddrs.size * 2)
        for ((text, vaddrs) in stringAddrs) {
            for (va in vaddrs) {
                val list = vaToStrings.getOrPut(va) { ArrayList(1) }
                val _ = list.add(text)
            }
        }
        val hits = LinkedHashMap<String, MutableList<StringXref>>()
        val seenRefKey = HashSet<Pair<String, Long>>()

        fun recordHit(targetVa: Long, adrpVa: Long, refVa: Long) {
            val matchedTexts = vaToStrings[targetVa] ?: return
            for (text in matchedTexts) {
                val list = hits.getOrPut(text) { ArrayList(4) }
                if (list.size < maxRefsPerString && seenRefKey.add(text to refVa)) {
                    list += StringXref(text = text, stringVaddr = targetVa, adrpVaddr = adrpVa, refVaddr = refVa)
                }
            }
        }

        // 流式扫描可执行段，每个连续区段独立维护 31 个通用寄存器的 ADRP 页基址窗口
        val adrpPage = LongArray(31)
        val adrpPc = LongArray(31)
        val adrpIdx = LongArray(31) { -100L }

        for ((regOff, regLen) in ElfPatternScanner.executableRegions(elf, length)) {
            val regBaseVa = elf.fileOffsetToVaddr(regOff) ?: continue
            // 4 字节对齐起始偏移
            val alignSkip = ((4L - (regBaseVa and 3L)) and 3L)
            var pos = alignSkip
            var instIndex = 0L
            for (r in 0 until 31) adrpIdx[r] = -100L

            while (pos + 4L <= regLen) {
                val rawToRead = minOf(CHUNK_SIZE.toLong(), regLen - pos).toInt()
                val alignedToRead = rawToRead and 3.inv()
                if (alignedToRead < 4) break
                val chunk = ElfPatternScanner.readSlice(channel, baseOffset + regOff + pos, alignedToRead)
                val usable = chunk.size and 3.inv()
                if (usable < 4) break
                val buf = ByteBuffer.wrap(chunk, 0, usable).order(ByteOrder.LITTLE_ENDIAN)
                var off = 0
                while (off + 4 <= usable) {
                    val pc = regBaseVa + pos + off
                    val insn = buf.getInt(off)
                    val topOp = insn and 0x9F000000.toInt()
                    when {
                        // ADRP Xd, label
                        topOp == 0x90000000.toInt() -> {
                            val rd = insn and 0x1F
                            if (rd < 31) {
                                val immlo = (insn ushr 29) and 0x3
                                val immhi = (insn ushr 5) and 0x7FFFF
                                val imm21 = (immhi shl 2) or immlo
                                val signedImm21 = (imm21 shl 11) shr 11
                                adrpPage[rd] = (pc and -4096L) + (signedImm21.toLong() shl 12)
                                adrpPc[rd] = pc
                                adrpIdx[rd] = instIndex
                            }
                        }
                        // ADR Xd, label（短距 PC 相对寻址）
                        topOp == 0x10000000 -> {
                            val rd = insn and 0x1F
                            val immlo = (insn ushr 29) and 0x3
                            val immhi = (insn ushr 5) and 0x7FFFF
                            val imm21 = (immhi shl 2) or immlo
                            val signedImm21 = (imm21 shl 11) shr 11
                            val targetVa = pc + signedImm21.toLong()
                            if (targetVa in vaToStrings) {
                                recordHit(targetVa, pc, pc)
                            }
                            if (rd < 31) adrpIdx[rd] = -100L
                        }
                        // ADD Xd, Xn, #imm12 {, LSL #0|#12}
                        (insn and 0xFF800000.toInt()) == 0x91000000.toInt() -> {
                            val rn = (insn ushr 5) and 0x1F
                            val rd = insn and 0x1F
                            if (rn < 31 && (instIndex - adrpIdx[rn]) in 1L..ADRP_WINDOW_INSNS.toLong()) {
                                val sh = (insn ushr 22) and 1
                                val imm12 = ((insn ushr 10) and 0xFFF).toLong() shl (if (sh == 1) 12 else 0)
                                val targetVa = adrpPage[rn] + imm12
                                if (targetVa in vaToStrings) {
                                    recordHit(targetVa, adrpPc[rn], pc)
                                }
                            }
                            if (rd < 31) adrpIdx[rd] = -100L
                        }
                        // LDR Xt / Wt / Ht / Bt, [Xn, #pimm]
                        else -> {
                            val ldrOp = insn and 0xFFC00000.toInt()
                            val scale = when (ldrOp) {
                                0xF9400000.toInt() -> 3 // 64-bit LDR Xt
                                0xB9400000.toInt() -> 2 // 32-bit LDR Wt
                                0x79400000 -> 1 // 16-bit LDRH Wt
                                0x39400000 -> 0 // 8-bit LDRB Wt
                                else -> -1
                            }
                            if (scale >= 0) {
                                val rn = (insn ushr 5) and 0x1F
                                val rt = insn and 0x1F
                                if (rn < 31 && (instIndex - adrpIdx[rn]) in 1L..ADRP_WINDOW_INSNS.toLong()) {
                                    val imm = ((insn ushr 10) and 0xFFF).toLong() shl scale
                                    val targetVa = adrpPage[rn] + imm
                                    if (targetVa in vaToStrings) {
                                        recordHit(targetVa, adrpPc[rn], pc)
                                    }
                                }
                                if (rt < 31) adrpIdx[rt] = -100L
                            }
                        }
                    }
                    instIndex++
                    off += 4
                }
                if (chunk.size < alignedToRead) break
                pos += usable
            }
        }

        val out = LinkedHashMap<String, List<StringXref>>()
        for (target in targets) {
            val list = hits[target]
            if (!list.isNullOrEmpty()) {
                out[target] = list.sortedBy { it.refVaddr }
            }
        }
        return out
    }

    /**
     * 在指定 ELF 字节数组内扫描 ARM64 Dart AOT ObjectPool（`X27 / PP`）加载指令，
     * 返回 `poolByteOffset -> 命中指令虚拟地址列表` 映射。
     * 注意：当 [targetPoolOffsets] 为空时默认最多收录 [DEFAULT_MAX_UNFILTERED_POOL_OFFSETS]（4096）个不同偏移；
     * 若需感知是否发生截断或自定义上限，请调用 [scanDartObjectPoolLoadsDetailed]。
     */
    fun scanDartObjectPoolLoads(
        bytes: ByteArray,
        targetPoolOffsets: Set<Int> = emptySet(),
        maxHitsPerOffset: Int = 64,
    ): Map<Int, List<Long>> =
        scanDartObjectPoolLoadsDetailed(bytes, targetPoolOffsets, maxHitsPerOffset).hits

    /** 在指定 ELF 字节数组内扫描 ARM64 Dart AOT ObjectPool 加载指令并返回含显式截断状态的 [DartObjectPoolScanResult]。 */
    fun scanDartObjectPoolLoadsDetailed(
        bytes: ByteArray,
        targetPoolOffsets: Set<Int> = emptySet(),
        maxHitsPerOffset: Int = 64,
        maxDistinctOffsets: Int = DEFAULT_MAX_UNFILTERED_POOL_OFFSETS,
    ): DartObjectPoolScanResult {
        val elf = Elf.parse(bytes)
        return ByteArrayChannel(bytes).use { ch ->
            scanDartObjectPoolLoadsDetailed(elf, ch, 0L, bytes.size.toLong(), targetPoolOffsets, maxHitsPerOffset, maxDistinctOffsets)
        }
    }

    /**
     * 流式扫描 ELF 中的 Dart AOT ObjectPool（`X27 / PP`）加载指令：
     * 优先定位导出符号 `_kDartIsolateSnapshotInstructions`；若无该导出符号则回退扫描全部可执行段。
     * 无过滤扫描默认上限为 [DEFAULT_MAX_UNFILTERED_POOL_OFFSETS]，如需显式截断状态请使用 [scanDartObjectPoolLoadsDetailed]。
     */
    fun scanDartObjectPoolLoads(
        elf: Elf,
        channel: SeekableByteChannel,
        baseOffset: Long,
        length: Long,
        targetPoolOffsets: Set<Int> = emptySet(),
        maxHitsPerOffset: Int = 64,
    ): Map<Int, List<Long>> =
        scanDartObjectPoolLoadsDetailed(elf, channel, baseOffset, length, targetPoolOffsets, maxHitsPerOffset).hits

    /** 流式扫描 ELF 中的 Dart AOT ObjectPool 加载指令并返回含显式截断状态的 [DartObjectPoolScanResult]。 */
    fun scanDartObjectPoolLoadsDetailed(
        elf: Elf,
        channel: SeekableByteChannel,
        baseOffset: Long,
        length: Long,
        targetPoolOffsets: Set<Int> = emptySet(),
        maxHitsPerOffset: Int = 64,
        maxDistinctOffsets: Int = DEFAULT_MAX_UNFILTERED_POOL_OFFSETS,
    ): DartObjectPoolScanResult {
        if (elf.machine != Elf.EM_AARCH64 || maxHitsPerOffset <= 0 || length < 4L) {
            return DartObjectPoolScanResult(emptyMap(), truncated = false, droppedHits = 0)
        }
        val isoSym = elf.findSymbol(FlutterSnapshotInspector.SYM_ISOLATE_INSTRUCTIONS)
            ?.takeIf { !it.imported && it.size > 0L }
        if (isoSym != null) {
            val fileOff = elf.vaddrToFileOffset(isoSym.value)
            if (fileOff != null && fileOff in 0L until length) {
                val regionLen = minOf(isoSym.size, length - fileOff)
                return scanDartObjectPoolLoadsDetailed(
                    elf = elf,
                    channel = channel,
                    baseOffset = baseOffset,
                    length = length,
                    regionFileOffset = fileOff,
                    regionLength = regionLen,
                    regionVaddr = isoSym.value,
                    targetPoolOffsets = targetPoolOffsets,
                    maxHitsPerOffset = maxHitsPerOffset,
                    maxDistinctOffsets = maxDistinctOffsets,
                )
            }
        }
        val collector = PoolHitCollector(targetPoolOffsets, maxHitsPerOffset, maxDistinctOffsets)
        for ((regOff, regLen) in ElfPatternScanner.executableRegions(elf, length)) {
            val regVa = elf.fileOffsetToVaddr(regOff) ?: continue
            scanDartObjectPoolRegion(
                channel = channel,
                baseOffset = baseOffset,
                regionFileOffset = regOff,
                regionLength = minOf(regLen, (length - regOff).coerceAtLeast(0L)),
                regionVaddr = regVa,
                collector = collector,
            )
        }
        return collector.toResult()
    }

    /**
     * 在指定文件切片内流式扫描 ARM64 Dart ObjectPool（`X27 / PP`）加载指令：
     * - 64 位直址：`LDR Xt, [X27, #imm12*8]`；
     * - 32 位压缩指针直址：`LDR Wt, [X27, #imm12*4]`；
     * - 大偏移双指令：`ADD Xtmp, X27, #imm12, LSL #12` 后 4 条指令内的 `LDR Xt/Wt, [Xtmp, #lo]`（`Xtmp` 被改写或遇控制流跳转时立即失效）。
     */
    fun scanDartObjectPoolLoads(
        elf: Elf,
        channel: SeekableByteChannel,
        baseOffset: Long,
        length: Long,
        regionFileOffset: Long,
        regionLength: Long,
        regionVaddr: Long,
        targetPoolOffsets: Set<Int> = emptySet(),
        maxHitsPerOffset: Int = 64,
    ): Map<Int, List<Long>> = scanDartObjectPoolLoadsDetailed(
        elf = elf,
        channel = channel,
        baseOffset = baseOffset,
        length = length,
        regionFileOffset = regionFileOffset,
        regionLength = regionLength,
        regionVaddr = regionVaddr,
        targetPoolOffsets = targetPoolOffsets,
        maxHitsPerOffset = maxHitsPerOffset,
    ).hits

    /** 在指定文件切片内流式扫描 ARM64 Dart ObjectPool 加载指令并返回含显式截断状态的 [DartObjectPoolScanResult]。 */
    fun scanDartObjectPoolLoadsDetailed(
        elf: Elf,
        channel: SeekableByteChannel,
        baseOffset: Long,
        length: Long,
        regionFileOffset: Long,
        regionLength: Long,
        regionVaddr: Long,
        targetPoolOffsets: Set<Int> = emptySet(),
        maxHitsPerOffset: Int = 64,
        maxDistinctOffsets: Int = DEFAULT_MAX_UNFILTERED_POOL_OFFSETS,
    ): DartObjectPoolScanResult {
        if (elf.machine != Elf.EM_AARCH64 || maxHitsPerOffset <= 0 || regionFileOffset < 0L || regionLength < 4L || regionFileOffset >= length) {
            return DartObjectPoolScanResult(emptyMap(), truncated = false, droppedHits = 0)
        }
        val clampedLen = minOf(regionLength, length - regionFileOffset)
        if (clampedLen < 4L) return DartObjectPoolScanResult(emptyMap(), truncated = false, droppedHits = 0)
        val collector = PoolHitCollector(targetPoolOffsets, maxHitsPerOffset, maxDistinctOffsets)
        scanDartObjectPoolRegion(
            channel = channel,
            baseOffset = baseOffset,
            regionFileOffset = regionFileOffset,
            regionLength = clampedLen,
            regionVaddr = regionVaddr,
            collector = collector,
        )
        return collector.toResult()
    }

    private class PoolHitCollector(
        private val targetPoolOffsets: Set<Int>,
        private val maxHitsPerOffset: Int,
        maxDistinctOffsets: Int,
    ) {
        private val filterTargets = targetPoolOffsets.isNotEmpty()
        private val offsetLimit = if (maxDistinctOffsets <= 0) Int.MAX_VALUE else maxDistinctOffsets
        private val hits = LinkedHashMap<Int, MutableList<Long>>()
        private var truncated = false
        private var droppedHits = 0

        fun record(poolOffset: Int, pc: Long) {
            if (filterTargets) {
                if (poolOffset !in targetPoolOffsets) return
            } else if (poolOffset !in hits && hits.size >= offsetLimit) {
                truncated = true
                if (droppedHits < Int.MAX_VALUE) droppedHits++
                return
            }
            val list = hits.getOrPut(poolOffset) { ArrayList(4) }
            if (list.size < maxHitsPerOffset && (list.isEmpty() || list.last() != pc)) {
                list += pc
            }
        }

        fun toResult(): DartObjectPoolScanResult = DartObjectPoolScanResult(
            hits = finalizePoolHits(hits),
            truncated = truncated,
            droppedHits = droppedHits,
        )
    }

    private fun scanDartObjectPoolRegion(
        channel: SeekableByteChannel,
        baseOffset: Long,
        regionFileOffset: Long,
        regionLength: Long,
        regionVaddr: Long,
        collector: PoolHitCollector,
    ) {
        if (regionLength < 4L) return

        val ppHiOffset = IntArray(31)
        val ppHiIdx = LongArray(31) { INVALID_INSN_INDEX }
        val alignSkip = (4L - (regionVaddr and 3L)) and 3L
        var pos = alignSkip
        var instIndex = 0L

        while (pos + 4L <= regionLength) {
            val rawToRead = minOf(CHUNK_SIZE.toLong(), regionLength - pos).toInt()
            val alignedToRead = rawToRead and 3.inv()
            if (alignedToRead < 4) break
            val chunk = ElfPatternScanner.readSlice(channel, baseOffset + regionFileOffset + pos, alignedToRead)
            val usable = chunk.size and 3.inv()
            if (usable < 4) break
            val buf = ByteBuffer.wrap(chunk, 0, usable).order(ByteOrder.LITTLE_ENDIAN)
            var off = 0
            while (off + 4 <= usable) {
                val pc = regionVaddr + pos + off
                val insn = buf.getInt(off)
                val opWithRn = insn and 0xFFC003E0.toInt()
                when {
                    // 64 位直址加载：LDR Xt, [X27, #imm12*8]
                    opWithRn == 0xF9400360.toInt() -> {
                        val poolOff = ((insn ushr 10) and 0xFFF) shl 3
                        collector.record(poolOff, pc)
                        val rt = insn and 0x1F
                        if (rt < 31) ppHiIdx[rt] = INVALID_INSN_INDEX
                    }
                    // 32 位压缩指针加载：LDR Wt, [X27, #imm12*4]
                    opWithRn == 0xB9400360.toInt() -> {
                        val poolOff = ((insn ushr 10) and 0xFFF) shl 2
                        collector.record(poolOff, pc)
                        val rt = insn and 0x1F
                        if (rt < 31) ppHiIdx[rt] = INVALID_INSN_INDEX
                    }
                    // 大偏移高 12 位页基址：ADD Xtmp, X27, #imm12, LSL #12
                    opWithRn == 0x91400360.toInt() -> {
                        val rd = insn and 0x1F
                        if (rd < 31) {
                            ppHiOffset[rd] = ((insn ushr 10) and 0xFFF) shl 12
                            ppHiIdx[rd] = instIndex
                        }
                    }
                    else -> {
                        val ldrOp = insn and 0xFFC00000.toInt()
                        if (ldrOp == 0xF9400000.toInt() || ldrOp == 0xB9400000.toInt()) {
                            val rn = (insn ushr 5) and 0x1F
                            val rt = insn and 0x1F
                            if (rn < 31 && (instIndex - ppHiIdx[rn]) in 1L..DART_PP_ADD_WINDOW_INSNS.toLong()) {
                                val shift = if (ldrOp == 0xF9400000.toInt()) 3 else 2
                                val lo = ((insn ushr 10) and 0xFFF) shl shift
                                collector.record(ppHiOffset[rn] + lo, pc)
                            }
                            if (rt < 31) ppHiIdx[rt] = INVALID_INSN_INDEX
                        } else {
                            invalidateWrittenGpRegs(insn, ppHiIdx)
                        }
                    }
                }
                instIndex++
                off += 4
            }
            if (chunk.size < alignedToRead) break
            pos += usable
        }
    }

    /**
     * 保守识别改写通用寄存器或改变控制流的 ARM64 指令并使对应 `Xtmp` 追踪槽失效，避免跨基本块或被改写后的误配：
     * - 覆盖立即数/寄存器数据处理、FP/SIMD 到通用寄存器搬运与转换（`FMOV`/`FCVT*`/`UMOV`/`SMOV`）、
     *   全部访存类（含 `LDXR`/`LDXP`/`CASP` 的 `Rt`/`Rt2`/`Rs`、`LDADD`/`SWP`/`LDRAA`/`LDRAB` 原子与 PAC 加载、
     *   以及 GP/FP `LDP`/`STP`/`LDR`/`STR`/`LD1..LD4` 前后变址写回 `Rn`）；
     * - 除 `NOP`/`HINT`/`BARRIER`/`MSR`/`SYS` 外，所有分支、条件跳转、间接跳转、调用、返回与异常指令均清空全部追踪槽。
     */
    private fun invalidateWrittenGpRegs(insn: Int, ppHiIdx: LongArray) {
        fun clear(reg: Int) {
            if (reg in 0 until 31) ppHiIdx[reg] = INVALID_INSN_INDEX
        }
        fun clearAll() {
            for (r in 0 until 31) ppHiIdx[r] = INVALID_INSN_INDEX
        }
        val op0 = (insn ushr 25) and 0xF
        when {
            // 未分配/陷阱指令（如 UDF）保守全清
            op0 == 0b0000 -> clearAll()
            // SVE 指令组可能改写目标通用寄存器 Rd
            op0 == 0b0010 -> clear(insn and 0x1F)
            // 立即数数据处理（ADD/SUB/MOVZ/MOVK/MOVN/ADR/ADRP/AND/ORR/EOR/BFM/EXTR 等）
            op0 == 0b1000 || op0 == 0b1001 -> clear(insn and 0x1F)
            // 寄存器数据处理（MOV/ADD/SUB/ORR/AND/EOR/CSEL/MUL/MADD/UDIV/SDIV/REV/CLZ/PACGA 等）
            (op0 and 0b0111) == 0b0101 -> clear(insn and 0x1F)
            // 浮点与 AdvSIMD 数据处理：识别写入通用寄存器的转换/搬运指令（FMOV/FCVT*S/U/UMOV/SMOV）
            (op0 and 0b0111) == 0b0111 -> {
                val isFpToGp = (insn and 0x5F20FC00) == 0x1E200000
                val isSimdToGp = (insn and 0xBFE0EC00.toInt()) == 0x0E002C00
                if (isFpToGp || isSimdToGp) {
                    clear(insn and 0x1F)
                }
            }
            // 访存指令组（含独占/原子/成对/变址写回/PAC 加载/SIMD 结构后变址）
            (op0 and 0b0101) == 0b0100 -> {
                val isFp = ((insn ushr 26) and 1) != 0
                when ((insn ushr 27) and 0x7) {
                    0b101 -> {
                        val isLoad = ((insn ushr 22) and 1) != 0
                        if (!isFp && isLoad) {
                            clear(insn and 0x1F)
                            clear((insn ushr 10) and 0x1F)
                        }
                        val addrMode = (insn ushr 23) and 0x3
                        if (addrMode == 0b01 || addrMode == 0b11) {
                            clear((insn ushr 5) and 0x1F)
                        }
                    }
                    0b111 -> {
                        val opc = (insn ushr 22) and 0x3
                        val isUnscaledOrIndex = ((insn ushr 24) and 0x3) == 0
                        val bit21 = ((insn ushr 21) and 1) != 0
                        val idxMode = (insn ushr 10) and 0x3
                        val isAtomicOrPacLoad = isUnscaledOrIndex && bit21 && (idxMode == 0b00 || ((insn ushr 10) and 1) != 0)
                        if (!isFp && (opc != 0 || isAtomicOrPacLoad)) {
                            clear(insn and 0x1F)
                        }
                        val isImmWriteback = isUnscaledOrIndex && !bit21 && (idxMode == 0b01 || idxMode == 0b11)
                        val isPacWriteback = isUnscaledOrIndex && bit21 && idxMode == 0b11
                        if (isImmWriteback || isPacWriteback) {
                            clear((insn ushr 5) and 0x1F)
                        }
                    }
                    0b011 -> if (!isFp) clear(insn and 0x1F)
                    0b001 -> {
                        if (!isFp) {
                            clear(insn and 0x1F)
                            clear((insn ushr 10) and 0x1F)
                            clear((insn ushr 16) and 0x1F)
                        } else if (((insn ushr 23) and 1) != 0) {
                            // AdvSIMD 多/单结构后变址访存（LD1..LD4 / ST1..ST4）会写回基址通用寄存器 Rn
                            clear((insn ushr 5) and 0x1F)
                        }
                    }
                    else -> {
                        if (!isFp) {
                            clear(insn and 0x1F)
                            clear((insn ushr 5) and 0x1F)
                        }
                    }
                }
            }
            // 分支、异常与系统指令组
            op0 == 0b1010 || op0 == 0b1011 -> {
                if ((insn and 0xFFC00000.toInt()) == 0xD5000000.toInt()) {
                    // 系统指令：MRS / SYSL 写入目标通用寄存器 Xt；NOP / HINT / DMB / DSB / ISB / MSR 不改写追踪槽
                    val isSysRead = (insn and 0xFFF00000.toInt()) == 0xD5300000.toInt() ||
                        (insn and 0xFFF80000.toInt()) == 0xD5280000.toInt()
                    if (isSysRead) {
                        clear(insn and 0x1F)
                    }
                } else {
                    // 全部无条件/条件/寄存器分支、调用、返回与异常指令（B/BL/B.cond/CBZ/CBNZ/TBZ/TBNZ/BR/BLR/RET/SVC/BRK 等）均终止基本块追踪
                    clearAll()
                }
            }
            else -> clear(insn and 0x1F)
        }
    }

    private fun finalizePoolHits(hits: Map<Int, MutableList<Long>>): Map<Int, List<Long>> {
        if (hits.isEmpty()) return emptyMap()
        val out = LinkedHashMap<Int, List<Long>>(hits.size * 2)
        for (offset in hits.keys.sorted()) {
            val vaddrs = hits.getValue(offset)
            if (vaddrs.isNotEmpty()) {
                out[offset] = vaddrs.distinct().sorted()
            }
        }
        return out
    }

    /** 在内存 ELF 字节数组中静态扫描 `RegisterNatives` 候选表。 */
    fun scanRegisterNatives(
        bytes: ByteArray,
        maxCandidates: Int = 1024,
    ): List<JniNativeCandidate> {
        val elf = Elf.parse(bytes)
        return ByteArrayChannel(bytes).use { ch ->
            scanRegisterNatives(elf, ch, 0L, bytes.size.toLong(), maxCandidates)
        }
    }

    /**
     * 流式扫描数据段中的静态 `JNINativeMethod` 表：
     * - 64 位按 8 字节对齐探查 24 字节 `(namePtr, sigPtr, fnPtr)` 三元组；
     * - 32 位按 4 字节对齐探查 12 字节 `(namePtr, sigPtr, fnPtr)` 三元组；
     * - 验证 `namePtr` 指向合法方法名、`sigPtr` 指向合法 JNI 方法签名、`fnPtr` 位于可执行段。
     */
    fun scanRegisterNatives(
        elf: Elf,
        channel: SeekableByteChannel,
        baseOffset: Long,
        length: Long,
        maxCandidates: Int = 1024,
    ): List<JniNativeCandidate> {
        if (maxCandidates <= 0 || length <= 0L) return emptyList()
        val order = if (elf.isLittleEndian) ByteOrder.LITTLE_ENDIAN else ByteOrder.BIG_ENDIAN
        val ptrSize = if (elf.is64) 8 else 4
        val entrySize = ptrSize * 3

        val execRanges = executableVaddrRanges(elf, length)
        if (execRanges.isEmpty()) return emptyList()

        fun isExecutableVaddr(va: Long): Boolean {
            if (va <= 0L) return false
            for ((start, end) in execRanges) {
                if (va in start until end) return true
            }
            return false
        }

        val relativeRelocs = loadRelativeRelocs(elf, channel, baseOffset, length, order)
        val dataRegions = dataTableRegions(elf, length)
        val strCache = HashMap<Long, String?>(256)

        fun readAsciiCString(va: Long, maxLen: Int): String? {
            if (va <= 0L) return null
            if (va in strCache) return strCache[va]
            val fileOff = elf.vaddrToFileOffset(va) ?: run {
                strCache[va] = null
                return null
            }
            if (fileOff < 0 || fileOff >= length) {
                strCache[va] = null
                return null
            }
            val raw = ElfPatternScanner.readSlice(channel, baseOffset + fileOff, minOf((maxLen + 1).toLong(), length - fileOff).toInt())
            var end = 0
            while (end < raw.size && raw[end].toInt() != 0) {
                val c = raw[end].toInt() and 0xff
                if (c < 0x20 || c > 0x7e) {
                    strCache[va] = null
                    return null
                }
                end++
            }
            val result = if (end in 1..maxLen && end < raw.size) String(raw, 0, end, Charsets.US_ASCII) else null
            if (strCache.size < 4096) strCache[va] = result
            return result
        }

        val out = ArrayList<JniNativeCandidate>()
        val seenTables = HashSet<Long>()
        val overlap = entrySize - ptrSize

        for ((regOff, regLen) in dataRegions) {
            if (out.size >= maxCandidates || regLen < entrySize) continue
            val regBaseVa = elf.fileOffsetToVaddr(regOff) ?: continue
            val alignSkip = ((ptrSize.toLong() - (regBaseVa % ptrSize.toLong())) % ptrSize.toLong())
            var pos = alignSkip
            while (pos + entrySize <= regLen && out.size < maxCandidates) {
                val rawToRead = minOf(CHUNK_SIZE.toLong(), regLen - pos).toInt()
                val alignedToRead = rawToRead - (rawToRead % ptrSize)
                if (alignedToRead < entrySize) break
                val chunk = ElfPatternScanner.readSlice(channel, baseOffset + regOff + pos, alignedToRead)
                val usable = chunk.size - (chunk.size % ptrSize)
                if (usable < entrySize) break
                val buf = ByteBuffer.wrap(chunk, 0, usable).order(order)
                var off = 0
                while (off + entrySize <= usable && out.size < maxCandidates) {
                    val tableVa = regBaseVa + pos + off
                    fun readPtr(slotIndex: Int): Long {
                        val slotOff = off + slotIndex * ptrSize
                        val rawPtr = if (elf.is64) buf.getLong(slotOff) else buf.getInt(slotOff).toLong() and 0xffffffffL
                        return if (rawPtr != 0L) rawPtr else (relativeRelocs[tableVa + slotIndex.toLong() * ptrSize] ?: 0L)
                    }
                    val fnPtr = readPtr(2)
                    if (isExecutableVaddr(fnPtr)) {
                        val namePtr = readPtr(0)
                        val sigPtr = readPtr(1)
                        val name = readAsciiCString(namePtr, 128)
                        if (name != null && isValidJniMethodName(name)) {
                            val sig = readAsciiCString(sigPtr, 512)
                            if (sig != null && isValidJniSignature(sig) && seenTables.add(tableVa)) {
                                out += JniNativeCandidate(name = name, signature = sig, fnVaddr = fnPtr, tableVaddr = tableVa)
                                off += entrySize
                                continue
                            }
                        }
                    }
                    off += ptrSize
                }
                if (chunk.size < alignedToRead || pos + usable >= regLen) break
                pos += usable - overlap
            }
        }
        return out
    }

    private fun executableVaddrRanges(elf: Elf, totalLength: Long): List<Pair<Long, Long>> {
        val out = ArrayList<Pair<Long, Long>>()
        for ((off, len) in ElfPatternScanner.executableRegions(elf, totalLength)) {
            val va = elf.fileOffsetToVaddr(off) ?: continue
            out += va to (va + len)
        }
        return out
    }

    private fun dataTableRegions(elf: Elf, totalLength: Long): List<Pair<Long, Long>> {
        val preferredSections = elf.sections.filter {
            it.size > 0L && (it.name == ".data.rel.ro" || it.name == ".data" || it.name == ".rodata" || it.name.startsWith(".data.rel.ro."))
        }.mapNotNull { sec ->
            if (sec.offset in 0 until totalLength) sec.offset to minOf(sec.size, totalLength - sec.offset) else null
        }
        if (preferredSections.isNotEmpty()) return preferredSections
        val writableOrData = elf.loads.filter { it.filesz > 0L && (it.isWritable || !it.isExecutable) }
            .mapNotNull { seg ->
                if (seg.offset in 0 until totalLength) seg.offset to minOf(seg.filesz, totalLength - seg.offset) else null
            }
        if (writableOrData.isNotEmpty()) return writableOrData
        val allLoads = elf.loads.filter { it.filesz > 0L }.mapNotNull { seg ->
            if (seg.offset in 0 until totalLength) seg.offset to minOf(seg.filesz, totalLength - seg.offset) else null
        }
        return if (allLoads.isNotEmpty()) allLoads else listOf(0L to totalLength)
    }

    private fun loadRelativeRelocs(
        elf: Elf,
        channel: SeekableByteChannel,
        baseOffset: Long,
        totalLength: Long,
        order: ByteOrder,
    ): Map<Long, Long> {
        if (!elf.is64) return emptyMap()
        val slice = elf.relaDynSlice ?: return emptyMap()
        val (off, size) = slice
        if (off < 0 || size <= 0 || off >= totalLength) return emptyMap()
        val avail = minOf(size, totalLength - off)
        val count = minOf(avail / 24L, MAX_REL_RELOCS.toLong()).toInt()
        if (count <= 0) return emptyMap()
        val out = HashMap<Long, Long>()
        var i = 0
        val batchSize = 2048
        while (i < count) {
            val batch = minOf(batchSize, count - i)
            val bytes = ElfPatternScanner.readSlice(channel, baseOffset + off + i.toLong() * 24L, batch * 24)
            if (bytes.size < 24) break
            val buf = ByteBuffer.wrap(bytes).order(order)
            val actual = bytes.size / 24
            for (j in 0 until actual) {
                val p = j * 24
                val rOffset = buf.getLong(p)
                val rType = (buf.getLong(p + 8) and 0xffffffffL).toInt()
                if (rType == R_AARCH64_RELATIVE || rType == R_X86_64_RELATIVE) {
                    val rAddend = buf.getLong(p + 16)
                    if (rAddend > 0L) out[rOffset] = rAddend
                }
            }
            i += actual
            if (actual < batch) break
        }
        return out
    }

    internal fun isValidJniMethodName(name: String): Boolean {
        if (name == "<init>") return true
        if (name.isEmpty() || name.length > 128) return false
        val first = name[0]
        if (!(first in 'a'..'z' || first in 'A'..'Z' || first == '_' || first == '$')) return false
        for (i in 1 until name.length) {
            val c = name[i]
            if (!(c in 'a'..'z' || c in 'A'..'Z' || c in '0'..'9' || c == '_' || c == '$')) return false
        }
        return true
    }

    internal fun isValidJniSignature(sig: String): Boolean {
        if (sig.length < 3 || sig[0] != '(') return false
        var p = 1
        while (p < sig.length && sig[p] != ')') {
            p = consumeJniType(sig, p, allowVoid = false)
            if (p < 0) return false
        }
        if (p >= sig.length || sig[p] != ')') return false
        val end = consumeJniType(sig, p + 1, allowVoid = true)
        return end == sig.length
    }

    private fun consumeJniType(sig: String, start: Int, allowVoid: Boolean): Int {
        var p = start
        if (p >= sig.length) return -1
        var dims = 0
        while (p < sig.length && sig[p] == '[') {
            dims++
            if (dims > 16) return -1
            p++
        }
        if (p >= sig.length) return -1
        return when (sig[p]) {
            'Z', 'B', 'C', 'S', 'I', 'J', 'F', 'D' -> p + 1
            'V' -> if (allowVoid && dims == 0) p + 1 else -1
            'L' -> {
                val semi = sig.indexOf(';', p + 1)
                if (semi <= p + 1) return -1
                for (i in (p + 1) until semi) {
                    val c = sig[i]
                    if (!(c in 'a'..'z' || c in 'A'..'Z' || c in '0'..'9' || c == '/' || c == '_' || c == '$' || c == '-')) {
                        return -1
                    }
                }
                semi + 1
            }
            else -> -1
        }
    }

    /** 轻量内存字节数组只读通道，供内存测试与字节数组入口复用。 */
    internal class ByteArrayChannel(private val data: ByteArray) : SeekableByteChannel {
        private var pos = 0L
        private var open = true

        override fun read(dst: ByteBuffer): Int {
            if (!open) return -1
            if (pos >= data.size) return -1
            val avail = minOf(dst.remaining().toLong(), data.size.toLong() - pos).toInt()
            if (avail <= 0) return 0
            val _ = dst.put(data, pos.toInt(), avail)
            pos += avail
            return avail
        }

        override fun write(src: ByteBuffer): Int = throw UnsupportedOperationException("只读通道")
        override fun position(): Long = pos
        override fun position(newPosition: Long): SeekableByteChannel {
            require(newPosition >= 0L) { "position 不能为负：$newPosition" }
            pos = newPosition
            return this
        }

        override fun size(): Long = data.size.toLong()
        override fun truncate(size: Long): SeekableByteChannel = throw UnsupportedOperationException("只读通道")
        override fun isOpen(): Boolean = open
        override fun close() { open = false }
    }
}
