package io.github.wzgrx.dexadapt.apk

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.channels.SeekableByteChannel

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

    /** 默认流式扫描块大小（128KB，4 字节对齐）。 */
    private const val CHUNK_SIZE: Int = 128 * 1024
    private const val MAX_REL_RELOCS: Int = 524_288
    private const val R_AARCH64_RELATIVE: Int = 1027
    private const val R_X86_64_RELATIVE: Int = 8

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
