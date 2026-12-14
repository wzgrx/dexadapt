package io.github.wzgrx.dexadapt.apk

import java.nio.ByteBuffer
import java.nio.channels.SeekableByteChannel

/**
 * AOB（Array of Bytes）掩码字节模式，支持精确字节与通配符（`??` / `?` 及半字节掩码如 `9?`、`?1`）。
 */
class BytePattern(
    bytes: ByteArray,
    mask: ByteArray,
) {
    val bytes: ByteArray = bytes.copyOf()
    val mask: ByteArray = mask.copyOf()

    init {
        require(this.bytes.isNotEmpty()) { "字节模式不能为空" }
        require(this.bytes.size == this.mask.size) { "字节数组与掩码长度不一致：${this.bytes.size} != ${this.mask.size}" }
        // 预先将字节与掩码按位与归一化，加速扫描热路径
        for (i in this.bytes.indices) {
            this.bytes[i] = (this.bytes[i].toInt() and this.mask[i].toInt()).toByte()
        }
    }

    val length: Int get() = bytes.size

    /** 判断 [data] 从 [offset] 起始的子串是否满足本掩码模式。 */
    fun matchesAt(data: ByteArray, offset: Int): Boolean {
        if (offset < 0 || offset + bytes.size > data.size) return false
        for (i in bytes.indices) {
            val m = mask[i].toInt() and 0xff
            if (m != 0 && ((data[offset + i].toInt() and m) != (bytes[i].toInt() and 0xff))) {
                return false
            }
        }
        return true
    }

    override fun equals(other: Any?): Boolean =
        other is BytePattern && bytes.contentEquals(other.bytes) && mask.contentEquals(other.mask)

    override fun hashCode(): Int = 31 * bytes.contentHashCode() + mask.contentHashCode()

    override fun toString(): String = buildString {
        for (i in bytes.indices) {
            if (i > 0) append(' ')
            val m = mask[i].toInt() and 0xff
            val b = bytes[i].toInt() and 0xff
            val hi = if ((m and 0xf0) == 0) '?' else HEX[(b ushr 4) and 0xf]
            val lo = if ((m and 0x0f) == 0) '?' else HEX[b and 0xf]
            append(hi).append(lo)
        }
    }

    companion object {
        private const val HEX = "0123456789ABCDEF"

        /**
         * 解析 AOB 模式串：
         * - 空格分隔写法：`"FD 7B ?? A9 ?? ?? 00 91"`、`"FD 7B ? A9"`；
         * - 紧凑写法：`"fd7b??a9"`；
         * - 支持半字节通配符如 `"9?"`、`"?1"`。
         */
        fun parse(spec: String): BytePattern {
            val trimmed = spec.trim()
            require(trimmed.isNotEmpty()) { "AOB 模式不能为空" }
            val hasSpace = trimmed.any { it.isWhitespace() }
            val tokens = if (hasSpace) {
                trimmed.split(Regex("\\s+")).filter { it.isNotEmpty() }
            } else {
                require(trimmed.length % 2 == 0) { "紧凑 AOB 模式长度必须为偶数：$spec" }
                List(trimmed.length / 2) { i -> trimmed.substring(i * 2, i * 2 + 2) }
            }
            require(tokens.isNotEmpty()) { "AOB 模式为空：$spec" }

            val bytes = ByteArray(tokens.size)
            val mask = ByteArray(tokens.size)
            var hasFixedNibble = false
            for (i in tokens.indices) {
                val t = tokens[i]
                when {
                    t == "?" || t == "??" || t == "*" || t == "**" -> {
                        bytes[i] = 0
                        mask[i] = 0
                    }
                    t.length == 2 -> {
                        val hi = parseNibble(t[0], spec)
                        val lo = parseNibble(t[1], spec)
                        var b = 0
                        var m = 0
                        if (hi >= 0) {
                            b = b or (hi shl 4)
                            m = m or 0xf0
                            hasFixedNibble = true
                        }
                        if (lo >= 0) {
                            b = b or lo
                            m = m or 0x0f
                            hasFixedNibble = true
                        }
                        bytes[i] = b.toByte()
                        mask[i] = m.toByte()
                    }
                    else -> throw IllegalArgumentException("无效的 AOB 字节标记 '$t'（模式：$spec）")
                }
            }
            require(hasFixedNibble) { "AOB 模式至少需要包含一个非通配字节：$spec" }
            return BytePattern(bytes, mask)
        }

        private fun parseNibble(ch: Char, spec: String): Int = when (ch) {
            '?', '*' -> -1
            in '0'..'9' -> ch - '0'
            in 'a'..'f' -> ch - 'a' + 10
            in 'A'..'F' -> ch - 'A' + 10
            else -> throw IllegalArgumentException("AOB 模式包含非法十六进制字符 '$ch'：$spec")
        }
    }
}

/**
 * 紧凑字节级 Aho-Corasick 单遍多模式自动机：
 * - 根状态采用 256 槽直查数组；非根状态采用单边内联 + 稀疏分支表，避免超长单串（如 64KB 标记）分配巨型转移矩阵；
 * - 供 `.rodata` 字符串批量扫描与 `FlutterSnapshotInspector` 快照字符串池单遍滑窗扫描共用。
 */
class ByteAhoCorasick private constructor(
    val patternCount: Int,
    val maxPatternLength: Int,
    private val rootNext: IntArray,
    private val firstByte: IntArray,
    private val firstTarget: IntArray,
    private val extraEdges: Array<IntArray?>,
    private val fail: IntArray,
    private val outputs: Array<IntArray?>,
) {
    /**
     * 在 `[offset, offset + length)` 字节切片上执行单遍多模式匹配；
     * 每命中一个模式立即回调 `onMatch(patternIndex, endOffsetExclusive)`，返回 `false` 时提前终止扫描。
     */
    fun findMatches(
        data: ByteArray,
        offset: Int = 0,
        length: Int = data.size - offset,
        onMatch: (patternIndex: Int, endOffsetExclusive: Int) -> Boolean,
    ) {
        if (patternCount == 0 || length <= 0 || offset < 0) return
        val end = minOf(data.size, offset + length)
        var state = 0
        for (i in offset until end) {
            val b = data[i].toInt() and 0xff
            state = step(state, b)
            val outs = outputs[state]
            if (outs != null) {
                val matchEnd = i + 1
                for (patIdx in outs) {
                    if (!onMatch(patIdx, matchEnd)) return
                }
            }
        }
    }

    /** 返回在 `[offset, offset + length)` 中至少命中一次的所有模式下标集合。 */
    fun findAllPatternIndices(data: ByteArray, offset: Int = 0, length: Int = data.size - offset): Set<Int> {
        if (patternCount == 0 || length <= 0) return emptySet()
        val hit = LinkedHashSet<Int>()
        findMatches(data, offset, length) { patIdx, _ ->
            val _ = hit.add(patIdx)
            hit.size < patternCount
        }
        return hit
    }

    private fun childOf(state: Int, b: Int): Int {
        if (state == 0) return rootNext[b]
        val fb = firstByte[state]
        if (fb == -1) return -1
        if (fb == b) return firstTarget[state]
        val extra = extraEdges[state] ?: return -1
        var i = 0
        while (i < extra.size) {
            if (extra[i] == b) return extra[i + 1]
            i += 2
        }
        return -1
    }

    private fun step(curState: Int, b: Int): Int {
        var s = curState
        while (s != 0) {
            val nxt = childOf(s, b)
            if (nxt >= 0) return nxt
            s = fail[s]
        }
        val r = rootNext[b]
        return if (r >= 0) r else 0
    }

    companion object {
        /** 按给定字节模式列表构建自动机（保留原始下标映射，忽略空模式）。 */
        fun compile(patterns: List<ByteArray>): ByteAhoCorasick {
            val totalBytes = patterns.sumOf { it.size }
            val cap = (totalBytes + 1).coerceAtLeast(2)
            val rootNext = IntArray(256) { -1 }
            var firstByte = IntArray(cap) { -1 }
            var firstTarget = IntArray(cap) { -1 }
            var extraEdges = arrayOfNulls<IntArray>(cap)
            val directOut = arrayOfNulls<MutableList<Int>>(cap)
            var stateCount = 1

            fun ensureCap(needed: Int) {
                if (needed <= firstByte.size) return
                val newCap = maxOf(needed, firstByte.size * 2)
                firstByte = firstByte.copyOf(newCap).also { arr ->
                    for (k in firstByte.size until newCap) arr[k] = -1
                }
                firstTarget = firstTarget.copyOf(newCap).also { arr ->
                    for (k in firstTarget.size until newCap) arr[k] = -1
                }
                extraEdges = extraEdges.copyOf(newCap)
            }

            fun getChild(s: Int, b: Int): Int {
                if (s == 0) return rootNext[b]
                if (firstByte[s] == -1) return -1
                if (firstByte[s] == b) return firstTarget[s]
                val extra = extraEdges[s] ?: return -1
                var i = 0
                while (i < extra.size) {
                    if (extra[i] == b) return extra[i + 1]
                    i += 2
                }
                return -1
            }

            fun setChild(s: Int, b: Int, target: Int) {
                if (s == 0) {
                    rootNext[b] = target
                    return
                }
                if (firstByte[s] == -1) {
                    firstByte[s] = b
                    firstTarget[s] = target
                    return
                }
                val old = extraEdges[s]
                val next = if (old == null) {
                    intArrayOf(b, target)
                } else {
                    old.copyOf(old.size + 2).also {
                        it[old.size] = b
                        it[old.size + 1] = target
                    }
                }
                extraEdges[s] = next
            }

            var maxLen = 0
            for (patIdx in patterns.indices) {
                val pat = patterns[patIdx]
                if (pat.isEmpty()) continue
                if (pat.size > maxLen) maxLen = pat.size
                var cur = 0
                for (rawByte in pat) {
                    val b = rawByte.toInt() and 0xff
                    var nxt = getChild(cur, b)
                    if (nxt < 0) {
                        nxt = stateCount++
                        ensureCap(stateCount)
                        setChild(cur, b, nxt)
                    }
                    cur = nxt
                }
                val list = directOut[cur] ?: ArrayList<Int>(1).also { directOut[cur] = it }
                val _ = list.add(patIdx)
            }

            val fail = IntArray(stateCount)
            val outputs = arrayOfNulls<IntArray>(stateCount)
            val queue = IntArray(stateCount)
            var head = 0
            var tail = 0

            // 第 1 层（根节点的直接子状态）失败指针均指向 0
            for (b in 0 until 256) {
                val child = rootNext[b]
                if (child > 0) {
                    fail[child] = 0
                    queue[tail++] = child
                    directOut[child]?.let { outputs[child] = it.toIntArray() }
                }
            }

            fun followFail(fromFail: Int, b: Int): Int {
                var f = fromFail
                while (f != 0) {
                    val nxt = getChild(f, b)
                    if (nxt >= 0) return nxt
                    f = fail[f]
                }
                val r = rootNext[b]
                return if (r >= 0) r else 0
            }

            fun visitEdge(parent: Int, b: Int, child: Int) {
                val f = followFail(fail[parent], b)
                fail[child] = f
                val own = directOut[child]
                val inherited = outputs[f]
                outputs[child] = when {
                    own == null && inherited == null -> null
                    own == null -> inherited
                    inherited == null -> own.toIntArray()
                    else -> {
                        val merged = IntArray(own.size + inherited.size)
                        for (k in own.indices) merged[k] = own[k]
                        System.arraycopy(inherited, 0, merged, own.size, inherited.size)
                        merged
                    }
                }
                queue[tail++] = child
            }

            while (head < tail) {
                val s = queue[head++]
                val fb = firstByte[s]
                if (fb >= 0) {
                    visitEdge(s, fb, firstTarget[s])
                    val extra = extraEdges[s]
                    if (extra != null) {
                        var i = 0
                        while (i < extra.size) {
                            visitEdge(s, extra[i], extra[i + 1])
                            i += 2
                        }
                    }
                }
            }

            return ByteAhoCorasick(
                patternCount = patterns.size,
                maxPatternLength = maxLen,
                rootNext = rootNext,
                firstByte = firstByte.copyOf(stateCount),
                firstTarget = firstTarget.copyOf(stateCount),
                extraEdges = extraEdges.copyOf(stateCount),
                fail = fail,
                outputs = outputs,
            )
        }
    }
}

/**
 * 流式 ELF 字节模式与多字符串扫描器：
 * - 默认采用 128KB 滑动窗口，不把大 `.so` 整体读入堆内存；
 * - 支持 AOB 掩码模式扫描并自动映射为 ELF 虚拟地址；
 * - 支持基于 [ByteAhoCorasick] 的单遍 `.rodata` / 只读段多字符串扫描。
 */
object ElfPatternScanner {
    /** 默认流式滑窗大小（128KB）。 */
    const val SCAN_WINDOW_SIZE: Int = 128 * 1024

    /** 在指定通道切片范围内流式扫描掩码模式 [pattern]，返回命中的 ELF 相对文件偏移列表。 */
    fun scanRegion(
        channel: SeekableByteChannel,
        baseOffset: Long,
        regionOffset: Long,
        regionLength: Long,
        pattern: BytePattern,
        maxMatches: Int = 64,
    ): List<Long> {
        if (regionLength < pattern.length || maxMatches <= 0) return emptyList()
        val overlap = (pattern.length - 1).coerceAtLeast(0)
        val window = maxOf(SCAN_WINDOW_SIZE.toLong(), overlap + SCAN_WINDOW_SIZE / 2L).coerceAtMost(Int.MAX_VALUE.toLong())
        val out = ArrayList<Long>()
        var pos = 0L
        while (pos < regionLength && out.size < maxMatches) {
            val toRead = minOf(window, regionLength - pos).toInt()
            val chunk = readSlice(channel, baseOffset + regionOffset + pos, toRead)
            if (chunk.size < pattern.length) break
            val limit = chunk.size - pattern.length
            // 首个窗口从 0 开始扫描；后续滑窗只需扫新覆盖起点避免重叠区重复命中
            val scanStart = 0
            val firstMask = pattern.mask[0].toInt() and 0xff
            val firstByte = pattern.bytes[0].toInt() and 0xff
            var i = scanStart
            while (i <= limit && out.size < maxMatches) {
                if ((firstMask == 0 || (chunk[i].toInt() and firstMask) == firstByte) && pattern.matchesAt(chunk, i)) {
                    val fileOff = regionOffset + pos + i
                    if (out.isEmpty() || out.last() < fileOff) {
                        out += fileOff
                    }
                }
                i++
            }
            if (chunk.size < toRead || chunk.size >= regionLength - pos) break
            pos += chunk.size - overlap
        }
        return out
    }

    /** 在内存字节数组的指定范围内扫描掩码模式 [pattern]，返回命中的起始偏移列表。 */
    fun scanRegion(
        data: ByteArray,
        regionOffset: Int = 0,
        regionLength: Int = data.size - regionOffset,
        pattern: BytePattern,
        maxMatches: Int = 64,
    ): List<Int> {
        if (regionOffset < 0 || regionLength < pattern.length || maxMatches <= 0) return emptyList()
        val end = minOf(data.size, regionOffset + regionLength) - pattern.length
        if (end < regionOffset) return emptyList()
        val out = ArrayList<Int>()
        val firstMask = pattern.mask[0].toInt() and 0xff
        val firstByte = pattern.bytes[0].toInt() and 0xff
        var i = regionOffset
        while (i <= end && out.size < maxMatches) {
            if ((firstMask == 0 || (data[i].toInt() and firstMask) == firstByte) && pattern.matchesAt(data, i)) {
                out += i
            }
            i++
        }
        return out
    }

    /** 计算 ELF 的可执行文件区间列表 `(fileOffset, length)`，优先 `PT_LOAD(PF_X)`，其次可执行节，最后回退全部加载段。 */
    fun executableRegions(elf: Elf, totalLength: Long): List<Pair<Long, Long>> {
        val execLoads = elf.loads.filter { it.isExecutable && it.filesz > 0L }
            .mapNotNull { clampRegion(it.offset, it.filesz, totalLength) }
        if (execLoads.isNotEmpty()) return execLoads
        val execSections = elf.sections.filter { it.isExecutable && it.size > 0L }
            .mapNotNull { clampRegion(it.offset, it.size, totalLength) }
        if (execSections.isNotEmpty()) return execSections
        val allLoads = elf.loads.filter { it.filesz > 0L }
            .mapNotNull { clampRegion(it.offset, it.filesz, totalLength) }
        if (allLoads.isNotEmpty()) return allLoads
        return if (totalLength > 0L) listOf(0L to totalLength) else emptyList()
    }

    /** 计算 ELF 的只读数据区间列表 `(fileOffset, length)`，优先 `.rodata*` 节，其次只读 `PT_LOAD`，最后回退全部加载段。 */
    fun readOnlyDataRegions(elf: Elf, totalLength: Long): List<Pair<Long, Long>> {
        val roSections = elf.sections.filter { (it.name == ".rodata" || it.name.startsWith(".rodata.")) && it.size > 0L }
            .mapNotNull { clampRegion(it.offset, it.size, totalLength) }
        if (roSections.isNotEmpty()) return roSections
        val roLoads = elf.loads.filter { it.isReadable && !it.isWritable && it.filesz > 0L }
            .mapNotNull { clampRegion(it.offset, it.filesz, totalLength) }
        if (roLoads.isNotEmpty()) return roLoads
        val allLoads = elf.loads.filter { it.filesz > 0L }
            .mapNotNull { clampRegion(it.offset, it.filesz, totalLength) }
        if (allLoads.isNotEmpty()) return allLoads
        return if (totalLength > 0L) listOf(0L to totalLength) else emptyList()
    }

    /** 流式扫描 ELF 可执行段中命中 [pattern] 的位置，并转换为虚拟地址列表。 */
    fun scanExecutable(
        elf: Elf,
        channel: SeekableByteChannel,
        baseOffset: Long,
        length: Long,
        pattern: BytePattern,
        maxMatches: Int = 64,
    ): List<Long> {
        if (maxMatches <= 0) return emptyList()
        val vaddrs = LinkedHashSet<Long>()
        for ((regOff, regLen) in executableRegions(elf, length)) {
            if (vaddrs.size >= maxMatches) break
            val remaining = maxMatches - vaddrs.size
            val hits = scanRegion(channel, baseOffset, regOff, regLen, pattern, remaining)
            for (fileOff in hits) {
                val va = elf.fileOffsetToVaddr(fileOff) ?: continue
                val _ = vaddrs.add(va)
                if (vaddrs.size >= maxMatches) break
            }
        }
        return vaddrs.sorted()
    }

    /** 在指定文件切片（如 `_kDartIsolateSnapshotInstructions`）内流式扫描 AOB 模式并转换为虚拟地址。 */
    fun scanSliceToVaddrs(
        elf: Elf,
        channel: SeekableByteChannel,
        baseOffset: Long,
        regionFileOffset: Long,
        regionLength: Long,
        pattern: BytePattern,
        maxMatches: Int = 64,
    ): List<Long> {
        if (regionFileOffset < 0 || regionLength < pattern.length || maxMatches <= 0) return emptyList()
        val hits = scanRegion(channel, baseOffset, regionFileOffset, regionLength, pattern, maxMatches)
        val out = LinkedHashSet<Long>(hits.size * 2)
        for (fileOff in hits) {
            elf.fileOffsetToVaddr(fileOff)?.let { val _ = out.add(it) }
        }
        return out.sorted()
    }

    /**
     * 使用 [ByteAhoCorasick] 单遍流式扫描 `.rodata` / 只读段，返回每个命中字符串对应的虚拟地址列表。
     */
    fun findRodataStrings(
        elf: Elf,
        channel: SeekableByteChannel,
        baseOffset: Long,
        length: Long,
        targets: List<String>,
        maxMatchesPerString: Int = 16,
    ): Map<String, List<Long>> {
        val uniqueTargets = targets.filter { it.isNotEmpty() }.distinct()
        if (uniqueTargets.isEmpty() || maxMatchesPerString <= 0) return emptyMap()
        val patBytes = uniqueTargets.map { it.toByteArray(Charsets.UTF_8) }
        val ac = ByteAhoCorasick.compile(patBytes)
        val results = Array(uniqueTargets.size) { LinkedHashSet<Long>() }
        val overlap = (ac.maxPatternLength - 1).coerceAtLeast(0)
        val window = maxOf(SCAN_WINDOW_SIZE.toLong(), overlap + SCAN_WINDOW_SIZE / 2L).coerceAtMost(Int.MAX_VALUE.toLong())

        for ((regOff, regLen) in readOnlyDataRegions(elf, length)) {
            var pos = 0L
            while (pos < regLen) {
                val toRead = minOf(window, regLen - pos).toInt()
                val chunk = readSlice(channel, baseOffset + regOff + pos, toRead)
                if (chunk.isEmpty()) break
                ac.findMatches(chunk) { patIdx, endEx ->
                    val bucket = results[patIdx]
                    if (bucket.size < maxMatchesPerString) {
                        val fileOff = regOff + pos + (endEx - patBytes[patIdx].size)
                        elf.fileOffsetToVaddr(fileOff)?.let { val _ = bucket.add(it) }
                    }
                    true
                }
                if (chunk.size < toRead || chunk.size >= regLen - pos) break
                pos += chunk.size - overlap
            }
        }

        val out = LinkedHashMap<String, List<Long>>()
        for (i in uniqueTargets.indices) {
            if (results[i].isNotEmpty()) {
                out[uniqueTargets[i]] = results[i].sorted()
            }
        }
        return out
    }

    internal fun readSlice(channel: SeekableByteChannel, absOffset: Long, length: Int): ByteArray {
        if (absOffset < 0 || length <= 0) return ByteArray(0)
        val out = ByteArray(length)
        val buf = ByteBuffer.wrap(out)
        val _ = channel.position(absOffset)
        var total = 0
        while (total < length) {
            val n = channel.read(buf)
            if (n < 0) break
            total += n
        }
        return if (total == length) out else out.copyOf(total)
    }

    private fun clampRegion(offset: Long, size: Long, totalLength: Long): Pair<Long, Long>? {
        if (offset < 0 || size <= 0 || offset >= totalLength) return null
        val len = minOf(size, totalLength - offset)
        return if (len > 0L) offset to len else null
    }
}
