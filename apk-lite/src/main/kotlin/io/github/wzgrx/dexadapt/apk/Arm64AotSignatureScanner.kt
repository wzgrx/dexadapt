package io.github.wzgrx.dexadapt.apk

import java.io.File
import java.io.InputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.TreeSet
import java.util.concurrent.CancellationException
import java.util.zip.ZipFile

/**
 * 面向 Android 运行时与桌面单测的轻量 ARM64 ELF64 / Flutter Dart AOT 特征码与字符串交叉引用定位器（零 `apksig`、零 Android 依赖）：
 * - 直接从 `.so` 或 APK/Split APK（如 `lib/arm64-v8a/libapp.so`）读取并校验 64 位小端 AArch64（`EM_AARCH64`）ELF；
 * - 提取动态导出符号（`_kDartVmSnapshotData`、`_kDartIsolateSnapshotData`、`_kDartIsolateSnapshotInstructions` 等）及 Dart AOT 32 位 `snapshot_hash`；
 * - 严格 **fail-closed（非唯一、段截断、地址重叠或符号表截断即拒绝）**：
 *   1. 任何 `PT_LOAD` 段或符号/字符串表声明范围越过文件尾、或段间存在虚拟地址/文件偏移重叠时，整库按截断/损坏拒绝，绝不裁剪段长继续扫描以免将多重命中误报为 `Unique`；
 *   2. [AotPatternQuery]：在经过边界验证的 `_kDartIsolateSnapshotInstructions` 或可执行 `PT_LOAD` 段内按掩码字节模式唯一匹配，
 *      可选校验偏移点指令掩码与回溯所属函数序言入口（`BTI` / `PACIASP` / `STP X29, X30, [SP, #-imm]!`）；
 *   3. [RodataStringXrefQuery]：在只读数据段定位完整 UTF-8 字符串候选集 → 扫描可执行段 `ADRP + ADD/LDR`（或 `ADR`）唯一引用 →
 *      回溯所属函数入口 → 可选继续沿 `BL` 直接调用边唯一回溯上层调用方。
 */
object Arm64AotSignatureScanner {
    /** 默认允许从 APK 解压读取的单个原生库最大字节数（96 MiB，防 ZIP 炸弹）。 */
    const val DEFAULT_MAX_SO_BYTES: Int = 96 * 1024 * 1024

    private const val EM_AARCH64: Int = 183
    private const val PT_LOAD: Int = 1
    private const val PF_X: Int = 0x1
    private const val PF_W: Int = 0x2
    private const val SHT_DYNSYM: Int = 11
    private const val SHT_SYMTAB: Int = 2
    private const val STT_FUNC: Int = 2
    /** Dart `Snapshot::kMagicValue = 0xdcdcf5f5`（小端文件字节序为 `F5 F5 DC DC`）。 */
    private const val DART_SNAPSHOT_MAGIC_LE: Int = 0xdcdcf5f5.toInt()
    private const val ADRP_WINDOW_INSNS: Int = 4
    private const val MAX_CANDIDATES: Int = 64
    private const val MAX_SYMBOLS: Long = 262_144L

    const val SYM_VM_DATA = "_kDartVmSnapshotData"
    const val SYM_ISOLATE_DATA = "_kDartIsolateSnapshotData"
    const val SYM_VM_INSTRUCTIONS = "_kDartVmSnapshotInstructions"
    const val SYM_ISOLATE_INSTRUCTIONS = "_kDartIsolateSnapshotInstructions"

    /** 扫描区域范围。 */
    enum class ScanScope {
        /** 仅在具有明确非零长度且完整落在可执行 `PT_LOAD` 段内的 `_kDartIsolateSnapshotInstructions` 范围内扫描。 */
        DART_ISOLATE_INSTRUCTIONS,
        /** 在全部可执行 `PT_LOAD` 段内扫描。 */
        EXECUTABLE_SEGMENTS,
    }

    /** 掩码字节特征码查询规格（全部判定遵循唯一命中原则）。 */
    data class AotPatternQuery(
        val id: String,
        val pattern: String,
        val scope: ScanScope = ScanScope.DART_ISOLATE_INSTRUCTIONS,
        val targetByteDelta: Int = 0,
        val expectedInsnMask: Int = 0,
        val expectedInsnValue: Int = 0,
        val resolveFunctionEntry: Boolean = false,
        val maxBacktrackInsns: Int = 1024,
    ) {
        init {
            require(id.isNotBlank()) { "AotPatternQuery.id 不能为空白" }
            require(targetByteDelta and 3 == 0) { "ARM64 targetByteDelta 必须按 4 字节对齐：$targetByteDelta" }
        }
    }

    /** `.rodata` 字符串交叉引用 → 函数入口（→ 可选唯一 `BL` 调用点）查询规格。 */
    data class RodataStringXrefQuery(
        val id: String,
        val text: String,
        val requireNullTerminated: Boolean = false,
        val resolveFunctionEntry: Boolean = true,
        val followUniqueBlCaller: Boolean = false,
        val maxBacktrackInsns: Int = 2048,
    ) {
        init {
            require(id.isNotBlank()) { "RodataStringXrefQuery.id 不能为空白" }
            require(text.isNotEmpty()) { "RodataStringXrefQuery.text 不能为空" }
        }
    }

    /** 单条特征查询的严格三态结果（仅 [Unique] 允许消费偏移，[Missing] 与 [Ambiguous] 一律 fail-closed）。 */
    sealed interface Resolution {
        val id: String

        data class Unique(
            override val id: String,
            val fileOffset: Long,
            val vaddr: Long,
            val insnWord: Int,
            val functionEntryVaddr: Long? = null,
            val functionEntryFileOffset: Long? = null,
        ) : Resolution

        data class Missing(
            override val id: String,
            val reason: String,
        ) : Resolution

        data class Ambiguous(
            override val id: String,
            val candidateCount: Int,
            val stage: String,
        ) : Resolution
    }

    /** 完整 AOT 原生库摘要与查询解析报告。 */
    data class ScanReport(
        val abi: String,
        val soName: String,
        val isArm64Elf: Boolean,
        val dartSnapshotHash: String? = null,
        val dartFeatures: String? = null,
        val exports: Map<String, Pair<Long, Long>> = emptyMap(),
        val results: Map<String, Resolution> = emptyMap(),
        val hasValidIsolateInstructions: Boolean = false,
        val symbolTableTruncated: Boolean = false,
    ) {
        val isValidFlutterAot: Boolean
            get() = dartSnapshotHash != null && hasValidIsolateInstructions && !symbolTableTruncated

        /** 仅当指定 [id] 唯一命中时返回其结果，任何缺失或多重命中均安全返回 `null`。 */
        fun uniqueOrNull(id: String): Resolution.Unique? = results[id] as? Resolution.Unique
    }

    private data class LoadSegment(
        val fileOffset: Long,
        val vaddr: Long,
        val fileSize: Long,
        val memSize: Long,
        val flags: Int,
    ) {
        val isExecutable: Boolean get() = (flags and PF_X) != 0
        val isWritable: Boolean get() = (flags and PF_W) != 0
    }

    private data class ExportSym(
        val name: String,
        val vaddr: Long,
        val size: Long,
        val stType: Int,
    )

    private data class CandidateSet(
        val values: Set<Long>,
        val truncated: Boolean,
    )

    private sealed interface ElfParseOutcome {
        data class Valid(val elf: ParsedElf64) : ElfParseOutcome
        data class Invalid(val reason: String) : ElfParseOutcome
    }

    private class ParsedElf64(
        val data: ByteArray,
        val buf: ByteBuffer,
        val loads: List<LoadSegment>,
        val exports: Map<String, ExportSym>,
        val symbolTableTruncated: Boolean,
    ) {
        /**
         * 将虚拟地址范围 `[va, va + byteLen)` 唯一映射为文件偏移：
         * - 要求整个 `[va, va + byteLen)` 完整落在唯一一个满足 [requireExecutable] 的 `PT_LOAD` 段及文件边界内；
         * - 若无匹配段或出现多段重叠命中，返回 `null`（fail-closed）。
         */
        fun vaddrToFileOffset(
            va: Long,
            byteLen: Long = 1L,
            requireExecutable: Boolean = false,
        ): Long? {
            if (va < 0L || byteLen <= 0L) return null
            val fileLen = data.size.toLong()
            var matchedOff: Long? = null
            for (seg in loads) {
                if (requireExecutable && !seg.isExecutable) continue
                if (va >= seg.vaddr && inRange(va - seg.vaddr, byteLen, seg.fileSize)) {
                    val delta = va - seg.vaddr
                    val off = safeAdd(seg.fileOffset, delta) ?: return null
                    if (!inRange(off, byteLen, fileLen)) return null
                    if (matchedOff != null && matchedOff != off) return null
                    matchedOff = off
                }
            }
            return matchedOff
        }

        /**
         * 将文件偏移范围 `[off, off + byteLen)` 唯一映射为虚拟地址：
         * - 要求整个 `[off, off + byteLen)` 完整落在唯一一个满足 [requireExecutable] 的 `PT_LOAD` 段及文件边界内。
         */
        fun fileOffsetToVaddr(
            off: Long,
            byteLen: Long = 1L,
            requireExecutable: Boolean = false,
        ): Long? {
            if (off < 0L || byteLen <= 0L || !inRange(off, byteLen, data.size.toLong())) return null
            var matchedVa: Long? = null
            for (seg in loads) {
                if (requireExecutable && !seg.isExecutable) continue
                if (off >= seg.fileOffset && inRange(off - seg.fileOffset, byteLen, seg.fileSize)) {
                    val delta = off - seg.fileOffset
                    val va = safeAdd(seg.vaddr, delta) ?: return null
                    if (matchedVa != null && matchedVa != va) return null
                    matchedVa = va
                }
            }
            return matchedVa
        }

        fun segmentContainingVaddr(
            va: Long,
            byteLen: Long,
            requireExecutable: Boolean = false,
        ): LoadSegment? {
            if (va < 0L || byteLen <= 0L) return null
            val hits = loads.filter { seg ->
                (!requireExecutable || seg.isExecutable) &&
                    va >= seg.vaddr &&
                    inRange(va - seg.vaddr, byteLen, seg.fileSize)
            }
            return hits.singleOrNull()
        }
    }

    private class MaskedPattern(val bytes: ByteArray, val masks: ByteArray) {
        val size: Int get() = bytes.size

        companion object {
            fun parse(spec: String): MaskedPattern {
                val tokens = spec.trim().split(Regex("\\s+")).filter { it.isNotEmpty() }
                require(tokens.isNotEmpty()) { "空特征码模式" }
                val b = ByteArray(tokens.size)
                val m = ByteArray(tokens.size)
                for (i in tokens.indices) {
                    val tok = tokens[i]
                    if (tok == "??" || tok == "?") {
                        b[i] = 0
                        m[i] = 0
                    } else {
                        require(tok.length == 2) { "非法特征码字节 token：$tok" }
                        var byteVal = 0
                        var maskVal = 0
                        for (nibbleIdx in 0..1) {
                            val ch = tok[nibbleIdx]
                            val shift = (1 - nibbleIdx) * 4
                            if (ch == '?') {
                                continue
                            }
                            val digit = Character.digit(ch, 16)
                            require(digit >= 0) { "非法十六进制字符：$tok" }
                            byteVal = byteVal or (digit shl shift)
                            maskVal = maskVal or (0xF shl shift)
                        }
                        b[i] = byteVal.toByte()
                        m[i] = maskVal.toByte()
                    }
                }
                return MaskedPattern(b, m)
            }
        }
    }

    private fun inRange(offset: Long, length: Long, limit: Long): Boolean =
        offset >= 0L && length >= 0L && limit >= 0L && offset <= limit && length <= limit - offset

    private fun rangesOverlap(startA: Long, lenA: Long, startB: Long, lenB: Long): Boolean {
        if (lenA <= 0L || lenB <= 0L) return false
        val endA = safeAdd(startA, lenA) ?: return true
        val endB = safeAdd(startB, lenB) ?: return true
        return startA < endB && startB < endA
    }

    private fun safeMul(a: Long, b: Long): Long? {
        if (a < 0L || b < 0L) return null
        if (a == 0L || b == 0L) return 0L
        return if (a <= Long.MAX_VALUE / b) a * b else null
    }

    private fun safeAdd(a: Long, b: Long): Long? {
        val r = a + b
        return if (((a xor r) and (b xor r)) < 0L) null else r
    }

    private fun validateUniqueQueryIds(
        patternQueries: List<AotPatternQuery>,
        xrefQueries: List<RodataStringXrefQuery>,
    ) {
        val seen = HashSet<String>(patternQueries.size + xrefQueries.size)
        for (q in patternQueries) {
            require(seen.add(q.id)) { "重复的 AOT 特征查询 ID：${q.id}" }
        }
        for (q in xrefQueries) {
            require(seen.add(q.id)) { "重复的 AOT 特征查询 ID：${q.id}" }
        }
    }

    /**
     * 从一组 APK / Split APK 文件中定位指定 [soName]（默认优先 `arm64-v8a/libapp.so`）并执行特征扫描。
     * 未找到目标库或文件超限时返回 `null`。
     */
    @JvmOverloads
    fun scanApkFiles(
        apkFiles: List<File>,
        soName: String = "libapp.so",
        abi: String = "arm64-v8a",
        patternQueries: List<AotPatternQuery> = emptyList(),
        xrefQueries: List<RodataStringXrefQuery> = emptyList(),
        maxSoBytes: Int = DEFAULT_MAX_SO_BYTES,
    ): ScanReport? {
        require(maxSoBytes > 0) { "maxSoBytes 必须 > 0：$maxSoBytes" }
        validateUniqueQueryIds(patternQueries, xrefQueries)
        val entryPath = "lib/$abi/$soName"
        for (apk in apkFiles) {
            if (!apk.isFile) continue
            val bytes = try {
                ZipFile(apk).use { zip ->
                    val entry = zip.getEntry(entryPath) ?: return@use null
                    if (entry.isDirectory || entry.size > maxSoBytes.toLong()) return@use null
                    zip.getInputStream(entry).use { readBoundedBytes(it, maxSoBytes) }
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: InterruptedException) {
                Thread.currentThread().interrupt()
                throw e
            } catch (e: Error) {
                throw e
            } catch (_: Exception) {
                null
            }
            if (bytes != null) {
                return scanElfBytes(
                    bytes = bytes,
                    abi = abi,
                    soName = soName,
                    patternQueries = patternQueries,
                    xrefQueries = xrefQueries,
                )
            }
        }
        return null
    }

    /** 对内存中的 ARM64 ELF64 字节数组执行快照核验与全部声明式查询。 */
    @JvmOverloads
    fun scanElfBytes(
        bytes: ByteArray,
        abi: String = "arm64-v8a",
        soName: String = "libapp.so",
        patternQueries: List<AotPatternQuery> = emptyList(),
        xrefQueries: List<RodataStringXrefQuery> = emptyList(),
    ): ScanReport {
        validateUniqueQueryIds(patternQueries, xrefQueries)
        val elf = when (val parsed = parseArm64Elf64(bytes)) {
            is ElfParseOutcome.Valid -> parsed.elf
            is ElfParseOutcome.Invalid -> {
                return ScanReport(
                    abi = abi,
                    soName = soName,
                    isArm64Elf = false,
                    results = buildMap {
                        for (q in patternQueries) put(q.id, Resolution.Missing(q.id, parsed.reason))
                        for (q in xrefQueries) put(q.id, Resolution.Missing(q.id, parsed.reason))
                    },
                )
            }
        }

        val (hash, features) = extractDartSnapshotMeta(elf)
        val isolateValid = hasValidIsolateInstructions(elf)
        val exportSummary = elf.exports.mapValues { (_, sym) -> sym.vaddr to sym.size }
        val results = LinkedHashMap<String, Resolution>(patternQueries.size + xrefQueries.size)

        for (query in patternQueries) {
            results[query.id] = evaluatePatternQuery(elf, query)
        }
        for (query in xrefQueries) {
            results[query.id] = evaluateXrefQuery(elf, query)
        }

        return ScanReport(
            abi = abi,
            soName = soName,
            isArm64Elf = true,
            dartSnapshotHash = hash,
            dartFeatures = features,
            exports = exportSummary,
            results = results,
            hasValidIsolateInstructions = isolateValid,
            symbolTableTruncated = elf.symbolTableTruncated,
        )
    }

    private fun hasValidIsolateInstructions(elf: ParsedElf64): Boolean {
        if (elf.symbolTableTruncated) return false
        val sym = elf.exports[SYM_ISOLATE_INSTRUCTIONS] ?: return false
        if (sym.size < 4L || (sym.vaddr and 3L) != 0L) return false
        return elf.vaddrToFileOffset(sym.vaddr, byteLen = sym.size, requireExecutable = true) != null
    }

    private fun evaluatePatternQuery(elf: ParsedElf64, query: AotPatternQuery): Resolution {
        val compiled = try {
            MaskedPattern.parse(query.pattern)
        } catch (e: IllegalArgumentException) {
            return Resolution.Missing(query.id, "invalid_pattern:${e.message}")
        }
        if (query.resolveFunctionEntry && elf.symbolTableTruncated) {
            return Resolution.Missing(query.id, "symbol_table_truncated")
        }
        val regions: List<Pair<Long, Long>> = when (query.scope) {
            ScanScope.DART_ISOLATE_INSTRUCTIONS -> {
                if (elf.symbolTableTruncated) {
                    return Resolution.Missing(query.id, "symbol_table_truncated")
                }
                val sym = elf.exports[SYM_ISOLATE_INSTRUCTIONS]
                    ?: return Resolution.Missing(query.id, "missing_isolate_instructions_symbol")
                if (sym.size <= 0L) {
                    return Resolution.Missing(query.id, "unknown_isolate_instructions_size")
                }
                val off = elf.vaddrToFileOffset(sym.vaddr, byteLen = sym.size, requireExecutable = true)
                    ?: return Resolution.Missing(query.id, "isolate_instructions_outside_exec_segment")
                if (sym.size < compiled.size.toLong()) return Resolution.Missing(query.id, "region_too_small")
                listOf(off to sym.size)
            }
            ScanScope.EXECUTABLE_SEGMENTS -> {
                elf.loads.filter { it.isExecutable && it.fileSize >= compiled.size.toLong() }
                    .map { seg -> seg.fileOffset to seg.fileSize }
            }
        }
        if (regions.isEmpty()) return Resolution.Missing(query.id, "no_executable_regions")

        val matchedTargetFileOffsets = TreeSet<Long>()
        var truncated = false
        outer@ for ((regOff, regLen) in regions) {
            val start = regOff.toInt()
            val endExclusive = (regOff + regLen).toInt()
            val lastStart = endExclusive - compiled.size
            var pos = start
            while (pos <= lastStart) {
                if (matchesAt(elf.data, pos, compiled)) {
                    val targetOff = safeAdd(pos.toLong(), query.targetByteDelta.toLong())
                    if (targetOff != null &&
                        targetOff >= start.toLong() &&
                        inRange(targetOff, 4L, endExclusive.toLong()) &&
                        (targetOff and 3L) == 0L
                    ) {
                        val word = elf.buf.getInt(targetOff.toInt())
                        val maskOk = query.expectedInsnMask == 0 ||
                            (word and query.expectedInsnMask) == (query.expectedInsnValue and query.expectedInsnMask)
                        if (maskOk) {
                            val _ = matchedTargetFileOffsets.add(targetOff)
                            if (matchedTargetFileOffsets.size > MAX_CANDIDATES) {
                                truncated = true
                                break@outer
                            }
                        }
                    }
                }
                pos++
            }
        }

        if (truncated) {
            return Resolution.Ambiguous(query.id, matchedTargetFileOffsets.size, "pattern_truncated")
        }
        return when (matchedTargetFileOffsets.size) {
            0 -> Resolution.Missing(query.id, "pattern_not_found")
            1 -> {
                val fileOff = matchedTargetFileOffsets.first()
                val va = elf.fileOffsetToVaddr(fileOff, byteLen = 4L, requireExecutable = true)
                    ?: return Resolution.Missing(query.id, "target_vaddr_unmapped")
                val word = elf.buf.getInt(fileOff.toInt())
                val fnVa = if (query.resolveFunctionEntry) {
                    findEnclosingFunctionEntry(elf, va, query.maxBacktrackInsns)
                        ?: return Resolution.Missing(query.id, "function_entry_not_found")
                } else {
                    null
                }
                val fnOff = if (fnVa != null) {
                    elf.vaddrToFileOffset(fnVa, byteLen = 4L, requireExecutable = true)
                        ?: return Resolution.Missing(query.id, "function_entry_unmapped")
                } else {
                    null
                }
                Resolution.Unique(
                    id = query.id,
                    fileOffset = fileOff,
                    vaddr = va,
                    insnWord = word,
                    functionEntryVaddr = fnVa,
                    functionEntryFileOffset = fnOff,
                )
            }
            else -> Resolution.Ambiguous(query.id, matchedTargetFileOffsets.size, "pattern")
        }
    }

    private fun evaluateXrefQuery(elf: ParsedElf64, query: RodataStringXrefQuery): Resolution {
        if ((query.resolveFunctionEntry || query.followUniqueBlCaller) && elf.symbolTableTruncated) {
            return Resolution.Missing(query.id, "symbol_table_truncated")
        }
        val needle = query.text.toByteArray(Charsets.UTF_8)
        val stringSet = findRodataStringVaddrs(elf, needle, query.requireNullTerminated)
        if (stringSet.values.isEmpty()) return Resolution.Missing(query.id, "string_not_found")
        if (stringSet.truncated) {
            return Resolution.Ambiguous(query.id, stringSet.values.size, "rodata_string_truncated")
        }

        val refSet = scanArm64StringRefs(elf, stringSet.values)
        if (refSet.values.isEmpty()) return Resolution.Missing(query.id, "xref_not_found")
        if (refSet.truncated) {
            return Resolution.Ambiguous(query.id, refSet.values.size, "string_xref_truncated")
        }
        val refVaddrs = refSet.values

        if (!query.resolveFunctionEntry && !query.followUniqueBlCaller) {
            if (refVaddrs.size > 1) return Resolution.Ambiguous(query.id, refVaddrs.size, "string_xref")
            val refVa = refVaddrs.first()
            val refOff = elf.vaddrToFileOffset(refVa, byteLen = 4L, requireExecutable = true)
                ?: return Resolution.Missing(query.id, "xref_unmapped")
            return Resolution.Unique(
                id = query.id,
                fileOffset = refOff,
                vaddr = refVa,
                insnWord = elf.buf.getInt(refOff.toInt()),
            )
        }

        val enclosingFns = TreeSet<Long>()
        for (refVa in refVaddrs) {
            val fn = findEnclosingFunctionEntry(elf, refVa, query.maxBacktrackInsns)
                ?: return Resolution.Missing(query.id, "enclosing_function_not_found")
            val _ = enclosingFns.add(fn)
        }
        if (enclosingFns.size != 1) {
            return Resolution.Ambiguous(query.id, enclosingFns.size, "enclosing_function")
        }
        val targetFnVa = enclosingFns.first()

        if (!query.followUniqueBlCaller) {
            val fnOff = elf.vaddrToFileOffset(targetFnVa, byteLen = 4L, requireExecutable = true)
                ?: return Resolution.Missing(query.id, "function_unmapped")
            val singleRefVa = if (refVaddrs.size == 1) refVaddrs.first() else targetFnVa
            val singleRefOff = elf.vaddrToFileOffset(singleRefVa, byteLen = 4L, requireExecutable = true) ?: fnOff
            return Resolution.Unique(
                id = query.id,
                fileOffset = singleRefOff,
                vaddr = singleRefVa,
                insnWord = elf.buf.getInt(singleRefOff.toInt()),
                functionEntryVaddr = targetFnVa,
                functionEntryFileOffset = fnOff,
            )
        }

        val blSet = scanDirectBlCallers(elf, targetFnVa)
        if (blSet.truncated) {
            return Resolution.Ambiguous(query.id, blSet.values.size, "bl_caller_truncated")
        }
        return when (blSet.values.size) {
            0 -> Resolution.Missing(query.id, "bl_caller_not_found")
            1 -> {
                val callerVa = blSet.values.first()
                val callerOff = elf.vaddrToFileOffset(callerVa, byteLen = 4L, requireExecutable = true)
                    ?: return Resolution.Missing(query.id, "bl_caller_unmapped")
                val callerFnVa = findEnclosingFunctionEntry(elf, callerVa, query.maxBacktrackInsns)
                val callerFnOff = callerFnVa?.let { elf.vaddrToFileOffset(it, byteLen = 4L, requireExecutable = true) }
                Resolution.Unique(
                    id = query.id,
                    fileOffset = callerOff,
                    vaddr = callerVa,
                    insnWord = elf.buf.getInt(callerOff.toInt()),
                    functionEntryVaddr = if (callerFnOff != null) callerFnVa else null,
                    functionEntryFileOffset = callerFnOff,
                )
            }
            else -> Resolution.Ambiguous(query.id, blSet.values.size, "bl_caller")
        }
    }

    private fun findRodataStringVaddrs(
        elf: ParsedElf64,
        needle: ByteArray,
        requireNullTerminated: Boolean,
    ): CandidateSet {
        val out = TreeSet<Long>()
        val minSegBytes = needle.size.toLong() + (if (requireNullTerminated) 1L else 0L)
        val nonExec = elf.loads.filter { !it.isExecutable && it.fileSize >= minSegBytes }
        val candidates = if (nonExec.isNotEmpty()) nonExec else elf.loads.filter { it.fileSize >= minSegBytes }
        for (seg in candidates) {
            val start = seg.fileOffset.toInt()
            val end = (seg.fileOffset + seg.fileSize).toInt()
            val last = end - needle.size - (if (requireNullTerminated) 1 else 0)
            var p = start
            while (p <= last) {
                if (elf.data[p] == needle[0]) {
                    var ok = true
                    for (j in 1 until needle.size) {
                        if (elf.data[p + j] != needle[j]) {
                            ok = false
                            break
                        }
                    }
                    if (ok && (!requireNullTerminated || elf.data[p + needle.size].toInt() == 0)) {
                        val va = safeAdd(seg.vaddr, (p - start).toLong())
                        if (va != null && va >= 0L) {
                            val _ = out.add(va)
                            if (out.size > MAX_CANDIDATES) {
                                return CandidateSet(out, truncated = true)
                            }
                        }
                    }
                }
                p++
            }
        }
        return CandidateSet(out, truncated = false)
    }

    private fun scanArm64StringRefs(elf: ParsedElf64, targetStringVaddrs: Set<Long>): CandidateSet {
        val hits = TreeSet<Long>()
        val regPage = LongArray(31)
        val regAdrpIdx = LongArray(31) { -100L }

        for (seg in elf.loads) {
            if (!seg.isExecutable || seg.fileSize < 4L) continue
            val startOff = seg.fileOffset.toInt()
            val endOff = (seg.fileOffset + seg.fileSize).toInt()
            regAdrpIdx.fill(-100L)
            var idx = 0L
            var off = startOff + ((-seg.vaddr.toInt()) and 3)
            while (off <= endOff - 4) {
                val pc = safeAdd(seg.vaddr, (off - startOff).toLong()) ?: break
                val insn = elf.buf.getInt(off)
                when {
                    // ADRP Xd, label
                    (insn and 0x9F000000.toInt()) == 0x90000000.toInt() -> {
                        val rd = insn and 0x1F
                        if (rd < 31) {
                            val immlo = (insn ushr 29) and 0x3
                            val immhi = (insn shl 8) shr 13
                            val immPages = ((immhi.toLong() shl 2) or immlo.toLong()) shl 12
                            val page = safeAdd(pc and -4096L, immPages)
                            if (page != null && page >= 0L) {
                                regPage[rd] = page
                                regAdrpIdx[rd] = idx
                            } else {
                                regAdrpIdx[rd] = -100L
                            }
                        }
                    }
                    // ADR Xd, label
                    (insn and 0x9F000000.toInt()) == 0x10000000 -> {
                        val rd = insn and 0x1F
                        val immlo = (insn ushr 29) and 0x3
                        val immhi = (insn shl 8) shr 13
                        val target = safeAdd(pc, (immhi.toLong() shl 2) or immlo.toLong())
                        if (target != null && target in targetStringVaddrs) {
                            val _ = hits.add(pc)
                            if (hits.size > MAX_CANDIDATES) return CandidateSet(hits, truncated = true)
                        }
                        if (rd < 31) regAdrpIdx[rd] = -100L
                    }
                    // ADD Xd, Xn, #imm12 (sh == 0)
                    (insn and 0xFFC00000.toInt()) == 0x91000000.toInt() -> {
                        val rd = insn and 0x1F
                        val rn = (insn ushr 5) and 0x1F
                        val imm12 = (insn ushr 10) and 0xFFF
                        if (rn < 31 && (idx - regAdrpIdx[rn]) in 1L..ADRP_WINDOW_INSNS.toLong()) {
                            val target = safeAdd(regPage[rn], imm12.toLong())
                            if (target != null && target in targetStringVaddrs) {
                                val _ = hits.add(pc)
                                if (hits.size > MAX_CANDIDATES) return CandidateSet(hits, truncated = true)
                            }
                        }
                        if (rd < 31) regAdrpIdx[rd] = -100L
                    }
                    // 64-bit / 32-bit unsigned offset LDR Xt, [Xn, #pimm]
                    (insn and 0xFFC00000.toInt()) == 0xF9400000.toInt() ||
                        (insn and 0xFFC00000.toInt()) == 0xB9400000.toInt() -> {
                        val rt = insn and 0x1F
                        val rn = (insn ushr 5) and 0x1F
                        val scale = if ((insn and 0xFFC00000.toInt()) == 0xF9400000.toInt()) 3 else 2
                        val pimm = ((insn ushr 10) and 0xFFF) shl scale
                        if (rn < 31 && (idx - regAdrpIdx[rn]) in 1L..ADRP_WINDOW_INSNS.toLong()) {
                            val target = safeAdd(regPage[rn], pimm.toLong())
                            if (target != null && target in targetStringVaddrs) {
                                val _ = hits.add(pc)
                                if (hits.size > MAX_CANDIDATES) return CandidateSet(hits, truncated = true)
                            }
                        }
                        if (rt < 31) regAdrpIdx[rt] = -100L
                    }
                }
                idx++
                off += 4
            }
        }
        return CandidateSet(hits, truncated = false)
    }

    private fun scanDirectBlCallers(elf: ParsedElf64, targetFnVaddr: Long): CandidateSet {
        val callers = TreeSet<Long>()
        for (seg in elf.loads) {
            if (!seg.isExecutable || seg.fileSize < 4L) continue
            val startOff = seg.fileOffset.toInt()
            val endOff = (seg.fileOffset + seg.fileSize).toInt()
            var off = startOff + ((-seg.vaddr.toInt()) and 3)
            while (off <= endOff - 4) {
                val insn = elf.buf.getInt(off)
                if ((insn and 0xFC000000.toInt()) == 0x94000000.toInt()) {
                    val pc = safeAdd(seg.vaddr, (off - startOff).toLong()) ?: break
                    val dest = safeAdd(pc, ((insn shl 6) shr 6).toLong() * 4L)
                    if (dest == targetFnVaddr) {
                        val _ = callers.add(pc)
                        if (callers.size > MAX_CANDIDATES) return CandidateSet(callers, truncated = true)
                    }
                }
                off += 4
            }
        }
        return CandidateSet(callers, truncated = false)
    }

    private fun findEnclosingFunctionEntry(elf: ParsedElf64, insnVaddr: Long, maxBacktrackInsns: Int): Long? {
        if (elf.symbolTableTruncated) return null
        if (insnVaddr < 0L || (insnVaddr and 3L) != 0L || maxBacktrackInsns <= 0) return null
        val seg = elf.segmentContainingVaddr(insnVaddr, byteLen = 4L, requireExecutable = true) ?: return null

        // 1. 优先命中符号表中类型为 STT_FUNC 且完整落在本可执行段内、覆盖该地址的导出函数
        elf.exports.values.asSequence()
            .filter {
                it.stType == STT_FUNC &&
                    it.name != SYM_ISOLATE_INSTRUCTIONS &&
                    it.name != SYM_VM_INSTRUCTIONS &&
                    it.size in 4L..(256 * 1024L) &&
                    it.vaddr >= seg.vaddr &&
                    inRange(it.vaddr - seg.vaddr, it.size, seg.fileSize) &&
                    insnVaddr >= it.vaddr &&
                    insnVaddr - it.vaddr < it.size &&
                    (it.vaddr and 3L) == 0L
            }
            .maxByOrNull { it.vaddr }
            ?.let { return it.vaddr }

        // 2. 在同一可执行段内有界回溯 ARM64 标准函数序言（全部用 Long 计算回溯字节数，杜绝 Int 乘法回绕）
        val segStartOff = seg.fileOffset.toInt()
        val segEndOff = (seg.fileOffset + seg.fileSize).toInt()
        val queryOff = (seg.fileOffset + (insnVaddr - seg.vaddr)).toInt()
        val maxBackBytes = safeMul(maxBacktrackInsns.toLong(), 4L) ?: Long.MAX_VALUE
        val availBackBytes = (queryOff - segStartOff).toLong()
        val minOff = queryOff - minOf(maxBackBytes, availBackBytes).toInt()
        var off = queryOff
        while (off >= minOff) {
            val insn = elf.buf.getInt(off)
            if (isBti(insn) && off <= segEndOff - 8) {
                val next = elf.buf.getInt(off + 4)
                if (isPac(next) || isFrameSetup(elf.buf, off + 4, segEndOff, next)) {
                    return safeAdd(seg.vaddr, (off - segStartOff).toLong())
                }
            }
            if (isPac(insn) || isFrameSetup(elf.buf, off, segEndOff, insn)) {
                var entryOff = off
                if (!isPac(insn) && entryOff - 4 >= segStartOff && isPac(elf.buf.getInt(entryOff - 4))) {
                    entryOff -= 4
                }
                if (entryOff - 4 >= segStartOff && isBti(elf.buf.getInt(entryOff - 4))) {
                    entryOff -= 4
                }
                return safeAdd(seg.vaddr, (entryOff - segStartOff).toLong())
            }
            off -= 4
        }
        return null
    }

    private fun isPac(insn: Int): Boolean =
        insn == 0xD503233F.toInt() || insn == 0xD503237F.toInt()

    private fun isBti(insn: Int): Boolean =
        insn == 0xD503245F.toInt() || insn == 0xD50324DF.toInt()

    private fun isFrameSetup(buf: ByteBuffer, off: Int, limitOff: Int, insn: Int): Boolean {
        val pairMask = 0xFFC07FFF.toInt()
        // STP X29, X30, [SP, #-imm]! 或 Dart AOT STP X29, X30, [X15, #-imm]!
        if ((insn and pairMask) == 0xA9807BFD.toInt() && (insn and 0x200000) != 0) return true
        if ((insn and pairMask) == 0xA98079FD.toInt() && (insn and 0x200000) != 0) return true
        // SUB SP, SP, #imm 后 4 条内保存 X29/X30
        if ((insn and 0xFF8003FF.toInt()) != 0xD10003FF.toInt() || (insn and 0x3FFC00) == 0) return false
        var p = off + 4
        val end = minOf(off.toLong() + 16L, limitOff.toLong() - 4L)
        while (p.toLong() <= end) {
            if ((buf.getInt(p) and pairMask) == 0xA9007BFD.toInt()) return true
            p += 4
        }
        return false
    }

    private fun matchesAt(data: ByteArray, offset: Int, pattern: MaskedPattern): Boolean {
        val pBytes = pattern.bytes
        val pMasks = pattern.masks
        for (i in pBytes.indices) {
            val mask = pMasks[i].toInt() and 0xFF
            if (mask == 0) continue
            if (((data[offset + i].toInt() and 0xFF) and mask) != (pBytes[i].toInt() and 0xFF)) {
                return false
            }
        }
        return true
    }

    private fun isAsciiAlphaNum(b: Byte): Boolean {
        val c = b.toInt() and 0xFF
        return c in '0'.code..'9'.code || c in 'a'.code..'z'.code || c in 'A'.code..'Z'.code
    }

    private fun extractDartSnapshotMeta(elf: ParsedElf64): Pair<String?, String?> {
        if (elf.symbolTableTruncated) return null to null
        val fileLen = elf.data.size.toLong()
        for (symName in listOf(SYM_VM_DATA, SYM_ISOLATE_DATA)) {
            val sym = elf.exports[symName] ?: continue
            if (sym.size in 1L..51L) continue
            val seg = elf.segmentContainingVaddr(sym.vaddr, byteLen = 52L, requireExecutable = false) ?: continue
            val offLong = elf.vaddrToFileOffset(sym.vaddr, byteLen = 52L, requireExecutable = false) ?: continue
            val segRem = seg.fileSize - (sym.vaddr - seg.vaddr)
            val fileRem = fileLen - offLong
            val readableBytes = if (sym.size > 0L) {
                minOf(sym.size, segRem, fileRem)
            } else {
                minOf(segRem, fileRem)
            }
            if (readableBytes < 52L) continue
            val off = offLong.toInt()
            if (elf.buf.getInt(off) != DART_SNAPSHOT_MAGIC_LE) continue
            val hashBytes = elf.data.copyOfRange(off + 20, off + 52)
            if (hashBytes.size == 32 && hashBytes.all(::isAsciiAlphaNum)) {
                val hash = String(hashBytes, Charsets.US_ASCII)
                val maxFeatBytes = minOf(readableBytes, 308L).toInt()
                val maxFeatEnd = off + maxFeatBytes
                var featEnd = off + 52
                while (featEnd < maxFeatEnd && elf.data[featEnd].toInt() != 0) featEnd++
                val features = if (featEnd > off + 52 && featEnd < maxFeatEnd) {
                    String(elf.data, off + 52, featEnd - (off + 52), Charsets.UTF_8)
                } else {
                    null
                }
                return hash to features
            }
        }
        return null to null
    }

    private fun parseArm64Elf64(data: ByteArray): ElfParseOutcome {
        val fileLen = data.size.toLong()
        if (fileLen < 64L) return ElfParseOutcome.Invalid("not_arm64_elf64")
        if (data[0] != 0x7F.toByte() ||
            data[1] != 'E'.code.toByte() ||
            data[2] != 'L'.code.toByte() ||
            data[3] != 'F'.code.toByte()
        ) return ElfParseOutcome.Invalid("not_arm64_elf64")
        // EI_CLASS == ELFCLASS64 (2), EI_DATA == ELFDATA2LSB (1)
        if (data[4].toInt() != 2 || data[5].toInt() != 1) return ElfParseOutcome.Invalid("not_arm64_elf64")
        val buf = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN)
        val machine = buf.getShort(18).toInt() and 0xFFFF
        if (machine != EM_AARCH64) return ElfParseOutcome.Invalid("not_arm64_elf64")

        val phoff = buf.getLong(32)
        val shoff = buf.getLong(40)
        val phentsize = buf.getShort(54).toInt() and 0xFFFF
        val phnum = buf.getShort(56).toInt() and 0xFFFF
        val shentsize = buf.getShort(58).toInt() and 0xFFFF
        val shnum = buf.getShort(60).toInt() and 0xFFFF

        val phBytes = safeMul(phentsize.toLong(), phnum.toLong())
        if (phnum !in 1..1024 || phoff < 64L || phentsize < 56 || phBytes == null || !inRange(phoff, phBytes, fileLen)) {
            return ElfParseOutcome.Invalid("truncated_or_invalid_phdr")
        }

        val loads = ArrayList<LoadSegment>(phnum.coerceAtMost(32))
        val memRanges = ArrayList<Pair<Long, Long>>(phnum.coerceAtMost(32))
        for (i in 0 until phnum) {
            val base = (phoff + i.toLong() * phentsize.toLong()).toInt()
            val pType = buf.getInt(base)
            if (pType != PT_LOAD) continue
            val pFlags = buf.getInt(base + 4)
            val pOffset = buf.getLong(base + 8)
            val pVaddr = buf.getLong(base + 16)
            val pFilesz = buf.getLong(base + 32)
            val pMemsz = buf.getLong(base + 40)
            if (pOffset < 0L || pFilesz < 0L || pMemsz < pFilesz || pVaddr < 0L) {
                return ElfParseOutcome.Invalid("invalid_pt_load_bounds")
            }
            if (!inRange(pOffset, pFilesz, fileLen) || safeAdd(pVaddr, pMemsz) == null) {
                return ElfParseOutcome.Invalid("truncated_pt_load")
            }
            if (pMemsz > 0L) {
                for ((prevVa, prevMem) in memRanges) {
                    if (rangesOverlap(prevVa, prevMem, pVaddr, pMemsz)) {
                        return ElfParseOutcome.Invalid("overlapping_pt_load")
                    }
                }
                memRanges.add(pVaddr to pMemsz)
            }
            if (pFilesz > 0L) {
                for (prev in loads) {
                    if (rangesOverlap(prev.fileOffset, prev.fileSize, pOffset, pFilesz)) {
                        return ElfParseOutcome.Invalid("overlapping_pt_load")
                    }
                }
                loads.add(
                    LoadSegment(
                        fileOffset = pOffset,
                        vaddr = pVaddr,
                        fileSize = pFilesz,
                        memSize = pMemsz,
                        flags = pFlags,
                    ),
                )
            }
        }
        if (loads.isEmpty()) {
            return ElfParseOutcome.Invalid("no_pt_load_segments")
        }

        val exports = LinkedHashMap<String, ExportSym>()
        var symbolTableTruncated = false
        if (shnum > 0) {
            val shBytes = safeMul(shentsize.toLong(), shnum.toLong())
            if (shnum > 4096 || shoff < 64L || shentsize < 64 || shBytes == null || !inRange(shoff, shBytes, fileLen)) {
                return ElfParseOutcome.Invalid("truncated_or_invalid_shdr")
            }
            for (i in 0 until shnum) {
                val shBase = (shoff + i.toLong() * shentsize.toLong()).toInt()
                val shType = buf.getInt(shBase + 4)
                if (shType != SHT_DYNSYM && shType != SHT_SYMTAB) continue
                val symOff = buf.getLong(shBase + 24)
                val symSize = buf.getLong(shBase + 32)
                val strIdx = buf.getInt(shBase + 40)
                val entSize = buf.getLong(shBase + 56)
                if (symSize == 0L) continue
                if (strIdx !in 0 until shnum ||
                    entSize < 24L ||
                    symSize < entSize ||
                    symSize % entSize != 0L ||
                    !inRange(symOff, symSize, fileLen)
                ) {
                    return ElfParseOutcome.Invalid("truncated_or_invalid_symtab")
                }
                val strBase = (shoff + strIdx.toLong() * shentsize.toLong()).toInt()
                val strOff = buf.getLong(strBase + 24)
                val strSize = buf.getLong(strBase + 32)
                if (strSize <= 0L || !inRange(strOff, strSize, fileLen)) {
                    return ElfParseOutcome.Invalid("truncated_or_invalid_strtab")
                }

                val rawCount = symSize / entSize
                if (rawCount > MAX_SYMBOLS) {
                    symbolTableTruncated = true
                }
                val count = minOf(rawCount, MAX_SYMBOLS).toInt()
                val strEndOff = (strOff + strSize).toInt()
                for (s in 0 until count) {
                    val ebLong = safeAdd(symOff, safeMul(s.toLong(), entSize) ?: break) ?: break
                    if (!inRange(ebLong, 24L, symOff + symSize)) break
                    val eb = ebLong.toInt()
                    val stName = buf.getInt(eb)
                    val stInfo = buf.get(eb + 4).toInt() and 0xFF
                    val stType = stInfo and 0x0F
                    val stShndx = buf.getShort(eb + 6).toInt() and 0xFFFF
                    val stValue = buf.getLong(eb + 8)
                    val stSize = buf.getLong(eb + 16)
                    val stNameUnsigned = stName.toLong() and 0xFFFF_FFFFL
                    if (stShndx == 0 || stValue <= 0L || stNameUnsigned == 0L || stNameUnsigned >= strSize) continue
                    val nameStart = (strOff + stNameUnsigned).toInt()
                    val nameMax = minOf(strEndOff, nameStart + 256)
                    var nameEnd = nameStart
                    while (nameEnd < nameMax && data[nameEnd].toInt() != 0) nameEnd++
                    if (nameEnd > nameStart && nameEnd < nameMax) {
                        val name = String(data, nameStart, nameEnd - nameStart, Charsets.UTF_8)
                        if (name.isNotEmpty() && name !in exports) {
                            exports[name] = ExportSym(name, stValue, stSize.coerceAtLeast(0L), stType)
                        }
                    }
                }
            }
        }
        return ElfParseOutcome.Valid(ParsedElf64(data, buf, loads, exports, symbolTableTruncated))
    }

    private fun readBoundedBytes(input: InputStream, maxBytes: Int): ByteArray? {
        val chunk = ByteArray(16 * 1024)
        var out = ByteArray(minOf(maxBytes, 64 * 1024))
        var total = 0
        while (true) {
            val n = input.read(chunk)
            if (n < 0) break
            if (n == 0) continue
            if (n > maxBytes - total) return null
            if (total + n > out.size) {
                val doubled = if (out.size <= Int.MAX_VALUE / 2) out.size * 2 else maxBytes
                val nextCap = minOf(maxBytes, maxOf(doubled, total + n))
                out = out.copyOf(nextCap)
            }
            System.arraycopy(chunk, 0, out, total, n)
            total += n
        }
        return if (total == out.size) out else out.copyOf(total)
    }
}
