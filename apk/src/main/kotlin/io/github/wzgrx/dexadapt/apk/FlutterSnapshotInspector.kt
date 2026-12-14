package io.github.wzgrx.dexadapt.apk

import kotlinx.serialization.Serializable
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.channels.FileChannel
import java.nio.channels.SeekableByteChannel
import java.nio.file.StandardOpenOption
import java.util.concurrent.CancellationException
import java.util.zip.ZipFile

/**
 * Flutter `libapp.so` AOT 快照与 `libflutter.so` 引擎信息检查器（流式零堆爆炸）：
 * - 基于 [Elf] 定位 Dart AOT 四大导出段（`_kDartVmSnapshotData`、`_kDartIsolateSnapshotData`、
 *   `_kDartVmSnapshotInstructions`、`_kDartIsolateSnapshotInstructions`）；
 * - 按 `PT_LOAD` 虚拟地址直接定位快照头，校验 Dart Snapshot Magic（`0xf5f5dcdc`），
 *   提取 `snapshot_kind`、`snapshot_hash`（32 字节十六进制 Dart VM 兼容指纹）与 `features` 特性串；
 * - 使用 [ByteAhoCorasick] 对快照数据段进行 64KB 分块单遍流式字符串池核验；
 * - 支持对 `_kDartIsolateSnapshotInstructions` 执行 AOB 掩码模式偏移锚定；
 * - 支持对同 ABI `libflutter.so` 流式扫描提取 Flutter Engine 与 Dart SDK 版本。
 */
object FlutterSnapshotInspector {
    const val SYM_VM_DATA = "_kDartVmSnapshotData"
    const val SYM_ISOLATE_DATA = "_kDartIsolateSnapshotData"
    const val SYM_VM_INSTRUCTIONS = "_kDartVmSnapshotInstructions"
    const val SYM_ISOLATE_INSTRUCTIONS = "_kDartIsolateSnapshotInstructions"

    /** Dart VM Snapshot 魔数（小端字节序 `DC DC F5 F5`）。 */
    const val DART_SNAPSHOT_MAGIC: Int = 0xf5f5dcdc.toInt()
    private const val DART_SNAPSHOT_MAGIC_BE: Int = 0xdcdcf5f5.toInt()
    private val PREFERRED_ABIS = listOf("arm64-v8a", "armeabi-v7a", "x86_64", "x86")
    private const val SCAN_CHUNK_SIZE = 1 shl 16
    private const val ENGINE_SCAN_CHUNK_SIZE = 128 * 1024
    private const val ENGINE_SCAN_OVERLAP = 256

    private val LIBFLUTTER_TRIGGERS: List<ByteArray> = listOf(
        "Dart VM",
        "(stable)",
        "(beta)",
        "(dev)",
        "(main)",
        "Flutter Engine",
        "flutter/engine",
        "engine_revision",
        "engine.revision",
        "engine-revision",
        "engine revision",
        "flutter_engine_version",
        "flutter.engine.version",
        "flutter-engine-version",
        "flutter engine version",
        "engine_version",
        "engine.version",
        "engine-version",
        "engine version",
        "Flutter ",
    ).map { it.toByteArray(Charsets.UTF_8) }

    private val LIBFLUTTER_AC: ByteAhoCorasick = ByteAhoCorasick.compile(LIBFLUTTER_TRIGGERS)

    private val DART_SDK_CHANNEL_REGEX = Regex("""(\d+\.\d+\.\d+(?:-[0-9A-Za-z.\-]+)?\s*\((?:stable|beta|dev|main)\))""")
    private val DART_VM_VERSION_REGEX = Regex("""Dart VM\s+v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.\-]+)?)""")
    private val ENGINE_LABELED_REGEX = Regex(
        """(?:Flutter Engine|engine[._ -]?revision|flutter[._ -]?engine[._ -]?version|engine[._ -]?version)[:=\s]+([0-9a-fA-F]{40}|\d+\.\d+\.\d+(?:-[0-9A-Za-z.\-]+)?)""",
    )
    private val ENGINE_PATH_COMMIT_REGEX = Regex("""flutter/engine[^\u0000\r\n]{0,48}?([0-9a-fA-F]{40})""")
    private val STANDALONE_HEX40_REGEX = Regex("""(?:^|\u0000|\s)([0-9a-f]{40})(?=\u0000|\s|$)""")

    /** 从 `libflutter.so` 流式扫描出的引擎与 Dart SDK 版本信息。 */
    @Serializable
    data class FlutterEngineInfo(
        val engineVersion: String? = null,
        val dartSdkVersion: String? = null,
    )

    @Serializable
    data class SnapshotSegment(
        val symbol: String,
        val address: Long,
        val size: Long,
        val fileOffset: Long? = null,
        val magicValid: Boolean = false,
        val payloadSize: Long? = null,
        val snapshotKind: String? = null,
        val snapshotHash: String? = null,
        val features: String? = null,
    )

    @Serializable
    data class FlutterSnapshotInfo(
        val abi: String,
        val library: String = "libapp.so",
        val buildId: String? = null,
        val libFlutterPresent: Boolean = false,
        val vmSnapshotData: SnapshotSegment? = null,
        val isolateSnapshotData: SnapshotSegment? = null,
        val vmSnapshotInstructions: SnapshotSegment? = null,
        val isolateSnapshotInstructions: SnapshotSegment? = null,
        val matchedStrings: List<String> = emptyList(),
        val missingStrings: List<String> = emptyList(),
        // ---- v0.17.0 增量字段（均带默认值，向后兼容旧 JSON） ----
        val flutterEngineVersion: String? = null,
        val dartSdkVersion: String? = null,
        val instructionOffsets: Map<String, Long> = emptyMap(),
    ) {
        val isValidAotSnapshot: Boolean
            get() = vmSnapshotData != null && isolateSnapshotData != null &&
                (vmSnapshotData.magicValid || isolateSnapshotData.magicValid)

        val snapshotHash: String?
            get() = vmSnapshotData?.snapshotHash ?: isolateSnapshotData?.snapshotHash

        val features: String?
            get() = vmSnapshotData?.features ?: isolateSnapshotData?.features
    }

    fun inspect(
        bytes: ByteArray,
        abi: String = "unknown",
        requiredStrings: List<String> = emptyList(),
        libFlutterPresent: Boolean = false,
        instructionPatterns: Map<String, String> = emptyMap(),
    ): FlutterSnapshotInfo {
        val elf = Elf.parse(bytes)
        return Arm64XrefScanner.ByteArrayChannel(bytes).use { ch ->
            inspectParsed(
                elf = elf,
                channel = ch,
                baseOffset = 0L,
                length = bytes.size.toLong(),
                abi = abi,
                requiredStrings = requiredStrings,
                libFlutterPresent = libFlutterPresent,
                instructionPatterns = instructionPatterns,
            )
        }
    }

    fun inspect(
        file: File,
        abi: String = "unknown",
        requiredStrings: List<String> = emptyList(),
        libFlutterPresent: Boolean = false,
        instructionPatterns: Map<String, String> = emptyMap(),
    ): FlutterSnapshotInfo = FileChannel.open(file.toPath(), StandardOpenOption.READ).use { ch ->
        inspect(ch, 0L, ch.size(), abi, requiredStrings, libFlutterPresent, instructionPatterns)
    }

    fun inspect(
        channel: SeekableByteChannel,
        baseOffset: Long,
        length: Long,
        abi: String,
        requiredStrings: List<String> = emptyList(),
        libFlutterPresent: Boolean = false,
        instructionPatterns: Map<String, String> = emptyMap(),
    ): FlutterSnapshotInfo {
        val elf = Elf.parse(channel, baseOffset, length)
        return inspectParsed(
            elf = elf,
            channel = channel,
            baseOffset = baseOffset,
            length = length,
            abi = abi,
            requiredStrings = requiredStrings,
            libFlutterPresent = libFlutterPresent,
            instructionPatterns = instructionPatterns,
        )
    }

    /**
     * 复用同一通道切片已解析的 [Elf]，只读取快照头、需核验的数据段及可选指令段 AOB 偏移。
     * 供 `:apk` 与 `:diff`（[io.github.wzgrx.dexadapt.diff.NativeDiff]）共享复用，消除重复解析。
     */
    fun inspectParsed(
        elf: Elf,
        channel: SeekableByteChannel,
        baseOffset: Long,
        length: Long,
        abi: String,
        requiredStrings: List<String> = emptyList(),
        libFlutterPresent: Boolean = false,
        instructionPatterns: Map<String, String> = emptyMap(),
        flutterEngineVersion: String? = null,
        dartSdkVersion: String? = null,
    ): FlutterSnapshotInfo {
        val readSlice: (Long, Int) -> ByteArray = { offset, len ->
            if (offset < 0 || offset >= length || len <= 0) {
                ByteArray(0)
            } else {
                val avail = minOf(len.toLong(), length - offset).toInt()
                val out = ByteArray(avail)
                val buf = ByteBuffer.wrap(out)
                val _ = channel.position(baseOffset + offset)
                var read = 0
                while (read < avail) {
                    val n = channel.read(buf)
                    if (n < 0) break
                    read += n
                }
                if (read == avail) out else out.copyOf(read)
            }
        }
        val baseInfo = inspectWithReader(
            elf = elf,
            abi = abi,
            libFlutterPresent = libFlutterPresent,
            requiredStrings = requiredStrings,
            flutterEngineVersion = flutterEngineVersion,
            dartSdkVersion = dartSdkVersion,
            readSlice = readSlice,
        )
        if (instructionPatterns.isEmpty()) return baseInfo

        val isoInstr = baseInfo.isolateSnapshotInstructions
        val instrOff = isoInstr?.fileOffset
        val instrLen = isoInstr?.size ?: 0L
        if (instrOff == null || instrLen <= 0L) return baseInfo

        val offsets = LinkedHashMap<String, Long>()
        for ((name, spec) in instructionPatterns) {
            val pat = try {
                BytePattern.parse(spec)
            } catch (_: IllegalArgumentException) {
                continue
            }
            val hits = ElfPatternScanner.scanSliceToVaddrs(
                elf = elf,
                channel = channel,
                baseOffset = baseOffset,
                regionFileOffset = instrOff,
                regionLength = minOf(instrLen, (length - instrOff).coerceAtLeast(0L)),
                pattern = pat,
                maxMatches = 2,
            )
            if (hits.size == 1) {
                offsets[name] = hits.single()
            }
        }
        return baseInfo.copy(instructionOffsets = offsets)
    }

    /** 流式扫描 `libflutter.so` 字节数组提取 Flutter Engine / Dart SDK 版本。 */
    fun inspectLibFlutter(bytes: ByteArray): FlutterEngineInfo =
        Arm64XrefScanner.ByteArrayChannel(bytes).use { ch ->
            inspectLibFlutter(ch, 0L, bytes.size.toLong())
        }

    /** 流式扫描磁盘上的 `libflutter.so` 提取 Flutter Engine / Dart SDK 版本。 */
    fun inspectLibFlutter(file: File): FlutterEngineInfo =
        FileChannel.open(file.toPath(), StandardOpenOption.READ).use { ch ->
            inspectLibFlutter(ch, 0L, ch.size())
        }

    /** 流式扫描通道中的 `libflutter.so` 切片，提取 Flutter Engine 版本/修订号与 Dart SDK 版本。 */
    fun inspectLibFlutter(
        channel: SeekableByteChannel,
        baseOffset: Long,
        length: Long,
    ): FlutterEngineInfo {
        if (length <= 0L) return FlutterEngineInfo()
        var engineVersion: String? = null
        var fallbackHex40: String? = null
        var dartSdkVersion: String? = null
        var pos = 0L

        while (pos < length && (engineVersion == null || dartSdkVersion == null)) {
            val toRead = minOf(ENGINE_SCAN_CHUNK_SIZE.toLong(), length - pos).toInt()
            val chunk = ElfPatternScanner.readSlice(channel, baseOffset + pos, toRead)
            if (chunk.isEmpty()) break

            val hasTrigger = LIBFLUTTER_AC.findAllPatternIndices(chunk).isNotEmpty()
            if (hasTrigger || (engineVersion == null && fallbackHex40 == null)) {
                val text = String(chunk, Charsets.ISO_8859_1)
                if (hasTrigger) {
                    if (dartSdkVersion == null) {
                        dartSdkVersion = DART_SDK_CHANNEL_REGEX.find(text)?.groupValues?.get(1)?.trim()
                            ?: DART_VM_VERSION_REGEX.find(text)?.groupValues?.get(1)?.trim()
                    }
                    if (engineVersion == null) {
                        engineVersion = ENGINE_LABELED_REGEX.find(text)?.groupValues?.get(1)?.trim()?.lowercase()
                            ?: ENGINE_PATH_COMMIT_REGEX.find(text)?.groupValues?.get(1)?.trim()?.lowercase()
                    }
                }
                if (engineVersion == null && fallbackHex40 == null) {
                    val hexMatch = STANDALONE_HEX40_REGEX.find(text)?.groupValues?.get(1)
                    if (hexMatch != null && isPlausibleCommitSha(hexMatch)) {
                        fallbackHex40 = hexMatch
                    }
                }
            }

            if (chunk.size < toRead || chunk.size >= length - pos) break
            pos += (chunk.size - ENGINE_SCAN_OVERLAP).coerceAtLeast(1)
        }
        return FlutterEngineInfo(
            engineVersion = engineVersion ?: fallbackHex40,
            dartSdkVersion = dartSdkVersion,
        )
    }

    /** 在 [ApkSet]（支持单包与多 Split APK）中自动定位 `libapp.so` 与同 ABI `libflutter.so` 并流式解析 AOT 快照。 */
    fun inspectApk(
        set: ApkSet,
        abi: String? = null,
        requiredStrings: List<String> = emptyList(),
        instructionPatterns: Map<String, String> = emptyMap(),
    ): FlutterSnapshotInfo? {
        val appLocations = LinkedHashMap<String, Pair<File, String>>() // abi -> (apk, entryName)
        val flutterLocations = LinkedHashMap<String, Pair<File, String>>()
        for (apk in set.files) {
            ZipFile(apk).use { zip ->
                for (e in zip.entries()) {
                    if (e.isDirectory || !e.name.startsWith("lib/") || !e.name.endsWith(".so")) continue
                    val parts = e.name.split('/')
                    if (parts.size != 3) continue
                    val libAbi = parts[1]
                    when (parts[2]) {
                        "libapp.so" -> { val _ = appLocations.putIfAbsent(libAbi, apk to e.name) }
                        "libflutter.so" -> { val _ = flutterLocations.putIfAbsent(libAbi, apk to e.name) }
                    }
                }
            }
        }
        val chosenAbi = abi?.takeIf { it in appLocations }
            ?: PREFERRED_ABIS.firstOrNull { it in appLocations }
            ?: appLocations.keys.firstOrNull()
            ?: return null

        val flutterLoc = flutterLocations[chosenAbi]
        val engineInfo = if (flutterLoc != null) {
            try {
                Elf.withZipEntryChannel(flutterLoc.first, flutterLoc.second) { ch, off, len ->
                    inspectLibFlutter(ch, off, len)
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: VirtualMachineError) {
                throw e
            } catch (_: Exception) {
                FlutterEngineInfo()
            }
        } else {
            FlutterEngineInfo()
        }

        val (apk, entryName) = appLocations.getValue(chosenAbi)
        return Elf.withZipEntryChannel(apk, entryName) { ch, baseOff, len ->
            val elf = Elf.parse(ch, baseOff, len)
            inspectParsed(
                elf = elf,
                channel = ch,
                baseOffset = baseOff,
                length = len,
                abi = chosenAbi,
                requiredStrings = requiredStrings,
                libFlutterPresent = flutterLoc != null,
                instructionPatterns = instructionPatterns,
                flutterEngineVersion = engineInfo.engineVersion,
                dartSdkVersion = engineInfo.dartSdkVersion,
            )
        }
    }

    private fun isPlausibleCommitSha(hex: String): Boolean {
        if (hex.length != 40) return false
        var hasDigit = false
        var hasLetter = false
        for (c in hex) {
            if (c in '0'..'9') hasDigit = true
            else if (c in 'a'..'f') hasLetter = true
            else return false
        }
        return hasDigit && hasLetter
    }

    private fun inspectWithReader(
        elf: Elf,
        abi: String,
        libFlutterPresent: Boolean,
        requiredStrings: List<String>,
        flutterEngineVersion: String?,
        dartSdkVersion: String?,
        readSlice: (offset: Long, len: Int) -> ByteArray,
    ): FlutterSnapshotInfo {
        fun readSegment(symName: String, parseHeader: Boolean): SnapshotSegment? {
            val sym = elf.findSymbol(symName)?.takeIf { !it.imported } ?: return null
            val fileOff = elf.vaddrToFileOffset(sym.value)
            if (!parseHeader || fileOff == null) {
                return SnapshotSegment(symName, sym.value, sym.size, fileOff)
            }
            val header = readSlice(fileOff, 512)
            if (header.size < 20) return SnapshotSegment(symName, sym.value, sym.size, fileOff)
            val buf = ByteBuffer.wrap(header).order(ByteOrder.LITTLE_ENDIAN)
            val magic = buf.getInt(0)
            val magicValid = magic == DART_SNAPSHOT_MAGIC || magic == DART_SNAPSHOT_MAGIC_BE
            if (!magicValid) return SnapshotSegment(symName, sym.value, sym.size, fileOff, magicValid = false)
            if (magic == DART_SNAPSHOT_MAGIC_BE) {
                val _ = buf.order(ByteOrder.BIG_ENDIAN)
            }
            val payloadSize = buf.getLong(4)
            val kindCode = buf.getLong(12)
            val kindName = when (kindCode) {
                0L -> "Full"
                1L -> "FullCore"
                2L -> "FullJIT"
                3L -> "FullAOT"
                4L -> "None"
                5L -> "Invalid"
                else -> "Unknown($kindCode)"
            }
            var snapshotHash: String? = null
            var features: String? = null
            if (header.size >= 52) {
                val hashCandidate = String(header, 20, 32, Charsets.US_ASCII)
                if (hashCandidate.matches(Regex("[0-9a-fA-F]{32}"))) {
                    snapshotHash = hashCandidate.lowercase()
                    var end = 52
                    while (end < header.size && header[end].toInt() != 0) end++
                    if (end > 52) {
                        val feat = String(header, 52, end - 52, Charsets.UTF_8).trim()
                        if (feat.isNotEmpty() && feat.all { it.code in 0x20..0x7e }) features = feat
                    }
                }
            }
            return SnapshotSegment(
                symbol = symName,
                address = sym.value,
                size = sym.size,
                fileOffset = fileOff,
                magicValid = true,
                payloadSize = payloadSize.takeIf { it > 0 },
                snapshotKind = kindName,
                snapshotHash = snapshotHash,
                features = features,
            )
        }

        val vmData = readSegment(SYM_VM_DATA, parseHeader = true)
        val isoData = readSegment(SYM_ISOLATE_DATA, parseHeader = true)
        val vmInstr = readSegment(SYM_VM_INSTRUCTIONS, parseHeader = false)
        val isoInstr = readSegment(SYM_ISOLATE_INSTRUCTIONS, parseHeader = false)

        val matched = LinkedHashSet<String>()
        if (requiredStrings.isNotEmpty()) {
            val regions = listOfNotNull(isoData, vmData).mapNotNull { seg ->
                val off = seg.fileOffset ?: return@mapNotNull null
                val len = maxOf(seg.size, seg.payloadSize ?: 0L)
                if (len > 0) off to len else null
            }
            val targets = requiredStrings.distinct()
            val patBytes = targets.map { it.toByteArray(Charsets.UTF_8) }
            val ac = ByteAhoCorasick.compile(patBytes)
            val matchedFlags = BooleanArray(targets.size)
            for (idx in targets.indices) {
                if (patBytes[idx].isEmpty()) {
                    matchedFlags[idx] = true
                    val _ = matched.add(targets[idx])
                }
            }
            for ((regionOff, regionLen) in regions) {
                if (matched.size >= targets.size) break
                scanRegion(regionOff, regionLen, targets, patBytes, ac, matchedFlags, matched, readSlice)
            }
        }

        return FlutterSnapshotInfo(
            abi = abi,
            buildId = elf.buildId,
            libFlutterPresent = libFlutterPresent,
            vmSnapshotData = vmData,
            isolateSnapshotData = isoData,
            vmSnapshotInstructions = vmInstr,
            isolateSnapshotInstructions = isoInstr,
            matchedStrings = requiredStrings.filter { it in matched },
            missingStrings = requiredStrings.filter { it !in matched },
            flutterEngineVersion = flutterEngineVersion,
            dartSdkVersion = dartSdkVersion,
        )
    }

    /**
     * 使用 [ByteAhoCorasick] 按 64KB 滑窗单遍扫描多个目标字符串。
     * 保持 `SCAN_CHUNK_SIZE = 1 shl 16` 与 `overlap = maxPattern - 1`，长模式自动扩大窗口确保每次推进至少半个常规块。
     */
    private fun scanRegion(
        startOffset: Long,
        regionLen: Long,
        targets: List<String>,
        patBytes: List<ByteArray>,
        ac: ByteAhoCorasick,
        matchedFlags: BooleanArray,
        matched: MutableSet<String>,
        readSlice: (Long, Int) -> ByteArray,
    ) {
        var maxPattern = 0
        for (i in patBytes.indices) {
            if (!matchedFlags[i]) {
                val sz = patBytes[i].size
                if (sz <= regionLen && sz > maxPattern) maxPattern = sz
            }
        }
        if (maxPattern <= 0) return
        val overlap = (maxPattern - 1).coerceAtLeast(0)
        val window = maxOf(SCAN_CHUNK_SIZE.toLong(), overlap + SCAN_CHUNK_SIZE / 2L).coerceAtMost(Int.MAX_VALUE.toLong())
        var pos = 0L
        while (pos < regionLen && matched.size < targets.size) {
            val toRead = minOf(window, regionLen - pos).toInt()
            val chunk = readSlice(startOffset + pos, toRead)
            if (chunk.isEmpty()) break
            ac.findMatches(chunk) { patIdx, _ ->
                if (!matchedFlags[patIdx]) {
                    matchedFlags[patIdx] = true
                    val _ = matched.add(targets[patIdx])
                }
                matched.size < targets.size
            }
            if (chunk.size < toRead || chunk.size >= regionLen - pos) break
            pos += chunk.size - overlap
        }
    }
}

/** Blutter 反编译产出的 `pp.txt` 单条 ObjectPool 记录（`[pp+0x1234] ...`）。 */
data class BlutterPoolEntry(
    val offset: Int,
    val raw: String,
)

/**
 * Blutter `pp.txt` Dart ObjectPool 索引：
 * - 解析 `[pp+0x...]` 偏移及其对应的字符串、类名、函数名或对象描述（支持大小写十六进制、前导空格与多行对象块）；
 * - 支持按关键字反查 `poolByteOffset` 集合，配合 [Arm64XrefScanner.scanDartObjectPoolLoads] 自动锚定目标指令虚拟地址。
 */
class BlutterPoolIndex(val entries: List<BlutterPoolEntry>) {
    /** ObjectPool 字节偏移 → 原始文本描述映射。 */
    val byOffset: Map<Int, String> = entries.associateTo(LinkedHashMap(entries.size * 2)) { it.offset to it.raw }

    /** 查找描述文本包含 [query] 的所有 ObjectPool 字节偏移集合。 */
    fun findOffsets(query: String, ignoreCase: Boolean = false): Set<Int> {
        if (query.isEmpty()) return emptySet()
        val out = LinkedHashSet<Int>()
        for (entry in entries) {
            if (entry.raw.contains(query, ignoreCase = ignoreCase)) {
                val _ = out.add(entry.offset)
            }
        }
        return out
    }

    /** 批量查找多个关键字各自命中的 ObjectPool 字节偏移集合。 */
    fun findOffsetsForAll(queries: Collection<String>, ignoreCase: Boolean = false): Map<String, Set<Int>> {
        val unique = queries.filter { it.isNotEmpty() }.distinct()
        if (unique.isEmpty()) return emptyMap()
        val buckets = LinkedHashMap<String, LinkedHashSet<Int>>(unique.size * 2)
        for (q in unique) {
            buckets[q] = LinkedHashSet()
        }
        for (entry in entries) {
            for (q in unique) {
                if (entry.raw.contains(q, ignoreCase = ignoreCase)) {
                    val _ = buckets.getValue(q).add(entry.offset)
                }
            }
        }
        return buckets
    }

    companion object {
        private val PP_LINE_REGEX = Regex("""^\s*\[\s*pp\s*\+\s*0[xX]([0-9a-fA-F]+)\s*]\s*(.*)$""", RegexOption.IGNORE_CASE)

        /** 从磁盘文件读取并解析 Blutter `pp.txt`。 */
        fun parsePpTxt(file: File): BlutterPoolIndex = parsePpText(file.readText(Charsets.UTF_8))

        /** 从文本内容解析 Blutter `pp.txt` 风格 ObjectPool 记录。 */
        fun parsePpText(text: String): BlutterPoolIndex {
            val parsed = ArrayList<BlutterPoolEntry>()
            var currentOffset: Int? = null
            val currentBody = StringBuilder()

            fun flushCurrent() {
                val off = currentOffset ?: return
                parsed += BlutterPoolEntry(off, currentBody.toString().trimEnd())
                currentOffset = null
                currentBody.setLength(0)
            }

            for (rawLine in text.lineSequence()) {
                val line = rawLine.trimEnd('\r')
                val match = PP_LINE_REGEX.matchEntire(line)
                if (match != null) {
                    flushCurrent()
                    val offLong = match.groupValues[1].toLongOrNull(16)
                    if (offLong != null && offLong in 0L..Int.MAX_VALUE.toLong()) {
                        currentOffset = offLong.toInt()
                        val _ = currentBody.append(match.groupValues[2].trimEnd())
                    }
                } else if (currentOffset != null) {
                    if (line.isBlank()) {
                        flushCurrent()
                    } else if (line.startsWith(" ") || line.startsWith("\t") || line.trim() == "}") {
                        if (currentBody.isNotEmpty()) {
                            val _ = currentBody.append('\n')
                        }
                        val _ = currentBody.append(line.trimEnd())
                    } else {
                        flushCurrent()
                    }
                }
            }
            flushCurrent()
            return BlutterPoolIndex(parsed)
        }
    }
}
