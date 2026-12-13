package io.github.wzgrx.dexadapt.apk

import kotlinx.serialization.Serializable
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.channels.FileChannel
import java.nio.channels.SeekableByteChannel
import java.nio.file.StandardOpenOption
import java.util.zip.ZipFile

/**
 * Flutter `libapp.so` AOT 快照检查器（流式零堆爆炸）：
 * - 基于 [Elf] 定位 Dart AOT 四大导出段（`_kDartVmSnapshotData`、`_kDartIsolateSnapshotData`、
 *   `_kDartVmSnapshotInstructions`、`_kDartIsolateSnapshotInstructions`）；
 * - 按 `PT_LOAD` 虚拟地址直接定位快照头，校验 Dart Snapshot Magic（`0xf5f5dcdc`），
 *   提取 `snapshot_kind`、`snapshot_hash`（32 字节十六进制 Dart VM 兼容指纹）与 `features` 特性串；
 * - 对快照数据段进行 64KB 分块流式字符串池核验，无需把 50–150MB `libapp.so` 整块加载进 Java 堆。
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
    ) {
        val isValidAotSnapshot: Boolean
            get() = vmSnapshotData != null && isolateSnapshotData != null &&
                (vmSnapshotData.magicValid || isolateSnapshotData.magicValid)

        val snapshotHash: String?
            get() = vmSnapshotData?.snapshotHash ?: isolateSnapshotData?.snapshotHash

        val features: String?
            get() = vmSnapshotData?.features ?: isolateSnapshotData?.features
    }

    fun inspect(bytes: ByteArray, abi: String = "unknown", requiredStrings: List<String> = emptyList(), libFlutterPresent: Boolean = false): FlutterSnapshotInfo {
        val elf = Elf.parse(bytes)
        return inspectWithReader(elf, abi, libFlutterPresent, requiredStrings) { offset, len ->
            if (offset < 0 || offset >= bytes.size || len <= 0) ByteArray(0)
            else bytes.copyOfRange(offset.toInt(), minOf(bytes.size.toLong(), offset + len.toLong()).toInt())
        }
    }

    fun inspect(file: File, abi: String = "unknown", requiredStrings: List<String> = emptyList(), libFlutterPresent: Boolean = false): FlutterSnapshotInfo =
        FileChannel.open(file.toPath(), StandardOpenOption.READ).use { ch ->
            inspect(ch, 0L, ch.size(), abi, requiredStrings, libFlutterPresent)
        }

    fun inspect(
        channel: SeekableByteChannel,
        baseOffset: Long,
        length: Long,
        abi: String,
        requiredStrings: List<String> = emptyList(),
        libFlutterPresent: Boolean = false,
    ): FlutterSnapshotInfo {
        val elf = Elf.parse(channel, baseOffset, length)
        return inspectParsed(elf, channel, baseOffset, length, abi, requiredStrings, libFlutterPresent)
    }

    /** 复用同一通道切片已解析的 ELF，只读取快照头和需要核验的数据段。 */
    internal fun inspectParsed(
        elf: Elf,
        channel: SeekableByteChannel,
        baseOffset: Long,
        length: Long,
        abi: String,
        requiredStrings: List<String>,
        libFlutterPresent: Boolean,
    ): FlutterSnapshotInfo {
        return inspectWithReader(elf, abi, libFlutterPresent, requiredStrings) { offset, len ->
            if (offset < 0 || offset >= length || len <= 0) ByteArray(0)
            else {
                val avail = minOf(len.toLong(), length - offset).toInt()
                val out = ByteArray(avail)
                val buf = ByteBuffer.wrap(out)
                channel.position(baseOffset + offset)
                var read = 0
                while (read < avail) {
                    val n = channel.read(buf)
                    if (n < 0) break
                    read += n
                }
                if (read == avail) out else out.copyOf(read)
            }
        }
    }

    /** 在 [ApkSet]（支持单包与多 Split APK）中自动定位 `libapp.so` 与 `libflutter.so` 并流式解析 AOT 快照。 */
    fun inspectApk(set: ApkSet, abi: String? = null, requiredStrings: List<String> = emptyList()): FlutterSnapshotInfo? {
        val appLocations = LinkedHashMap<String, Pair<File, String>>() // abi -> (apk, entryName)
        val flutterAbis = HashSet<String>()
        for (apk in set.files) {
            ZipFile(apk).use { zip ->
                for (e in zip.entries()) {
                    if (e.isDirectory || !e.name.startsWith("lib/") || !e.name.endsWith(".so")) continue
                    val parts = e.name.split('/')
                    if (parts.size != 3) continue
                    val libAbi = parts[1]
                    when (parts[2]) {
                        "libapp.so" -> appLocations.putIfAbsent(libAbi, apk to e.name)
                        "libflutter.so" -> flutterAbis += libAbi
                    }
                }
            }
        }
        val chosenAbi = abi?.takeIf { it in appLocations }
            ?: PREFERRED_ABIS.firstOrNull { it in appLocations }
            ?: appLocations.keys.firstOrNull()
            ?: return null
        val (apk, entryName) = appLocations.getValue(chosenAbi)
        return Elf.withZipEntryChannel(apk, entryName) { ch, baseOff, len ->
            inspect(ch, baseOff, len, chosenAbi, requiredStrings, libFlutterPresent = chosenAbi in flutterAbis)
        }
    }

    private fun inspectWithReader(
        elf: Elf,
        abi: String,
        libFlutterPresent: Boolean,
        requiredStrings: List<String>,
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
            if (magic == DART_SNAPSHOT_MAGIC_BE) buf.order(ByteOrder.BIG_ENDIAN)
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
            val pending = requiredStrings.distinct().associateWith { it.toByteArray(Charsets.UTF_8) }.toMutableMap()
            for ((regionOff, regionLen) in regions) {
                if (pending.isEmpty()) break
                scanRegion(regionOff, regionLen, pending, matched, readSlice)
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
        )
    }

    /** 默认按 64KB 滑窗扫描。长模式扩大窗口，确保每次至少推进半个常规块。 */
    private fun scanRegion(
        startOffset: Long,
        regionLen: Long,
        pending: MutableMap<String, ByteArray>,
        matched: MutableSet<String>,
        readSlice: (Long, Int) -> ByteArray,
    ) {
        val maxPattern = pending.values.asSequence().map { it.size }.filter { it <= regionLen }.maxOrNull() ?: return
        val overlap = (maxPattern - 1).coerceAtLeast(0)
        val window = maxOf(SCAN_CHUNK_SIZE.toLong(), overlap + SCAN_CHUNK_SIZE / 2L).coerceAtMost(Int.MAX_VALUE.toLong())
        var pos = 0L
        while (pos < regionLen && pending.isNotEmpty()) {
            val toRead = minOf(window, regionLen - pos).toInt()
            val chunk = readSlice(startOffset + pos, toRead)
            if (chunk.isEmpty()) break
            val foundNow = ArrayList<String>()
            for ((str, pat) in pending) {
                if (containsBytes(chunk, pat)) {
                    matched += str
                    foundNow += str
                }
            }
            foundNow.forEach(pending::remove)
            if (chunk.size < toRead || chunk.size >= regionLen - pos) break
            pos += chunk.size - overlap
        }
    }

    private fun containsBytes(haystack: ByteArray, needle: ByteArray): Boolean {
        if (needle.isEmpty()) return true
        if (needle.size > haystack.size) return false
        val first = needle[0]
        val limit = haystack.size - needle.size
        var i = 0
        while (i <= limit) {
            if (haystack[i] == first) {
                var j = 1
                while (j < needle.size && haystack[i + j] == needle[j]) j++
                if (j == needle.size) return true
            }
            i++
        }
        return false
    }
}
