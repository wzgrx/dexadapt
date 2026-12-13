package io.github.wzgrx.dexadapt.apk

import io.github.wzgrx.dexadapt.NativeExport
import io.github.wzgrx.dexadapt.NativeResolved
import io.github.wzgrx.dexadapt.NativeSymbol
import io.github.wzgrx.dexadapt.NativeVerificationResult
import java.io.File
import java.util.zip.ZipFile

/**
 * 原生符号解析器：使用流式 [Elf] 与 [FlutterSnapshotInspector] 核验一组 [NativeSymbol] 规格。
 */
object NativeSymbolResolver {
    private val PREFERRED_ABIS = listOf("arm64-v8a", "armeabi-v7a", "x86_64", "x86")

    /** 对 [ApkSet]（支持多 Split APK）执行批量原生库与 Flutter 快照校验。 */
    fun verify(set: ApkSet, symbols: List<NativeSymbol>): NativeVerificationResult {
        // library -> (abi -> (apkFile, zipEntryName))
        val index = LinkedHashMap<String, MutableMap<String, Pair<File, String>>>()
        val flutterAbis = HashSet<String>()
        for (apk in set.files) {
            ZipFile(apk).use { zip ->
                for (e in zip.entries()) {
                    if (e.isDirectory || !e.name.startsWith("lib/") || !e.name.endsWith(".so")) continue
                    val parts = e.name.split('/')
                    if (parts.size != 3) continue
                    val abi = parts[1]
                    val lib = parts[2]
                    index.getOrPut(lib) { LinkedHashMap() }.putIfAbsent(abi, apk to e.name)
                    if (lib == "libflutter.so") flutterAbis += abi
                }
            }
        }
        val resolved = sortedMapOf<String, NativeResolved>()
        val missing = sortedMapOf<String, String>()
        for (sym in symbols) {
            val q = sym.query
            val byAbi = index[q.library]
            if (byAbi.isNullOrEmpty()) {
                missing[sym.id] = "native library ${q.library} not found"
                continue
            }
            val abi = q.abi?.takeIf { it in byAbi }
                ?: if (q.abi != null) {
                    missing[sym.id] = "native library ${q.library} missing ABI ${q.abi} (available: ${byAbi.keys.sorted()})"
                    continue
                } else {
                    PREFERRED_ABIS.firstOrNull { it in byAbi } ?: byAbi.keys.first()
                }
            val (apk, entryName) = byAbi.getValue(abi)
            val outcome = runCatching {
                Elf.withZipEntryChannel(apk, entryName) { ch, baseOff, len ->
                    verifyOne(sym, abi, ch, baseOff, len, abi in flutterAbis)
                }
            }
            outcome.fold(
                { (res, err) -> if (res != null) resolved[sym.id] = res else missing[sym.id] = err ?: "verification failed" },
                { e -> missing[sym.id] = "ELF parse failed for ${q.library}: ${e.message}" },
            )
        }
        return NativeVerificationResult(resolved, missing)
    }

    /** 对磁盘上的单个 `.so` 文件直接校验 [NativeSymbol]（便于桌面/单测直接验证）。 */
    fun verifyFile(file: File, symbol: NativeSymbol, abi: String = "arm64-v8a", libFlutterPresent: Boolean = false): Pair<NativeResolved?, String?> =
        java.nio.channels.FileChannel.open(file.toPath(), java.nio.file.StandardOpenOption.READ).use { ch ->
            verifyOne(symbol, abi, ch, 0L, ch.size(), libFlutterPresent)
        }

    private fun verifyOne(
        sym: NativeSymbol,
        abi: String,
        ch: java.nio.channels.SeekableByteChannel,
        baseOff: Long,
        len: Long,
        libFlutterPresent: Boolean,
    ): Pair<NativeResolved?, String?> {
        val q = sym.query
        val elf = Elf.parse(ch, baseOff, len)
        val exportsByName = elf.exportedSymbols.associateBy { it.name }
        val importedSet = elf.imported.toSet()
        val neededSet = elf.needed.toSet()

        val missingExports = q.exportedSymbols.filter { it !in exportsByName }
        if (missingExports.isNotEmpty()) {
            return null to "${q.library} ($abi) missing exported symbols: ${missingExports.joinToString()}"
        }
        val missingImports = q.importedSymbols.filter { it !in importedSet }
        if (missingImports.isNotEmpty()) {
            return null to "${q.library} ($abi) missing imported symbols: ${missingImports.joinToString()}"
        }
        val forbiddenPresent = q.excludeExportedSymbols.filter { it in exportsByName }
        if (forbiddenPresent.isNotEmpty()) {
            return null to "${q.library} ($abi) contains excluded exported symbols: ${forbiddenPresent.joinToString()}"
        }
        val missingNeeded = q.neededLibs.filter { it !in neededSet }
        if (missingNeeded.isNotEmpty()) {
            return null to "${q.library} ($abi) missing DT_NEEDED: ${missingNeeded.joinToString()}"
        }
        for ((name, minSize) in q.minSymbolSize) {
            val found = exportsByName[name]
                ?: return null to "${q.library} ($abi) missing sized symbol $name"
            if (found.size < minSize) {
                return null to "${q.library} ($abi) symbol $name size ${found.size} < required $minSize"
            }
        }

        var flutterHash: String? = null
        var flutterFeatures: String? = null
        val checkFlutter = q.flutterSnapshotRequired || q.expectedSnapshotHash != null || q.requiredSnapshotStrings.isNotEmpty()
        if (checkFlutter) {
            val snap = FlutterSnapshotInspector.inspectParsed(elf, ch, baseOff, len, abi, q.requiredSnapshotStrings, libFlutterPresent)
            if (q.flutterSnapshotRequired && !snap.isValidAotSnapshot) {
                return null to "${q.library} ($abi) is not a valid Flutter AOT snapshot"
            }
            if (q.expectedSnapshotHash != null && snap.snapshotHash?.equals(q.expectedSnapshotHash, ignoreCase = true) != true) {
                return null to "${q.library} ($abi) Flutter snapshot_hash mismatch: expected ${q.expectedSnapshotHash}, got ${snap.snapshotHash}"
            }
            if (snap.missingStrings.isNotEmpty()) {
                return null to "${q.library} ($abi) Flutter snapshot missing strings: ${snap.missingStrings.joinToString()}"
            }
            flutterHash = snap.snapshotHash
            flutterFeatures = snap.features
        }

        val resolvedExports = (q.exportedSymbols + q.minSymbolSize.keys).distinct().associateWith { name ->
            val s = exportsByName.getValue(name)
            NativeExport(s.name, s.value, s.size)
        }
        return NativeResolved(
            id = sym.id,
            library = q.library,
            abi = abi,
            buildId = elf.buildId,
            soname = elf.soname,
            resolvedExports = resolvedExports,
            flutterSnapshotHash = flutterHash,
            flutterFeatures = flutterFeatures,
        ) to null
    }
}
