package io.github.wzgrx.dexadapt.apk

import io.github.wzgrx.dexadapt.AbiMode
import io.github.wzgrx.dexadapt.NativeExport
import io.github.wzgrx.dexadapt.NativeResolved
import io.github.wzgrx.dexadapt.NativeSymbol
import io.github.wzgrx.dexadapt.NativeVerificationResult
import java.io.File
import java.nio.channels.FileChannel
import java.nio.channels.SeekableByteChannel
import java.nio.file.StandardOpenOption
import java.util.concurrent.CancellationException
import java.util.zip.ZipFile

/**
 * 原生符号解析器：
 * - 按 `(apk, entryName)` 分组去重，同一 `.so` 仅打开、解压并解析一次 [Elf] 与通道；
 * - 支持 [AbiMode.PREFERRED_ONE] 与 [AbiMode.ALL_PRESENT] 多 ABI 全覆盖校验并产出 `perAbi` 明细；
 * - 完整核验 `expectedMachine`、导出/导入符号、PLT 重定位（`resolvedPlt`）、`.rodata` 特征串、
 *   可执行段 AOB 掩码偏移（`resolvedOffsets`）、ARM64 `ADRP+ADD/LDR` 交叉引用（`resolvedXrefs`）、
 *   Flutter AOT 快照与指令段 AOB 偏移及同 ABI `libflutter.so` 引擎/Dart SDK 版本。
 */
object NativeSymbolResolver {
    private val PREFERRED_ABIS = listOf("arm64-v8a", "armeabi-v7a", "x86_64", "x86")

    private data class SoKey(val apk: File, val entryName: String, val abi: String)

    private class ParsedContext(
        val elf: Elf,
        val exportsByName: Map<String, Elf.Sym>,
        val importedSet: Set<String>,
        val neededSet: Set<String>,
        val pltByName: Map<String, Elf.PltRelocation>,
    ) {
        companion object {
            fun of(elf: Elf): ParsedContext {
                val plt = LinkedHashMap<String, Elf.PltRelocation>()
                for (rel in elf.pltImports) {
                    val _ = plt.putIfAbsent(rel.symbolName, rel)
                }
                return ParsedContext(
                    elf = elf,
                    exportsByName = elf.exportedSymbols.associateBy { it.name },
                    importedSet = elf.imported.toSet(),
                    neededSet = elf.needed.toSet(),
                    pltByName = plt,
                )
            }
        }
    }

    /** 对 [ApkSet]（支持多 Split APK）执行批量原生库与 Flutter 快照校验。 */
    fun verify(set: ApkSet, symbols: List<NativeSymbol>): NativeVerificationResult {
        // library -> (abi -> (apkFile, zipEntryName))
        val index = LinkedHashMap<String, MutableMap<String, Pair<File, String>>>()
        val flutterLocations = LinkedHashMap<String, Pair<File, String>>()
        for (apk in set.files) {
            ZipFile(apk).use { zip ->
                for (e in zip.entries()) {
                    if (e.isDirectory || !e.name.startsWith("lib/") || !e.name.endsWith(".so")) continue
                    val parts = e.name.split('/')
                    if (parts.size != 3) continue
                    val abi = parts[1]
                    val lib = parts[2]
                    val _ = index.getOrPut(lib) { LinkedHashMap() }.putIfAbsent(abi, apk to e.name)
                    if (lib == "libflutter.so") {
                        val _ = flutterLocations.putIfAbsent(abi, apk to e.name)
                    }
                }
            }
        }

        val resolved = sortedMapOf<String, NativeResolved>()
        val missing = sortedMapOf<String, String>()

        // 1. 为每条 NativeSymbol 规划要核验的 ABI 列表，并按 (apk, entryName, abi) 分组去重
        val plannedAbis = LinkedHashMap<String, List<String>>() // symId -> ordered target ABIs
        val grouped = LinkedHashMap<SoKey, MutableList<NativeSymbol>>()
        val symById = LinkedHashMap<String, NativeSymbol>()

        for (sym in symbols) {
            symById[sym.id] = sym
            val q = sym.query
            val byAbi = index[q.library]
            if (byAbi.isNullOrEmpty()) {
                missing[sym.id] = "native library ${q.library} not found"
                continue
            }
            val reqAbi = q.abi
            val targetAbis: List<String> = if (reqAbi != null) {
                if (reqAbi in byAbi) {
                    listOf(reqAbi)
                } else {
                    missing[sym.id] = "native library ${q.library} missing ABI $reqAbi (available: ${byAbi.keys.sorted()})"
                    continue
                }
            } else {
                when (q.abiMode) {
                    AbiMode.PREFERRED_ONE -> {
                        val picked = PREFERRED_ABIS.firstOrNull { it in byAbi } ?: byAbi.keys.first()
                        listOf(picked)
                    }
                    AbiMode.ALL_PRESENT -> orderAbis(byAbi.keys)
                }
            }
            plannedAbis[sym.id] = targetAbis
            for (abi in targetAbis) {
                val (apk, entryName) = byAbi.getValue(abi)
                grouped.getOrPut(SoKey(apk, entryName, abi)) { ArrayList() } += sym
            }
        }

        // 2. 缓存同 ABI `libflutter.so` 扫描出的引擎与 Dart SDK 版本（每个 ABI 最多扫一次）
        val flutterInfoCache = HashMap<String, FlutterSnapshotInspector.FlutterEngineInfo>()
        fun engineInfoFor(abi: String, needed: Boolean): FlutterSnapshotInspector.FlutterEngineInfo {
            if (!needed) return FlutterSnapshotInspector.FlutterEngineInfo()
            flutterInfoCache[abi]?.let { return it }
            val loc = flutterLocations[abi] ?: return FlutterSnapshotInspector.FlutterEngineInfo()
            val info = try {
                Elf.withZipEntryChannel(loc.first, loc.second) { ch, off, len ->
                    FlutterSnapshotInspector.inspectLibFlutter(ch, off, len)
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: VirtualMachineError) {
                throw e
            } catch (_: Exception) {
                FlutterSnapshotInspector.FlutterEngineInfo()
            }
            flutterInfoCache[abi] = info
            return info
        }

        // 3. 按 (apk, entryName, abi) 单次打开并解析 ELF，批量执行同库的所有校验
        // symId -> (abi -> Pair(NativeResolved?, errorMsg?))
        val outcomes = LinkedHashMap<String, MutableMap<String, Pair<NativeResolved?, String?>>>()
        for ((soKey, groupSyms) in grouped) {
            val needEngineInfo = groupSyms.any { s -> needsFlutterInspection(s) || s.query.library == "libapp.so" }
            val engineInfo = engineInfoFor(soKey.abi, needEngineInfo)
            val libFlutterPresent = soKey.abi in flutterLocations
            try {
                Elf.withZipEntryChannel(soKey.apk, soKey.entryName) { ch, baseOff, len ->
                    val ctx = ParsedContext.of(Elf.parse(ch, baseOff, len))
                    for (sym in groupSyms) {
                        val result = try {
                            verifyParsed(sym, soKey.abi, ctx, ch, baseOff, len, libFlutterPresent, engineInfo)
                        } catch (e: CancellationException) {
                            throw e
                        } catch (e: VirtualMachineError) {
                            throw e
                        } catch (e: Exception) {
                            null to "verification failed for ${sym.query.library} (${soKey.abi}): ${e.message}"
                        }
                        outcomes.getOrPut(sym.id) { LinkedHashMap() }[soKey.abi] = result
                    }
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: VirtualMachineError) {
                throw e
            } catch (e: Exception) {
                for (sym in groupSyms) {
                    outcomes.getOrPut(sym.id) { LinkedHashMap() }[soKey.abi] =
                        null to "ELF parse failed for ${sym.query.library}: ${e.message}"
                }
            }
        }

        // 4. 归并每个符号的单 ABI 或多 ABI 结果
        for ((symId, abis) in plannedAbis) {
            val sym = symById.getValue(symId)
            val perAbiOutcomes = outcomes[symId].orEmpty()
            if (sym.query.abiMode == AbiMode.PREFERRED_ONE) {
                val abi = abis.single()
                val (res, err) = perAbiOutcomes[abi] ?: (null to "verification failed")
                if (res != null) resolved[symId] = res else missing[symId] = err ?: "verification failed"
            } else {
                val abiSuccess = sortedMapOf<String, NativeResolved>()
                val abiErrors = ArrayList<String>()
                for (abi in abis) {
                    val (res, err) = perAbiOutcomes[abi] ?: (null to "$abi: verification failed")
                    if (res != null) abiSuccess[abi] = res else abiErrors += (err ?: "$abi: verification failed")
                }
                if (abiErrors.isNotEmpty()) {
                    missing[symId] = abiErrors.joinToString("; ")
                } else {
                    val primaryAbi = abis.first()
                    val primary = abiSuccess.getValue(primaryAbi)
                    resolved[symId] = primary.copy(perAbi = abiSuccess)
                }
            }
        }

        return NativeVerificationResult(resolved, missing)
    }

    /** 对磁盘上的单个 `.so` 文件直接校验 [NativeSymbol]（便于桌面/单测直接验证）。 */
    fun verifyFile(
        file: File,
        symbol: NativeSymbol,
        abi: String = "arm64-v8a",
        libFlutterPresent: Boolean = false,
        engineInfo: FlutterSnapshotInspector.FlutterEngineInfo = FlutterSnapshotInspector.FlutterEngineInfo(),
    ): Pair<NativeResolved?, String?> = FileChannel.open(file.toPath(), StandardOpenOption.READ).use { ch ->
        val ctx = ParsedContext.of(Elf.parse(ch, 0L, ch.size()))
        verifyParsed(symbol, abi, ctx, ch, 0L, ch.size(), libFlutterPresent, engineInfo)
    }

    private fun orderAbis(abis: Set<String>): List<String> {
        val preferred = PREFERRED_ABIS.filter { it in abis }
        val others = abis.filter { it !in PREFERRED_ABIS }.sorted()
        return preferred + others
    }

    private fun needsFlutterInspection(sym: NativeSymbol): Boolean {
        val q = sym.query
        return q.flutterSnapshotRequired ||
            q.expectedSnapshotHash != null ||
            q.requiredSnapshotStrings.isNotEmpty() ||
            q.flutterInstructionPatterns.isNotEmpty()
    }

    private fun verifyParsed(
        sym: NativeSymbol,
        abi: String,
        ctx: ParsedContext,
        ch: SeekableByteChannel,
        baseOff: Long,
        len: Long,
        libFlutterPresent: Boolean,
        engineInfo: FlutterSnapshotInspector.FlutterEngineInfo,
    ): Pair<NativeResolved?, String?> {
        val q = sym.query
        val elf = ctx.elf

        val expectedMachine = q.expectedMachine
        if (expectedMachine != null && !elf.machineName.equals(expectedMachine, ignoreCase = true)) {
            return null to "${q.library} ($abi) ELF machine mismatch: expected $expectedMachine, got ${elf.machineName}"
        }

        val missingExports = q.exportedSymbols.filter { it !in ctx.exportsByName }
        if (missingExports.isNotEmpty()) {
            return null to "${q.library} ($abi) missing exported symbols: ${missingExports.joinToString()}"
        }
        val missingImports = q.importedSymbols.filter { it !in ctx.importedSet }
        if (missingImports.isNotEmpty()) {
            return null to "${q.library} ($abi) missing imported symbols: ${missingImports.joinToString()}"
        }
        val forbiddenPresent = q.excludeExportedSymbols.filter { it in ctx.exportsByName }
        if (forbiddenPresent.isNotEmpty()) {
            return null to "${q.library} ($abi) contains excluded exported symbols: ${forbiddenPresent.joinToString()}"
        }
        val missingNeeded = q.neededLibs.filter { it !in ctx.neededSet }
        if (missingNeeded.isNotEmpty()) {
            return null to "${q.library} ($abi) missing DT_NEEDED: ${missingNeeded.joinToString()}"
        }
        for ((name, minSize) in q.minSymbolSize) {
            val found = ctx.exportsByName[name]
                ?: return null to "${q.library} ($abi) missing sized symbol $name"
            if (found.size < minSize) {
                return null to "${q.library} ($abi) symbol $name size ${found.size} < required $minSize"
            }
        }

        // PLT 重定位导入校验
        val resolvedPlt = sortedMapOf<String, Long>()
        if (q.pltImports.isNotEmpty()) {
            val missingPlt = ArrayList<String>()
            for (pltSym in q.pltImports) {
                val rel = ctx.pltByName[pltSym]
                if (rel == null) missingPlt += pltSym else resolvedPlt[pltSym] = rel.offset
            }
            if (missingPlt.isNotEmpty()) {
                return null to "${q.library} ($abi) missing PLT relocations: ${missingPlt.joinToString()}"
            }
        }

        // .rodata / 只读段字符串校验
        if (q.rodataStrings.isNotEmpty()) {
            val foundRodata = ElfPatternScanner.findRodataStrings(elf, ch, baseOff, len, q.rodataStrings, maxMatchesPerString = 1)
            val missingRodata = q.rodataStrings.filter { it !in foundRodata }
            if (missingRodata.isNotEmpty()) {
                return null to "${q.library} ($abi) missing .rodata strings: ${missingRodata.joinToString()}"
            }
        }

        // 可执行段 AOB 掩码模式唯一命中校验
        val resolvedOffsets = sortedMapOf<String, Long>()
        for ((patName, patSpec) in q.bytePatterns) {
            val pattern = try {
                BytePattern.parse(patSpec)
            } catch (e: IllegalArgumentException) {
                return null to "${q.library} ($abi) invalid bytePattern '$patName': ${e.message}"
            }
            val hits = ElfPatternScanner.scanExecutable(elf, ch, baseOff, len, pattern, maxMatches = 2)
            when (hits.size) {
                0 -> return null to "${q.library} ($abi) bytePattern '$patName' not found"
                1 -> resolvedOffsets[patName] = hits.single()
                else -> return null to "${q.library} ($abi) bytePattern '$patName' ambiguous (>=2 matches)"
            }
        }

        // ARM64 ADRP + ADD/LDR 字符串交叉引用校验
        val resolvedXrefs = sortedMapOf<String, List<Long>>()
        if (q.arm64StringXrefs.isNotEmpty()) {
            if (elf.machine != Elf.EM_AARCH64) {
                return null to "${q.library} ($abi) arm64StringXrefs requires AARCH64, got ${elf.machineName}"
            }
            val xrefs = Arm64XrefScanner.scanStringXrefs(elf, ch, baseOff, len, q.arm64StringXrefs)
            val missingXrefs = q.arm64StringXrefs.filter { xrefs[it].isNullOrEmpty() }
            if (missingXrefs.isNotEmpty()) {
                return null to "${q.library} ($abi) missing ARM64 string xrefs: ${missingXrefs.joinToString()}"
            }
            for (target in q.arm64StringXrefs) {
                resolvedXrefs[target] = xrefs.getValue(target).map { it.refVaddr }
            }
        }

        // Flutter AOT 快照与 _kDartIsolateSnapshotInstructions 指令模式校验
        var flutterHash: String? = null
        var flutterFeatures: String? = null
        val checkFlutter = needsFlutterInspection(sym)
        if (checkFlutter) {
            val snap = FlutterSnapshotInspector.inspectParsed(
                elf = elf,
                channel = ch,
                baseOffset = baseOff,
                length = len,
                abi = abi,
                requiredStrings = q.requiredSnapshotStrings,
                libFlutterPresent = libFlutterPresent,
                flutterEngineVersion = engineInfo.engineVersion,
                dartSdkVersion = engineInfo.dartSdkVersion,
            )
            if (q.flutterSnapshotRequired && !snap.isValidAotSnapshot) {
                return null to "${q.library} ($abi) is not a valid Flutter AOT snapshot"
            }
            val expectedHash = q.expectedSnapshotHash
            if (expectedHash != null && snap.snapshotHash?.equals(expectedHash, ignoreCase = true) != true) {
                return null to "${q.library} ($abi) Flutter snapshot_hash mismatch: expected $expectedHash, got ${snap.snapshotHash}"
            }
            if (snap.missingStrings.isNotEmpty()) {
                return null to "${q.library} ($abi) Flutter snapshot missing strings: ${snap.missingStrings.joinToString()}"
            }
            if (q.flutterInstructionPatterns.isNotEmpty()) {
                val isoInstr = snap.isolateSnapshotInstructions
                val instrOff = isoInstr?.fileOffset
                val instrSize = isoInstr?.size ?: 0L
                if (instrOff == null || instrSize <= 0L) {
                    return null to "${q.library} ($abi) missing ${FlutterSnapshotInspector.SYM_ISOLATE_INSTRUCTIONS} segment"
                }
                val regionLen = minOf(instrSize, (len - instrOff).coerceAtLeast(0L))
                for ((patName, patSpec) in q.flutterInstructionPatterns) {
                    val pattern = try {
                        BytePattern.parse(patSpec)
                    } catch (e: IllegalArgumentException) {
                        return null to "${q.library} ($abi) invalid flutterInstructionPattern '$patName': ${e.message}"
                    }
                    val hits = ElfPatternScanner.scanSliceToVaddrs(elf, ch, baseOff, instrOff, regionLen, pattern, maxMatches = 2)
                    when (hits.size) {
                        0 -> return null to "${q.library} ($abi) flutterInstructionPattern '$patName' not found"
                        1 -> resolvedOffsets[patName] = hits.single()
                        else -> return null to "${q.library} ($abi) flutterInstructionPattern '$patName' ambiguous (>=2 matches)"
                    }
                }
            }
            flutterHash = snap.snapshotHash
            flutterFeatures = snap.features
        }

        val resolvedExports = (q.exportedSymbols + q.minSymbolSize.keys).distinct().associateWith { name ->
            val s = ctx.exportsByName.getValue(name)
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
            machine = elf.machineName,
            resolvedOffsets = resolvedOffsets,
            resolvedPlt = resolvedPlt,
            resolvedXrefs = resolvedXrefs,
            flutterEngineVersion = engineInfo.engineVersion,
            dartSdkVersion = engineInfo.dartSdkVersion,
        ) to null
    }
}
