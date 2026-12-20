package io.github.wzgrx.dexadapt.cli

import io.github.wzgrx.dexadapt.apk.ApkSet
import io.github.wzgrx.dexadapt.apk.Arm64XrefScanner
import io.github.wzgrx.dexadapt.apk.BlutterPoolIndex
import io.github.wzgrx.dexadapt.apk.BytePattern
import io.github.wzgrx.dexadapt.apk.Elf
import io.github.wzgrx.dexadapt.apk.ElfPatternScanner
import io.github.wzgrx.dexadapt.apk.FlutterSnapshotInspector
import kotlinx.serialization.EncodeDefault
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.io.File
import java.nio.channels.FileChannel
import java.nio.channels.SeekableByteChannel
import java.nio.file.StandardOpenOption
import java.util.zip.ZipFile

/**
 * 原生层（ELF / PLT / Flutter / AOB / ARM64 Xref / RegisterNatives）深度探查命令实现：
 * 支持直接传入 `.so` 文件或 `.apk` / 拆分包目录 / `.apks` / `.xapk`，全程基于流式随机访问通道，避免大 `.so` 堆爆炸。
 */
internal object NativeInspect {
    private val PREFERRED_ABIS = listOf("arm64-v8a", "armeabi-v7a", "x86_64", "x86")
    private val json = Json { prettyPrint = true; prettyPrintIndent = "  "; encodeDefaults = true }

    @Serializable
    data class SectionSummary(
        val name: String,
        val vaddr: String,
        val offset: Long,
        val size: Long,
        val executable: Boolean,
    )

    @Serializable
    data class ExportedSymbolSummary(
        val name: String,
        val demangled: String,
        val vaddr: String,
        val size: Long,
    )

    @Serializable
    data class PltImportSummary(
        val symbol: String,
        val demangled: String,
        val gotVaddr: String,
        val type: Int,
    )

    @Serializable
    data class StringXrefSummary(
        val text: String,
        val stringVaddr: String,
        val adrpVaddr: String,
        val refVaddr: String,
    )

    @Serializable
    data class RegisterNativeSummary(
        val name: String,
        val signature: String,
        val fnVaddr: String,
        val tableVaddr: String,
    )

    @Serializable
    data class DartPoolLoadSummary(
        val poolOffset: String,
        val label: String? = null,
        val instructionVaddrs: List<String>,
    )

    @Serializable
    data class BranchXrefSummary(val targetVaddr: String, val callerVaddr: String, val isLink: Boolean)

    @OptIn(ExperimentalSerializationApi::class)
    @Serializable
    data class LibraryReport(
        val library: String,
        val abi: String,
        val soname: String? = null,
        val is64: Boolean,
        val machine: String,
        val buildId: String? = null,
        val needed: List<String> = emptyList(),
        val sectionCount: Int = 0,
        val sections: List<SectionSummary> = emptyList(),
        val exportedCount: Int = 0,
        val exportedSample: List<ExportedSymbolSummary> = emptyList(),
        val pltImportCount: Int = 0,
        val pltImports: List<PltImportSummary> = emptyList(),
        val flutterSnapshot: FlutterSnapshotInspector.FlutterSnapshotInfo? = null,
        val flutterEngine: FlutterSnapshotInspector.FlutterEngineInfo? = null,
        val patterns: Map<String, List<String>> = emptyMap(),
        val stringXrefs: List<StringXrefSummary> = emptyList(),
        val registerNatives: List<RegisterNativeSummary> = emptyList(),
        val dartObjectPoolLoads: List<DartPoolLoadSummary> = emptyList(),
        // 旧报告开启了 encodeDefaults，未请求时显式省略新增字段。
        @EncodeDefault(EncodeDefault.Mode.NEVER)
        val branchXrefs: List<BranchXrefSummary>? = null,
        @EncodeDefault(EncodeDefault.Mode.NEVER)
        val functionEntries: Map<String, String?>? = null,
    )

    @Serializable
    data class Report(
        val target: String,
        val selectedAbi: String? = null,
        val availableAbis: List<String> = emptyList(),
        val libraries: List<LibraryReport>,
    )

    fun run(opts: Opts): Int {
        val targetPath = opts.positional.firstOrNull() ?: opts.get("apk") ?: error("缺少安装包或 .so 文件路径")
        val target = File(targetPath)
        require(target.exists()) { "文件或目录不存在：$targetPath" }

        val libFilter = opts.get("lib")?.trim()?.takeIf { it.isNotEmpty() }
        val abiFilter = opts.get("abi")?.trim()?.takeIf { it.isNotEmpty() }
        val patterns = parsePatterns(opts.all("pattern"))
        val xrefs = opts.all("xref").filter { it.isNotEmpty() }.distinct()
        val dartPpOffsets = parseDartPpOffsets(opts.all("dart-pp-offset"))
        val blutterPp = opts.get("blutter-pp")?.trim()?.takeIf { it.isNotEmpty() }?.let(::File)
        val blutterQueries = opts.all("blutter-query").filter { it.isNotEmpty() }.distinct()

        val report = inspect(
            target, libFilter, abiFilter, patterns, xrefs, dartPpOffsets, blutterPp, blutterQueries,
            branchTo = parseAddresses(opts, "branch-to"),
            funcEntry = parseAddresses(opts, "func-entry"),
        )
        val useEnvelope = opts.flag("envelope")
        if (opts.flag("json") || useEnvelope) {
            val payload = json.encodeToString(Report.serializer(), report)
            println(formatJsonOrEnvelope(payload, useEnvelope = useEnvelope, exitCode = 0))
        } else {
            println(renderText(report))
        }
        return 0
    }

    internal fun inspect(
        target: File,
        libFilter: String? = null,
        abiFilter: String? = null,
        patterns: Map<String, BytePattern> = emptyMap(),
        xrefs: List<String> = emptyList(),
        dartPpOffsets: Set<Int> = emptySet(),
        blutterPpFile: File? = null,
        blutterQueries: List<String> = emptyList(),
        branchTo: Set<Long> = emptySet(),
        funcEntry: Set<Long> = emptySet(),
    ): Report {
        val blutterIndex = blutterPpFile?.let { file ->
            require(file.isFile) { "Blutter pp.txt 文件不存在：${file.path}" }
            BlutterPoolIndex.parsePpTxt(file)
        }
        require(blutterQueries.isEmpty() || blutterIndex != null) {
            "--blutter-query 需要配合 --blutter-pp 指定 pp.txt 索引文件"
        }
        val effectivePpOffsets = LinkedHashSet<Int>(dartPpOffsets)
        if (blutterIndex != null) {
            if (blutterQueries.isNotEmpty()) {
                for (q in blutterQueries) {
                    effectivePpOffsets.addAll(blutterIndex.findOffsets(q))
                }
            } else if (dartPpOffsets.isEmpty()) {
                effectivePpOffsets.addAll(blutterIndex.byOffset.keys)
            }
        }
        val scanDartPool = dartPpOffsets.isNotEmpty() || blutterIndex != null

        if (isRawElfFile(target)) {
            val libReport = FileChannel.open(target.toPath(), StandardOpenOption.READ).use { ch ->
                inspectChannel(
                    library = target.name,
                    abi = abiFilter ?: "standalone",
                    channel = ch,
                    baseOffset = 0L,
                    length = ch.size(),
                    patterns = patterns,
                    xrefs = xrefs,
                    siblingLibFlutter = null,
                    scanDartPool = scanDartPool,
                    targetDartPpOffsets = effectivePpOffsets,
                    blutterIndex = blutterIndex,
                    branchTo = branchTo,
                    funcEntry = funcEntry,
                )
            }
            return Report(
                target = target.path,
                selectedAbi = libReport.abi,
                availableAbis = listOf(libReport.abi),
                libraries = listOf(libReport),
            )
        }

        val set = ApkSet.open(target)
        val byAbi = LinkedHashMap<String, LinkedHashMap<String, Pair<File, String>>>()
        for (apk in set.files) {
            ZipFile(apk).use { zip ->
                for (entry in zip.entries()) {
                    if (entry.isDirectory || !entry.name.startsWith("lib/") || !entry.name.endsWith(".so")) continue
                    val parts = entry.name.split('/')
                    if (parts.size != 3) continue
                    val abi = parts[1]
                    val libName = parts[2]
                    val abiMap = byAbi.getOrPut(abi) { LinkedHashMap() }
                    val _ = abiMap.putIfAbsent(libName, apk to entry.name)
                }
            }
        }
        require(byAbi.isNotEmpty()) { "安装包中未找到任何原生共享库（lib/<abi>/*.so）：${target.path}" }

        val availableAbis = byAbi.keys.sortedWith(
            compareBy<String>({ PREFERRED_ABIS.indexOf(it).let { idx -> if (idx < 0) Int.MAX_VALUE else idx } }, { it }),
        )
        val normalizedLib = libFilter?.let { normalizeLibName(it) }
        val chosenAbi = if (abiFilter != null) {
            require(abiFilter in byAbi) { "安装包不包含指定 ABI '$abiFilter'（可用：${availableAbis.joinToString()}）" }
            abiFilter
        } else if (normalizedLib != null) {
            availableAbis.firstOrNull { normalizedLib in byAbi[it].orEmpty() }
                ?: error("在所有 ABI（${availableAbis.joinToString()}）中均未找到 $normalizedLib")
        } else {
            availableAbis.first()
        }

        val libsInAbi = byAbi[chosenAbi].orEmpty()
        val selectedEntries: List<Triple<String, File, String>> = if (normalizedLib != null) {
            val loc = libsInAbi[normalizedLib]
                ?: error("ABI '$chosenAbi' 下未找到 $normalizedLib（可用：${libsInAbi.keys.sorted().joinToString()}）")
            listOf(Triple(normalizedLib, loc.first, loc.second))
        } else {
            libsInAbi.entries.sortedBy { it.key }.map { (name, loc) -> Triple(name, loc.first, loc.second) }
        }

        val siblingFlutterLoc = libsInAbi["libflutter.so"]
        val siblingFlutterInfo: FlutterSnapshotInspector.FlutterEngineInfo? =
            if (siblingFlutterLoc != null && selectedEntries.any { it.first == "libapp.so" }) {
                Elf.withZipEntryChannel(siblingFlutterLoc.first, siblingFlutterLoc.second) { ch, off, len ->
                    FlutterSnapshotInspector.inspectLibFlutter(ch, off, len)
                }
            } else {
                null
            }

        val reports = selectedEntries.map { (libName, apkFile, entryName) ->
            Elf.withZipEntryChannel(apkFile, entryName) { ch, off, len ->
                inspectChannel(
                    library = libName,
                    abi = chosenAbi,
                    channel = ch,
                    baseOffset = off,
                    length = len,
                    patterns = patterns,
                    xrefs = xrefs,
                    siblingLibFlutter = if (libName == "libapp.so") siblingFlutterInfo else null,
                    hasSiblingLibFlutter = siblingFlutterLoc != null,
                    scanDartPool = scanDartPool,
                    targetDartPpOffsets = effectivePpOffsets,
                    blutterIndex = blutterIndex,
                    branchTo = branchTo,
                    funcEntry = funcEntry,
                )
            }
        }
        return Report(
            target = target.path,
            selectedAbi = chosenAbi,
            availableAbis = availableAbis,
            libraries = reports,
        )
    }

    private fun inspectChannel(
        library: String,
        abi: String,
        channel: SeekableByteChannel,
        baseOffset: Long,
        length: Long,
        patterns: Map<String, BytePattern>,
        xrefs: List<String>,
        siblingLibFlutter: FlutterSnapshotInspector.FlutterEngineInfo?,
        hasSiblingLibFlutter: Boolean = siblingLibFlutter != null,
        scanDartPool: Boolean = false,
        targetDartPpOffsets: Set<Int> = emptySet(),
        blutterIndex: BlutterPoolIndex? = null,
        branchTo: Set<Long>,
        funcEntry: Set<Long>,
    ): LibraryReport {
        val elf = Elf.parse(channel, baseOffset, length)

        val isFlutterApp = library == "libapp.so" ||
            elf.findSymbol(FlutterSnapshotInspector.SYM_VM_DATA) != null ||
            elf.findSymbol(FlutterSnapshotInspector.SYM_ISOLATE_DATA) != null
        val flutterSnapshot = if (isFlutterApp) {
            FlutterSnapshotInspector.inspectParsed(
                elf = elf,
                channel = channel,
                baseOffset = baseOffset,
                length = length,
                abi = abi,
                libFlutterPresent = hasSiblingLibFlutter,
                flutterEngineVersion = siblingLibFlutter?.engineVersion,
                dartSdkVersion = siblingLibFlutter?.dartSdkVersion,
            )
        } else {
            null
        }
        val flutterEngine = if (library == "libflutter.so") {
            FlutterSnapshotInspector.inspectLibFlutter(channel, baseOffset, length)
        } else {
            siblingLibFlutter
        }

        val patternHits = LinkedHashMap<String, List<String>>()
        for ((name, pat) in patterns) {
            val vaddrs = ElfPatternScanner.scanExecutable(elf, channel, baseOffset, length, pat, maxMatches = 32)
            patternHits[name] = vaddrs.map(::hex)
        }

        val xrefHits = if (xrefs.isNotEmpty() && elf.machine == Elf.EM_AARCH64) {
            Arm64XrefScanner.scanStringXrefs(elf, channel, baseOffset, length, xrefs, maxRefsPerString = 32)
                .values
                .flatten()
                .map { x ->
                    StringXrefSummary(
                        text = x.text,
                        stringVaddr = hex(x.stringVaddr),
                        adrpVaddr = hex(x.adrpVaddr),
                        refVaddr = hex(x.refVaddr),
                    )
                }
        } else {
            emptyList()
        }

        val jniCandidates = Arm64XrefScanner.scanRegisterNatives(elf, channel, baseOffset, length, maxCandidates = 64)
            .map { c ->
                RegisterNativeSummary(
                    name = c.name,
                    signature = c.signature,
                    fnVaddr = hex(c.fnVaddr),
                    tableVaddr = hex(c.tableVaddr),
                )
            }

        val dartPoolLoads = if (scanDartPool && elf.machine == Elf.EM_AARCH64) {
            Arm64XrefScanner.scanDartObjectPoolLoads(
                elf = elf,
                channel = channel,
                baseOffset = baseOffset,
                length = length,
                targetPoolOffsets = targetDartPpOffsets,
            ).entries.sortedBy { it.key }.map { (off, vaddrs) ->
                DartPoolLoadSummary(
                    poolOffset = "0x" + off.toString(16),
                    label = blutterIndex?.byOffset?.get(off),
                    instructionVaddrs = vaddrs.map(::hex),
                )
            }
        } else {
            emptyList()
        }

        val branches = if (branchTo.isEmpty()) null else {
            Arm64XrefScanner.scanBranchXrefs(elf, channel, baseOffset, length, branchTo)
                .values.flatMap { refs ->
                    refs.map { BranchXrefSummary(hex(it.targetVaddr), hex(it.callerVaddr), it.isLink) }
                }
        }
        val entries = if (funcEntry.isEmpty()) null else {
            funcEntry.associate { va ->
                val entry = Arm64XrefScanner.findEnclosingFunctionEntry(elf, channel, baseOffset, length, va)
                hex(va) to entry?.let(::hex)
            }
        }

        return LibraryReport(
            library = library,
            abi = abi,
            soname = elf.soname,
            is64 = elf.is64,
            machine = elf.machineName,
            buildId = elf.buildId,
            needed = elf.needed,
            sectionCount = elf.sections.size,
            sections = elf.sections.take(32).map { s ->
                SectionSummary(s.name, hex(s.vaddr), s.offset, s.size, s.isExecutable)
            },
            exportedCount = elf.exportedSymbols.size,
            exportedSample = elf.exportedSymbols.take(30).map { s ->
                ExportedSymbolSummary(s.name, Elf.demangle(s.name), hex(s.value), s.size)
            },
            pltImportCount = elf.pltImports.size,
            pltImports = elf.pltImports.take(64).map { r ->
                PltImportSummary(r.symbolName, Elf.demangle(r.symbolName), hex(r.offset), r.type)
            },
            flutterSnapshot = flutterSnapshot,
            flutterEngine = flutterEngine,
            patterns = patternHits,
            stringXrefs = xrefHits,
            registerNatives = jniCandidates,
            dartObjectPoolLoads = dartPoolLoads,
            branchXrefs = branches,
            functionEntries = entries,
        )
    }

    private fun parseAddresses(opts: Opts, option: String): Set<Long> = buildSet {
        for (item in opts.all(option)) {
            for (token in item.split(',')) {
                val raw = token.trim()
                val digits = if (raw.startsWith("0x", ignoreCase = true)) raw.drop(2) else raw
                val va = digits.toLongOrNull(16)
                require(va != null && va >= 0L && !digits.startsWith('+') && !digits.startsWith('-')) {
                    "无效的 --$option 十六进制虚拟地址 $token（示例 0x1230,0x2340）"
                }
                val _ = add(va)
            }
        }
    }

    private fun parseDartPpOffsets(raw: List<String>): Set<Int> {
        val out = LinkedHashSet<Int>()
        for (item in raw) {
            val clean = item.trim()
            if (clean.isEmpty()) continue
            val value = if (clean.startsWith("0x", ignoreCase = true)) {
                clean.substring(2).toIntOrNull(16)
            } else {
                clean.toIntOrNull()
            } ?: error("无效的 --dart-pp-offset 偏移值：$item（示例：0x1230）")
            require(value >= 0) { "--dart-pp-offset 必须为非负偏移：$item" }
            val _ = out.add(value)
        }
        return out
    }

    private fun parsePatterns(raw: List<String>): Map<String, BytePattern> {
        val out = LinkedHashMap<String, BytePattern>()
        var autoIdx = 1
        for (item in raw) {
            val eq = item.indexOf('=')
            val (name, spec) = if (eq > 0) {
                item.substring(0, eq).trim() to item.substring(eq + 1).trim()
            } else {
                "pattern_${autoIdx++}" to item.trim()
            }
            require(name.isNotEmpty() && spec.isNotEmpty()) { "无效的 --pattern 参数：$item（应为 名称=AOB）" }
            require(name !in out) { "重复的 --pattern 名称：$name" }
            out[name] = BytePattern.parse(spec)
        }
        return out
    }

    private fun normalizeLibName(name: String): String {
        val base = name.replace('\\', '/').substringAfterLast('/')
        return when {
            base.endsWith(".so") -> base
            base.startsWith("lib") -> "$base.so"
            else -> "lib$base.so"
        }
    }

    private fun isRawElfFile(file: File): Boolean {
        if (!file.isFile || file.length() < 4L) return false
        val magic = ByteArray(4)
        file.inputStream().use { input ->
            if (input.read(magic) < 4) return false
        }
        return magic[0] == 0x7f.toByte() && magic[1] == 'E'.code.toByte() &&
            magic[2] == 'L'.code.toByte() && magic[3] == 'F'.code.toByte()
    }

    private fun hex(v: Long): String = "0x" + java.lang.Long.toHexString(v)

    private fun renderText(report: Report): String = buildString {
        appendLine("原生层探查：${report.target}")
        if (report.selectedAbi != null) {
            appendLine("选中 ABI：${report.selectedAbi}（全部：${report.availableAbis.joinToString()}）")
        }
        for (lib in report.libraries) {
            appendLine()
            appendLine("=== ${lib.library} [${lib.abi}] ===")
            appendLine("架构：${lib.machine}（${if (lib.is64) "64位" else "32位"}）  SONAME：${lib.soname ?: "-"}  Build-ID：${lib.buildId ?: "-"}")
            appendLine("依赖库（${lib.needed.size}）：${if (lib.needed.isEmpty()) "-" else lib.needed.joinToString()}")
            appendLine("节头：${lib.sectionCount} 个  导出符号：${lib.exportedCount} 个  PLT 导入：${lib.pltImportCount} 个")
            if (lib.pltImports.isNotEmpty()) {
                appendLine("PLT 重定位（前 ${minOf(lib.pltImports.size, 10)} 项）：")
                for (p in lib.pltImports.take(10)) {
                    val label = if (p.demangled != p.symbol) "${p.symbol} => ${p.demangled}" else p.symbol
                    appendLine("  ${p.gotVaddr}  $label")
                }
            }
            if (lib.exportedSample.isNotEmpty()) {
                appendLine("导出符号示例（前 ${minOf(lib.exportedSample.size, 10)} 项）：")
                for (s in lib.exportedSample.take(10)) {
                    val label = if (s.demangled != s.name) "${s.name} => ${s.demangled}" else s.name
                    appendLine("  ${s.vaddr} (${s.size}B)  $label")
                }
            }
            lib.flutterSnapshot?.let { fl ->
                appendLine("Flutter AOT 快照：valid=${fl.isValidAotSnapshot}  hash=${fl.snapshotHash ?: "-"}  engine=${fl.flutterEngineVersion ?: "-"}  dart=${fl.dartSdkVersion ?: "-"}")
                fl.features?.let { appendLine("  features：$it") }
            }
            if (lib.flutterSnapshot == null && lib.flutterEngine != null) {
                val e = lib.flutterEngine
                appendLine("Flutter 引擎：engine=${e.engineVersion ?: "-"}  dart=${e.dartSdkVersion ?: "-"}")
            }
            if (lib.patterns.isNotEmpty()) {
                appendLine("AOB 模式命中：")
                for ((name, addrs) in lib.patterns) {
                    appendLine("  $name -> ${if (addrs.isEmpty()) "未命中" else addrs.joinToString()}")
                }
            }
            if (lib.stringXrefs.isNotEmpty()) {
                appendLine("ARM64 字符串交叉引用（${lib.stringXrefs.size} 处）：")
                for (x in lib.stringXrefs) {
                    appendLine("  \"${x.text}\" @ ${x.stringVaddr} <- ADRP ${x.adrpVaddr} / REF ${x.refVaddr}")
                }
            }
            lib.branchXrefs?.let { refs ->
                appendLine("ARM64 直接分支（${refs.size} 处）")
                for (ref in refs) {
                    appendLine("  ${ref.callerVaddr}  ${if (ref.isLink) "BL" else "B"}  ${ref.targetVaddr}")
                }
            }
            lib.functionEntries?.let { entries ->
                appendLine("ARM64 函数入口")
                for ((va, entry) in entries) appendLine("  $va -> ${entry ?: "未命中"}")
            }
            if (lib.registerNatives.isNotEmpty()) {
                appendLine("RegisterNatives 静态候选（${lib.registerNatives.size} 项）：")
                for (c in lib.registerNatives.take(16)) {
                    appendLine("  ${c.name}${c.signature} -> fn=${c.fnVaddr} (table=${c.tableVaddr})")
                }
            }
            if (lib.dartObjectPoolLoads.isNotEmpty()) {
                appendLine("Flutter ARM64 X27(PP) 对象池引用（${lib.dartObjectPoolLoads.size} 项）：")
                for (d in lib.dartObjectPoolLoads.take(32)) {
                    val tag = d.label?.let { " ($it)" }.orEmpty()
                    appendLine("  [pp+${d.poolOffset}]$tag <- ${d.instructionVaddrs.joinToString()}")
                }
            }
        }
    }.trimEnd()
}
