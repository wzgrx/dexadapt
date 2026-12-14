package io.github.wzgrx.dexadapt.cli

import io.github.wzgrx.dexadapt.Catalog
import io.github.wzgrx.dexadapt.MultiSymbol
import io.github.wzgrx.dexadapt.Symbol
import io.github.wzgrx.dexadapt.SymbolTable
import io.github.wzgrx.dexadapt.io.AtomicFiles
import io.github.wzgrx.dexadapt.resolve.SymbolGraph
import io.github.wzgrx.dexadapt.resolve.SymbolResolver
import io.github.wzgrx.dexadapt.resolve.forBuild
import io.github.wzgrx.dexadapt.spec.Spec
import io.github.wzgrx.dexadapt.synth.Repair
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.io.File
import java.util.Locale

private val probeJson = Json { prettyPrint = true; encodeDefaults = true }

@Serializable
internal data class ProbeState(
    val status: String,
    val target: String? = null,
    val reason: String? = null,
    val dependencyPath: List<String> = emptyList(),
)

@Serializable
internal data class ProbeRow(val id: String, val current: ProbeState, val baseline: ProbeState?, val change: String?)

@Serializable
internal data class ProbeReport(
    val packageName: String,
    val versionCode: Long,
    val build: String?,
    val dexSha256: String,
    val engine: String,
    val openMs: Long,
    val resolveMs: Long,
    val symbols: List<ProbeRow>,
    val channel: String? = null,
) {
    val failed get() = symbols.any {
        it.current.status == "missing" || it.current.status == "blocked" ||
            it.change == "regressed" || it.change == "targetChanged"
    }
}

internal fun probeRows(
    current: List<Symbol>,
    baseline: List<Symbol>?,
    ids: List<String>,
    currentResolver: SymbolResolver,
    baselineResolver: SymbolResolver,
): List<ProbeRow> {
    val all = current + baseline.orEmpty()
    val currentById = current.associateBy { it.id }
    val baselineById = baseline.orEmpty().associateBy { it.id }
    val known = currentById.keys + baselineById.keys
    require(known.containsAll(ids)) { "未知符号：${ids.filterNot(known::contains).joinToString()}" }
    val selected = if (ids.isEmpty()) known else {
        val reverse = HashMap<String, MutableSet<String>>()
        for (symbol in all) {
            for ((_, dep) in SymbolGraph.dependencies(symbol)) {
                if (dep != null) {
                    reverse.getOrPut(dep.id, ::linkedSetOf) += symbol.id
                }
            }
        }
        val seen = ids.toMutableSet()
        val queue = ArrayDeque(ids)
        while (queue.isNotEmpty()) for (child in reverse[queue.removeFirst()].orEmpty()) {
            if (seen.add(child)) queue.addLast(child)
        }
        seen
    }

    fun state(symbol: Symbol?, resolver: SymbolResolver): ProbeState {
        if (symbol == null) return ProbeState("undeclared")
        return resolver.resolve(symbol).fold(
            { ProbeState("resolved", target = Repair.text(it)) },
            { failure ->
                val path = generateSequence(failure) { it.cause }
                    .mapNotNull { (it as? SymbolResolver.Unresolved)?.dependencyId }.toList()
                val status = when {
                    failure.message == SymbolResolver.ABSENT -> "absent"
                    path.isNotEmpty() -> "blocked"
                    else -> "missing"
                }
                ProbeState(status, reason = failure.message, dependencyPath = path)
            },
        )
    }
    return selected.sorted().map { id ->
        val now = state(currentById[id], currentResolver)
        val before = baseline?.let { state(baselineById[id], baselineResolver) }
        val change = classifyChange(before, now)
        ProbeRow(id, now, before, change)
    }
}

/** 面向完整 [Catalog] 的探查（完整覆盖 `MultiSymbol`、耦合/联合组与 `ChannelScope` 不适用状态）。 */
internal fun probeCatalogRows(
    current: Catalog,
    baseline: Catalog?,
    ids: List<String>,
    currentResolver: SymbolResolver,
    baselineResolver: SymbolResolver,
): List<ProbeRow> {
    val currentSingle = current.symbols.associateBy { it.id }
    val baselineSingle = baseline?.symbols.orEmpty().associateBy { it.id }
    val currentMulti = current.multiSymbols.associateBy { it.id }
    val baselineMulti = baseline?.multiSymbols.orEmpty().associateBy { it.id }
    val known = currentSingle.keys + baselineSingle.keys + currentMulti.keys + baselineMulti.keys
    require(known.containsAll(ids)) { "未知符号：${ids.filterNot(known::contains).joinToString()}" }

    val selected = if (ids.isEmpty()) {
        current.publicSymbols.mapTo(LinkedHashSet()) { it.id } +
            baseline?.publicSymbols.orEmpty().map { it.id } +
            currentMulti.keys + baselineMulti.keys
    } else {
        val reverse = HashMap<String, MutableSet<String>>()
        for (symbol in current.symbols + baseline?.symbols.orEmpty()) {
            for ((_, dep) in SymbolGraph.dependencies(symbol)) {
                if (dep != null) {
                    reverse.getOrPut(dep.id, ::linkedSetOf) += symbol.id
                }
            }
        }
        val seen = ids.toMutableSet()
        val queue = ArrayDeque(ids)
        while (queue.isNotEmpty()) {
            val cur = queue.removeFirst()
            for (child in reverse[cur].orEmpty()) {
                if (seen.add(child)) queue.addLast(child)
            }
        }
        seen
    }

    val currentTable = currentResolver.table(current)
    val baselineTable = baseline?.let { baselineResolver.table(it) }

    fun stateFromTable(
        id: String,
        singleSym: Symbol?,
        multiSym: MultiSymbol?,
        table: SymbolTable,
        resolver: SymbolResolver,
    ): ProbeState {
        if (singleSym == null && multiSym == null) return ProbeState("undeclared")
        if (id in table.notApplicable) return ProbeState("notApplicable", reason = "not applicable in this channel/version")
        if (id in table.absent) return ProbeState("absent", reason = SymbolResolver.ABSENT)
        table.entries[id]?.let { return ProbeState("resolved", target = Repair.text(it)) }
        table.multiEntries[id]?.let { list ->
            return ProbeState("resolved", target = list.joinToString(", ", transform = Repair::text))
        }
        // 对于 internal 符号（被表裁剪），直接查 resolver
        if (singleSym != null && singleSym.internal) {
            return resolver.resolve(singleSym).fold(
                { ProbeState("resolved", target = Repair.text(it)) },
                { failure ->
                    val path = generateSequence(failure) { it.cause }
                        .mapNotNull { (it as? SymbolResolver.Unresolved)?.dependencyId }.toList()
                    val status = when {
                        failure.message == SymbolResolver.ABSENT -> "absent"
                        path.isNotEmpty() -> "blocked"
                        else -> "missing"
                    }
                    ProbeState(status, reason = failure.message, dependencyPath = path)
                },
            )
        }
        val reason = table.missing[id]
        val depPath = if (singleSym != null) {
            resolver.resolve(singleSym).exceptionOrNull()?.let { failure ->
                generateSequence(failure) { it.cause }
                    .mapNotNull { (it as? SymbolResolver.Unresolved)?.dependencyId }.toList()
            }.orEmpty()
        } else {
            emptyList()
        }
        val status = if (depPath.isNotEmpty()) "blocked" else "missing"
        return ProbeState(status, reason = reason, dependencyPath = depPath)
    }

    return selected.sorted().map { id ->
        val now = stateFromTable(id, currentSingle[id], currentMulti[id], currentTable, currentResolver)
        val before = baselineTable?.let { stateFromTable(id, baselineSingle[id], baselineMulti[id], it, baselineResolver) }
        ProbeRow(id, now, before, classifyChange(before, now))
    }
}

private fun classifyChange(before: ProbeState?, now: ProbeState): String? = when {
    before == null -> null
    before.status == "resolved" && now.status != "resolved" -> "regressed"
    before.status == "resolved" && before.target != now.target -> "targetChanged"
    now.status == "resolved" && before.status != "resolved" -> "resolved"
    before.status != now.status -> "statusChanged"
    else -> null
}

internal fun probe(opts: Opts): Int {
    val spec = Spec.read(File(opts.need("spec")))
    val baseline = opts.get("baseline")?.let { Spec.read(File(it)) }
    val build = opts.get("build")
    val channel = opts.get("channel")
    val engine = when (val arg = opts.get("engine") ?: "dexlib") {
        "dexlib" -> Engine.DEXLIB
        "dexkit" -> Engine.DEXKIT
        else -> error("不支持的引擎：$arg")
    }
    val started = System.nanoTime()
    Engines.open(File(opts.need("apk")), engine).use { o ->
        val opened = System.nanoTime()
        for (item in listOfNotNull(spec, baseline)) {
            val allowedApps = item.allApps
            require(allowedApps.isEmpty() || o.info.packageName in allowedApps) {
                "spec 的包名 ${allowedApps.joinToString("/")} 与安装包 ${o.info.packageName} 不同"
            }
        }
        val rows = probeCatalogRows(
            current = spec.catalog,
            baseline = baseline?.catalog,
            ids = opts.all("id"),
            currentResolver = SymbolResolver.forBuild(o.source, o.info.versionCode, build, channel),
            baselineResolver = SymbolResolver.forBuild(o.source, o.info.versionCode, build, channel),
        )
        val report = ProbeReport(
            packageName = o.info.packageName,
            versionCode = o.info.versionCode,
            build = build,
            dexSha256 = o.codeIdentity,
            engine = engine.name.lowercase(Locale.ROOT),
            openMs = (opened - started) / 1_000_000,
            resolveMs = (System.nanoTime() - opened) / 1_000_000,
            symbols = rows,
            channel = channel,
        )
        val exitCode = if (report.failed) 3 else 0
        val useEnvelope = opts.flag("envelope")
        val jsonRequested = opts.flag("json")
        val outPath = opts.get("out")
        val reportJson by lazy { probeJson.encodeToString(ProbeReport.serializer(), report) }
        val textReport by lazy {
            buildString {
                val chSuffix = channel?.let { " · channel=$it" }.orEmpty()
                appendLine("${o.info.label}$chSuffix · ${report.engine} · 打开 ${report.openMs}ms，解析 ${report.resolveMs}ms")
                appendLine("DEX: ${report.dexSha256}")
                appendLine(rows.groupingBy { it.current.status }.eachCount().toString())
                for (row in rows) if (row.change != null || row.current.status in setOf("missing", "blocked")) {
                    val old = row.baseline?.let { it.target ?: it.status }
                    val current = row.current.target ?: row.current.reason ?: row.current.status
                    appendLine("  ${row.id} [${row.change ?: row.current.status}]：${old?.let { "$it → " }.orEmpty()}$current")
                }
            }.trimEnd()
        }
        if (outPath != null) {
            val filePayload = if (jsonRequested) reportJson else textReport
            AtomicFiles.writeText(File(outPath), filePayload + "\n")
        }
        if (useEnvelope) {
            val partial = report.failed && rows.any { it.current.status == "resolved" }
            val payloadForEnvelope = if (outPath != null) {
                val baseObj = probeJson.parseToJsonElement(reportJson) as kotlinx.serialization.json.JsonObject
                val withOut = kotlinx.serialization.json.JsonObject(
                    baseObj + ("outputPath" to kotlinx.serialization.json.JsonPrimitive(File(outPath).absolutePath)),
                )
                probeJson.encodeToString(kotlinx.serialization.json.JsonObject.serializer(), withOut)
            } else {
                reportJson
            }
            println(formatJsonOrEnvelope(payloadForEnvelope, useEnvelope = true, exitCode = exitCode, partial = partial))
        } else if (outPath == null) {
            println(if (jsonRequested) reportJson else textReport)
        }
        return exitCode
    }
}
