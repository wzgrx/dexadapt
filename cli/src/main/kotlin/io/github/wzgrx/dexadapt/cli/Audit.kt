package io.github.wzgrx.dexadapt.cli

import io.github.wzgrx.dexadapt.apk.FlutterSnapshotInspector
import io.github.wzgrx.dexadapt.apk.NativeSymbolResolver
import io.github.wzgrx.dexadapt.audit.AuditEngine
import io.github.wzgrx.dexadapt.audit.AuditPolicy
import io.github.wzgrx.dexadapt.audit.AuditReport
import io.github.wzgrx.dexadapt.audit.AuditVerdict
import io.github.wzgrx.dexadapt.audit.BuildAuditReport
import io.github.wzgrx.dexadapt.io.AtomicFiles
import io.github.wzgrx.dexadapt.resolve.SymbolResolver
import io.github.wzgrx.dexadapt.resolve.forBuild
import io.github.wzgrx.dexadapt.resolve.margins
import io.github.wzgrx.dexadapt.spec.Spec
import kotlinx.serialization.json.Json
import java.io.File
import java.util.concurrent.CancellationException

/**
 * `dexadapt audit`：离线批量多版本回归预检器。
 * 统一执行解析、四态守恒核验、全局碰撞统计、关键域门禁、缺失过滤漏斗与 Flutter AOT 快照采集；
 * v0.17.0 门禁增强：新增 `--max-shape-only` 单点形状脆弱度门禁、`--baseline`/`--max-drift-pct` 覆盖率回退漂移门禁
 * 与 `--parity` 双引擎（Dexlib vs DexKit）一致性门禁。
 */
internal fun audit(opts: Opts): Int {
    val outcome = runAuditWithGates(opts)
    val report = outcome.report
    opts.get("out")?.let { dirPath ->
        val out = File(dirPath).apply { val _ = mkdirs() }
        AtomicFiles.writeText(File(out, "audit-report.json"), report.toJson() + "\n")
        val md = buildString {
            append(report.toMarkdown())
            if (outcome.extraGateFailures.isNotEmpty()) {
                appendLine("## 扩展门禁未通过项")
                appendLine()
                outcome.extraGateFailures.forEach { appendLine("- $it") }
                appendLine()
            }
        }
        AtomicFiles.writeText(File(out, "audit-report.md"), md)
    }
    if (opts.flag("json")) {
        println(report.toJson())
    } else {
        print(report.toMarkdown())
        if (outcome.extraGateFailures.isNotEmpty()) {
            println("## 扩展门禁未通过项")
            outcome.extraGateFailures.forEach { println("- $it") }
        }
    }
    return if (report.passed && outcome.extraGateFailures.isEmpty()) 0 else 3
}

internal data class AuditOutcome(
    val report: AuditReport,
    val extraGateFailures: List<String> = emptyList(),
)

internal fun runAudit(opts: Opts): AuditReport = runAuditWithGates(opts).report

internal fun runAuditWithGates(opts: Opts): AuditOutcome {
    val spec = Spec.read(File(opts.need("spec")))
    val apks = opts.all("apk").ifEmpty { error("至少给一个 --apk") }.map(::File).distinctBy { it.canonicalPath }
    val channels = opts.all("channel").associate { it.substringBeforeLast('=') to it.substringAfterLast('=') }
    val engine = when (val arg = opts.get("engine") ?: "dexlib") {
        "dexlib" -> Engine.DEXLIB
        "dexkit" -> Engine.DEXKIT
        else -> error("--engine 只能是 dexlib 或 dexkit")
    }
    val maxShapeOnly = opts.get("max-shape-only")?.toIntOrNull()
    val maxDriftPct = opts.get("max-drift-pct")?.toDoubleOrNull() ?: 5.0
    val requireParity = opts.flag("parity")
    val baselineReport = opts.get("baseline")?.let { path ->
        val json = Json { ignoreUnknownKeys = true }
        json.decodeFromString(AuditReport.serializer(), File(path).readText(Charsets.UTF_8))
    }

    val policy = AuditPolicy(
        minCoveragePct = opts.get("min-coverage")?.toIntOrNull() ?: 85,
        holdBelowCoveragePct = opts.get("hold-below")?.toIntOrNull() ?: 50,
        maxAmbiguous = opts.get("max-ambiguous")?.toIntOrNull() ?: 0,
        allowCollisions = opts.flag("allow-collisions"),
        criticalPrefixes = opts.all("critical"),
        requireNativeOk = !opts.flag("allow-native-miss"),
    )
    val buildReports = ArrayList<BuildAuditReport>(apks.size)
    val extraFailures = ArrayList<String>()

    for (apk in apks) {
        val started = System.nanoTime()
        val input = Engines.identify(apk)
        Engines.open(input, engine).use { o ->
            val build = Engines.build(apk, o.info, channels)
            val resolver = SymbolResolver.forBuild(
                source = o.source,
                versionCode = o.info.versionCode,
                build = build.id,
                channel = build.channel,
                strictCollisions = !policy.allowCollisions,
            )
            val table = resolver.table(spec.catalog).copy(packageName = o.info.packageName)
            val nativeResult = if (spec.nativeSymbols.isNotEmpty()) {
                NativeSymbolResolver.verify(o.set, spec.nativeSymbols)
            } else {
                null
            }
            val flutter = nativeResult?.resolved?.values?.firstNotNullOfOrNull { it.flutterSnapshotHash } ?: try {
                FlutterSnapshotInspector.inspectApk(o.set)?.snapshotHash
            } catch (e: CancellationException) {
                throw e
            } catch (e: VirtualMachineError) {
                throw e
            } catch (_: Exception) {
                null
            }
            val elapsedMs = (System.nanoTime() - started) / 1_000_000
            var evaluated = AuditEngine.evaluateBuild(
                catalog = spec.catalog,
                table = table,
                label = o.info.label,
                buildId = build.id,
                channel = build.channel,
                packageName = o.info.packageName,
                versionName = o.info.versionName,
                policy = policy,
                splitSignaturesConsistent = o.info.splitSignaturesConsistent,
                splitSignatureErrors = o.info.splitSignatureErrors,
                flutterSnapshotHash = flutter,
                elapsedMs = elapsedMs,
                nativeResult = nativeResult,
            )

            // 扩展门禁 1：单点纯形状脆弱度门禁
            if (maxShapeOnly != null) {
                val shapeOnlyIds = resolver.margins(spec.catalog.publicSymbols)
                    .filter { it.shapeOnly }
                    .map { it.id }
                if (shapeOnlyIds.size > maxShapeOnly) {
                    val reason = "${build.id} 纯形状单点依赖符号 ${shapeOnlyIds.size} > 上限 $maxShapeOnly（${shapeOnlyIds.take(5).joinToString()}）"
                    extraFailures += reason
                    evaluated = evaluated.copy(
                        verdict = AuditVerdict.HOLD_UPGRADE,
                        verdictReason = "${evaluated.verdictReason}；$reason",
                    )
                }
            }

            // 扩展门禁 2：基线覆盖率漂移门禁
            if (baselineReport != null) {
                val baseBuild = baselineReport.builds.firstOrNull {
                    it.channel == build.channel && it.packageName == o.info.packageName
                } ?: baselineReport.builds.firstOrNull { it.channel == build.channel }
                if (baseBuild != null) {
                    val drop = baseBuild.coveragePct - evaluated.coveragePct
                    if (drop > maxDriftPct) {
                        val reason = "${build.id} 相对基线 ${baseBuild.buildId} 覆盖率回退 ${"%.1f".format(drop)}% > 阈值 ${"%.1f".format(maxDriftPct)}%"
                        extraFailures += reason
                        evaluated = evaluated.copy(
                            verdict = AuditVerdict.HOLD_UPGRADE,
                            verdictReason = "${evaluated.verdictReason}；$reason",
                        )
                    }
                }
            }

            // 扩展门禁 3：双引擎（Dexlib vs DexKit）一致性门禁
            if (requireParity) {
                val altEngine = if (engine == Engine.DEXLIB) Engine.DEXKIT else Engine.DEXLIB
                Engines.open(input, altEngine).use { alt ->
                    val altTable = SymbolResolver.forBuild(
                        source = alt.source,
                        versionCode = o.info.versionCode,
                        build = build.id,
                        channel = build.channel,
                        strictCollisions = !policy.allowCollisions,
                    ).table(spec.catalog)
                    val diffs = (table.entries.keys + altTable.entries.keys + table.missing.keys + altTable.missing.keys + table.absent + altTable.absent)
                        .filter {
                            table.entries[it] != altTable.entries[it] ||
                                (it in table.missing) != (it in altTable.missing) ||
                                (it in table.absent) != (it in altTable.absent)
                        }.sorted()
                    if (table.dexSha256 != altTable.dexSha256 || diffs.isNotEmpty()) {
                        val reason = "${build.id} 双引擎一致性失败（diffs=${diffs.size}: ${diffs.take(5).joinToString()}）"
                        extraFailures += reason
                        evaluated = evaluated.copy(
                            verdict = AuditVerdict.HOLD_UPGRADE,
                            verdictReason = "${evaluated.verdictReason}；$reason",
                        )
                    }
                }
            }

            buildReports += evaluated
        }
    }
    return AuditOutcome(AuditEngine.summarize(spec.catalog, buildReports, policy), extraFailures)
}
