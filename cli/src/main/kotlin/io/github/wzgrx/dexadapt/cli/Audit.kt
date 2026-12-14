package io.github.wzgrx.dexadapt.cli

import io.github.wzgrx.dexadapt.SymbolTable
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
import java.io.File
import java.util.Locale
import java.util.concurrent.CancellationException

/**
 * 统一的双引擎符号表一致性比对：
 * 完整覆盖单目标 [SymbolTable.entries]、多目标 [SymbolTable.multiEntries]、[SymbolTable.missing]、
 * [SymbolTable.absent] 与 [SymbolTable.notApplicable]，返回所有状态或目标不一致的符号 ID（排序去重）。
 */
internal fun parityDiffs(a: SymbolTable, b: SymbolTable): List<String> {
    val ids = LinkedHashSet<String>().apply {
        addAll(a.entries.keys)
        addAll(b.entries.keys)
        addAll(a.multiEntries.keys)
        addAll(b.multiEntries.keys)
        addAll(a.missing.keys)
        addAll(b.missing.keys)
        addAll(a.absent)
        addAll(b.absent)
        addAll(a.notApplicable)
        addAll(b.notApplicable)
    }
    return ids.filter { id ->
        a.entries[id] != b.entries[id] ||
            a.multiEntries[id] != b.multiEntries[id] ||
            (id in a.missing) != (id in b.missing) ||
            (id in a.absent) != (id in b.absent) ||
            (id in a.notApplicable) != (id in b.notApplicable)
    }.sorted()
}

private fun parseIntOption(opts: Opts, name: String, defaultValue: Int, range: IntRange): Int {
    val raw = opts.get(name) ?: return defaultValue
    val parsed = raw.trim().toIntOrNull()
        ?: error("参数 --$name 需要整数，收到：$raw")
    require(parsed in range) { "参数 --$name 必须在 ${range.first}..${range.last} 范围内，收到：$parsed" }
    return parsed
}

private fun parseOptionalNonNegativeInt(opts: Opts, name: String): Int? {
    val raw = opts.get(name) ?: return null
    val parsed = raw.trim().toIntOrNull()
        ?: error("参数 --$name 需要非负整数，收到：$raw")
    require(parsed >= 0) { "参数 --$name 不能为负数，收到：$parsed" }
    return parsed
}

private fun parseDoubleOption(opts: Opts, name: String, defaultValue: Double, min: Double, max: Double): Double {
    val raw = opts.get(name) ?: return defaultValue
    val parsed = raw.trim().toDoubleOrNull()
        ?: error("参数 --$name 需要有限数值，收到：$raw")
    require(parsed.isFinite() && parsed in min..max) {
        "参数 --$name 必须是 $min..$max 之间的有限数值，收到：$raw"
    }
    return parsed
}

/**
 * `dexadapt audit`：离线批量多版本回归预检器。
 * 统一执行解析、四态守恒核验、全局碰撞统计、关键域门禁、缺失过滤漏斗与 Flutter AOT 快照采集；
 * v0.18.0 加固：严格数值参数校验、同包同渠道确定性基线版本选择、多命中/不适用双引擎一致性比对与字段碰撞 JSON 兼容。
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
    val exitCode = if (report.passed && outcome.extraGateFailures.isEmpty()) 0 else 3
    val useEnvelope = opts.flag("envelope")
    if (opts.flag("json") || useEnvelope) {
        val warnings = outcome.extraGateFailures.map { msg ->
            EnvelopeWarning(WarningLevel.ERROR, "AUDIT_GATE_FAILED", msg)
        }
        val partial = exitCode != 0 && report.builds.any { it.resolved > 0 }
        println(
            formatJsonOrEnvelope(
                payloadJson = report.toJson(),
                useEnvelope = useEnvelope,
                exitCode = exitCode,
                partial = partial,
                warnings = warnings,
            ),
        )
    } else {
        print(report.toMarkdown())
        if (outcome.extraGateFailures.isNotEmpty()) {
            println("## 扩展门禁未通过项")
            outcome.extraGateFailures.forEach { println("- $it") }
        }
    }
    return exitCode
}

internal data class AuditOutcome(
    val report: AuditReport,
    val extraGateFailures: List<String> = emptyList(),
)

internal fun runAudit(opts: Opts): AuditReport = runAuditWithGates(opts).report

internal fun runAuditWithGates(opts: Opts): AuditOutcome {
    val spec = Spec.read(File(opts.need("spec")))
    val apks = opts.all("apk").ifEmpty { error("至少给一个 --apk") }.map(::File).distinctBy(Engines::canonicalPathKey)
    val channels = Engines.parseChannelMap(opts.all("channel"))
    val engine = when (val arg = opts.get("engine") ?: "dexlib") {
        "dexlib" -> Engine.DEXLIB
        "dexkit" -> Engine.DEXKIT
        else -> error("--engine 只能是 dexlib 或 dexkit")
    }
    val maxShapeOnly = parseOptionalNonNegativeInt(opts, "max-shape-only")
    val maxDriftPct = parseDoubleOption(opts, "max-drift-pct", defaultValue = 5.0, min = 0.0, max = 100.0)
    val requireParity = opts.flag("parity")
    val baselineReport = opts.get("baseline")?.let { path ->
        val file = File(path)
        require(file.isFile) { "基线报告文件不存在：${file.path}" }
        AuditEngine.fromJson(file.readText(Charsets.UTF_8))
    }

    val minCoveragePct = parseIntOption(opts, "min-coverage", defaultValue = 85, range = 0..100)
    val holdBelowPct = parseIntOption(opts, "hold-below", defaultValue = minOf(50, minCoveragePct), range = 0..minCoveragePct)
    val maxAmbiguous = parseIntOption(opts, "max-ambiguous", defaultValue = 0, range = 0..Int.MAX_VALUE)

    val policy = AuditPolicy(
        minCoveragePct = minCoveragePct,
        holdBelowCoveragePct = holdBelowPct,
        maxAmbiguous = maxAmbiguous,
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

            // 扩展门禁 2：基线覆盖率漂移门禁（严格同包名同渠道，优先选取 versionCode <= 当前版本的最大基线）
            if (baselineReport != null) {
                val sameScope = baselineReport.builds.filter {
                    it.packageName == o.info.packageName && it.channel == build.channel
                }
                val baseBuild = sameScope
                    .filter { it.versionCode <= o.info.versionCode }
                    .maxWithOrNull(compareBy<BuildAuditReport>({ it.versionCode }, { it.buildId }))
                    ?: sameScope.maxWithOrNull(compareBy<BuildAuditReport>({ it.versionCode }, { it.buildId }))
                if (baseBuild == null) {
                    val reason = "${build.id} 在基线报告中找不到同包同渠道（${o.info.packageName}/${build.channel}）构建，无法完成覆盖率漂移门禁"
                    extraFailures += reason
                    evaluated = evaluated.copy(
                        verdict = AuditVerdict.HOLD_UPGRADE,
                        verdictReason = "${evaluated.verdictReason}；$reason",
                    )
                } else {
                    val drop = baseBuild.coveragePct - evaluated.coveragePct
                    if (drop > maxDriftPct) {
                        val dropText = String.format(Locale.US, "%.1f", drop)
                        val maxText = String.format(Locale.US, "%.1f", maxDriftPct)
                        val reason = "${build.id} 相对基线 ${baseBuild.buildId} 覆盖率回退 $dropText% > 阈值 $maxText%"
                        extraFailures += reason
                        evaluated = evaluated.copy(
                            verdict = AuditVerdict.HOLD_UPGRADE,
                            verdictReason = "${evaluated.verdictReason}；$reason",
                        )
                    }
                }
            }

            // 扩展门禁 3：双引擎（Dexlib vs DexKit）全状态一致性门禁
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
                    val diffs = parityDiffs(table, altTable)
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
