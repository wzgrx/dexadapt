package io.github.wzgrx.dexadapt.cli

import io.github.wzgrx.dexadapt.apk.FlutterSnapshotInspector
import io.github.wzgrx.dexadapt.audit.AuditEngine
import io.github.wzgrx.dexadapt.audit.AuditPolicy
import io.github.wzgrx.dexadapt.audit.AuditReport
import io.github.wzgrx.dexadapt.audit.BuildAuditReport
import io.github.wzgrx.dexadapt.resolve.SymbolResolver
import io.github.wzgrx.dexadapt.resolve.forBuild
import io.github.wzgrx.dexadapt.spec.Spec
import java.io.File

/**
 * `dexadapt audit`：离线批量多版本回归预检器。
 * 统一执行解析、四态守恒核验、全局碰撞统计、关键域门禁、缺失过滤漏斗与 Flutter AOT 快照采集，
 * 输出机器可读 `audit-report.json` 与人类可读 `audit-report.md`。
 */
internal fun audit(opts: Opts): Int {
    val report = runAudit(opts)
    opts.get("out")?.let { dirPath ->
        val out = File(dirPath).apply { mkdirs() }
        File(out, "audit-report.json").writeText(report.toJson() + "\n")
        File(out, "audit-report.md").writeText(report.toMarkdown())
    }
    if (opts.flag("json")) {
        println(report.toJson())
    } else {
        print(report.toMarkdown())
    }
    return if (report.passed) 0 else 3
}

internal fun runAudit(opts: Opts): AuditReport {
    val spec = Spec.read(File(opts.need("spec")))
    val apks = opts.all("apk").ifEmpty { error("至少给一个 --apk") }.map(::File).distinctBy { it.canonicalPath }
    val channels = opts.all("channel").associate { it.substringBeforeLast('=') to it.substringAfterLast('=') }
    val engine = when (val arg = opts.get("engine") ?: "dexlib") {
        "dexlib" -> Engine.DEXLIB
        "dexkit" -> Engine.DEXKIT
        else -> error("--engine 只能是 dexlib 或 dexkit")
    }
    val policy = AuditPolicy(
        minCoveragePct = opts.get("min-coverage")?.toIntOrNull() ?: 85,
        holdBelowCoveragePct = opts.get("hold-below")?.toIntOrNull() ?: 50,
        maxAmbiguous = opts.get("max-ambiguous")?.toIntOrNull() ?: 0,
        allowCollisions = opts.flag("allow-collisions"),
        criticalPrefixes = opts.all("critical"),
    )
    val buildReports = ArrayList<BuildAuditReport>(apks.size)
    for (apk in apks) {
        val started = System.nanoTime()
        Engines.open(apk, engine).use { o ->
            val build = Engines.build(apk, o.info, channels)
            val resolver = SymbolResolver.forBuild(
                source = o.source,
                versionCode = o.info.versionCode,
                build = build.id,
                channel = build.channel,
                strictCollisions = !policy.allowCollisions,
            )
            val table = resolver.table(spec.catalog.symbols).copy(packageName = o.info.packageName)
            val flutter = runCatching { FlutterSnapshotInspector.inspectApk(o.set)?.snapshotHash }.getOrNull()
            val elapsedMs = (System.nanoTime() - started) / 1_000_000
            buildReports += AuditEngine.evaluateBuild(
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
            )
        }
    }
    return AuditEngine.summarize(spec.catalog, buildReports, policy)
}
