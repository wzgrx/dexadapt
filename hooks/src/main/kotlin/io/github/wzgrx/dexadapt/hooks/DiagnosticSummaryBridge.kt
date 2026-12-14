package io.github.wzgrx.dexadapt.hooks

import io.github.wzgrx.dexadapt.runtime.DiagnosticSummary

/**
 * 将 `:hooks` 模块的 [BootGuard] 与 [BlackBoxFlightRecorder] 无缝桥接到 `:runtime` 的 [DiagnosticSummary]，
 * 保持 `:runtime` 零 Hook/Android 依赖的同时输出完整的单次故障诊断摘要。
 */
fun DiagnosticSummary.Builder.withBootGuard(
    guard: BootGuard,
    selectedMode: BootMode? = null,
): DiagnosticSummary.Builder {
    val (snapshot, inferredMode) = guard.currentStateAndMode()
    val modeName = (selectedMode ?: inferredMode).name
    return withBootInfo(
        mode = modeName,
        strikes = snapshot.strikes,
        selfStrikes = snapshot.selfStrikes,
    )
}

/** 从 [BlackBoxFlightRecorder] 提取最近的有界脱敏面包屑并关联到诊断摘要。 */
fun DiagnosticSummary.Builder.withFlightRecorder(
    recorder: BlackBoxFlightRecorder,
    maxBreadcrumbs: Int = 16,
): DiagnosticSummary.Builder {
    val limit = maxBreadcrumbs.coerceIn(0, 32)
    if (limit == 0) return this
    val crumbs = recorder.snapshotBreadcrumbs()
        .takeLast(limit)
        .map { crumb ->
            DiagnosticSummary.BreadcrumbEntry(
                feature = DiagnosticRedact.redact(crumb.featureId),
                detail = DiagnosticRedact.redact(crumb.detail),
                timestampMs = crumb.timestampMs,
            )
        }
    return withBreadcrumbs(crumbs)
}
