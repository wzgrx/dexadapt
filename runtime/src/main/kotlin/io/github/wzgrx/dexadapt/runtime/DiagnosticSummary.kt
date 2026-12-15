package io.github.wzgrx.dexadapt.runtime

import io.github.wzgrx.dexadapt.DexAdaptEngine
import io.github.wzgrx.dexadapt.ScanTiming
import io.github.wzgrx.dexadapt.common.catchingNonFatalOrNull
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.util.UUID

/**
 * 运行时结构化诊断摘要（DA-08）：将 [RecoveryTrace]、[ContractMonitor]、[ScanTiming]、
 * [BindingTransaction.Result] 与可选的冷启保护/黑匣子面包屑关联到同一次 `runId` 生命周期，
 * 以脱敏、有界、版本化的 JSON 格式输出单次故障的可解释全貌。
 */
@Serializable
data class DiagnosticSummary(
    val formatVersion: Int = CURRENT_FORMAT_VERSION,
    val runId: String,
    val stage: Stage = Stage.INIT,
    val source: String = AdaptPolicy.Source.NONE.name,
    val cacheMissReason: String = "",
    val recoveryOutcome: RecoveryOutcome = RecoveryOutcome.PENDING,
    val elapsedMs: Long = 0L,
    val memorySummary: MemorySummary = MemorySummary(),
    val actionableHint: String = "",
    val degradedReason: String = "",
    val hostPackage: String = "",
    val hostVersionCode: Long = 0L,
    val catalogFingerprint: String = "",
    val engineVersion: String = DexAdaptEngine.VERSION,
    val traceSteps: List<TraceStepRecord> = emptyList(),
    val timingPhasesMs: Map<String, Long> = emptyMap(),
    val contractVerdicts: Map<String, String> = emptyMap(),
    val bootMode: String = "",
    val bootStrikes: Int = 0,
    val bootSelfStrikes: Int = 0,
    val recentBreadcrumbs: List<BreadcrumbEntry> = emptyList(),
    val redacted: Boolean = true,
) {
    /** 诊断摘要所处的生命周期阶段。 */
    @Serializable
    enum class Stage {
        INIT,
        IDENTITY,
        CACHE_LOOKUP,
        SCAN,
        DELIVERY,
        BINDING,
        OBSERVING,
        COMPLETED,
        DEGRADED,
        FAILED,
    }

    /** 本次运行/恢复的最终结论。 */
    @Serializable
    enum class RecoveryOutcome {
        HEALTHY,
        RECOVERED,
        DEGRADED,
        ROLLBACK_FAILED,
        BOOT_GUARD_TRIPPED,
        PENDING,
        FAILED,
    }

    /** 轻量 JVM 堆内存快照（字节单位）。 */
    @Serializable
    data class MemorySummary(
        val usedHeapBytes: Long = 0L,
        val maxHeapBytes: Long = 0L,
        val freeHeapBytes: Long = 0L,
    ) {
        companion object {
            /** 采集当前进程的轻量 JVM 堆快照（零反射、无副作用）。 */
            fun capture(): MemorySummary {
                val rt = Runtime.getRuntime()
                val total = rt.totalMemory().coerceAtLeast(0L)
                val free = rt.freeMemory().coerceAtLeast(0L)
                val max = rt.maxMemory().coerceAtLeast(0L)
                return MemorySummary(
                    usedHeapBytes = (total - free).coerceAtLeast(0L),
                    maxHeapBytes = max,
                    freeHeapBytes = free,
                )
            }
        }
    }

    /** 来自 [RecoveryTrace] 的单步相对耗时记录。 */
    @Serializable
    data class TraceStepRecord(
        val step: String,
        val sinceRequestMs: Long,
    )

    /** 有界脱敏面包屑条目（可桥接黑匣子飞行记录器）。 */
    @Serializable
    data class BreadcrumbEntry(
        val feature: String,
        val detail: String,
        val timestampMs: Long = 0L,
    )

    /** 跨多次诊断摘要的量化指标汇总。 */
    @Serializable
    data class AggregateMetrics(
        val totalRuns: Int,
        val healthyRatio: Double,
        val recoveredRatio: Double,
        val repeatedRecoveryCount: Int,
        val degradedCount: Int,
        val unknownReasonRatio: Double,
        val phaseTotalMs: Map<String, Long>,
    )

    /** 返回经过敏感信息脱敏与有界裁剪的副本。 */
    fun toRedacted(): DiagnosticSummary = copy(
        runId = redactText(runId, 64),
        source = redactText(source, 48),
        cacheMissReason = redactText(cacheMissReason, 256),
        actionableHint = redactText(actionableHint, 256),
        degradedReason = redactText(degradedReason, 256),
        hostPackage = redactText(hostPackage, 128),
        catalogFingerprint = redactText(catalogFingerprint, 96),
        engineVersion = redactText(engineVersion, 48),
        traceSteps = traceSteps.take(MAX_TRACE_STEPS).map {
            it.copy(step = redactText(it.step, 48))
        },
        timingPhasesMs = timingPhasesMs.entries
            .take(MAX_TIMING_PHASES)
            .associate { (k, v) -> redactText(k, 64) to v.coerceAtLeast(0L) },
        contractVerdicts = contractVerdicts.entries
            .take(MAX_CONTRACT_VERDICTS)
            .associate { (k, v) -> redactText(k, 96) to redactText(v, 192) },
        bootMode = redactText(bootMode, 48),
        recentBreadcrumbs = recentBreadcrumbs.takeLast(MAX_BREADCRUMBS).map {
            BreadcrumbEntry(
                feature = redactText(it.feature, 64),
                detail = redactText(it.detail, 192),
                timestampMs = it.timestampMs,
            )
        },
        redacted = true,
    )

    /**
     * 导出脱敏后的稳定 JSON 文本。
     * 无论实例当前 [redacted] 标志为何值（含外部反序列化构造的实例），始终无条件执行 [toRedacted] 强制脱敏。
     */
    fun toJson(pretty: Boolean = false): String {
        val safe = toRedacted()
        val codec = if (pretty) PRETTY_JSON else COMPACT_JSON
        return codec.encodeToString(serializer(), safe)
    }

    /**
     * 构造器：将多处零散运行时观测数据组装为一张关联 `runId` 的诊断摘要。
     * 非线程安全，须在单次诊断构造线程内封闭使用；所有字段采用显式/自动分槽合并与确定性排序，
     * 消除调用顺序依赖与分批舍入漂移（DA20-19）。
     */
    class Builder(runId: String = UUID.randomUUID().toString()) {
        private val runIdValue: String = runId.ifBlank { UUID.randomUUID().toString() }
        private var stage: Stage = Stage.INIT
        private var explicitSource: String? = null
        private var autoSource: String? = null
        private var autoSourcePriority: Int = -1
        private var explicitCacheMissReason: String? = null
        private var autoCacheMissReason: String? = null
        private var autoCacheMissPriority: Int = -1
        private var autoOutcome: RecoveryOutcome = RecoveryOutcome.PENDING
        private var explicitOutcome: RecoveryOutcome? = null
        private var explicitElapsedMs: Long? = null
        private var autoTraceMaxNanos: Long = 0L
        private var hasRecoveryTimeline: Boolean = false
        private var autoTimingTotalNanos: Long = 0L
        private var explicitMemory: MemorySummary? = null
        private var autoMemory: MemorySummary? = null
        private var actionableHint: String = ""
        private var autoReason: String = ""
        private var autoReasonPriority: Int = -1
        private var autoReasonSourcePriority: Int = -1
        private var explicitReason: String = ""
        private var explicitHostPackage: String? = null
        private var autoHostPackage: String = ""
        private var explicitHostVersionCode: Long? = null
        private var autoHostVersionCode: Long = 0L
        private var explicitCatalogFingerprint: String? = null
        private var autoCatalogFingerprint: String = ""
        private var engineVersion: String = DexAdaptEngine.VERSION
        private var traceSteps: List<TraceStepRecord> = emptyList()
        private val timingPhasesNanos = LinkedHashMap<String, Long>()
        private val contractVerdicts = LinkedHashMap<String, String>()
        private var bootMode: String = ""
        private var bootStrikes: Int = 0
        private var bootSelfStrikes: Int = 0
        private val breadcrumbs = ArrayDeque<BreadcrumbEntry>(MAX_BREADCRUMBS)

        private fun mergeStage(candidate: Stage) {
            if (stagePriority(candidate) > stagePriority(stage)) {
                stage = candidate
            }
        }

        private fun mergeOutcome(candidate: RecoveryOutcome) {
            if (outcomePriority(candidate) > outcomePriority(autoOutcome)) {
                autoOutcome = candidate
            }
        }

        private fun mergeDegradedReason(reason: String, priority: Int, sourcePriority: Int = REASON_SOURCE_OTHER) {
            if (reason.isEmpty()) return
            val shouldReplace = when {
                autoReason.isEmpty() -> true
                priority != autoReasonPriority -> priority > autoReasonPriority
                sourcePriority != autoReasonSourcePriority -> sourcePriority > autoReasonSourcePriority
                else -> reason < autoReason
            }
            if (shouldReplace) {
                autoReason = reason
                autoReasonPriority = priority
                autoReasonSourcePriority = sourcePriority
            }
        }

        private fun mergeState(
            candidateStage: Stage? = null,
            candidateOutcome: RecoveryOutcome? = null,
            candidateReason: String = "",
            reasonPriority: Int = candidateOutcome?.let(::outcomePriority) ?: 0,
            reasonSourcePriority: Int = REASON_SOURCE_OTHER,
        ) {
            if (candidateStage != null) mergeStage(candidateStage)
            if (candidateOutcome != null) mergeOutcome(candidateOutcome)
            if (candidateReason.isNotEmpty()) mergeDegradedReason(candidateReason, reasonPriority, reasonSourcePriority)
        }

        fun stage(value: Stage): Builder = apply { mergeStage(value) }

        fun source(value: String): Builder = apply { explicitSource = value }

        fun cacheMissReason(value: String): Builder = apply { explicitCacheMissReason = value }

        fun recoveryOutcome(value: RecoveryOutcome): Builder = apply {
            val current = explicitOutcome
            if (current == null || outcomePriority(value) > outcomePriority(current)) {
                explicitOutcome = value
            }
        }

        fun elapsedMs(value: Long): Builder = apply { explicitElapsedMs = value.coerceAtLeast(0L) }

        fun memorySummary(value: MemorySummary): Builder = apply { explicitMemory = value }

        fun captureMemory(): Builder = apply { autoMemory = MemorySummary.capture() }

        fun actionableHint(value: String): Builder = apply { actionableHint = value }

        fun degradedReason(value: String): Builder = apply {
            if (value.isNotEmpty()) {
                explicitReason = value
            }
        }

        fun hostInfo(packageName: String, versionCode: Long, catalogFingerprint: String = ""): Builder = apply {
            explicitHostPackage = packageName
            explicitHostVersionCode = versionCode
            if (catalogFingerprint.isNotEmpty()) {
                explicitCatalogFingerprint = catalogFingerprint
            }
        }

        fun engineVersion(value: String): Builder = apply { engineVersion = value }

        /** 关联 [AdaptPolicy.Choice] 选表结果与缓存未命中原因（按确定性来源优先级合并，与调用顺序无关）。 */
        fun withChoice(choice: AdaptPolicy.Choice, missReason: String = ""): Builder = apply {
            val srcPriority = choiceSourcePriority(choice.source)
            val srcName = choice.source.name
            val curAutoSrc = autoSource
            if (curAutoSrc == null ||
                srcPriority > autoSourcePriority ||
                (srcPriority == autoSourcePriority && srcName < curAutoSrc)
            ) {
                autoSource = srcName
                autoSourcePriority = srcPriority
            }
            if (missReason.isNotEmpty()) {
                val curMiss = autoCacheMissReason
                if (curMiss == null ||
                    srcPriority > autoCacheMissPriority ||
                    (srcPriority == autoCacheMissPriority && missReason < curMiss)
                ) {
                    autoCacheMissReason = missReason
                    autoCacheMissPriority = srcPriority
                }
            }
            val table = choice.table
            if (table != null) {
                if (table.packageName.isNotEmpty() && (autoHostPackage.isEmpty() || table.packageName < autoHostPackage)) {
                    autoHostPackage = table.packageName
                }
                if (table.versionCode != 0L && (autoHostVersionCode == 0L || table.versionCode > autoHostVersionCode)) {
                    autoHostVersionCode = table.versionCode
                }
                if (table.catalog.isNotEmpty() && (autoCatalogFingerprint.isEmpty() || table.catalog < autoCatalogFingerprint)) {
                    autoCatalogFingerprint = table.catalog
                }
            }
            if (choice.source == AdaptPolicy.Source.NONE) {
                mergeState(candidateStage = Stage.CACHE_LOOKUP)
            } else if (!choice.needsAdaptation) {
                mergeState(
                    candidateStage = if (choice.observe) Stage.OBSERVING else Stage.COMPLETED,
                    candidateOutcome = RecoveryOutcome.HEALTHY,
                )
            }
        }

        /** 关联 [RecoveryTrace]：提取各阶段相对耗时并推导总耗时与阶段。 */
        fun withRecoveryTrace(trace: RecoveryTrace): Builder = apply {
            val samples = trace.snapshot()
            traceSteps = samples.take(MAX_TRACE_STEPS).map { s ->
                TraceStepRecord(
                    step = s.step.name,
                    sinceRequestMs = s.sinceRequestNanos.coerceAtLeast(0L) / 1_000_000L,
                )
            }
            val maxPositiveNanos = samples.maxOfOrNull { it.sinceRequestNanos.coerceAtLeast(0L) } ?: 0L
            if (maxPositiveNanos > 0L) {
                hasRecoveryTimeline = true
                autoTraceMaxNanos = maxOf(autoTraceMaxNanos, maxPositiveNanos)
            }
            val lastStep = samples.lastOrNull()?.step
            if (lastStep != null) {
                val derivedStage = when (lastStep) {
                    RecoveryTrace.Step.REQUESTED, RecoveryTrace.Step.WORK_STARTED -> Stage.INIT
                    RecoveryTrace.Step.IDENTITY_VERIFIED -> Stage.IDENTITY
                    RecoveryTrace.Step.SCAN_STARTED, RecoveryTrace.Step.PRIORITY_READY -> Stage.SCAN
                    RecoveryTrace.Step.TABLE_READY, RecoveryTrace.Step.TABLE_DELIVERED -> Stage.DELIVERY
                    RecoveryTrace.Step.HOST_BOUND -> Stage.BINDING
                    RecoveryTrace.Step.FIRST_EFFECT -> Stage.COMPLETED
                }
                val derivedOutcome = if (lastStep == RecoveryTrace.Step.FIRST_EFFECT) {
                    RecoveryOutcome.RECOVERED
                } else {
                    null
                }
                mergeState(candidateStage = derivedStage, candidateOutcome = derivedOutcome)
            }
        }

        /** 关联 [ScanTiming.Sample] 样本集合：内部保留纳秒精度与饱和加法，在 `build()` 时统一确定性裁剪并换算毫秒。 */
        fun withScanTimingSamples(samples: Collection<ScanTiming.Sample>): Builder = apply {
            for (s in samples) {
                val delta = s.elapsedNanos.coerceAtLeast(0L)
                autoTimingTotalNanos = saturatingAdd(autoTimingTotalNanos, delta)
                val existing = timingPhasesNanos[s.phase]
                if (existing != null) {
                    timingPhasesNanos[s.phase] = saturatingAdd(existing, delta)
                } else if (timingPhasesNanos.size < MAX_TIMING_PHASE_ACCUMULATOR) {
                    timingPhasesNanos[s.phase] = delta
                }
            }
        }

        /** 关联 [ContractMonitor]：原子读取指定符号的契约判定与原因，按键名排序确保确定性。 */
        fun withContractMonitor(monitor: ContractMonitor, symbolIds: Collection<String>): Builder = apply {
            val violatedIds = ArrayList<String>()
            var observingCount = 0
            for (id in symbolIds.sorted()) {
                val (verdict, reasonOrNull) = monitor.verdictAndReason(id)
                val reason = reasonOrNull.orEmpty()
                val text = when (verdict) {
                    ContractMonitor.Verdict.VIOLATED -> {
                        if (violatedIds.size < MAX_VIOLATED_REASON_IDS) {
                            violatedIds += id
                        }
                        if (reason.isEmpty()) "VIOLATED" else "VIOLATED:$reason"
                    }
                    ContractMonitor.Verdict.OBSERVING -> {
                        observingCount++
                        "OBSERVING"
                    }
                    ContractMonitor.Verdict.PASSED -> "PASSED"
                }
                if (contractVerdicts.containsKey(id) || contractVerdicts.size < MAX_CONTRACT_VERDICT_ACCUMULATOR) {
                    contractVerdicts[id] = text
                }
            }
            if (violatedIds.isNotEmpty()) {
                mergeState(
                    candidateStage = Stage.DEGRADED,
                    candidateOutcome = RecoveryOutcome.DEGRADED,
                    candidateReason = "契约违反：${violatedIds.joinToString(",")}",
                    reasonSourcePriority = REASON_SOURCE_CONTRACT,
                )
            } else if (observingCount > 0) {
                mergeState(candidateStage = Stage.OBSERVING)
            }
        }

        /** 关联 [BindingTransaction.Result]：按严格严重度优先级区分成功提交、干净回滚与回滚失败。 */
        fun withBindingResult(result: BindingTransaction.Result): Builder = apply {
            when (result.status) {
                BindingTransaction.Status.APPLIED -> mergeState(
                    candidateStage = Stage.COMPLETED,
                    candidateOutcome = RecoveryOutcome.RECOVERED,
                )
                BindingTransaction.Status.ROLLED_BACK -> mergeState(
                    candidateStage = Stage.DEGRADED,
                    candidateOutcome = RecoveryOutcome.DEGRADED,
                    candidateReason = "热绑定失败并已回滚：${result.failed.take(5).joinToString(",")}",
                    reasonSourcePriority = REASON_SOURCE_BINDING,
                )
                BindingTransaction.Status.ROLLBACK_FAILED -> mergeState(
                    candidateStage = Stage.FAILED,
                    candidateOutcome = RecoveryOutcome.ROLLBACK_FAILED,
                    candidateReason = "热绑定回滚失败，受影响功能已保持停用：${result.failed.take(5).joinToString(",")}",
                    reasonSourcePriority = REASON_SOURCE_BINDING,
                )
            }
        }

        /** 写入冷启保护状态（供 `:hooks` 桥接 `BootGuard` 或纯 JVM 调用方注入）。 */
        fun withBootInfo(mode: String, strikes: Int, selfStrikes: Int): Builder = apply {
            bootMode = mode
            bootStrikes = strikes.coerceAtLeast(0)
            bootSelfStrikes = selfStrikes.coerceAtLeast(0)
            if (mode == "BOOT_GUARD_TRIPPED") {
                mergeState(
                    candidateStage = Stage.DEGRADED,
                    candidateOutcome = RecoveryOutcome.BOOT_GUARD_TRIPPED,
                    candidateReason = "冷启连续异常已触发熔断（strikes=$bootStrikes, selfStrikes=$bootSelfStrikes）",
                    reasonSourcePriority = REASON_SOURCE_BOOT,
                )
            } else if (mode == "CONSERVATIVE") {
                mergeDegradedReason(
                    reason = "冷启保护进入保守模式（strikes=$bootStrikes, selfStrikes=$bootSelfStrikes）",
                    priority = CONSERVATIVE_REASON_PRIORITY,
                    sourcePriority = REASON_SOURCE_BOOT,
                )
            }
        }

        /** 追加有界脱敏面包屑条目（固定容量滑动窗口，保留最近 [MAX_BREADCRUMBS] 条）。 */
        fun withBreadcrumbs(entries: Collection<BreadcrumbEntry>): Builder = apply {
            for (entry in entries) {
                if (breadcrumbs.size >= MAX_BREADCRUMBS) {
                    breadcrumbs.removeFirst()
                }
                breadcrumbs.addLast(entry)
            }
        }

        fun build(): DiagnosticSummary {
            val finalOutcome = explicitOutcome?.let { exp ->
                if (outcomePriority(exp) >= outcomePriority(autoOutcome)) exp else autoOutcome
            } ?: autoOutcome
            val explicitPriority = explicitOutcome?.let(::outcomePriority)
                ?: outcomePriority(RecoveryOutcome.DEGRADED)
            val finalReason = when {
                explicitReason.isEmpty() -> autoReason
                autoReason.isEmpty() -> explicitReason
                explicitPriority >= autoReasonPriority -> explicitReason
                else -> autoReason
            }
            val resolvedSource = explicitSource ?: autoSource ?: AdaptPolicy.Source.NONE.name
            val resolvedCacheMiss = explicitCacheMissReason ?: autoCacheMissReason.orEmpty()
            val resolvedElapsedMs = explicitElapsedMs ?: if (hasRecoveryTimeline) {
                autoTraceMaxNanos / 1_000_000L
            } else {
                autoTimingTotalNanos / 1_000_000L
            }
            val resolvedMemory = explicitMemory ?: autoMemory ?: MemorySummary()
            val resolvedHostPackage = explicitHostPackage ?: autoHostPackage
            val resolvedHostVersion = explicitHostVersionCode ?: autoHostVersionCode
            val resolvedCatalog = explicitCatalogFingerprint ?: autoCatalogFingerprint
            val resolvedHint = actionableHint.ifBlank { deriveActionableHint(finalOutcome, resolvedCacheMiss, finalReason) }
            // 按（耗时降序 -> 阶段名字典序升序）确定性裁剪至 MAX_TIMING_PHASES，再按键名升序输出稳定快照
            val selectedPhases = timingPhasesNanos.entries
                .sortedWith(compareByDescending<Map.Entry<String, Long>> { it.value }.thenBy { it.key })
                .take(MAX_TIMING_PHASES)
                .sortedBy { it.key }
                .associateTo(LinkedHashMap()) { (phase, nanos) -> phase to (nanos / 1_000_000L) }
            val selectedVerdicts = contractVerdicts.entries
                .sortedBy { it.key }
                .take(MAX_CONTRACT_VERDICTS)
                .associateTo(LinkedHashMap()) { (k, v) -> k to v }
            return DiagnosticSummary(
                formatVersion = CURRENT_FORMAT_VERSION,
                runId = runIdValue,
                stage = stage,
                source = resolvedSource,
                cacheMissReason = resolvedCacheMiss,
                recoveryOutcome = finalOutcome,
                elapsedMs = resolvedElapsedMs,
                memorySummary = resolvedMemory,
                actionableHint = resolvedHint,
                degradedReason = finalReason,
                hostPackage = resolvedHostPackage,
                hostVersionCode = resolvedHostVersion,
                catalogFingerprint = resolvedCatalog,
                engineVersion = engineVersion,
                traceSteps = traceSteps,
                timingPhasesMs = selectedPhases,
                contractVerdicts = selectedVerdicts,
                bootMode = bootMode,
                bootStrikes = bootStrikes,
                bootSelfStrikes = bootSelfStrikes,
                recentBreadcrumbs = breadcrumbs.toList(),
                redacted = false,
            ).toRedacted()
        }
    }

    companion object {
        /** 当前诊断摘要格式版本。 */
        const val CURRENT_FORMAT_VERSION: Int = 1

        private const val MAX_TRACE_STEPS: Int = 32
        private const val MAX_TIMING_PHASES: Int = 64
        private const val MAX_TIMING_PHASE_ACCUMULATOR: Int = 512
        private const val MAX_CONTRACT_VERDICTS: Int = 256
        private const val MAX_CONTRACT_VERDICT_ACCUMULATOR: Int = 1024
        private const val MAX_BREADCRUMBS: Int = 32
        private const val MAX_VIOLATED_REASON_IDS: Int = 5
        private const val CONSERVATIVE_REASON_PRIORITY: Int = 2
        private const val REASON_SOURCE_OTHER: Int = 1
        private const val REASON_SOURCE_CONTRACT: Int = 2
        private const val REASON_SOURCE_BOOT: Int = 3
        private const val REASON_SOURCE_BINDING: Int = 4

        private val COMPACT_JSON = Json {
            ignoreUnknownKeys = true
            encodeDefaults = true
        }

        private val PRETTY_JSON = Json {
            ignoreUnknownKeys = true
            encodeDefaults = true
            prettyPrint = true
        }

        private fun choiceSourcePriority(source: AdaptPolicy.Source): Int = when (source) {
            AdaptPolicy.Source.NONE -> 0
            AdaptPolicy.Source.STALE_LOCAL -> 1
            AdaptPolicy.Source.LOCAL -> 2
            AdaptPolicy.Source.BUNDLED -> 3
        }

        private fun saturatingAdd(a: Long, b: Long): Long {
            if (b <= 0L) return a
            return if (Long.MAX_VALUE - a < b) Long.MAX_VALUE else a + b
        }

        private fun stagePriority(stage: Stage): Int = when (stage) {
            Stage.INIT -> 0
            Stage.IDENTITY -> 1
            Stage.CACHE_LOOKUP -> 2
            Stage.SCAN -> 3
            Stage.DELIVERY -> 4
            Stage.BINDING -> 5
            Stage.OBSERVING -> 6
            Stage.COMPLETED -> 7
            Stage.DEGRADED -> 8
            Stage.FAILED -> 9
        }

        private fun outcomePriority(outcome: RecoveryOutcome): Int = when (outcome) {
            RecoveryOutcome.PENDING -> 0
            RecoveryOutcome.HEALTHY -> 1
            RecoveryOutcome.RECOVERED -> 2
            RecoveryOutcome.DEGRADED -> 3
            RecoveryOutcome.BOOT_GUARD_TRIPPED -> 4
            RecoveryOutcome.FAILED -> 5
            RecoveryOutcome.ROLLBACK_FAILED -> 6
        }

        /** 创建诊断摘要构造器。 */
        fun builder(runId: String = UUID.randomUUID().toString()): Builder = Builder(runId)

        /**
         * 反序列化诊断摘要：支持当前版本（[CURRENT_FORMAT_VERSION]）；
         * 若输入声明了未知更高版本或非法版本号（`<= 0` 或 `> CURRENT_FORMAT_VERSION`），抛出 [IllegalArgumentException]。
         */
        fun fromJson(json: String): DiagnosticSummary {
            val decoded = COMPACT_JSON.decodeFromString(serializer(), json)
            require(decoded.formatVersion in 1..CURRENT_FORMAT_VERSION) {
                "不支持的 DiagnosticSummary 格式版本：${decoded.formatVersion}（支持 1..$CURRENT_FORMAT_VERSION）"
            }
            return decoded
        }

        /** 尝试解析诊断摘要；遇格式损坏或不支持的版本号返回 `null`。 */
        fun parseIfSupported(json: String): DiagnosticSummary? = catchingNonFatalOrNull { fromJson(json) }

        /** 脱敏单行文本：委托至统一 [DiagnosticSanitizer] 并集脱敏引擎，并限制最大长度。 */
        fun redactText(raw: String, maxLen: Int = 256): String =
            DiagnosticSanitizer.redact(text = raw, maxChars = maxLen, preserveLineBreaks = false)

        /** 汇总多条诊断摘要的运行健康率、恢复率、降级与未知原因占比。 */
        fun aggregate(summaries: Collection<DiagnosticSummary>): AggregateMetrics {
            val total = summaries.size
            if (total == 0) {
                return AggregateMetrics(
                    totalRuns = 0,
                    healthyRatio = 0.0,
                    recoveredRatio = 0.0,
                    repeatedRecoveryCount = 0,
                    degradedCount = 0,
                    unknownReasonRatio = 0.0,
                    phaseTotalMs = emptyMap(),
                )
            }
            var healthy = 0
            var recovered = 0
            var degraded = 0
            var unknownReasons = 0
            val recoveryByKey = LinkedHashMap<String, Int>()
            val phases = LinkedHashMap<String, Long>()
            for (s in summaries) {
                when (s.recoveryOutcome) {
                    RecoveryOutcome.HEALTHY -> healthy++
                    RecoveryOutcome.RECOVERED -> {
                        recovered++
                        val key = "${s.hostPackage}:${s.hostVersionCode}:${s.catalogFingerprint}"
                        recoveryByKey[key] = (recoveryByKey[key] ?: 0) + 1
                    }
                    RecoveryOutcome.DEGRADED, RecoveryOutcome.ROLLBACK_FAILED, RecoveryOutcome.BOOT_GUARD_TRIPPED -> {
                        degraded++
                        if (s.degradedReason.isBlank() && s.cacheMissReason.isBlank()) unknownReasons++
                    }
                    RecoveryOutcome.FAILED -> {
                        degraded++
                        if (s.degradedReason.isBlank() && s.cacheMissReason.isBlank()) unknownReasons++
                    }
                    RecoveryOutcome.PENDING -> {
                        if (s.cacheMissReason.isBlank() && s.degradedReason.isBlank()) unknownReasons++
                    }
                }
                for ((phase, ms) in s.timingPhasesMs) {
                    phases[phase] = (phases[phase] ?: 0L) + ms.coerceAtLeast(0L)
                }
            }
            val repeated = recoveryByKey.values.sumOf { count -> (count - 1).coerceAtLeast(0) }
            return AggregateMetrics(
                totalRuns = total,
                healthyRatio = healthy.toDouble() / total,
                recoveredRatio = recovered.toDouble() / total,
                repeatedRecoveryCount = repeated,
                degradedCount = degraded,
                unknownReasonRatio = unknownReasons.toDouble() / total,
                phaseTotalMs = phases,
            )
        }

        private fun deriveActionableHint(
            outcome: RecoveryOutcome,
            cacheMissReason: String,
            degradedReason: String,
        ): String = when (outcome) {
            RecoveryOutcome.HEALTHY -> "当前符号表与宿主构建完全匹配，无需额外操作。"
            RecoveryOutcome.RECOVERED -> "已完成本机重新适配并生效，建议后续将新版本纳入离线矩阵发布内置表。"
            RecoveryOutcome.BOOT_GUARD_TRIPPED -> "检测到连续冷启异常已自动停用 Hook，请导出诊断摘要反馈并在更新模块或关闭问题功能后重置熔断。"
            RecoveryOutcome.ROLLBACK_FAILED -> "热替换回滚未完整恢复，受影响功能已保持暂停态，请重启宿主进程恢复一致状态。"
            RecoveryOutcome.DEGRADED -> if (degradedReason.isNotEmpty()) {
                "已安全降级（$degradedReason），请检查宿主版本或更新模块规则。"
            } else {
                "部分符号未能安全绑定，已对受影响功能降级，请导出摘要排查。"
            }
            RecoveryOutcome.FAILED -> "本次适配未成功，请核对宿主安装包完整性与存储权限后重试。"
            RecoveryOutcome.PENDING -> if (cacheMissReason.isNotEmpty()) {
                "缓存未命中（$cacheMissReason），等待后台适配完成后自动热生效。"
            } else {
                "正在等待适配流程完成。"
            }
        }
    }
}
