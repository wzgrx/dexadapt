package io.github.wzgrx.dexadapt.hooks

import io.github.wzgrx.dexadapt.io.AtomicFiles
import io.github.wzgrx.dexadapt.io.BoundedFileReads
import io.github.wzgrx.dexadapt.io.BoundedStateFile
import io.github.wzgrx.dexadapt.runtime.DiagnosticSanitizer
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.longOrNull
import java.io.File
import java.nio.file.Files
import java.util.Collections
import java.util.IdentityHashMap
import java.util.concurrent.CancellationException
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReferenceArray
import java.util.concurrent.locks.ReentrantLock

/**
 * 诊断日志与崩溃栈脱敏工具：
 * 委托至 `:runtime` 统一脱敏与有界异常堆栈格式化引擎 [DiagnosticSanitizer]，保留多行换行语义与全部公开入口签名。
 */
object DiagnosticRedact {
    /** 单次公开脱敏处理预算（防止畸形超大输入放大 CPU/内存开销）。 */
    private const val MAX_REDACT_CHARS: Int = 65_536

    /** 对任意文本（错误消息、堆栈、面包屑）执行确定性脱敏（保留换行）。 */
    fun redact(text: String): String =
        DiagnosticSanitizer.redact(text = text, maxChars = MAX_REDACT_CHARS, preserveLineBreaks = true)

    /** 直接有界格式化异常堆栈并逐段脱敏（限长防日志与 OOM 爆炸）。 */
    fun formatThrowable(throwable: Throwable, maxChars: Int = 16_384): String =
        DiagnosticSanitizer.formatThrowable(throwable = throwable, maxChars = maxChars)
}

/**
 * 持久化功能级 2-Strike 滑动窗口隔离存储（基于 `:core` [AtomicFiles]）：
 * - 在 [strikeWindowMs]（默认 15 分钟）内累计达到 [strikesToQuarantine]（默认 2 次）崩溃归因后，
 *   将该功能隔离 [quarantineDurationMs]（默认 6 小时），绝不连坐其他健康兄弟功能；
 * - 支持经由 [applyResetToken] 远端或手动一次性清除隔离态（同一 `resetToken` 幂等不重复清除）。
 */
class FeatureQuarantineStore(
    private val file: File,
    private val strikesToQuarantine: Int = DEFAULT_STRIKES,
    private val strikeWindowMs: Long = DEFAULT_STRIKE_WINDOW_MS,
    private val quarantineDurationMs: Long = DEFAULT_QUARANTINE_DURATION_MS,
    private val clockMs: () -> Long = System::currentTimeMillis,
) {
    init {
        require(strikesToQuarantine >= 1) { "strikesToQuarantine 必须 >= 1" }
        require(strikeWindowMs >= 0L) { "strikeWindowMs 不能为负" }
        require(quarantineDurationMs >= 0L) { "quarantineDurationMs 不能为负" }
    }

    data class FeatureRecord(
        val strikeTimestamps: List<Long> = emptyList(),
        val quarantinedUntilMs: Long = 0L,
        val lastReason: String = "",
    )

    data class StoreState(
        val appliedResetTokens: List<String> = emptyList(),
        val features: Map<String, FeatureRecord> = emptyMap(),
    )

    data class StrikeResult(
        val featureId: String,
        val strikesInWindow: Int,
        val quarantined: Boolean,
        val quarantinedUntilMs: Long,
    )

    private sealed class DiskReadResult {
        data object NotFound : DiskReadResult()
        data class Loaded(val state: StoreState) : DiskReadResult()
        data object Failed : DiskReadResult()
    }

    private val lock = ReentrantLock()
    @Volatile
    private var state: StoreState = when (val initial = readStateFromDisk()) {
        is DiskReadResult.Loaded -> initial.state
        DiskReadResult.NotFound, DiskReadResult.Failed -> StoreState()
    }

    private inline fun <T> withInstanceLock(block: () -> T): T {
        lock.lock()
        try {
            return block()
        } finally {
            lock.unlock()
        }
    }

    /** 查询功能当前是否处于隔离期（到期自动解除）。 */
    fun isQuarantined(featureId: String, nowMs: Long = clockMs()): Boolean = withInstanceLock {
        refreshFromDiskLocked()
        val rec = state.features[featureId] ?: return@withInstanceLock false
        rec.quarantinedUntilMs > nowMs
    }

    /** 返回当前所有仍在隔离期内的功能 ID 及解除时间戳。 */
    fun quarantinedFeatures(nowMs: Long = clockMs()): Map<String, Long> = withInstanceLock {
        refreshFromDiskLocked()
        state.features.mapNotNull { (id, rec) ->
            if (rec.quarantinedUntilMs > nowMs) id to rec.quarantinedUntilMs else null
        }.toMap()
    }

    /**
     * 记录一次模块功能归因崩溃，经有界共享截止时间锁（实例锁 + 路径锁 + 跨进程文件锁总等待严格不超过 [CRASH_LOCK_WAIT_MS]）
     * 执行跨进程读改写；磁盘读取失败时绝不用空状态覆盖历史记录。
     */
    fun recordStrike(featureId: String, reason: String, nowMs: Long = clockMs()): StrikeResult {
        val deadlineNanos = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(CRASH_LOCK_WAIT_MS)
        val cutoff = saturatingSub(nowMs, strikeWindowMs)
        val safeReason = DiagnosticSanitizer.redact(reason, maxChars = MAX_REASON_CHARS, preserveLineBreaks = false)
        val instanceLocked = try {
            val remNanos = deadlineNanos - System.nanoTime()
            if (remNanos <= 0L) false else lock.tryLock(remNanos, TimeUnit.NANOSECONDS)
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            throw e
        }
        if (instanceLocked) {
            try {
                var result: StrikeResult? = null
                val executed = if (deadlineNanos - System.nanoTime() > 0L) {
                    withStoreLockUntil(deadlineNanos) {
                        val latest = when (val disk = readStateFromDisk()) {
                            is DiskReadResult.Loaded -> disk.state
                            DiskReadResult.NotFound -> StoreState()
                            DiskReadResult.Failed -> {
                                // 读取失败时终止本次读改写，避免用空状态覆写磁盘历史隔离与 reset token
                                return@withStoreLockUntil
                            }
                        }
                        val prev = latest.features[featureId]
                        val recent = (prev?.strikeTimestamps.orEmpty().filter { it >= cutoff } + nowMs).takeLast(MAX_STRIKE_HISTORY)
                        val shouldQuarantine = recent.size >= strikesToQuarantine
                        val targetUntil = saturatingAdd(nowMs, quarantineDurationMs)
                        val until = if (shouldQuarantine) maxOf(prev?.quarantinedUntilMs ?: 0L, targetUntil) else (prev?.quarantinedUntilMs ?: 0L)
                        val updated = LinkedHashMap(latest.features)
                        updated[featureId] = FeatureRecord(
                            strikeTimestamps = recent,
                            quarantinedUntilMs = until,
                            lastReason = safeReason,
                        )
                        val candidate = latest.copy(features = updated)
                        val persisted = persistBoundedLocked(candidate, nowMs)
                        if (persisted != null) {
                            state = persisted
                        }
                        result = StrikeResult(
                            featureId = featureId,
                            strikesInWindow = recent.size,
                            quarantined = until > nowMs,
                            quarantinedUntilMs = until,
                        )
                    }
                } else {
                    false
                }
                val committed = result
                if (executed && committed != null) {
                    return committed
                }
                return computeFallbackStrike(state, featureId, cutoff, nowMs)
            } finally {
                lock.unlock()
            }
        }
        // 崩溃期未能在有界预算内获取实例锁时，基于 @Volatile 内存快照尽力计算返回而不卡死崩溃链
        return computeFallbackStrike(state, featureId, cutoff, nowMs)
    }

    private fun computeFallbackStrike(
        snapshot: StoreState,
        featureId: String,
        cutoff: Long,
        nowMs: Long,
    ): StrikeResult {
        val prev = snapshot.features[featureId]
        val recent = (prev?.strikeTimestamps.orEmpty().filter { it >= cutoff } + nowMs).takeLast(MAX_STRIKE_HISTORY)
        val shouldQuarantine = recent.size >= strikesToQuarantine
        val until = if (shouldQuarantine) maxOf(prev?.quarantinedUntilMs ?: 0L, saturatingAdd(nowMs, quarantineDurationMs)) else (prev?.quarantinedUntilMs ?: 0L)
        return StrikeResult(
            featureId = featureId,
            strikesInWindow = recent.size,
            quarantined = until > nowMs,
            quarantinedUntilMs = until,
        )
    }

    /** 手动解除单个功能的隔离状态（先落盘再更新内存态）。 */
    fun clearFeature(featureId: String): Boolean = withInstanceLock {
        var cleared = false
        val _ = withStoreLock(maxWaitMs = 0L) {
            val latest = when (val disk = readStateFromDisk()) {
                is DiskReadResult.Loaded -> disk.state
                DiskReadResult.NotFound -> {
                    state = StoreState()
                    return@withStoreLock
                }
                DiskReadResult.Failed -> return@withStoreLock
            }
            if (featureId !in latest.features) {
                state = latest
                return@withStoreLock
            }
            val updated = LinkedHashMap(latest.features)
            val _ = updated.remove(featureId)
            val persisted = persistBoundedLocked(latest.copy(features = updated), clockMs())
            if (persisted != null) {
                state = persisted
                cleared = true
            }
        }
        cleared
    }

    /**
     * 消费一个远端/配置下发的 [resetToken]：若该令牌尚未使用过，先原子落盘清空所有功能的隔离与违规计数并记录令牌，
     * 成功后再提交内存态并返回 `true`；重复收到同一令牌返回 `false`（幂等）。
     */
    fun applyResetToken(resetToken: String): Boolean {
        val clean = resetToken.trim()
        if (clean.isEmpty()) return false
        return withInstanceLock {
            var applied = false
            val _ = withStoreLock(maxWaitMs = 0L) {
                val latest = when (val disk = readStateFromDisk()) {
                    is DiskReadResult.Loaded -> disk.state
                    DiskReadResult.NotFound -> StoreState()
                    DiskReadResult.Failed -> return@withStoreLock
                }
                if (clean in latest.appliedResetTokens) {
                    state = latest
                    return@withStoreLock
                }
                val tokens = (latest.appliedResetTokens + clean).takeLast(MAX_RESET_TOKENS)
                val persisted = persistBoundedLocked(StoreState(appliedResetTokens = tokens, features = emptyMap()), clockMs())
                if (persisted != null) {
                    state = persisted
                    applied = true
                }
            }
            applied
        }
    }

    private fun refreshFromDiskLocked() {
        when (val disk = readStateFromDisk()) {
            is DiskReadResult.Loaded -> state = disk.state
            DiskReadResult.NotFound -> state = StoreState()
            DiskReadResult.Failed -> {
                // IO 或解析失败时保留现有内存快照，绝不覆写为空态
            }
        }
    }

    private fun withStoreLockUntil(deadlineNanos: Long, block: () -> Unit): Boolean {
        return try {
            val parent = file.parentFile?.toPath()
            if (parent != null && Files.exists(parent) && Files.isSymbolicLink(parent)) return false
            BoundedStateFile.withFileLockUntil(file, deadlineNanos = deadlineNanos) {
                block()
                true
            } ?: false
        } catch (e: CancellationException) {
            throw e
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            throw e
        } catch (e: VirtualMachineError) {
            throw e
        } catch (_: Exception) {
            false
        } catch (_: LinkageError) {
            false
        }
    }

    private fun withStoreLock(maxWaitMs: Long, block: () -> Unit): Boolean {
        return try {
            val parent = file.parentFile?.toPath()
            if (parent != null && Files.exists(parent) && Files.isSymbolicLink(parent)) return false
            BoundedStateFile.withFileLock(file, maxWaitMs = maxWaitMs) {
                block()
                true
            } ?: false
        } catch (e: CancellationException) {
            throw e
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            throw e
        } catch (e: VirtualMachineError) {
            throw e
        } catch (_: Exception) {
            false
        } catch (_: LinkageError) {
            false
        }
    }

    private fun readStateFromDisk(): DiskReadResult {
        val path = file.toPath()
        if (Files.isSymbolicLink(path)) return DiskReadResult.Failed
        if (!Files.exists(path)) return DiskReadResult.NotFound
        if (!Files.isRegularFile(path)) return DiskReadResult.Failed
        return try {
            val raw = BoundedFileReads.readUtf8(file, MAX_STORE_BYTES)
            // 刚创建的 0 字节空文件（如 createTempFile/newFile）视为尚未初始化；非空空白或损坏 JSON 视为读取失败
            if (raw.isEmpty()) return DiskReadResult.NotFound
            if (raw.isBlank()) return DiskReadResult.Failed
            val root = json.parseToJsonElement(raw).jsonObject
            val tokens = (root["appliedResetTokens"] as? JsonArray)
                ?.mapNotNull { (it as? JsonPrimitive)?.contentOrNull }
                ?.takeLast(MAX_RESET_TOKENS)
                .orEmpty()
            val featuresObj = root["features"] as? JsonObject
            val features = LinkedHashMap<String, FeatureRecord>()
            if (featuresObj != null) {
                for ((id, elem) in featuresObj) {
                    val obj = elem as? JsonObject ?: continue
                    val strikes = (obj["strikeTimestamps"] as? JsonArray)
                        ?.mapNotNull { (it as? JsonPrimitive)?.longOrNull }
                        ?.takeLast(MAX_STRIKE_HISTORY)
                        .orEmpty()
                    val until = (obj["quarantinedUntilMs"] as? JsonPrimitive)?.longOrNull ?: 0L
                    val reason = (obj["lastReason"] as? JsonPrimitive)?.contentOrNull.orEmpty().take(MAX_REASON_CHARS)
                    features[id] = FeatureRecord(strikes, until, reason)
                }
            }
            DiskReadResult.Loaded(StoreState(tokens, features))
        } catch (e: CancellationException) {
            throw e
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            throw e
        } catch (e: VirtualMachineError) {
            throw e
        } catch (_: Exception) {
            DiskReadResult.Failed
        } catch (_: LinkageError) {
            DiskReadResult.Failed
        }
    }

    private fun persistBoundedLocked(candidate: StoreState, nowMs: Long): StoreState? {
        return try {
            if (Files.isSymbolicLink(file.toPath())) return null
            val bounded = enforceStoreBudget(candidate, nowMs)
            val payload = encodeStateJson(bounded)
            if (payload.toByteArray(Charsets.UTF_8).size.toLong() > MAX_STORE_BYTES) {
                return null
            }
            AtomicFiles.writeText(file, payload, fsync = true)
            bounded
        } catch (e: CancellationException) {
            throw e
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            throw e
        } catch (e: VirtualMachineError) {
            throw e
        } catch (_: Exception) {
            null
        } catch (_: LinkageError) {
            null
        }
    }

    /** 严格裁剪功能数量、历史长度与总 UTF-8 字节数，绝不落盘超出自身读取上限 [MAX_STORE_BYTES] 的文件。 */
    private fun enforceStoreBudget(candidate: StoreState, nowMs: Long): StoreState {
        val tokens = candidate.appliedResetTokens.takeLast(MAX_RESET_TOKENS)
        val sortedEntries = candidate.features.entries
            .map { (id, rec) ->
                id to FeatureRecord(
                    strikeTimestamps = rec.strikeTimestamps.takeLast(MAX_STRIKE_HISTORY),
                    quarantinedUntilMs = rec.quarantinedUntilMs,
                    lastReason = rec.lastReason.take(MAX_REASON_CHARS),
                )
            }
            // 保留活跃隔离及最近发生故障的功能，优先淘汰已过期且最久远条目
            .sortedWith(
                compareByDescending<Pair<String, FeatureRecord>> { (_, rec) -> rec.quarantinedUntilMs > nowMs }
                    .thenByDescending { (_, rec) -> rec.strikeTimestamps.maxOrNull() ?: rec.quarantinedUntilMs }
                    .thenBy { (id, _) -> id },
            )
            .take(MAX_FEATURES)
            .toMutableList()

        while (true) {
            val map = LinkedHashMap<String, FeatureRecord>(sortedEntries.size)
            for ((id, rec) in sortedEntries) {
                map[id] = rec
            }
            val trial = StoreState(appliedResetTokens = tokens, features = map)
            val bytes = encodeStateJson(trial).toByteArray(Charsets.UTF_8).size.toLong()
            if (bytes <= MAX_STORE_BYTES || sortedEntries.isEmpty()) {
                return trial
            }
            // 超出字节预算时按确定性淘汰末尾最旧条目
            val _ = sortedEntries.removeAt(sortedEntries.lastIndex)
        }
    }

    private fun encodeStateJson(s: StoreState): String {
        val obj = buildJsonObject {
            if (s.appliedResetTokens.isNotEmpty()) {
                put("appliedResetTokens", buildJsonArray { s.appliedResetTokens.forEach { add(JsonPrimitive(it)) } })
            }
            put(
                "features",
                buildJsonObject {
                    for ((id, rec) in s.features.toSortedMap()) {
                        put(
                            id,
                            buildJsonObject {
                                put("strikeTimestamps", buildJsonArray { rec.strikeTimestamps.forEach { add(JsonPrimitive(it)) } })
                                put("quarantinedUntilMs", JsonPrimitive(rec.quarantinedUntilMs))
                                if (rec.lastReason.isNotEmpty()) put("lastReason", JsonPrimitive(rec.lastReason))
                            },
                        )
                    }
                },
            )
        }
        return obj.toString()
    }

    companion object {
        const val DEFAULT_STRIKES = 2
        const val DEFAULT_STRIKE_WINDOW_MS = 15L * 60_000L
        const val DEFAULT_QUARANTINE_DURATION_MS = 6L * 3600_000L
        private const val MAX_STRIKE_HISTORY = 16
        private const val MAX_RESET_TOKENS = 32
        private const val MAX_FEATURES = 256
        private const val MAX_REASON_CHARS = 300
        private const val MAX_STORE_BYTES = 512L * 1024L
        private const val CRASH_LOCK_WAIT_MS = 250L
        private val json = Json { prettyPrint = false; ignoreUnknownKeys = true; encodeDefaults = false }

        private fun saturatingAdd(a: Long, b: Long): Long {
            if (b <= 0L) return a
            return if (Long.MAX_VALUE - a < b) Long.MAX_VALUE else a + b
        }

        private fun saturatingSub(a: Long, b: Long): Long {
            if (b <= 0L) return a
            return if (a < Long.MIN_VALUE + b) Long.MIN_VALUE else a - b
        }
    }
}

/**
 * 宿主崩溃四级归因引擎（支持 `HOST_CALL_BOUNDARY` 栈帧截断 + R8 `ClassLoader` 归因）：
 * - 当异常发生在 [SafeHook.HOST_CALL_BOUNDARY] 之下（即宿主原方法在 `proceed()` 内部崩溃），
 *   严格截断堆栈并归类为 [AttributionLevel.HOST_OR_UNKNOWN]，绝不因宿主自身异常错杀模块功能！
 */
object CrashGuard {
    /** 四级崩溃归因等级。 */
    enum class AttributionLevel {
        /** 崩溃栈位于 `HOST_CALL_BOUNDARY` 之上的帧中直接命中模块类加载器定义的类。 */
        DIRECT_STACK,
        /** 栈帧未直接暴露模块帧且未穿越 `HOST_CALL_BOUNDARY`，但崩溃线程存在活跃 Hook 帧。 */
        ACTIVE_HOOK_IN_FLIGHT,
        /** 崩溃发生在模块最近面包屑窗口（默认 3 秒）内，仅作疑似诊断记录、不自动隔离。 */
        RECENT_BREADCRUMB_SUSPECT,
        /** 源自宿主自身代码（包括位于 `HOST_CALL_BOUNDARY` 之下的宿主原方法）或完全无关线程。 */
        HOST_OR_UNKNOWN,
    }

    /** 最近一条模块行为面包屑（用于第 3 级疑似诊断）。 */
    data class Breadcrumb(
        val featureId: String,
        val detail: String,
        val timestampMs: Long,
    )

    /** 崩溃归因结论。 */
    data class Attribution(
        val level: AttributionLevel,
        val featureId: String?,
        val symbolId: String?,
        val moduleFrame: String?,
        val crossedHostBoundary: Boolean,
        val activeFrames: List<ActiveHookStack.Frame>,
        val redactedSummary: String,
    ) {
        /** 仅高确定性的模块直接栈或活跃 Hook 归因才计入功能自动隔离，避免误杀。 */
        val shouldQuarantine: Boolean
            get() = featureId != null && (level == AttributionLevel.DIRECT_STACK || level == AttributionLevel.ACTIVE_HOOK_IN_FLIGHT)
    }

    const val DEFAULT_BREADCRUMB_WINDOW_MS = 3_000L

    /** 运行时 SafeHook 真实类名（R8 混淆后自动匹配混淆名，绝不硬编码明文包名）。 */
    private val SAFE_HOOK_CLASS_NAME: String = SafeHook::class.java.name

    /**
     * 对一次未捕获异常执行四级归因与 `HOST_CALL_BOUNDARY` 截断。
     */
    fun attribute(
        thread: Thread,
        throwable: Throwable,
        moduleClassLoader: ClassLoader,
        activeStack: ActiveHookStack? = null,
        recentBreadcrumb: Breadcrumb? = null,
        breadcrumbWindowMs: Long = DEFAULT_BREADCRUMB_WINDOW_MS,
        nowMs: Long = System.currentTimeMillis(),
        boundaryClassName: String = SafeHook.HOST_CALL_BOUNDARY,
    ): Attribution {
        val activeFrames = activeStack?.snapshot(thread).orEmpty()
        val boundaries = buildBoundarySet(boundaryClassName)
        val (aboveBoundary, crossedBoundary) = collectFramesBeforeHostBoundary(throwable, boundaries)
        val redactedSummary = DiagnosticRedact.redact("${throwable.javaClass.name}: ${throwable.message.orEmpty()}")
        return classifyFrames(
            aboveBoundary = aboveBoundary,
            crossedBoundary = crossedBoundary,
            moduleClassLoader = moduleClassLoader,
            activeFrames = activeFrames,
            recentBreadcrumb = recentBreadcrumb,
            breadcrumbWindowMs = breadcrumbWindowMs,
            nowMs = nowMs,
            boundaries = boundaries,
            redactedSummary = redactedSummary,
        )
    }

    /**
     * 对任意线程堆栈快照（如 ANR 主线程堆栈）执行与崩溃一致的 `HOST_CALL_BOUNDARY` 截断与 R8 混淆免疫归因。
     */
    fun attributeStackTrace(
        stackTrace: Array<StackTraceElement>,
        moduleClassLoader: ClassLoader,
        activeFrames: List<ActiveHookStack.Frame> = emptyList(),
        recentBreadcrumb: Breadcrumb? = null,
        breadcrumbWindowMs: Long = DEFAULT_BREADCRUMB_WINDOW_MS,
        nowMs: Long = System.currentTimeMillis(),
        boundaryClassName: String = SafeHook.HOST_CALL_BOUNDARY,
        summary: String = "thread_stack_sample",
    ): Attribution {
        val boundaries = buildBoundarySet(boundaryClassName)
        val aboveBoundary = ArrayList<StackTraceElement>(stackTrace.size)
        var crossed = false
        for (el in stackTrace) {
            if (matchesBoundary(el.className, boundaries)) {
                crossed = true
                break
            }
            aboveBoundary.add(el)
        }
        return classifyFrames(
            aboveBoundary = aboveBoundary,
            crossedBoundary = crossed,
            moduleClassLoader = moduleClassLoader,
            activeFrames = activeFrames,
            recentBreadcrumb = recentBreadcrumb,
            breadcrumbWindowMs = breadcrumbWindowMs,
            nowMs = nowMs,
            boundaries = boundaries,
            redactedSummary = DiagnosticRedact.redact(summary),
        )
    }

    private fun buildBoundarySet(boundaryClassName: String): Set<String> {
        val registered = SafeHook.hostCallBoundaries()
        return if (boundaryClassName in registered) registered else registered + boundaryClassName
    }

    private fun matchesBoundary(className: String, boundaries: Set<String>): Boolean =
        boundaries.any { b -> className == b || className.startsWith("$b$") }

    private fun isSafeHookInternalClass(className: String): Boolean =
        className == SAFE_HOOK_CLASS_NAME || className.startsWith("$SAFE_HOOK_CLASS_NAME$")

    private fun classifyFrames(
        aboveBoundary: List<StackTraceElement>,
        crossedBoundary: Boolean,
        moduleClassLoader: ClassLoader,
        activeFrames: List<ActiveHookStack.Frame>,
        recentBreadcrumb: Breadcrumb?,
        breadcrumbWindowMs: Long,
        nowMs: Long,
        boundaries: Set<String>,
        redactedSummary: String,
    ): Attribution {
        val topActive = activeFrames.lastOrNull()

        // 1. DIRECT_STACK：在 HOST_CALL_BOUNDARY 之上的调用帧中直接命中模块 ClassLoader
        val directModuleFrame = aboveBoundary.firstOrNull { frame ->
            val cls = frame.className
            !matchesBoundary(cls, boundaries) &&
                !isSafeHookInternalClass(cls) &&
                ActiveHookStack.isModuleClass(cls, moduleClassLoader)
        }

        if (directModuleFrame != null) {
            return Attribution(
                level = AttributionLevel.DIRECT_STACK,
                featureId = topActive?.featureId,
                symbolId = topActive?.symbolId,
                moduleFrame = directModuleFrame.toString(),
                crossedHostBoundary = crossedBoundary,
                activeFrames = activeFrames,
                redactedSummary = redactedSummary,
            )
        }

        // 若堆栈命中了 HOST_CALL_BOUNDARY 且在边界之上未发现模块自身异常帧，说明异常源自宿主原方法内部：绝不错杀模块！
        if (crossedBoundary) {
            return Attribution(
                level = AttributionLevel.HOST_OR_UNKNOWN,
                featureId = null,
                symbolId = null,
                moduleFrame = null,
                crossedHostBoundary = true,
                activeFrames = activeFrames,
                redactedSummary = redactedSummary,
            )
        }

        // 2. ACTIVE_HOOK_IN_FLIGHT：未穿越宿主边界且当前线程仍有活跃 Hook 帧
        if (topActive != null) {
            return Attribution(
                level = AttributionLevel.ACTIVE_HOOK_IN_FLIGHT,
                featureId = topActive.featureId,
                symbolId = topActive.symbolId,
                moduleFrame = null,
                crossedHostBoundary = false,
                activeFrames = activeFrames,
                redactedSummary = redactedSummary,
            )
        }

        // 3. RECENT_BREADCRUMB_SUSPECT：3 秒内存在模块高危面包屑
        if (recentBreadcrumb != null && nowMs - recentBreadcrumb.timestampMs in 0..breadcrumbWindowMs) {
            return Attribution(
                level = AttributionLevel.RECENT_BREADCRUMB_SUSPECT,
                featureId = recentBreadcrumb.featureId,
                symbolId = null,
                moduleFrame = null,
                crossedHostBoundary = false,
                activeFrames = emptyList(),
                redactedSummary = redactedSummary,
            )
        }

        // 4. HOST_OR_UNKNOWN
        return Attribution(
            level = AttributionLevel.HOST_OR_UNKNOWN,
            featureId = null,
            symbolId = null,
            moduleFrame = null,
            crossedHostBoundary = false,
            activeFrames = emptyList(),
            redactedSummary = redactedSummary,
        )
    }

    /**
     * 遍历异常链提取位于已注册宿主调用边界之上的栈帧（顶帧向下，遇到边界立即截断）：
     * - 当堆栈穿过 `ChainCall` 或无 Lambda 桥接边界时，边界之前的帧属于宿主原方法内部抛出的栈，边界之后才是 Hook 调用方。
     * - 因此只在截断前（顶部到边界之间）检查模块帧：若顶部全是宿主代码直到遇见边界，说明崩溃发生在宿主原方法内部。
     */
    private fun collectFramesBeforeHostBoundary(
        throwable: Throwable,
        boundaries: Set<String>,
    ): Pair<List<StackTraceElement>, Boolean> {
        val frames = ArrayList<StackTraceElement>()
        var crossed = false
        val seen = Collections.newSetFromMap(IdentityHashMap<Throwable, Boolean>())
        var cur: Throwable? = throwable
        while (cur != null && seen.add(cur)) {
            for (el in cur.stackTrace) {
                if (matchesBoundary(el.className, boundaries)) {
                    crossed = true
                    return frames to true
                }
                frames.add(el)
            }
            cur = cur.cause
        }
        return frames to crossed
    }
}

/**
 * 链式防覆盖 Java 未捕获异常黑匣子处理器：
 * - 两阶段 [install] + [ensureTopOfChain] 对抗 Bugly / Matrix / 宿主晚启动覆盖全局 Handler；
 * - 保存 [initialPrevious] 与 [currentDelegate] 并进行引用环路防递归检查，绝不出现链式死循环；
 * - 崩溃时执行四级归因、脱敏记录黑匣子、按策略写入 [FeatureQuarantineStore] 后再原样回放前任 Handler。
 */
class JavaCrashBlackboxHandler(
    private val moduleClassLoader: ClassLoader,
    private val activeStack: ActiveHookStack? = null,
    private val quarantineStore: FeatureQuarantineStore? = null,
    private val recentBreadcrumbProvider: () -> CrashGuard.Breadcrumb? = { null },
    private val onBlackboxRecord: (BlackboxRecord) -> Unit = {},
    private val clockMs: () -> Long = System::currentTimeMillis,
    private val getDefaultHandler: () -> Thread.UncaughtExceptionHandler? = Thread::getDefaultUncaughtExceptionHandler,
    private val setDefaultHandler: (Thread.UncaughtExceptionHandler?) -> Unit = Thread::setDefaultUncaughtExceptionHandler,
) : Thread.UncaughtExceptionHandler {

    /** 崩溃黑匣子脱敏快照记录。 */
    data class BlackboxRecord(
        val threadName: String,
        val attribution: CrashGuard.Attribution,
        val quarantinedNow: Boolean,
        val redactedStackTrace: String,
        val timestampMs: Long,
    )

    private val lock = Any()

    @Volatile
    internal var dispatchState: CrashDispatchState = CrashDispatchState.UNINSTALLED
        private set

    // 线程局部重入相位存储（允许内部单测注入初始化 OOM 故障以验证外层必转发原异常）
    private val dispatchPhase = ThreadLocal<Int>()
    // 预分配零堆分配的最小转发路径线程守卫（专用于 VME 与 ThreadLocal 不可用场景，彻底杜绝环路递归与二次分配）
    private val minimalForwardThreads = AtomicReferenceArray<Thread>(MAX_MINIMAL_CONCURRENT_THREADS)
    @Volatile
    internal var testPhaseStore: PhaseStore? = null

    internal interface PhaseStore {
        fun get(): Int
        fun set(phase: Int)
        fun remove()
    }

    private fun readPhase(): Int {
        val custom = testPhaseStore
        return if (custom != null) custom.get() else (dispatchPhase.get() ?: PHASE_IDLE)
    }

    private fun writePhase(phase: Int) {
        val custom = testPhaseStore
        if (custom != null) custom.set(phase) else dispatchPhase.set(phase)
    }

    private fun clearPhase() {
        val custom = testPhaseStore
        if (custom != null) custom.remove() else dispatchPhase.remove()
    }

    /** 第一阶段安装：挂接为当前全局默认异常处理器。 */
    fun install() {
        synchronized(lock) {
            val current = dispatchState
            if (current.installed) {
                ensureTopOfChainLocked()
                return
            }
            val prev = getDefaultHandler()
            val safePrev = if (prev != null && !containsSelfInChain(prev)) prev else current.initial
            dispatchState = CrashDispatchState(
                installed = true,
                initial = safePrev,
                delegate = safePrev,
                generation = current.generation + 1L,
            )
            setDefaultHandler(this)
        }
    }

    /**
     * 第二阶段防覆盖保活（建议在 `Application.onCreate` 之后调用）：
     * 若宿主晚启动的 SDK（如 Bugly / Matrix）覆写了全局默认处理器，将其纳入代理链并重新置顶自己。
     */
    fun ensureTopOfChain(): Boolean = synchronized(lock) {
        if (!dispatchState.installed) {
            install()
            return@synchronized true
        }
        ensureTopOfChainLocked()
    }

    private fun ensureTopOfChainLocked(): Boolean {
        val top = getDefaultHandler()
        if (top === this) return false
        val current = dispatchState
        val nextDelegate = if (top != null && !containsSelfInChain(top)) top else current.delegate
        dispatchState = CrashDispatchState(
            installed = true,
            initial = current.initial,
            delegate = nextDelegate,
            generation = current.generation + 1L,
        )
        setDefaultHandler(this)
        return true
    }

    /** 仅对 DexAdapt 自身持有的处理器包装链做有界环路检测，不对第三方不透明处理器作反射假设。 */
    private fun containsSelfInChain(handler: Thread.UncaughtExceptionHandler): Boolean {
        var cur: Thread.UncaughtExceptionHandler? = handler
        var hops = 0
        while (cur != null && hops < MAX_CHAIN_HOPS) {
            if (cur === this) return true
            if (cur is JavaCrashBlackboxHandler) {
                val st = cur.dispatchState
                if (st.delegate === this || st.initial === this) return true
                cur = st.delegate
            } else {
                return false
            }
            hops++
        }
        return false
    }

    /** 卸载并恢复最初的前任处理器；若当前默认处理器已被其他组件接管，则绝不覆盖后来者。 */
    fun uninstall() {
        synchronized(lock) {
            val current = dispatchState
            if (!current.installed) return
            if (getDefaultHandler() === this) {
                setDefaultHandler(current.initial)
            }
            dispatchState = CrashDispatchState(
                installed = false,
                initial = current.initial,
                delegate = current.delegate,
                generation = current.generation + 1L,
            )
        }
    }

    override fun uncaughtException(t: Thread, e: Throwable) {
        // 1. 零分配原子读取代理快照，确定本次主代理与可信最初前任
        val snapshot = dispatchState
        val primaryDelegate = snapshot.delegate?.takeIf { it !== this }
        val initialHandler = snapshot.initial?.takeIf { it !== this }
        val fallbackDelegate = initialHandler?.takeIf { it !== primaryDelegate }
        val minimalTarget = initialHandler ?: primaryDelegate

        // 2. VirtualMachineError（OOM/StackOverflowError 等）：严格走零分配最小转发路径，不触碰可能分配的 ThreadLocal
        if (e is VirtualMachineError) {
            forwardMinimallyWithoutAllocation(t, e, minimalTarget)
            return
        }

        // 3. 将 ThreadLocal 状态管理与黑匣子记录全部纳入最外层保护区，确保任何异常（含 OOM）都必安全转发且不无限回流
        var previousPhase = PHASE_IDLE
        var phaseTracked = false
        var forwardTarget: Thread.UncaughtExceptionHandler? = minimalTarget
        var useMinimalGuard = false
        try {
            previousPhase = readPhase()
            when (previousPhase) {
                PHASE_IDLE -> {
                    writePhase(PHASE_RECORDING)
                    phaseTracked = true
                    recordBlackboxSafely(t, e)
                    try {
                        writePhase(PHASE_FORWARDING)
                        forwardTarget = primaryDelegate ?: initialHandler
                    } catch (_: Throwable) {
                        // 相位写回失败时启用零分配环路守卫，并统一转发至最小目标（initialHandler ?: primaryDelegate），绝不吞掉原始崩溃
                        forwardTarget = minimalTarget
                        useMinimalGuard = true
                    }
                }
                PHASE_RECORDING, PHASE_FORWARDING -> {
                    // 代理回调或记录期重入：跳过重复记录，且绝不再次调用同一主代理
                    writePhase(PHASE_FALLBACK)
                    phaseTracked = true
                    forwardTarget = fallbackDelegate
                }
                else -> {
                    // PHASE_FALLBACK 再次回流：立即停止递归
                    forwardTarget = null
                    return
                }
            }
        } catch (_: Throwable) {
            // 相位存储不可用（例如 ThreadLocal 初始化持续 OOM）：启用零分配环路守卫并统一转发至最小目标；
            // 已处于记录/转发阶段的重入仍遵守代理去重规则，绝不重复调用主代理。
            useMinimalGuard = true
            forwardTarget = when (previousPhase) {
                PHASE_IDLE -> minimalTarget
                PHASE_RECORDING, PHASE_FORWARDING -> fallbackDelegate
                else -> null
            }
        } finally {
            val target = forwardTarget
            try {
                if (target != null && target !== this) {
                    if (useMinimalGuard) {
                        forwardMinimallyWithoutAllocation(t, e, target)
                    } else {
                        target.uncaughtException(t, e)
                    }
                }
            } finally {
                if (phaseTracked) {
                    try {
                        if (previousPhase == PHASE_IDLE) {
                            clearPhase()
                        } else {
                            writePhase(previousPhase)
                        }
                    } catch (_: Throwable) {
                        // 尽力清理线程状态，绝不覆盖原异常转发结果
                    }
                }
            }
        }
    }

    /**
     * 零堆分配最小转发路径：使用预分配线程槽检测同线程环路回流，
     * 既不触发 [ThreadLocal] 分配，也确保即使目标处理器回调自身也会在首跳立即终止递归。
     */
    private fun forwardMinimallyWithoutAllocation(
        t: Thread,
        e: Throwable,
        target: Thread.UncaughtExceptionHandler?,
    ) {
        if (target == null || target === this) return
        val slots = minimalForwardThreads
        val len = slots.length()
        for (i in 0 until len) {
            if (slots.get(i) === t) return
        }
        var claimed = -1
        for (i in 0 until len) {
            if (slots.compareAndSet(i, null, t)) {
                claimed = i
                break
            }
        }
        // 并发槽位全部耗尽时无法登记当前线程环路守卫，直接中止转发以杜绝无界递归 StackOverflowError
        if (claimed < 0) return
        try {
            target.uncaughtException(t, e)
        } finally {
            slots.compareAndSet(claimed, t, null)
        }
    }

    private fun recordBlackboxSafely(t: Thread, e: Throwable) {
        try {
            val now = clockMs()
            val rawBreadcrumb = recentBreadcrumbProvider()
            val safeBreadcrumb = rawBreadcrumb?.let { b ->
                CrashGuard.Breadcrumb(
                    featureId = DiagnosticSanitizer.redact(b.featureId, maxChars = 96, preserveLineBreaks = false),
                    detail = DiagnosticSanitizer.redact(b.detail, maxChars = 256, preserveLineBreaks = false),
                    timestampMs = b.timestampMs,
                )
            }
            val attr = CrashGuard.attribute(
                thread = t,
                throwable = e,
                moduleClassLoader = moduleClassLoader,
                activeStack = activeStack,
                recentBreadcrumb = safeBreadcrumb,
                nowMs = now,
            )
            var quarantinedNow = false
            if (attr.shouldQuarantine && quarantineStore != null) {
                val fid = attr.featureId
                if (fid != null) {
                    val res = quarantineStore.recordStrike(fid, attr.redactedSummary, now)
                    quarantinedNow = res.quarantined
                }
            }
            val safeThreadName = DiagnosticSanitizer.redact(t.name, maxChars = 128, preserveLineBreaks = false)
            val record = BlackboxRecord(
                threadName = safeThreadName,
                attribution = attr,
                quarantinedNow = quarantinedNow,
                redactedStackTrace = DiagnosticRedact.formatThrowable(e),
                timestampMs = now,
            )
            onBlackboxRecord(record)
        } catch (_: Throwable) {
            // 崩溃黑匣子边界：记录失败（含 OOM / 回调故障）绝不阻断最外层原异常链转发
        }
    }

    companion object {
        private const val PHASE_IDLE = 0
        private const val PHASE_RECORDING = 1
        private const val PHASE_FORWARDING = 2
        private const val PHASE_FALLBACK = 3
        private const val MAX_CHAIN_HOPS = 16
        private const val MAX_MINIMAL_CONCURRENT_THREADS = 16
    }
}
