package io.github.wzgrx.dexadapt.hooks

import io.github.wzgrx.dexadapt.io.AtomicFiles
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import java.io.File
import java.io.PrintWriter
import java.io.StringWriter
import java.nio.file.Files
import java.util.Collections
import java.util.IdentityHashMap
import java.util.concurrent.CancellationException

/**
 * 诊断日志与崩溃栈脱敏工具：
 * 在落盘或复制诊断包前剥离常见敏感凭据（Bearer Token、JWT、Cookie、Query 密钥参数、中国大陆手机号、邮箱等）。
 */
object DiagnosticRedact {
    private val JWT_REGEX = Regex("""eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}""")
    private val BEARER_REGEX = Regex("""(?i)(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}""")
    private val KV_SECRET_REGEX = Regex("""(?i)\b(token|access_token|refresh_token|access_key|secret|password|passwd|cookie|session|sessionid|authorization|auth|sid)\s*([=:])\s*([^\s,&;'"}\]]+)""")
    private val EMAIL_REGEX = Regex("""\b[A-Za-z0-9._%+-]{2,}@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b""")
    private val CN_PHONE_REGEX = Regex("""(?<!\d)1[3-9]\d{9}(?!\d)""")

    /** 对任意文本（错误消息、堆栈、面包屑）执行确定性脱敏。 */
    fun redact(text: String): String {
        if (text.isEmpty()) return text
        var out = JWT_REGEX.replace(text, "<redacted:jwt>")
        out = BEARER_REGEX.replace(out) { m -> "${m.groupValues[1]} <redacted:cred>" }
        out = KV_SECRET_REGEX.replace(out) { m -> "${m.groupValues[1]}${m.groupValues[2]}<redacted>" }
        out = EMAIL_REGEX.replace(out, "<redacted:email>")
        out = CN_PHONE_REGEX.replace(out, "<redacted:phone>")
        return out
    }

    /** 格式化异常堆栈并脱敏（限长防日志爆炸）。 */
    fun formatThrowable(throwable: Throwable, maxChars: Int = 16_384): String {
        val sw = StringWriter()
        throwable.printStackTrace(PrintWriter(sw))
        return redact(sw.toString()).take(maxChars)
    }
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

    private val lock = Any()
    private var state: StoreState = loadState()

    /** 查询功能当前是否处于隔离期（到期自动解除）。 */
    fun isQuarantined(featureId: String, nowMs: Long = clockMs()): Boolean = synchronized(lock) {
        val rec = state.features[featureId] ?: return@synchronized false
        rec.quarantinedUntilMs > nowMs
    }

    /** 返回当前所有仍在隔离期内的功能 ID 及解除时间戳。 */
    fun quarantinedFeatures(nowMs: Long = clockMs()): Map<String, Long> = synchronized(lock) {
        state.features.mapNotNull { (id, rec) ->
            if (rec.quarantinedUntilMs > nowMs) id to rec.quarantinedUntilMs else null
        }.toMap()
    }

    /** 记录一次模块功能归因崩溃，按滑动窗口 2-Strike 规则决定是否进入持久化隔离。 */
    fun recordStrike(featureId: String, reason: String, nowMs: Long = clockMs()): StrikeResult = synchronized(lock) {
        val cutoff = nowMs - strikeWindowMs
        val prev = state.features[featureId]
        val recent = prev?.strikeTimestamps.orEmpty().filter { it >= cutoff } + nowMs
        val shouldQuarantine = recent.size >= strikesToQuarantine
        val until = if (shouldQuarantine) maxOf(prev?.quarantinedUntilMs ?: 0L, nowMs + quarantineDurationMs) else (prev?.quarantinedUntilMs ?: 0L)
        val updated = LinkedHashMap(state.features)
        updated[featureId] = FeatureRecord(
            strikeTimestamps = recent.takeLast(MAX_STRIKE_HISTORY),
            quarantinedUntilMs = until,
            lastReason = DiagnosticRedact.redact(reason).take(300),
        )
        state = state.copy(features = updated)
        persistLocked()
        StrikeResult(
            featureId = featureId,
            strikesInWindow = recent.size,
            quarantined = until > nowMs,
            quarantinedUntilMs = until,
        )
    }

    /** 手动解除单个功能的隔离状态。 */
    fun clearFeature(featureId: String): Boolean = synchronized(lock) {
        if (featureId !in state.features) return@synchronized false
        val updated = LinkedHashMap(state.features)
        val _ = updated.remove(featureId)
        state = state.copy(features = updated)
        persistLocked()
        true
    }

    /**
     * 消费一个远端/配置下发的 [resetToken]：若该令牌尚未使用过，立即清空所有功能的隔离与违规计数并记录令牌，
     * 返回 `true`；重复收到同一令牌返回 `false`（幂等）。
     */
    fun applyResetToken(resetToken: String): Boolean {
        val clean = resetToken.trim()
        if (clean.isEmpty()) return false
        return synchronized(lock) {
            if (clean in state.appliedResetTokens) return@synchronized false
            val tokens = (state.appliedResetTokens + clean).takeLast(MAX_RESET_TOKENS)
            state = StoreState(appliedResetTokens = tokens, features = emptyMap())
            persistLocked()
            true
        }
    }

    private fun loadState(): StoreState {
        if (Files.isSymbolicLink(file.toPath()) || !file.isFile || file.length() !in 1..MAX_STORE_BYTES) return StoreState()
        return try {
            val root = json.parseToJsonElement(file.readText(Charsets.UTF_8)).jsonObject
            val tokens = (root["appliedResetTokens"] as? JsonArray)
                ?.mapNotNull { (it as? JsonPrimitive)?.contentOrNull }
                .orEmpty()
            val featuresObj = root["features"] as? JsonObject
            val features = LinkedHashMap<String, FeatureRecord>()
            if (featuresObj != null) {
                for ((id, elem) in featuresObj) {
                    val obj = elem as? JsonObject ?: continue
                    val strikes = (obj["strikeTimestamps"] as? JsonArray)
                        ?.mapNotNull { (it as? JsonPrimitive)?.longOrNull }
                        .orEmpty()
                    val until = (obj["quarantinedUntilMs"] as? JsonPrimitive)?.longOrNull ?: 0L
                    val reason = (obj["lastReason"] as? JsonPrimitive)?.contentOrNull.orEmpty()
                    features[id] = FeatureRecord(strikes, until, reason)
                }
            }
            StoreState(tokens, features)
        } catch (e: CancellationException) {
            throw e
        } catch (e: VirtualMachineError) {
            throw e
        } catch (_: Exception) {
            StoreState()
        }
    }

    private fun persistLocked() {
        try {
            val obj = buildJsonObject {
                if (state.appliedResetTokens.isNotEmpty()) {
                    put("appliedResetTokens", buildJsonArray { state.appliedResetTokens.forEach { add(JsonPrimitive(it)) } })
                }
                put(
                    "features",
                    buildJsonObject {
                        for ((id, rec) in state.features.toSortedMap()) {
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
            if (Files.isSymbolicLink(file.toPath())) return
            AtomicFiles.writeText(file, obj.toString(), fsync = true)
        } catch (e: CancellationException) {
            throw e
        } catch (e: VirtualMachineError) {
            throw e
        } catch (_: Throwable) {
            // 崩溃路径落盘失败绝不覆盖主异常
        }
    }

    companion object {
        const val DEFAULT_STRIKES = 2
        const val DEFAULT_STRIKE_WINDOW_MS = 15L * 60_000L
        const val DEFAULT_QUARANTINE_DURATION_MS = 6L * 3600_000L
        private const val MAX_STRIKE_HISTORY = 16
        private const val MAX_RESET_TOKENS = 32
        private const val MAX_STORE_BYTES = 512L * 1024L
        private val json = Json { prettyPrint = false; ignoreUnknownKeys = true; encodeDefaults = false }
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
    private var installed = false
    @Volatile
    private var initialPrevious: Thread.UncaughtExceptionHandler? = null
    @Volatile
    private var currentDelegate: Thread.UncaughtExceptionHandler? = null
    private val inDispatch = ThreadLocal.withInitial { false }

    /** 第一阶段安装：挂接为当前全局默认异常处理器。 */
    fun install() {
        synchronized(lock) {
            if (installed) {
                ensureTopOfChainLocked()
                return
            }
            val prev = getDefaultHandler()
            if (prev !== this) {
                initialPrevious = prev
                currentDelegate = prev
            }
            setDefaultHandler(this)
            installed = true
        }
    }

    /**
     * 第二阶段防覆盖保活（建议在 `Application.onCreate` 之后调用）：
     * 若宿主晚启动的 SDK（如 Bugly / Matrix）覆写了全局默认处理器，将其纳入代理链并重新置顶自己。
     */
    fun ensureTopOfChain(): Boolean = synchronized(lock) {
        if (!installed) {
            install()
            return@synchronized true
        }
        ensureTopOfChainLocked()
    }

    private fun ensureTopOfChainLocked(): Boolean {
        val top = getDefaultHandler()
        if (top === this) return false
        if (top != null && !containsSelfInChain(top)) {
            currentDelegate = top
        }
        setDefaultHandler(this)
        return true
    }

    private fun containsSelfInChain(handler: Thread.UncaughtExceptionHandler): Boolean {
        return handler === this
    }

    /** 卸载并恢复最初的前任处理器。 */
    fun uninstall() {
        synchronized(lock) {
            if (!installed) return
            if (getDefaultHandler() === this) {
                setDefaultHandler(initialPrevious)
            }
            installed = false
        }
    }

    override fun uncaughtException(t: Thread, e: Throwable) {
        // 防链式环路无限递归守卫
        if (inDispatch.get() == true) {
            val fallback = initialPrevious
            if (fallback != null && fallback !== this) {
                fallback.uncaughtException(t, e)
            }
            return
        }
        inDispatch.set(true)
        try {
            recordBlackboxSafely(t, e)
        } finally {
            val delegate = currentDelegate
            try {
                if (delegate != null && delegate !== this) {
                    delegate.uncaughtException(t, e)
                } else {
                    val initPrev = initialPrevious
                    if (initPrev != null && initPrev !== this) {
                        initPrev.uncaughtException(t, e)
                    }
                }
            } finally {
                inDispatch.remove()
            }
        }
    }

    private fun recordBlackboxSafely(t: Thread, e: Throwable) {
        try {
            val now = clockMs()
            val attr = CrashGuard.attribute(
                thread = t,
                throwable = e,
                moduleClassLoader = moduleClassLoader,
                activeStack = activeStack,
                recentBreadcrumb = recentBreadcrumbProvider(),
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
            val record = BlackboxRecord(
                threadName = t.name,
                attribution = attr,
                quarantinedNow = quarantinedNow,
                redactedStackTrace = DiagnosticRedact.formatThrowable(e),
                timestampMs = now,
            )
            onBlackboxRecord(record)
        } catch (_: Throwable) {
            // 黑匣子记录异常绝不阻断原异常链
        }
    }
}
