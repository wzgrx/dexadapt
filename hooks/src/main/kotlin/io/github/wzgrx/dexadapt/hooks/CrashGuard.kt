package io.github.wzgrx.dexadapt.hooks

import io.github.wzgrx.dexadapt.runtime.DiagnosticSanitizer
import java.util.Collections
import java.util.IdentityHashMap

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
