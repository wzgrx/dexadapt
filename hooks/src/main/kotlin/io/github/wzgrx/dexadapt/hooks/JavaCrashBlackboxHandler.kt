package io.github.wzgrx.dexadapt.hooks

import io.github.wzgrx.dexadapt.runtime.DiagnosticSanitizer
import java.util.concurrent.atomic.AtomicReferenceArray

/**
 * 链式防覆盖 Java 未捕获异常黑匣子处理器：
 * - 两阶段 [install] + [ensureTopOfChain] 对抗 Bugly / Matrix / 宿主晚启动覆盖全局 Handler；
 * - 保存 初始委派与当前委派 并进行引用环路防递归检查，绝不出现链式死循环；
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
        synchronized(globalHandlerLock) {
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
    fun ensureTopOfChain(): Boolean = synchronized(globalHandlerLock) {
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
        synchronized(globalHandlerLock) {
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
        val snapshot = dispatchState
        if (!snapshot.installed) {
            // 第三方可能仍持有旧引用。卸载后只转交最初前任，不触碰记录与隔离状态。
            forwardMinimallyWithoutAllocation(t, e, snapshot.initial)
            return
        }
        val primary = snapshot.delegate?.takeIf { it !== this } ?: snapshot.initial
        val fallback = snapshot.initial?.takeIf { it !== primary && it !== this }
        val minimalTarget = fallback ?: primary
        if (e is VirtualMachineError) {
            forwardMinimallyWithoutAllocation(t, e, minimalTarget)
            return
        }

        var phase = PHASE_IDLE
        var tracked = false
        var ready = false
        try {
            val _ = crashStep {
                phase = readPhase()
                if (phase != PHASE_IDLE) return@crashStep
                writePhase(PHASE_RECORDING)
                tracked = true
                val _ = crashStep { recordBlackbox(t, e) }
                writePhase(PHASE_FORWARDING)
                ready = true
            }
        } finally {
            // 相位存储或记录抛出 VM 错误时，先用预分配的守卫转交原始崩溃，再传播错误。
            try {
                when (phase) {
                    PHASE_IDLE -> if (!ready) {
                        forwardMinimallyWithoutAllocation(t, e, minimalTarget)
                    } else if (primary != null && primary !== this) {
                        var delivered = false
                        try {
                            delivered = crashStep { primary.uncaughtException(t, e) }
                        } finally {
                            if (!delivered && fallback != null) forwardFallback(t, e, fallback)
                        }
                    }
                    PHASE_RECORDING, PHASE_FORWARDING -> if (fallback != null) forwardFallback(t, e, fallback)
                }
            } finally {
                if (tracked) {
                    val _ = crashStep { clearPhase() }
                }
            }
        }
    }

    /** 保留兜底标记直到最外层清理，避免代理先回流再抛错时重复投递。 */
    private fun forwardFallback(t: Thread, e: Throwable, fallback: Thread.UncaughtExceptionHandler) {
        var target: Thread.UncaughtExceptionHandler? = fallback
        try {
            val _ = crashStep {
                if (readPhase() == PHASE_FALLBACK) target = null else writePhase(PHASE_FALLBACK)
            }
        } finally {
            forwardMinimallyWithoutAllocation(t, e, target)
        }
    }

    /** 崩溃处理期间隔离二次故障，中断保留标志并继续上报，虚拟机错误仍向外传播。 */
    private inline fun crashStep(action: () -> Unit): Boolean = try {
        action()
        true
    } catch (vm: VirtualMachineError) {
        throw vm
    } catch (failure: Throwable) {
        if (failure is InterruptedException) Thread.currentThread().interrupt()
        false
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
            val _ = crashStep { target.uncaughtException(t, e) }
        } finally {
            slots.compareAndSet(claimed, t, null)
        }
    }

    private fun recordBlackbox(t: Thread, e: Throwable) {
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
    }

    companion object {
        private val globalHandlerLock = Any()
        private const val PHASE_IDLE = 0
        private const val PHASE_RECORDING = 1
        private const val PHASE_FORWARDING = 2
        private const val PHASE_FALLBACK = 3
        private const val MAX_CHAIN_HOPS = 16
        private const val MAX_MINIMAL_CONCURRENT_THREADS = 16
    }
}
