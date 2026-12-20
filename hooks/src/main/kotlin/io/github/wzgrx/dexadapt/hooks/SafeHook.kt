package io.github.wzgrx.dexadapt.hooks

import io.github.wzgrx.dexadapt.SymbolTable
import io.github.wzgrx.dexadapt.common.runDiagnosticCallback
import io.github.wzgrx.dexadapt.runtime.HookCircuitBreaker
import java.util.concurrent.CancellationException
import java.util.concurrent.CopyOnWriteArraySet
import java.util.concurrent.atomic.AtomicInteger

/** 只隔离模块内部操作。调用宿主、回退与向宿主抛出异常均须放在此边界之外。 */
internal inline fun <T> hookStepOrNull(block: () -> T): T? = try {
    block()
} catch (e: CancellationException) {
    throw e
} catch (e: InterruptedException) {
    Thread.currentThread().interrupt()
    throw e
} catch (e: VirtualMachineError) {
    throw e
} catch (_: Throwable) {
    null
}

/**
 * 生产级宿主安全 Hook 护盾（终结各业务仓逐行克隆 `SafeHook`）：
 * - [ChainCall] + [HostThrew] 零栈开销异常边界：精确区分“宿主原方法自身抛出的业务异常”与“模块 Hook 回调自身异常”，
 *   宿主异常原样透传且绝不误记为模块故障；
 * - [SkipHook] / [ThrowToHost] 控制流原语：允许 Hook 逻辑干净跳过干预或主动向宿主抛出预期异常而不触发熔断；
 * - [Circuit] 会话级连续故障快熔断器，并可无缝联动 `:runtime` 的 [HookCircuitBreaker] 与 [ActiveHookStack]；
 * - [sameHookValue] 无副作用值比对与 [HookEvidence] 生效遥测，区分“Hook 被调用”与“Hook 实际改变了参数/返回值”；
 * - [InstallRecorder] 事务化安装句柄记录器，支持部分安装失败自动逆序回滚。
 */
object SafeHook {
    /**
     * 堆栈归因截断边界类名：任何发生在 `ChainCall` 或已注册宿主边界桥接类之下的异常帧均源自宿主原方法内部，
     * `CrashGuard` 据此截断调用栈，绝不把宿主自身的崩溃误杀归因到外层等待 `proceed()` 的模块 Hook。
     */
    val HOST_CALL_BOUNDARY: String = ChainCall::class.java.name

    private val registeredHostBoundaries = CopyOnWriteArraySet<String>().apply {
        add(HOST_CALL_BOUNDARY)
    }

    /** 注册额外的无 Lambda 宿主调用边界运行时类名（兼容 R8 混淆后的实际类名）。 */
    fun registerHostCallBoundary(className: String) {
        if (className.isNotBlank()) {
            val _ = registeredHostBoundaries.add(className)
        }
    }

    /** 返回全部已注册的宿主调用边界类名快照。 */
    fun hostCallBoundaries(): Set<String> = registeredHostBoundaries.toSet()

    /** 零栈分配异常：仅用于向 [SafeHook] 标记该异常源自宿主原方法 `proceed()` 内部，必须原样重抛且不计模块失败。 */
    class HostThrew(val hostCause: Throwable) : RuntimeException(null, hostCause, false, false) {
        override fun fillInStackTrace(): Throwable = this
    }

    /** 零栈控制流异常：Hook 回调主动放弃干预，交由 [SafeHook] 放行宿主原方法（不计故障）。 */
    class SkipHook : RuntimeException(null, null, false, false) {
        override fun fillInStackTrace(): Throwable = this
    }

    /** 零栈控制流异常：Hook 回调有意向宿主调用方抛出指定异常 [target]（不计模块故障、不触发熔断）。 */
    class ThrowToHost(val target: Throwable) : RuntimeException(null, target, false, false) {
        override fun fillInStackTrace(): Throwable = this
    }

    /** 无 Lambda 宿主调用桥接接口：供各 Hook 框架适配层及外部自定义桥接在不引入额外 Lambda 栈帧的前提下穿透 [ChainCall] 边界。 */
    fun interface HostCallBridge {
        fun invokeHost(target: Any?, arg1: Any?, arg2: Any?): Any?
    }

    /**
     * 宿主原方法幂等单次调用边界：
     * 缓存首次 `proceed` 的返回值或异常，防止 Hook 回调或异常回退分支重复执行带副作用的宿主原方法。
     */
    class ChainCall private constructor(
        val thisObject: Any?,
        val args: List<Any?>,
        private val invokeOriginal: ((Any?, Array<Any?>?) -> Any?)?,
        private val bridge: HostCallBridge?,
        private val bridgeTarget: Any?,
    ) {
        constructor(
            thisObject: Any?,
            args: List<Any?>,
            invokeOriginal: (Any?, Array<Any?>?) -> Any?,
        ) : this(thisObject, args, invokeOriginal, null, null)

        internal constructor(
            thisObject: Any?,
            args: List<Any?>,
            bridge: HostCallBridge,
            bridgeTarget: Any?,
        ) : this(thisObject, args, null, bridge, bridgeTarget)

        private enum class CallState { NEW, INVOKING, RETURNED, THREW }

        private var callState: CallState = CallState.NEW
        private var cachedResult: Any? = null
        private var cachedError: Throwable? = null
        private var changedFlag = false

        val proceeded: Boolean get() = callState != CallState.NEW
        val changed: Boolean get() = changedFlag

        /** 显式标记本次 Hook 已对宿主行为/参数/状态产生了实际改变。 */
        fun markChanged() {
            changedFlag = true
        }

        /** 按原 `thisObject` 与原参数调用宿主原方法（幂等缓存）。 */
        fun proceed(): Any? = invokeOnce(thisObject, null, mutatedArgs = false)

        /** 按替换后的参数调用宿主原方法（自动记录行为变更）。 */
        fun proceed(newArgs: Array<Any?>): Any? = invokeOnce(thisObject, newArgs, mutatedArgs = true)

        /** 按替换后的 `thisObject`（及可选新参数）调用宿主原方法。 */
        fun proceedWith(newThis: Any?, newArgs: Array<Any?>? = null): Any? =
            invokeOnce(newThis, newArgs, mutatedArgs = newThis !== thisObject || newArgs != null)

        private fun invokeOnce(targetThis: Any?, targetArgs: Array<Any?>?, mutatedArgs: Boolean): Any? {
            when (callState) {
                CallState.RETURNED -> return cachedResult
                CallState.THREW -> throw HostThrew(cachedError ?: IllegalStateException("宿主异常终态缺失"))
                CallState.INVOKING -> throw IllegalStateException("ChainCall 禁止在原方法执行期间重入")
                CallState.NEW -> Unit
            }
            if (mutatedArgs) changedFlag = true
            callState = CallState.INVOKING
            return try {
                val out = if (bridge != null) {
                    bridge.invokeHost(bridgeTarget, targetThis, targetArgs)
                } else {
                    val fn = invokeOriginal ?: error("ChainCall 缺少原方法调用器")
                    fn(targetThis, targetArgs)
                }
                cachedResult = out
                callState = CallState.RETURNED
                out
            } catch (e: VirtualMachineError) {
                cachedError = e
                callState = CallState.THREW
                throw e
            } catch (t: Throwable) {
                cachedError = t
                callState = CallState.THREW
                throw HostThrew(t)
            }
        }

        /** 若尚未调用原方法则立即调用；若此前已调用则返回缓存结果或原样重抛宿主异常。 */
        internal fun fallbackOriginal(): Any? = when (callState) {
            CallState.NEW -> try {
                invokeOnce(thisObject, null, mutatedArgs = false)
            } catch (ht: HostThrew) {
                throw ht.hostCause
            }
            CallState.RETURNED -> cachedResult
            CallState.THREW -> throw cachedError ?: IllegalStateException("宿主异常终态缺失")
            CallState.INVOKING -> throw IllegalStateException("ChainCall 处于未完成的原方法调用状态")
        }

        /** 暴露已缓存的原方法结果（仅在 [proceeded] 且未抛异常时有效）。 */
        internal val originalResultIfCompleted: Any? get() = cachedResult
        internal val hasOriginalError: Boolean get() = callState == CallState.THREW

        companion object {
            /**
             * 供内部框架适配层（如 `LibXposedHooks.GuardedXposedChain`）共享同一 `HOST_CALL_BOUNDARY` 栈帧，
             * 即使经过 R8 混淆，`CrashGuard` 也能在 [HOST_CALL_BOUNDARY] 处精准截断宿主异常栈。
             */
            @JvmStatic
            internal fun invokeHostBoundary(call: () -> Any?): Any? = call()

            /**
             * 无 Lambda 宿主调用入口：确保异常栈同时经过 [HOST_CALL_BOUNDARY] 与已注册的 [HostCallBridge]，
             * 且在边界之上绝不残留任何模块 Lambda 或适配层包装帧。
             */
            @JvmStatic
            internal fun invokeHostThrough(bridge: HostCallBridge, target: Any?, arg1: Any?, arg2: Any?): Any? =
                bridge.invokeHost(target, arg1, arg2)

            /**
             * 公开无 Lambda 桥接工厂：供自定义 Hook 框架适配层构造穿越 [HOST_CALL_BOUNDARY] 的 [ChainCall]，
             * 避免外层 Lambda 栈帧落在宿主调用边界之上导致 `CrashGuard` 误归因。
             */
            @JvmStatic
            fun ofBridge(
                thisObject: Any?,
                args: List<Any?>,
                bridge: HostCallBridge,
                bridgeTarget: Any?,
            ): ChainCall = ChainCall(thisObject, args, bridge, bridgeTarget)

            /** 公开无 Lambda 宿主调用直通入口（供外部框架适配层在观察/旁路路径复用统一边界）。 */
            @JvmStatic
            fun invokeHost(bridge: HostCallBridge, target: Any?, arg1: Any?, arg2: Any?): Any? =
                bridge.invokeHost(target, arg1, arg2)
        }
    }

    /** 轻量会话级连续失败熔断器（默认连续失败 5 次自动熔断，支持手动复位）。 */
    class Circuit(val limit: Int = DEFAULT_LIMIT) {
        init {
            require(limit >= 1) { "熔断阈值 limit 必须 >= 1" }
        }

        private val consecutive = AtomicInteger(0)
        @Volatile
        private var opened = false

        val isOpen: Boolean get() = opened
        val failures: Int get() = consecutive.get()

        fun recordSuccess() {
            if (!opened) consecutive.set(0)
        }

        fun recordFailure(): Boolean {
            if (opened) return true
            val n = consecutive.incrementAndGet()
            if (n >= limit) {
                opened = true
                return true
            }
            return false
        }

        fun reset() {
            consecutive.set(0)
            opened = false
        }

        companion object {
            const val DEFAULT_LIMIT = 5
        }
    }

    /** 单次 Hook 执行证据（区分“触发调用”与“实际生效改变了结果/参数”）。 */
    data class HookEvidence(
        val featureId: String,
        val symbolId: String,
        val invoked: Boolean,
        val changed: Boolean,
        val tripped: Boolean = false,
        val errorClass: String? = null,
    )

    /**
     * 事务化 Hook 安装记录器：
     * 按安装顺序记录全部句柄，任一步安装异常时调用 [rollback] 逆序卸载已安装部分，杜绝半残状态；
     * 热替换或卸载功能时调用 [uninstallAll] 干净释放全部句柄。
     */
    class InstallRecorder {
        private val handles = ArrayList<() -> Unit>()
        private val lock = Any()

        val size: Int get() = synchronized(lock) { handles.size }

        /** 记录一个清理回调。 */
        fun record(unhook: () -> Unit) {
            synchronized(lock) {
                handles.add(unhook)
            }
        }

        /** 记录一个 [AutoCloseable] 句柄。 */
        fun record(handle: AutoCloseable) {
            record { handle.close() }
        }

        /**
         * 隔离事务安装入口（DA20-05，非 inline）：
         * - 为本次调用分配独立事务缓冲区，多线程并发共享同一 recorder 时绝不跨事务误卸其他线程句柄；
         * - 嵌套事务成功后并入父事务，最外层提交时一次性发布到当前 recorder；
         * - 任一步失败或遇取消/中断时仅逆序卸载本事务句柄，完整保留原异常与中断标志且不自抑制。
         */
        fun <T> installIsolated(block: InstallRecorder.() -> T): T {
            val child = InstallRecorder()
            var committed = false
            return try {
                val result = child.block()
                val batch = child.drainHandles()
                if (batch.isNotEmpty()) {
                    synchronized(lock) {
                        handles.addAll(batch)
                    }
                }
                committed = true
                result
            } catch (e: VirtualMachineError) {
                throw e
            } catch (e: InterruptedException) {
                Thread.currentThread().interrupt()
                if (!committed) {
                    child.rollbackWithPrimary(e)
                }
                throw e
            } catch (e: CancellationException) {
                if (!committed) {
                    child.rollbackWithPrimary(e)
                }
                throw e
            } catch (t: Throwable) {
                if (!committed) {
                    child.rollbackWithPrimary(t)
                }
                throw t
            }
        }

        /** 在事务块内执行安装，捕获非 VM 异常、取消或中断时自动完整逆序回滚全部已安装句柄并保留原异常。 */
        inline fun <T> installTransaction(block: InstallRecorder.() -> T): T {
            val mark = size
            return try {
                block()
            } catch (e: VirtualMachineError) {
                throw e
            } catch (e: InterruptedException) {
                Thread.currentThread().interrupt()
                try {
                    rollbackTo(mark)
                } catch (vm: VirtualMachineError) {
                    throw vm
                } catch (secondary: Throwable) {
                    if (secondary !== e) {
                        e.addSuppressed(secondary)
                    }
                }
                throw e
            } catch (e: CancellationException) {
                try {
                    rollbackTo(mark)
                } catch (vm: VirtualMachineError) {
                    throw vm
                } catch (secondary: Throwable) {
                    if (secondary !== e) {
                        e.addSuppressed(secondary)
                    }
                }
                throw e
            } catch (t: Throwable) {
                try {
                    rollbackTo(mark)
                } catch (vm: VirtualMachineError) {
                    throw vm
                } catch (secondary: Throwable) {
                    if (secondary !== t) {
                        t.addSuppressed(secondary)
                    }
                }
                throw t
            }
        }

        /** 逆序回滚到 [mark] 标记点：遇到单个回调抛出取消/中断时记录并延迟传播，确保剩余独立句柄 100% 完成卸载。 */
        fun rollbackTo(mark: Int) {
            val toRun = synchronized(lock) {
                val safeMark = mark.coerceAtLeast(0)
                if (safeMark >= handles.size) return
                val slice = handles.subList(safeMark, handles.size).toList()
                handles.subList(safeMark, handles.size).clear()
                slice
            }
            val deferred = executeReverseCleanups(toRun, primary = null)
            if (deferred != null) {
                throw deferred
            }
        }

        /** 逆序卸载全部已记录句柄。 */
        fun uninstallAll() {
            rollbackTo(0)
        }

        private fun drainHandles(): List<() -> Unit> = synchronized(lock) {
            if (handles.isEmpty()) return emptyList()
            val copy = handles.toList()
            handles.clear()
            copy
        }

        private fun rollbackWithPrimary(primary: Throwable) {
            val toRun = drainHandles()
            if (toRun.isEmpty()) return
            val deferred = executeReverseCleanups(toRun, primary = primary)
            if (deferred is VirtualMachineError) {
                throw deferred
            }
        }

        private fun executeReverseCleanups(toRun: List<() -> Unit>, primary: Throwable?): Throwable? {
            var deferredControl: Throwable? = null
            var interrupted = false
            for (unhook in toRun.asReversed()) {
                try {
                    unhook()
                } catch (vm: VirtualMachineError) {
                    // 回滚期遇严重 VM 错误立即优先传播
                    if (primary != null && primary !== vm) {
                        attachSuppressedSafe(vm, primary)
                    }
                    throw vm
                } catch (ie: InterruptedException) {
                    interrupted = true
                    Thread.currentThread().interrupt()
                    if (primary != null) {
                        attachSuppressedSafe(primary, ie)
                    } else if (deferredControl == null) {
                        deferredControl = ie
                    } else {
                        attachSuppressedSafe(deferredControl, ie)
                    }
                } catch (ce: CancellationException) {
                    if (primary != null) {
                        attachSuppressedSafe(primary, ce)
                    } else if (deferredControl == null) {
                        deferredControl = ce
                    } else {
                        attachSuppressedSafe(deferredControl, ce)
                    }
                } catch (t: Throwable) {
                    if (primary != null) {
                        attachSuppressedSafe(primary, t)
                    } else if (deferredControl != null) {
                        attachSuppressedSafe(deferredControl, t)
                    }
                    // 普通单条卸载异常不阻断剩余独立句柄释放
                }
            }
            if (interrupted) {
                Thread.currentThread().interrupt()
            }
            return deferredControl
        }

        private fun attachSuppressedSafe(target: Throwable, secondary: Throwable) {
            if (target === secondary) return
            try {
                target.addSuppressed(secondary)
            } catch (_: Throwable) {
            }
        }
    }

    /**
     * 无副作用的值等价判定：
     * 优先引用相等；绝不调用宿主自定义类的 `equals()`（避免触发懒加载、Binder RPC 或异常），
     * 仅对安全的值类型（基础包装类、String、Enum）执行值相等比对。
     */
    fun sameHookValue(a: Any?, b: Any?): Boolean {
        if (a === b) return true
        if (a == null || b == null) return false
        return when (a) {
            is String, is Boolean, is Byte, is Short, is Int, is Long, is Float, is Double, is Char, is Enum<*> ->
                a == b
            else -> false
        }
    }

    private const val PERMIT_NONE = 0
    private const val PERMIT_ACQUIRED = 1
    private const val PERMIT_SUCCEEDED = 2
    private const val PERMIT_FAILED = 3
    private const val PERMIT_RELEASED = 4

    /**
     * 安全执行一次 Hook 回调（DA20-04 硬化）：
     * - 业务执行、熔断器结算、诊断回调三阶段严格分离：成功提交后诊断异常绝不触发二次记账；
     * - 半开探针获取后立即进入保护区，任何退出路径（含 `activeStack.push` 失败、中断、取消、VM 错误）必恰好结算或归还一次；
     * - 模块中断（[InterruptedException]）释放探针、恢复中断位并传播，不记入模块故障；
     * - 热路径零额外分配：`breaker == null` 不构造 key，`onEvidence == null` 不分配 [HookEvidence] 与值比较。
     */
    fun execute(
        featureId: String,
        symbolId: String,
        call: ChainCall,
        breaker: HookCircuitBreaker? = null,
        circuit: Circuit? = null,
        activeStack: ActiveHookStack? = null,
        table: SymbolTable? = null,
        onEvidence: ((HookEvidence) -> Unit)? = null,
        onError: ((Throwable) -> Unit)? = null,
        body: (ChainCall) -> Any?,
    ): Any? {
        if (circuit?.isOpen == true) {
            return call.fallbackOriginal()
        }
        val breakerKey = if (breaker != null) HookCircuitBreaker.keyOf(symbolId, featureId) else ""
        val permit = if (breaker == null) null else {
            hookStepOrNull { breaker.acquirePermit(breakerKey, symbolId, featureId, table) }
                ?: return call.fallbackOriginal()
        }
        if (permit != null && !permit.allowed) {
            return call.fallbackOriginal()
        }

        var permitState = if (permit != null) PERMIT_ACQUIRED else PERMIT_NONE
        var stackPushed = false
        var stackToken = -1

        fun settleSuccess() {
            circuit?.recordSuccess()
            if (permitState == PERMIT_ACQUIRED && breaker != null) {
                val _ = hookStepOrNull {
                    breaker.recordSuccess(breakerKey, permit, symbolId, featureId, table)
                    permitState = PERMIT_SUCCEEDED
                }
            }
        }

        fun settleFailure(err: Throwable): Boolean {
            val circuitTripped = circuit?.recordFailure() == true
            val breakerState = if (permitState == PERMIT_ACQUIRED && breaker != null) {
                hookStepOrNull {
                    breaker.recordFailure(breakerKey, err, permit, symbolId, featureId, table).also {
                        permitState = PERMIT_FAILED
                    }
                }
            } else {
                null
            }
            return circuitTripped || breakerState == HookCircuitBreaker.BreakerState.OPEN
        }

        fun releasePermitIfPending() {
            if (permitState == PERMIT_ACQUIRED && breaker != null) {
                permitState = PERMIT_RELEASED
                breaker.releaseHalfOpenProbe(breakerKey, permit)
            }
        }

        fun popActiveStack(primaryError: Throwable?) {
            if (!stackPushed) return
            stackPushed = false
            try {
                activeStack?.pop(stackToken)
            } catch (vm: VirtualMachineError) {
                throw vm
            } catch (popErr: Throwable) {
                if (primaryError != null) {
                    if (primaryError !== popErr) {
                        try {
                            primaryError.addSuppressed(popErr)
                        } catch (_: Throwable) {
                        }
                    }
                } else {
                    throw popErr
                }
            }
        }

        var primaryThrowable: Throwable? = null
        try {
            if (activeStack != null) {
                stackToken = hookStepOrNull { activeStack.push(featureId, symbolId) }
                    ?: return call.fallbackOriginal()
                stackPushed = true
            }

            // 阶段 1：仅包裹业务 body 执行，绝不把诊断回调放在此 try 块中导致二次记账
            var bodyCompleted = false
            var bodyOut: Any? = null
            var hostException: Throwable? = null
            var throwToHostTarget: Throwable? = null
            var skipped = false
            var moduleError: Throwable? = null
            try {
                bodyOut = body(call)
                bodyCompleted = true
            } catch (ht: HostThrew) {
                hostException = ht.hostCause
            } catch (tt: ThrowToHost) {
                throwToHostTarget = tt.target
            } catch (_: SkipHook) {
                skipped = true
            } catch (e: CancellationException) {
                primaryThrowable = e
                releasePermitIfPending()
                throw e
            } catch (e: InterruptedException) {
                Thread.currentThread().interrupt()
                primaryThrowable = e
                releasePermitIfPending()
                throw e
            } catch (e: VirtualMachineError) {
                primaryThrowable = e
                releasePermitIfPending()
                throw e
            } catch (err: Throwable) {
                moduleError = err
            }

            // 阶段 2 + 阶段 3：严格先结算熔断器，再独立发送诊断，最后返回/传播结果
            if (bodyCompleted) {
                settleSuccess()
                if (onEvidence != null) {
                    val mutated = call.changed ||
                        !call.proceeded ||
                        (!call.hasOriginalError && !sameHookValue(call.originalResultIfCompleted, bodyOut))
                    emitEvidence(onEvidence, HookEvidence(featureId, symbolId, invoked = true, changed = mutated))
                }
                return bodyOut
            }
            if (hostException != null) {
                // 宿主原方法自己抛出的异常：绝不记作模块故障，原样重抛给宿主调用方
                settleSuccess()
                primaryThrowable = hostException
                throw hostException
            }
            if (throwToHostTarget != null) {
                settleSuccess()
                if (onEvidence != null) {
                    emitEvidence(onEvidence, HookEvidence(featureId, symbolId, invoked = true, changed = true))
                }
                primaryThrowable = throwToHostTarget
                throw throwToHostTarget
            }
            if (skipped) {
                settleSuccess()
                if (onEvidence != null) {
                    emitEvidence(onEvidence, HookEvidence(featureId, symbolId, invoked = true, changed = call.changed))
                }
                return try {
                    call.fallbackOriginal()
                } catch (t: Throwable) {
                    primaryThrowable = t
                    throw t
                }
            }
            val err = moduleError ?: IllegalStateException("SafeHook 内部状态异常")
            val tripped = settleFailure(err)
            safeNotifyError(onError, err)
            if (onEvidence != null) {
                emitEvidence(
                    onEvidence,
                    HookEvidence(featureId, symbolId, invoked = true, changed = call.changed, tripped = tripped, errorClass = err.javaClass.name),
                )
            }
            return try {
                call.fallbackOriginal()
            } catch (t: Throwable) {
                primaryThrowable = t
                throw t
            }
        } catch (t: Throwable) {
            if (primaryThrowable == null) {
                primaryThrowable = t
            }
            throw t
        } finally {
            // 兜底保证：若在 push / settle 之前因任何异常退出，已获取的半开探针必归还一次
            try {
                releasePermitIfPending()
            } catch (vm: VirtualMachineError) {
                throw vm
            } catch (relErr: Throwable) {
                val primary = primaryThrowable
                if (primary != null && primary !== relErr) {
                    try {
                        primary.addSuppressed(relErr)
                    } catch (_: Throwable) {
                    }
                }
            } finally {
                popActiveStack(primaryThrowable)
            }
        }
    }

    private fun emitEvidence(cb: ((HookEvidence) -> Unit)?, evidence: HookEvidence) {
        if (cb == null) return
        runDiagnosticCallback { cb(evidence) }
    }

    private fun safeNotifyError(cb: ((Throwable) -> Unit)?, error: Throwable) {
        if (cb == null) return
        runDiagnosticCallback { cb(error) }
    }
}
