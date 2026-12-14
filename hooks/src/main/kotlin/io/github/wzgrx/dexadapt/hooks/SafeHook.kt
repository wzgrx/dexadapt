package io.github.wzgrx.dexadapt.hooks

import io.github.wzgrx.dexadapt.SymbolTable
import io.github.wzgrx.dexadapt.runtime.HookCircuitBreaker
import java.util.concurrent.CancellationException
import java.util.concurrent.CopyOnWriteArraySet
import java.util.concurrent.atomic.AtomicInteger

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

        private var invoked = false
        private var cachedResult: Any? = null
        private var cachedError: Throwable? = null
        private var changedFlag = false

        val proceeded: Boolean get() = invoked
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
            if (invoked) {
                cachedError?.let { throw HostThrew(it) }
                return cachedResult
            }
            if (mutatedArgs) changedFlag = true
            invoked = true
            return try {
                val out = if (bridge != null) {
                    bridge.invokeHost(bridgeTarget, targetThis, targetArgs)
                } else {
                    val fn = invokeOriginal ?: error("ChainCall 缺少原方法调用器")
                    fn(targetThis, targetArgs)
                }
                cachedResult = out
                out
            } catch (e: CancellationException) {
                cachedError = e
                throw HostThrew(e)
            } catch (e: VirtualMachineError) {
                throw e
            } catch (t: Throwable) {
                cachedError = t
                throw HostThrew(t)
            }
        }

        /** 若尚未调用原方法则立即调用；若此前已调用则返回缓存结果或原样重抛宿主异常。 */
        internal fun fallbackOriginal(): Any? {
            if (!invoked) {
                return try {
                    invokeOnce(thisObject, null, mutatedArgs = false)
                } catch (ht: HostThrew) {
                    throw ht.hostCause
                }
            }
            cachedError?.let { throw it }
            return cachedResult
        }

        /** 暴露已缓存的原方法结果（仅在 [proceeded] 且未抛异常时有效）。 */
        internal val originalResultIfCompleted: Any? get() = cachedResult
        internal val hasOriginalError: Boolean get() = cachedError != null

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

        /** 在事务块内执行安装，捕获非 VM 异常或取消时自动完整逆序回滚全部已安装句柄并保留原异常。 */
        inline fun <T> installTransaction(block: InstallRecorder.() -> T): T {
            val mark = size
            return try {
                block()
            } catch (e: CancellationException) {
                try {
                    rollbackTo(mark)
                } catch (cancelDuringRollback: CancellationException) {
                    e.addSuppressed(cancelDuringRollback)
                }
                throw e
            } catch (e: VirtualMachineError) {
                throw e
            } catch (t: Throwable) {
                try {
                    rollbackTo(mark)
                } catch (cancelDuringRollback: CancellationException) {
                    t.addSuppressed(cancelDuringRollback)
                }
                throw t
            }
        }

        /** 逆序回滚到 [mark] 标记点：遇到单个回调抛出 [CancellationException] 时延迟重抛，确保剩余句柄 100% 完成卸载。 */
        fun rollbackTo(mark: Int) {
            val toRun = synchronized(lock) {
                if (mark >= handles.size) return
                val slice = handles.subList(mark, handles.size).toList()
                handles.subList(mark, handles.size).clear()
                slice
            }
            var firstCancellation: CancellationException? = null
            for (unhook in toRun.asReversed()) {
                try {
                    unhook()
                } catch (e: CancellationException) {
                    if (firstCancellation == null) {
                        firstCancellation = e
                    } else {
                        firstCancellation.addSuppressed(e)
                    }
                } catch (e: VirtualMachineError) {
                    throw e
                } catch (_: Throwable) {
                    // 回滚期间单条卸载异常不阻断其余句柄释放
                }
            }
            firstCancellation?.let { throw it }
        }

        /** 逆序卸载全部已记录句柄。 */
        fun uninstallAll() {
            rollbackTo(0)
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

    /**
     * 安全执行一次 Hook 回调：
     * - 自动接入 [breaker]（`:runtime` 生产级熔断器）、可选局部 [circuit] 与 [activeStack]；
     * - 严格区分宿主异常（[HostThrew]）与模块回调异常：宿主异常原样透传、绝不计入熔断；
     * - 模块回调抛异常后自动记录熔断状态、通知 [onError] / [onEvidence]，并安全退回宿主原方法执行。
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
        val breakerKey = HookCircuitBreaker.keyOf(symbolId, featureId)
        if (circuit?.isOpen == true) {
            return call.fallbackOriginal()
        }
        val permit = breaker?.acquirePermit(breakerKey, symbolId, featureId, table)
        if (permit != null && !permit.allowed) {
            return call.fallbackOriginal()
        }

        val token = activeStack?.push(featureId, symbolId) ?: -1
        return try {
            val out = body(call)
            circuit?.recordSuccess()
            breaker?.recordSuccess(breakerKey, permit, symbolId, featureId, table)
            val mutated = call.changed ||
                !call.proceeded ||
                (!call.hasOriginalError && !sameHookValue(call.originalResultIfCompleted, out))
            emitEvidence(onEvidence, HookEvidence(featureId, symbolId, invoked = true, changed = mutated))
            out
        } catch (ht: HostThrew) {
            // 宿主原方法自己抛出的异常：绝不记作模块故障，原样重抛给宿主调用方
            circuit?.recordSuccess()
            breaker?.recordSuccess(breakerKey, permit, symbolId, featureId, table)
            throw ht.hostCause
        } catch (tt: ThrowToHost) {
            circuit?.recordSuccess()
            breaker?.recordSuccess(breakerKey, permit, symbolId, featureId, table)
            emitEvidence(onEvidence, HookEvidence(featureId, symbolId, invoked = true, changed = true))
            throw tt.target
        } catch (_: SkipHook) {
            circuit?.recordSuccess()
            breaker?.recordSuccess(breakerKey, permit, symbolId, featureId, table)
            emitEvidence(onEvidence, HookEvidence(featureId, symbolId, invoked = true, changed = call.changed))
            call.fallbackOriginal()
        } catch (e: CancellationException) {
            breaker?.releaseHalfOpenProbe(breakerKey, permit)
            throw e
        } catch (e: VirtualMachineError) {
            breaker?.releaseHalfOpenProbe(breakerKey, permit)
            throw e
        } catch (err: Throwable) {
            val circuitTripped = circuit?.recordFailure() == true
            val breakerState = breaker?.recordFailure(breakerKey, err, permit, symbolId, featureId, table)
            val tripped = circuitTripped || breakerState == HookCircuitBreaker.BreakerState.OPEN
            safeNotifyError(onError, err)
            emitEvidence(
                onEvidence,
                HookEvidence(featureId, symbolId, invoked = true, changed = call.changed, tripped = tripped, errorClass = err.javaClass.name),
            )
            call.fallbackOriginal()
        } finally {
            activeStack?.pop(token)
        }
    }

    private fun emitEvidence(cb: ((HookEvidence) -> Unit)?, evidence: HookEvidence) {
        if (cb == null) return
        try {
            cb(evidence)
        } catch (e: CancellationException) {
            throw e
        } catch (e: VirtualMachineError) {
            throw e
        } catch (_: Throwable) {
            // 遥测异常不影响主路径
        }
    }

    private fun safeNotifyError(cb: ((Throwable) -> Unit)?, error: Throwable) {
        if (cb == null) return
        try {
            cb(error)
        } catch (e: CancellationException) {
            throw e
        } catch (e: VirtualMachineError) {
            throw e
        } catch (_: Throwable) {
            // 日志回调异常不影响降级放行
        }
    }
}
