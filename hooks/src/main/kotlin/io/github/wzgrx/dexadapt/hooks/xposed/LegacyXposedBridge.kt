package io.github.wzgrx.dexadapt.hooks.xposed

import de.robv.android.xposed.XC_MethodHook
import de.robv.android.xposed.XC_MethodReplacement
import de.robv.android.xposed.XposedBridge
import io.github.wzgrx.dexadapt.hooks.ActiveHookStack
import io.github.wzgrx.dexadapt.hooks.SafeHook
import io.github.wzgrx.dexadapt.hooks.WeakIdentityStateStore
import io.github.wzgrx.dexadapt.runtime.HookCircuitBreaker
import io.github.wzgrx.dexadapt.runtime.SymbolHooks
import java.lang.reflect.InvocationTargetException
import java.util.concurrent.CancellationException

/**
 * 传统 Xposed API 82 宿主原方法无 Lambda 调用边界：
 * 注册至 [SafeHook.registerHostCallBoundary]，保证经 `XposedBridge.invokeOriginalMethod` 抛出的宿主异常
 * 在栈帧截断时严格落于边界之下，绝不被 `CrashGuard` 误归因到模块功能。
 */
internal object LegacyXposedHostBoundary : SafeHook.HostCallBridge {
    private val UNSET_THIS = Any()

    init {
        SafeHook.registerHostCallBoundary(LegacyXposedHostBoundary::class.java.name)
    }

    override fun invokeHost(target: Any?, arg1: Any?, arg2: Any?): Any? {
        val param = target as XC_MethodHook.MethodHookParam
        val thisObj = if (arg1 === UNSET_THIS) param.thisObject else arg1
        @Suppress("UNCHECKED_CAST")
        val args = (arg2 as Array<Any?>?) ?: param.args
        return try {
            XposedBridge.invokeOriginalMethod(param.method, thisObj, args)
        } catch (ite: InvocationTargetException) {
            throw ite.targetException ?: ite
        }
    }

    @JvmStatic
    fun invokeOriginal(param: XC_MethodHook.MethodHookParam): Any? =
        SafeHook.ChainCall.invokeHost(this, param, UNSET_THIS, null)
}

/**
 * 传统 Xposed（`XposedHooks`）与 `EzXHelperHooks` 共享的安全桥接内核：
 * - 统一接入 `hooks.linker.withSnapshot`、实例注入的 `hooks.isMainThread()`、`HookCircuitBreaker` 与 `ActiveHookStack`；
 * - 使用按单次调用实例键控的三态弱引用表（不向 `param.extra` 注入任何包名键），
 *   严格区分观察态（`MODE_OBSERVING`）、正常开放态（`MODE_OPEN`）与未进入/跳过/熔断态（缺失记录）；
 *   当高优先级 Hook 跳过 `before` 或 `before` 失败时，`after` 既不执行业务回调也不误调 `gate.record()`；
 * - 严格透传 `CancellationException` 与 `VirtualMachineError`，并隔离普通模块回调异常以保护宿主稳定性。
 */
internal object LegacyXposedBridge {
    internal const val MODE_OBSERVING = 1
    internal const val MODE_OPEN = 2

    internal class CallState(
        val mode: Int,
        val permit: HookCircuitBreaker.ExecutionPermit?,
    )

    internal interface ParamAdapter<P : Any> {
        fun thisObject(param: P): Any?
        fun args(param: P): List<Any?>
        fun result(param: P): Any?
        fun hasThrowable(param: P): Boolean
        fun setThrowable(param: P, error: Throwable)
    }

    internal object XposedParamAdapter : ParamAdapter<XC_MethodHook.MethodHookParam> {
        override fun thisObject(param: XC_MethodHook.MethodHookParam): Any? = param.thisObject
        override fun args(param: XC_MethodHook.MethodHookParam): List<Any?> = param.args?.toList().orEmpty()
        override fun result(param: XC_MethodHook.MethodHookParam): Any? = param.result
        override fun hasThrowable(param: XC_MethodHook.MethodHookParam): Boolean = param.hasThrowable()
        override fun setThrowable(param: XC_MethodHook.MethodHookParam, error: Throwable) {
            param.throwable = error
        }
    }

    internal class StateStore {
        private val store = WeakIdentityStateStore<CallState>()

        fun put(param: Any, state: CallState) {
            store.put(param, state)
        }

        fun take(param: Any): CallState? = store.take(param)

        fun clear(param: Any) {
            store.clear(param)
        }

        internal fun sizeForTest(): Int = store.sizeForTest()
    }

    internal fun createMethodHook(
        hooks: SymbolHooks,
        gate: SymbolHooks.Gate,
        priority: Int,
        autoSnapshot: Boolean,
        activeStack: ActiveHookStack?,
        before: ((XC_MethodHook.MethodHookParam) -> Unit)?,
        after: ((XC_MethodHook.MethodHookParam) -> Unit)?,
        states: StateStore = StateStore(),
    ): XC_MethodHook = object : XC_MethodHook(priority) {
        override fun beforeHookedMethod(param: MethodHookParam) {
            runBefore(hooks, gate, param, autoSnapshot, activeStack, before, states)
        }

        override fun afterHookedMethod(param: MethodHookParam) {
            runAfter(hooks, gate, param, autoSnapshot, activeStack, after, states)
        }
    }

    internal fun runBefore(
        hooks: SymbolHooks,
        gate: SymbolHooks.Gate,
        param: XC_MethodHook.MethodHookParam,
        autoSnapshot: Boolean,
        activeStack: ActiveHookStack?,
        before: ((XC_MethodHook.MethodHookParam) -> Unit)?,
        states: StateStore,
    ) = runBeforeGeneric(hooks, gate, param, XposedParamAdapter, autoSnapshot, activeStack, before, states)

    internal fun <P : Any> runBeforeGeneric(
        hooks: SymbolHooks,
        gate: SymbolHooks.Gate,
        param: P,
        adapter: ParamAdapter<P>,
        autoSnapshot: Boolean,
        activeStack: ActiveHookStack?,
        before: ((P) -> Unit)?,
        states: StateStore,
    ) {
        if (!gate.contractOpen) {
            states.put(param, CallState(MODE_OBSERVING, null))
            return
        }
        val breaker = hooks.circuitBreaker
        val permit = breaker?.acquirePermit(gate.breakerKey, gate.symbolId, gate.featureId, hooks.linker.table)
        if (permit != null && !permit.allowed) {
            states.clear(param)
            return
        }
        val featureId = gate.featureId ?: gate.symbolId
        val stackToken = activeStack?.push(featureId, gate.symbolId) ?: -1
        try {
            if (before != null) {
                if (autoSnapshot) {
                    hooks.linker.withSnapshot { before(param) }
                } else {
                    before(param)
                }
            }
            states.put(param, CallState(MODE_OPEN, permit))
        } catch (_: SafeHook.SkipHook) {
            states.clear(param)
            breaker?.recordSuccess(gate.breakerKey, permit, gate.symbolId, gate.featureId, hooks.linker.table)
        } catch (tt: SafeHook.ThrowToHost) {
            states.clear(param)
            breaker?.recordSuccess(gate.breakerKey, permit, gate.symbolId, gate.featureId, hooks.linker.table)
            adapter.setThrowable(param, tt.target)
        } catch (ht: SafeHook.HostThrew) {
            states.clear(param)
            breaker?.recordSuccess(gate.breakerKey, permit, gate.symbolId, gate.featureId, hooks.linker.table)
            adapter.setThrowable(param, ht.hostCause)
        } catch (e: CancellationException) {
            states.clear(param)
            breaker?.releaseHalfOpenProbe(gate.breakerKey, permit)
            throw e
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            states.clear(param)
            breaker?.releaseHalfOpenProbe(gate.breakerKey, permit)
            throw e
        } catch (e: VirtualMachineError) {
            states.clear(param)
            breaker?.releaseHalfOpenProbe(gate.breakerKey, permit)
            throw e
        } catch (err: Throwable) {
            states.clear(param)
            val _ = breaker?.recordFailure(gate.breakerKey, err, permit, gate.symbolId, gate.featureId, hooks.linker.table)
        } finally {
            activeStack?.pop(stackToken)
        }
    }

    internal fun runAfter(
        hooks: SymbolHooks,
        gate: SymbolHooks.Gate,
        param: XC_MethodHook.MethodHookParam,
        autoSnapshot: Boolean,
        activeStack: ActiveHookStack?,
        after: ((XC_MethodHook.MethodHookParam) -> Unit)?,
        states: StateStore,
    ) = runAfterGeneric(hooks, gate, param, XposedParamAdapter, autoSnapshot, activeStack, after, states)

    internal fun <P : Any> runAfterGeneric(
        hooks: SymbolHooks,
        gate: SymbolHooks.Gate,
        param: P,
        adapter: ParamAdapter<P>,
        autoSnapshot: Boolean,
        activeStack: ActiveHookStack?,
        after: ((P) -> Unit)?,
        states: StateStore,
    ) {
        val state = states.take(param) ?: return
        if (state.mode == MODE_OBSERVING) {
            if (!adapter.hasThrowable(param)) {
                gate.record(adapter.thisObject(param), adapter.args(param), adapter.result(param), hooks.isMainThread())
            }
            return
        }
        if (state.mode != MODE_OPEN) return
        val breaker = hooks.circuitBreaker
        val permit = state.permit
        val featureId = gate.featureId ?: gate.symbolId
        val stackToken = activeStack?.push(featureId, gate.symbolId) ?: -1
        try {
            if (after != null) {
                if (autoSnapshot) {
                    hooks.linker.withSnapshot { after(param) }
                } else {
                    after(param)
                }
            }
            breaker?.recordSuccess(gate.breakerKey, permit, gate.symbolId, gate.featureId, hooks.linker.table)
        } catch (_: SafeHook.SkipHook) {
            breaker?.recordSuccess(gate.breakerKey, permit, gate.symbolId, gate.featureId, hooks.linker.table)
        } catch (tt: SafeHook.ThrowToHost) {
            breaker?.recordSuccess(gate.breakerKey, permit, gate.symbolId, gate.featureId, hooks.linker.table)
            adapter.setThrowable(param, tt.target)
        } catch (ht: SafeHook.HostThrew) {
            breaker?.recordSuccess(gate.breakerKey, permit, gate.symbolId, gate.featureId, hooks.linker.table)
            adapter.setThrowable(param, ht.hostCause)
        } catch (e: CancellationException) {
            breaker?.releaseHalfOpenProbe(gate.breakerKey, permit)
            throw e
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            breaker?.releaseHalfOpenProbe(gate.breakerKey, permit)
            throw e
        } catch (e: VirtualMachineError) {
            breaker?.releaseHalfOpenProbe(gate.breakerKey, permit)
            throw e
        } catch (err: Throwable) {
            val _ = breaker?.recordFailure(gate.breakerKey, err, permit, gate.symbolId, gate.featureId, hooks.linker.table)
        } finally {
            activeStack?.pop(stackToken)
        }
    }

    internal fun createMethodReplacement(
        hooks: SymbolHooks,
        gate: SymbolHooks.Gate,
        featureId: String,
        priority: Int,
        autoSnapshot: Boolean,
        circuit: SafeHook.Circuit?,
        activeStack: ActiveHookStack?,
        onEvidence: ((SafeHook.HookEvidence) -> Unit)?,
        onError: ((Throwable) -> Unit)?,
        body: (SafeHook.ChainCall) -> Any?,
        bridge: SafeHook.HostCallBridge = LegacyXposedHostBoundary,
    ): XC_MethodReplacement {
        val runBody: (SafeHook.ChainCall) -> Any? = if (autoSnapshot) {
            { c -> hooks.linker.withSnapshot { body(c) } }
        } else {
            body
        }
        return object : XC_MethodReplacement(priority) {
            override fun replaceHookedMethod(param: MethodHookParam): Any? = runSafeReplacement(
                hooks = hooks,
                gate = gate,
                param = param,
                featureId = featureId,
                circuit = circuit,
                activeStack = activeStack,
                onEvidence = onEvidence,
                onError = onError,
                runBody = runBody,
                bridge = bridge,
            )
        }
    }

    internal fun runSafeReplacement(
        hooks: SymbolHooks,
        gate: SymbolHooks.Gate,
        param: XC_MethodHook.MethodHookParam,
        featureId: String,
        circuit: SafeHook.Circuit?,
        activeStack: ActiveHookStack?,
        onEvidence: ((SafeHook.HookEvidence) -> Unit)?,
        onError: ((Throwable) -> Unit)?,
        runBody: (SafeHook.ChainCall) -> Any?,
        bridge: SafeHook.HostCallBridge = LegacyXposedHostBoundary,
    ): Any? = runSafeReplacementGeneric(
        hooks = hooks,
        gate = gate,
        param = param,
        adapter = XposedParamAdapter,
        featureId = featureId,
        circuit = circuit,
        activeStack = activeStack,
        onEvidence = onEvidence,
        onError = onError,
        runBody = runBody,
        bridge = bridge,
    )

    internal fun <P : Any> runSafeReplacementGeneric(
        hooks: SymbolHooks,
        gate: SymbolHooks.Gate,
        param: P,
        adapter: ParamAdapter<P>,
        featureId: String,
        circuit: SafeHook.Circuit?,
        activeStack: ActiveHookStack?,
        onEvidence: ((SafeHook.HookEvidence) -> Unit)?,
        onError: ((Throwable) -> Unit)?,
        runBody: (SafeHook.ChainCall) -> Any?,
        bridge: SafeHook.HostCallBridge,
    ): Any? {
        if (!gate.contractOpen) {
            val out = if (bridge === LegacyXposedHostBoundary && param is XC_MethodHook.MethodHookParam) {
                LegacyXposedHostBoundary.invokeOriginal(param)
            } else {
                SafeHook.ChainCall.invokeHost(bridge, param, adapter.thisObject(param), null)
            }
            gate.record(adapter.thisObject(param), adapter.args(param), out, hooks.isMainThread())
            return out
        }
        val call = SafeHook.ChainCall.ofBridge(
            thisObject = adapter.thisObject(param),
            args = adapter.args(param),
            bridge = bridge,
            bridgeTarget = param,
        )
        return SafeHook.execute(
            featureId = featureId,
            symbolId = gate.symbolId,
            call = call,
            breaker = hooks.circuitBreaker,
            circuit = circuit,
            activeStack = activeStack,
            table = hooks.linker.table,
            onEvidence = onEvidence,
            onError = onError,
            body = runBody,
        )
    }
}
