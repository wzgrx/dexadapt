package io.github.wzgrx.dexadapt.hooks.yuki

import com.highcapable.yukihookapi.hook.core.YukiMemberHookCreator
import com.highcapable.yukihookapi.hook.core.api.priority.YukiHookPriority
import com.highcapable.yukihookapi.hook.param.HookParam
import com.highcapable.yukihookapi.hook.param.PackageParam
import io.github.wzgrx.dexadapt.AliasSymbol
import io.github.wzgrx.dexadapt.MethodSymbol
import io.github.wzgrx.dexadapt.hooks.ActiveHookStack
import io.github.wzgrx.dexadapt.hooks.SafeHook
import io.github.wzgrx.dexadapt.hooks.WeakIdentityStateStore
import io.github.wzgrx.dexadapt.runtime.HookCircuitBreaker
import io.github.wzgrx.dexadapt.runtime.SymbolHooks
import java.lang.reflect.Executable
import java.util.concurrent.CancellationException

/**
 * YukiHookAPI 宿主原方法无 Lambda 调用边界：
 * 注册至 [SafeHook.registerHostCallBoundary]，使经 `HookParam.callOriginal` / `invokeOriginal` 抛出的宿主异常
 * 在栈帧截断时严格落于边界之下，绝不被 `CrashGuard` 误归因到模块功能。
 */
internal object YukiHostBoundary : SafeHook.HostCallBridge {
    init {
        SafeHook.registerHostCallBoundary(YukiHostBoundary::class.java.name)
    }

    override fun invokeHost(target: Any?, arg1: Any?, arg2: Any?): Any? {
        val param = target as HookParam
        @Suppress("UNCHECKED_CAST")
        val args = arg2 as Array<Any?>?
        return if (args != null) {
            param.invokeOriginal(*args)
        } else {
            param.callOriginal()
        }
    }

    @JvmStatic
    fun callOriginal(param: HookParam): Any? =
        SafeHook.ChainCall.invokeHost(this, param, param.instanceOrNull, null)
}

/**
 * YukiHookAPI（1.3）：在 `encApp { }` / `loadApp { }` 里写 `hookSymbol(hooks, symbol) { before { }; after { } }`，
 * 回调里的写法（`args`、`instance`、`result`）和 Yuki 的一样。成员找不到时不挂、返回 null；观察中回调不跑，只记录原方法的调用。
 *
 * v0.18.0 安全对齐：
 * - 接入 `hooks.linker.withSnapshot`、`HookCircuitBreaker`、`ActiveHookStack` 与 `SafeHook` 异常隔离；
 * - 改为严格三态调用存储（缺失状态时不回退 `gate.open`、不误调 `gate.record()`），并使用中性短键 `"__da_yg"`/`"__da_yp"`；
 * - `before`/`after` 隔离普通模块回调异常绝不泄漏至宿主，严格透传 `CancellationException`/`VirtualMachineError`；
 * - 补齐 `featureId` / `activeStack`、`AliasSymbol` 重载与 [hookSymbolSafe] 完整安全边界挂钩。
 */
fun PackageParam.hookSymbol(
    hooks: SymbolHooks,
    symbol: MethodSymbol,
    priority: YukiHookPriority = YukiHookPriority.DEFAULT,
    block: YukiHookScope.() -> Unit,
): YukiMemberHookCreator.MemberHookCreator.Result? = hookSymbol(
    hooks = hooks,
    symbol = symbol,
    featureId = null,
    activeStack = null,
    autoSnapshot = true,
    priority = priority,
    block = block,
)

/** 完整参数的 YukiHookAPI 挂钩入口（支持功能级熔断隔离与 [ActiveHookStack] 接入）。 */
fun PackageParam.hookSymbol(
    hooks: SymbolHooks,
    symbol: MethodSymbol,
    featureId: String?,
    activeStack: ActiveHookStack? = null,
    autoSnapshot: Boolean = true,
    priority: YukiHookPriority = YukiHookPriority.DEFAULT,
    block: YukiHookScope.() -> Unit,
): YukiMemberHookCreator.MemberHookCreator.Result? = hooks.hook(symbol, featureId) { member, gate ->
    installYukiHook(member, hooks, gate, priority, autoSnapshot, activeStack, block)
}

/** 支持指向方法符号的 [AliasSymbol] YukiHookAPI 挂钩入口。 */
fun PackageParam.hookSymbol(
    hooks: SymbolHooks,
    symbol: AliasSymbol,
    featureId: String? = null,
    activeStack: ActiveHookStack? = null,
    autoSnapshot: Boolean = true,
    priority: YukiHookPriority = YukiHookPriority.DEFAULT,
    block: YukiHookScope.() -> Unit,
): YukiMemberHookCreator.MemberHookCreator.Result? = hooks.hook(symbol, featureId) { member, gate ->
    installYukiHook(member, hooks, gate, priority, autoSnapshot, activeStack, block)
}

/**
 * 基于 `replaceAny` + [SafeHook.execute] 的 YukiHookAPI 安全挂钩入口：
 * 通过 [YukiHostBoundary] 精确截断宿主异常栈并完整支持 `SkipHook` / `ThrowToHost` / `Circuit` / 熔断降级。
 */
fun PackageParam.hookSymbolSafe(
    hooks: SymbolHooks,
    symbol: MethodSymbol,
    featureId: String = symbol.id,
    autoSnapshot: Boolean = true,
    circuit: SafeHook.Circuit? = null,
    activeStack: ActiveHookStack? = null,
    priority: YukiHookPriority = YukiHookPriority.DEFAULT,
    onEvidence: ((SafeHook.HookEvidence) -> Unit)? = null,
    onError: ((Throwable) -> Unit)? = null,
    body: (SafeHook.ChainCall) -> Any?,
): YukiMemberHookCreator.MemberHookCreator.Result? = hooks.hook(symbol, featureId) { member, gate ->
    installYukiHookSafe(member, hooks, gate, featureId, priority, autoSnapshot, circuit, activeStack, onEvidence, onError, body)
}

/** 支持指向方法符号的 [AliasSymbol] YukiHookAPI 安全挂钩入口。 */
fun PackageParam.hookSymbolSafe(
    hooks: SymbolHooks,
    symbol: AliasSymbol,
    featureId: String = symbol.id,
    autoSnapshot: Boolean = true,
    circuit: SafeHook.Circuit? = null,
    activeStack: ActiveHookStack? = null,
    priority: YukiHookPriority = YukiHookPriority.DEFAULT,
    onEvidence: ((SafeHook.HookEvidence) -> Unit)? = null,
    onError: ((Throwable) -> Unit)? = null,
    body: (SafeHook.ChainCall) -> Any?,
): YukiMemberHookCreator.MemberHookCreator.Result? = hooks.hook(symbol, featureId) { member, gate ->
    installYukiHookSafe(member, hooks, gate, featureId, priority, autoSnapshot, circuit, activeStack, onEvidence, onError, body)
}

private fun PackageParam.installYukiHook(
    member: Executable,
    hooks: SymbolHooks,
    gate: SymbolHooks.Gate,
    priority: YukiHookPriority,
    autoSnapshot: Boolean,
    activeStack: ActiveHookStack?,
    block: YukiHookScope.() -> Unit,
): YukiMemberHookCreator.MemberHookCreator.Result {
    val scope = YukiHookScope().apply(block)
    val stateStore = YukiGateStateStore()
    return member.hook(priority) {
        before {
            YukiHookRunner.runBefore(hooks, gate, this, autoSnapshot, activeStack, scope.before, stateStore)
        }
        after {
            YukiHookRunner.runAfter(hooks, gate, this, autoSnapshot, activeStack, scope.after, stateStore)
        }
    }
}

private fun PackageParam.installYukiHookSafe(
    member: Executable,
    hooks: SymbolHooks,
    gate: SymbolHooks.Gate,
    featureId: String,
    priority: YukiHookPriority,
    autoSnapshot: Boolean,
    circuit: SafeHook.Circuit?,
    activeStack: ActiveHookStack?,
    onEvidence: ((SafeHook.HookEvidence) -> Unit)?,
    onError: ((Throwable) -> Unit)?,
    body: (SafeHook.ChainCall) -> Any?,
): YukiMemberHookCreator.MemberHookCreator.Result {
    val runBody: (SafeHook.ChainCall) -> Any? = if (autoSnapshot) {
        { c -> hooks.linker.withSnapshot { body(c) } }
    } else {
        body
    }
    return member.hook(priority) {
        replaceAny {
            YukiHookRunner.runSafe(
                hooks = hooks,
                gate = gate,
                param = this,
                featureId = featureId,
                circuit = circuit,
                activeStack = activeStack,
                onEvidence = onEvidence,
                onError = onError,
                runBody = runBody,
            )
        }
    }
}

/** 供 [hookSymbol] 与纯 JVM 行为单测共用的 Yuki 生命周期调度器。 */
internal object YukiHookRunner {
    internal interface ParamAdapter<P : Any> {
        fun instanceOrNull(param: P): Any?
        fun args(param: P): List<Any?>
        fun result(param: P): Any?
        fun throwable(param: P): Throwable?
        fun throwToApp(param: P, error: Throwable)
    }

    internal object RealParamAdapter : ParamAdapter<HookParam> {
        override fun instanceOrNull(param: HookParam): Any? = param.instanceOrNull
        override fun args(param: HookParam): List<Any?> = param.args.toList()
        override fun result(param: HookParam): Any? = param.result
        override fun throwable(param: HookParam): Throwable? = param.throwable
        override fun throwToApp(param: HookParam, error: Throwable) = with(param) { error.throwToApp() }
    }

    internal fun runBefore(
        hooks: SymbolHooks,
        gate: SymbolHooks.Gate,
        param: HookParam,
        autoSnapshot: Boolean,
        activeStack: ActiveHookStack?,
        before: (HookParam.() -> Unit)?,
        stateStore: YukiGateStateStore,
    ) = runBeforeGeneric(hooks, gate, param, RealParamAdapter, autoSnapshot, activeStack, before, stateStore)

    internal fun <P : Any> runBeforeGeneric(
        hooks: SymbolHooks,
        gate: SymbolHooks.Gate,
        param: P,
        adapter: ParamAdapter<P>,
        autoSnapshot: Boolean,
        activeStack: ActiveHookStack?,
        before: (P.() -> Unit)?,
        stateStore: YukiGateStateStore,
    ) {
        if (!gate.contractOpen) {
            stateStore.putStateAny(param, YukiGateStateStore.CallState(YukiGateStateStore.MODE_OBSERVING, null))
            return
        }
        val breaker = hooks.circuitBreaker
        val permit = breaker?.acquirePermit(gate.breakerKey, gate.symbolId, gate.featureId, hooks.linker.table)
        if (permit != null && !permit.allowed) {
            stateStore.clearAny(param)
            return
        }
        val featureId = gate.featureId ?: gate.symbolId
        var stackToken = -1
        try {
            stackToken = activeStack?.push(featureId, gate.symbolId) ?: -1
            if (before != null) {
                if (autoSnapshot) {
                    hooks.linker.withSnapshot { before.invoke(param) }
                } else {
                    before.invoke(param)
                }
            }
            stateStore.putStateAny(param, YukiGateStateStore.CallState(YukiGateStateStore.MODE_OPEN, permit))
        } catch (_: SafeHook.SkipHook) {
            try {
                stateStore.clearAny(param)
            } finally {
                breaker?.recordSuccess(gate.breakerKey, permit, gate.symbolId, gate.featureId, hooks.linker.table)
            }
        } catch (tt: SafeHook.ThrowToHost) {
            try {
                stateStore.clearAny(param)
            } finally {
                breaker?.recordSuccess(gate.breakerKey, permit, gate.symbolId, gate.featureId, hooks.linker.table)
            }
            adapter.throwToApp(param, tt.target)
        } catch (ht: SafeHook.HostThrew) {
            try {
                stateStore.clearAny(param)
            } finally {
                breaker?.recordSuccess(gate.breakerKey, permit, gate.symbolId, gate.featureId, hooks.linker.table)
            }
            adapter.throwToApp(param, ht.hostCause)
        } catch (e: CancellationException) {
            clearAndReleaseProbe(param, stateStore, breaker, gate.breakerKey, permit, e)
            throw e
        } catch (e: InterruptedException) {
            try {
                clearAndReleaseProbe(param, stateStore, breaker, gate.breakerKey, permit, e)
            } finally {
                Thread.currentThread().interrupt()
            }
            throw e
        } catch (e: VirtualMachineError) {
            clearAndReleaseProbe(param, stateStore, breaker, gate.breakerKey, permit, e)
            throw e
        } catch (err: Throwable) {
            try {
                stateStore.clearAny(param)
            } catch (clearErr: Throwable) {
                if (clearErr is VirtualMachineError) {
                    try {
                        breaker?.releaseHalfOpenProbe(gate.breakerKey, permit)
                    } catch (_: Throwable) {
                    }
                    throw clearErr
                }
                if (clearErr is InterruptedException) {
                    Thread.currentThread().interrupt()
                }
            } finally {
                val _ = breaker?.recordFailure(gate.breakerKey, err, permit, gate.symbolId, gate.featureId, hooks.linker.table)
            }
            // 隔离模块异常，放行宿主原方法继续执行
        } finally {
            if (stackToken != -1) {
                activeStack?.pop(stackToken)
            }
        }
    }

    /** 异常清理路径通过 `try/finally` 确保半开探针必然释放，且绝不因 `clearAny` 异常丢失原始控制流异常。 */
    private fun clearAndReleaseProbe(
        param: Any,
        stateStore: YukiGateStateStore,
        breaker: HookCircuitBreaker?,
        breakerKey: String,
        permit: HookCircuitBreaker.ExecutionPermit?,
        primary: Throwable,
    ) {
        var clearErr: Throwable? = null
        try {
            stateStore.clearAny(param)
        } catch (t: Throwable) {
            clearErr = t
        } finally {
            try {
                breaker?.releaseHalfOpenProbe(breakerKey, permit)
            } catch (releaseErr: Throwable) {
                if (releaseErr is VirtualMachineError && primary !is VirtualMachineError) {
                    try {
                        releaseErr.addSuppressed(primary)
                    } catch (_: Throwable) {
                    }
                    throw releaseErr
                }
                if (releaseErr !== primary) {
                    try {
                        primary.addSuppressed(releaseErr)
                    } catch (_: Throwable) {
                    }
                }
            }
        }
        val err = clearErr
        if (err != null) {
            if (err is VirtualMachineError && primary !is VirtualMachineError) {
                try {
                    err.addSuppressed(primary)
                } catch (_: Throwable) {
                }
                throw err
            }
            if (err !== primary) {
                try {
                    primary.addSuppressed(err)
                } catch (_: Throwable) {
                }
            }
        }
    }

    internal fun runAfter(
        hooks: SymbolHooks,
        gate: SymbolHooks.Gate,
        param: HookParam,
        autoSnapshot: Boolean,
        activeStack: ActiveHookStack?,
        after: (HookParam.() -> Unit)?,
        stateStore: YukiGateStateStore,
    ) = runAfterGeneric(hooks, gate, param, RealParamAdapter, autoSnapshot, activeStack, after, stateStore)

    internal fun <P : Any> runAfterGeneric(
        hooks: SymbolHooks,
        gate: SymbolHooks.Gate,
        param: P,
        adapter: ParamAdapter<P>,
        autoSnapshot: Boolean,
        activeStack: ActiveHookStack?,
        after: (P.() -> Unit)?,
        stateStore: YukiGateStateStore,
    ) {
        // 三态防错位：before 被跳过、失败或熔断时 state 为 null，绝不回退 gate.open 也绝不误调 gate.record()
        val state = stateStore.takeStateAny(param) ?: return
        if (state.mode == YukiGateStateStore.MODE_OBSERVING) {
            if (adapter.throwable(param) == null) {
                gate.record(adapter.instanceOrNull(param), adapter.args(param), adapter.result(param), hooks.isMainThread())
            }
            return
        }
        if (state.mode != YukiGateStateStore.MODE_OPEN) return
        val breaker = hooks.circuitBreaker
        val permit = state.permit
        val featureId = gate.featureId ?: gate.symbolId
        var stackToken = -1
        try {
            stackToken = activeStack?.push(featureId, gate.symbolId) ?: -1
            if (after != null) {
                if (autoSnapshot) {
                    hooks.linker.withSnapshot { after.invoke(param) }
                } else {
                    after.invoke(param)
                }
            }
            breaker?.recordSuccess(gate.breakerKey, permit, gate.symbolId, gate.featureId, hooks.linker.table)
        } catch (_: SafeHook.SkipHook) {
            breaker?.recordSuccess(gate.breakerKey, permit, gate.symbolId, gate.featureId, hooks.linker.table)
        } catch (tt: SafeHook.ThrowToHost) {
            breaker?.recordSuccess(gate.breakerKey, permit, gate.symbolId, gate.featureId, hooks.linker.table)
            adapter.throwToApp(param, tt.target)
        } catch (ht: SafeHook.HostThrew) {
            breaker?.recordSuccess(gate.breakerKey, permit, gate.symbolId, gate.featureId, hooks.linker.table)
            adapter.throwToApp(param, ht.hostCause)
        } catch (e: CancellationException) {
            breaker?.releaseHalfOpenProbe(gate.breakerKey, permit)
            throw e
        } catch (e: InterruptedException) {
            try {
                breaker?.releaseHalfOpenProbe(gate.breakerKey, permit)
            } finally {
                Thread.currentThread().interrupt()
            }
            throw e
        } catch (e: VirtualMachineError) {
            breaker?.releaseHalfOpenProbe(gate.breakerKey, permit)
            throw e
        } catch (err: Throwable) {
            val _ = breaker?.recordFailure(gate.breakerKey, err, permit, gate.symbolId, gate.featureId, hooks.linker.table)
            // 隔离模块异常，保留宿主原结果/异常
        } finally {
            if (stackToken != -1) {
                activeStack?.pop(stackToken)
            }
        }
    }

    internal fun runSafe(
        hooks: SymbolHooks,
        gate: SymbolHooks.Gate,
        param: HookParam,
        featureId: String,
        circuit: SafeHook.Circuit?,
        activeStack: ActiveHookStack?,
        onEvidence: ((SafeHook.HookEvidence) -> Unit)?,
        onError: ((Throwable) -> Unit)?,
        runBody: (SafeHook.ChainCall) -> Any?,
        bridge: SafeHook.HostCallBridge = YukiHostBoundary,
    ): Any? = runSafeGeneric(
        hooks = hooks,
        gate = gate,
        param = param,
        adapter = RealParamAdapter,
        featureId = featureId,
        circuit = circuit,
        activeStack = activeStack,
        onEvidence = onEvidence,
        onError = onError,
        runBody = runBody,
        bridge = bridge,
    )

    internal fun <P : Any> runSafeGeneric(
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
            val out = if (bridge === YukiHostBoundary && param is HookParam) {
                YukiHostBoundary.callOriginal(param)
            } else {
                SafeHook.ChainCall.invokeHost(bridge, param, adapter.instanceOrNull(param), null)
            }
            gate.record(adapter.instanceOrNull(param), adapter.args(param), out, hooks.isMainThread())
            return out
        }
        val call = SafeHook.ChainCall.ofBridge(
            thisObject = adapter.instanceOrNull(param),
            args = adapter.args(param),
            bridge = bridge,
            bridgeTarget = param,
        )
        return try {
            SafeHook.execute(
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
        } catch (e: CancellationException) {
            throw e
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            throw e
        } catch (e: VirtualMachineError) {
            throw e
        } catch (t: Throwable) {
            // SafeHook.execute 仅对 HostThrew（原方法异常）与 ThrowToHost（有意抛给宿主）重抛非致命异常
            adapter.throwToApp(param, t)
            null
        }
    }
}

/** 绑定到单次调用实例的无泄漏引用身份三态闸门存储器（DA20-15：统一单一内部状态存储，去除 WeakHashMap 值相等隐患与双表不一致）。 */
internal open class YukiGateStateStore {
    internal class CallState(
        val mode: Int,
        val permit: HookCircuitBreaker.ExecutionPermit?,
    )

    private val store = WeakIdentityStateStore<CallState>()

    internal fun putStateAny(param: Any, state: CallState) {
        if (param is HookParam) {
            putState(param, state)
        } else {
            store.put(param, state)
        }
    }

    internal fun takeStateAny(param: Any): CallState? =
        if (param is HookParam) takeState(param) else store.take(param)

    internal open fun clearAny(param: Any) {
        if (param is HookParam) {
            clear(param)
        } else {
            store.clear(param)
        }
    }

    fun putState(param: HookParam, state: CallState) {
        store.put(param, state)
        if (state.permit == null) {
            val open = state.mode == MODE_OPEN
            try {
                val extra = param.dataExtra
                extra.putBoolean(YUKI_OPEN_EXTRA_KEY, open)
                extra.putBoolean(YUKI_OPEN_PRESENT_KEY, true)
            } catch (e: CancellationException) {
                throw e
            } catch (e: InterruptedException) {
                Thread.currentThread().interrupt()
                throw e
            } catch (e: VirtualMachineError) {
                throw e
            } catch (_: Exception) {
                // 非 Android 或 stub 环境自动以引用身份弱存储作为权威来源
            } catch (_: LinkageError) {
            }
        }
    }

    fun takeState(param: HookParam): CallState? {
        val fromStore = store.take(param)
        if (fromStore != null) {
            // 携带 permit 时权威状态仅存引用存储，绝不访问 param.dataExtra 以免异常导致已取出探针永久遗失；
            // 无 permit 时仅做尽力辅助清理，绝不丢失权威返回值。
            if (fromStore.permit == null) {
                clearBundleQuietly(param)
            }
            return fromStore
        }
        val fromBundle = readAndClearBundleFlag(param)
        return fromBundle?.let { CallState(if (it) MODE_OPEN else MODE_OBSERVING, null) }
    }

    internal open fun readAndClearBundleFlag(param: HookParam): Boolean? = try {
        val extra = param.dataExtra
        if (extra.getBoolean(YUKI_OPEN_PRESENT_KEY, false)) {
            val value = extra.getBoolean(YUKI_OPEN_EXTRA_KEY, false)
            extra.remove(YUKI_OPEN_EXTRA_KEY)
            extra.remove(YUKI_OPEN_PRESENT_KEY)
            value
        } else {
            null
        }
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

    internal open fun clearBundleQuietly(param: HookParam) {
        try {
            val extra = param.dataExtra
            extra.remove(YUKI_OPEN_EXTRA_KEY)
            extra.remove(YUKI_OPEN_PRESENT_KEY)
        } catch (e: VirtualMachineError) {
            throw e
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
        } catch (_: CancellationException) {
        } catch (_: Exception) {
        } catch (_: LinkageError) {
        }
    }

    fun put(param: HookParam, open: Boolean) {
        putState(param, CallState(if (open) MODE_OPEN else MODE_OBSERVING, null))
    }

    fun take(param: HookParam): Boolean? =
        takeState(param)?.let { it.mode == MODE_OPEN }

    fun clear(param: HookParam) {
        store.clear(param)
        try {
            val extra = param.dataExtra
            extra.remove(YUKI_OPEN_EXTRA_KEY)
            extra.remove(YUKI_OPEN_PRESENT_KEY)
        } catch (e: CancellationException) {
            throw e
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            throw e
        } catch (e: VirtualMachineError) {
            throw e
        } catch (_: Exception) {
            // 忽略非 Android 环境 Bundle stub 异常
        } catch (_: LinkageError) {
        }
    }

    /** 仅用于纯 JVM 单测验证无状态泄漏。 */
    internal fun putKeyForTest(key: Any, open: Boolean) {
        store.put(key, CallState(if (open) MODE_OPEN else MODE_OBSERVING, null))
    }

    internal fun takeKeyForTest(key: Any): Boolean? = store.take(key)?.let { it.mode == MODE_OPEN }

    internal fun clearKeyForTest(key: Any) {
        store.clear(key)
    }

    internal fun fallbackSizeForTest(): Int = store.sizeForTest()

    internal fun stateSizeForTest(): Int = store.sizeForTest()

    companion object {
        internal const val MODE_OBSERVING = 1
        internal const val MODE_OPEN = 2
        internal const val YUKI_OPEN_EXTRA_KEY = "__da_yg"
        internal const val YUKI_OPEN_PRESENT_KEY = "__da_yp"
    }
}

/** [hookSymbol] 里的写法：before、after 各一个，接收者是 Yuki 的 [HookParam]。 */
class YukiHookScope {
    internal var before: (HookParam.() -> Unit)? = null
    internal var after: (HookParam.() -> Unit)? = null
    fun before(block: HookParam.() -> Unit) { before = block }
    fun after(block: HookParam.() -> Unit) { after = block }
}
