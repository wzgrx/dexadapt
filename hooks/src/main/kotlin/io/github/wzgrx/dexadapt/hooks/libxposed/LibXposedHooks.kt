package io.github.wzgrx.dexadapt.hooks.libxposed

import io.github.libxposed.api.XposedInterface
import io.github.wzgrx.dexadapt.AliasSymbol
import io.github.wzgrx.dexadapt.ClassSymbol
import io.github.wzgrx.dexadapt.MethodSymbol
import io.github.wzgrx.dexadapt.Symbol
import io.github.wzgrx.dexadapt.hooks.ActiveHookStack
import io.github.wzgrx.dexadapt.hooks.SafeHook
import io.github.wzgrx.dexadapt.runtime.SymbolHooks
import java.lang.reflect.Constructor
import java.lang.reflect.Executable
import java.lang.reflect.Method
import java.util.concurrent.CancellationException

/**
 * libxposed API 102 深度适配层：
 * - 自动绑定 `HookBuilder.setId(symbol.id)`；
 * - 默认以 `hooks.linker.withSnapshot { ... }` 包裹业务回调，确保单次调用内跨多符号读取原子一致；
 * - 集成 [SymbolHooks.circuitBreaker] 与宿主异常边界（[SafeHook.HostThrew]）：精确区分宿主原方法自身抛出的异常与 Hook 回调自身异常，
 *   宿主异常原样透传绝不误计模块故障，模块回调反复崩溃则自动熔断并放行原方法；
 * - 完整覆盖 API 102 一等能力：[hookClassInitializer]、[deoptimize]/[deoptimizeAll]、[methodInvoker]/[ctorInvoker]/[invoker]、
 *   [replaceGuardedHook]（零空窗原子热替换）以及 [AliasSymbol] 全系列重载。
 */

/**
 * 无 Lambda 宿主原方法调用边界：
 * 直接转发至 `XposedInterface.Chain.proceed*`，确保当宿主原方法内部抛异常时，
 * 异常栈自顶向下在遇见模块任何 Lambda 帧之前即命中本边界类名，彻底杜绝 R8 混淆前后 `CrashGuard` 误判。
 */
internal object XposedHostBoundary : SafeHook.HostCallBridge {
    private val UNSET_THIS = Any()

    init {
        SafeHook.registerHostCallBoundary(XposedHostBoundary::class.java.name)
    }

    override fun invokeHost(target: Any?, arg1: Any?, arg2: Any?): Any? {
        val chain = target as XposedInterface.Chain
        @Suppress("UNCHECKED_CAST")
        val args = arg2 as Array<out Any?>?
        val hasCustomThis = arg1 !== UNSET_THIS && arg1 != null && arg1 !== chain.thisObject
        return when {
            hasCustomThis && args != null -> chain.proceedWith(arg1, args)
            hasCustomThis -> chain.proceedWith(arg1)
            args != null -> chain.proceed(args)
            else -> chain.proceed()
        }
    }

    @JvmStatic
    fun proceed(chain: XposedInterface.Chain): Any? =
        SafeHook.ChainCall.invokeHostThrough(this, chain, UNSET_THIS, null)

    @JvmStatic
    fun proceedArgs(chain: XposedInterface.Chain, args: Array<out Any?>): Any? =
        SafeHook.ChainCall.invokeHostThrough(this, chain, UNSET_THIS, args)

    @JvmStatic
    fun proceedWith(chain: XposedInterface.Chain, thisObject: Any): Any? =
        SafeHook.ChainCall.invokeHostThrough(this, chain, thisObject, null)

    @JvmStatic
    fun proceedWithArgs(chain: XposedInterface.Chain, thisObject: Any, args: Array<out Any?>): Any? =
        SafeHook.ChainCall.invokeHostThrough(this, chain, thisObject, args)
}

/** 包装 [XposedInterface.Chain]，记录 `proceed*` 幂等结果并用 [SafeHook.HostThrew] 隔离宿主原方法抛出的异常。 */
private class GuardedXposedChain(private val delegate: XposedInterface.Chain) : XposedInterface.Chain {
    private var proceeded = false
    private var cachedResult: Any? = null
    private var cachedError: Throwable? = null

    override fun getExecutable(): Executable = delegate.executable
    override fun getThisObject(): Any? = delegate.thisObject
    override fun getArgs(): List<Any?> = delegate.args
    override fun getArg(index: Int): Any? = delegate.getArg(index)

    override fun proceed(): Any? = runOriginal(KIND_PROCEED, null, null)
    override fun proceed(args: Array<out Any?>): Any? = runOriginal(KIND_PROCEED_ARGS, null, args)
    override fun proceedWith(thisObject: Any): Any? = runOriginal(KIND_PROCEED_WITH, thisObject, null)
    override fun proceedWith(thisObject: Any, args: Array<out Any?>): Any? =
        runOriginal(KIND_PROCEED_WITH_ARGS, thisObject, args)

    private fun runOriginal(kind: Int, thisObj: Any?, args: Array<out Any?>?): Any? {
        if (proceeded) {
            cachedError?.let { throw SafeHook.HostThrew(it) }
            return cachedResult
        }
        proceeded = true
        return try {
            val out = when (kind) {
                KIND_PROCEED -> XposedHostBoundary.proceed(delegate)
                KIND_PROCEED_ARGS -> if (args != null) XposedHostBoundary.proceedArgs(delegate, args) else XposedHostBoundary.proceed(delegate)
                KIND_PROCEED_WITH -> if (thisObj != null) XposedHostBoundary.proceedWith(delegate, thisObj) else XposedHostBoundary.proceed(delegate)
                KIND_PROCEED_WITH_ARGS -> if (thisObj != null && args != null) {
                    XposedHostBoundary.proceedWithArgs(delegate, thisObj, args)
                } else {
                    XposedHostBoundary.proceed(delegate)
                }
                else -> XposedHostBoundary.proceed(delegate)
            }
            cachedResult = out
            out
        } catch (e: CancellationException) {
            cachedError = e
            throw SafeHook.HostThrew(e)
        } catch (e: VirtualMachineError) {
            throw e
        } catch (t: Throwable) {
            cachedError = t
            throw SafeHook.HostThrew(t)
        }
    }

    fun fallbackOriginal(): Any? {
        if (!proceeded) {
            proceeded = true
            return try {
                val out = XposedHostBoundary.proceed(delegate)
                cachedResult = out
                out
            } catch (t: Throwable) {
                cachedError = t
                throw t
            }
        }
        cachedError?.let { throw it }
        return cachedResult
    }

    private companion object {
        const val KIND_PROCEED = 0
        const val KIND_PROCEED_ARGS = 1
        const val KIND_PROCEED_WITH = 2
        const val KIND_PROCEED_WITH_ARGS = 3
    }
}

private fun buildHooker(
    hooks: SymbolHooks,
    gate: SymbolHooks.Gate,
    autoSnapshot: Boolean,
    activeStack: ActiveHookStack?,
    body: (XposedInterface.Chain) -> Any?,
): XposedInterface.Hooker = XposedInterface.Hooker { chain ->
    if (!gate.contractOpen) {
        return@Hooker XposedHostBoundary.proceed(chain).also {
            gate.record(chain.thisObject, chain.args, it, hooks.isMainThread())
        }
    }
    val breaker = hooks.circuitBreaker
    val permit = breaker?.acquirePermit(gate.breakerKey, gate.symbolId, gate.featureId, hooks.linker.table)
    if (permit != null && !permit.allowed) {
        return@Hooker XposedHostBoundary.proceed(chain)
    }
    val guarded = GuardedXposedChain(chain)
    val featureId = gate.featureId ?: gate.symbolId
    val stackToken = activeStack?.push(featureId, gate.symbolId) ?: -1
    try {
        val out = if (autoSnapshot) {
            hooks.linker.withSnapshot { body(guarded) }
        } else {
            body(guarded)
        }
        breaker?.recordSuccess(gate.breakerKey, permit, gate.symbolId, gate.featureId, hooks.linker.table)
        out
    } catch (ht: SafeHook.HostThrew) {
        breaker?.recordSuccess(gate.breakerKey, permit, gate.symbolId, gate.featureId, hooks.linker.table)
        throw ht.hostCause
    } catch (tt: SafeHook.ThrowToHost) {
        breaker?.recordSuccess(gate.breakerKey, permit, gate.symbolId, gate.featureId, hooks.linker.table)
        throw tt.target
    } catch (_: SafeHook.SkipHook) {
        breaker?.recordSuccess(gate.breakerKey, permit, gate.symbolId, gate.featureId, hooks.linker.table)
        guarded.fallbackOriginal()
    } catch (e: CancellationException) {
        breaker?.releaseHalfOpenProbe(gate.breakerKey, permit)
        throw e
    } catch (e: VirtualMachineError) {
        breaker?.releaseHalfOpenProbe(gate.breakerKey, permit)
        throw e
    } catch (err: Throwable) {
        val _ = breaker?.recordFailure(gate.breakerKey, err, permit, gate.symbolId, gate.featureId, hooks.linker.table)
        guarded.fallbackOriginal()
    } finally {
        activeStack?.pop(stackToken)
    }
}

/**
 * 向后兼容的 libxposed 挂钩入口：自动设 `setId(symbol.id)`、启用 `withSnapshot` 与熔断保护。
 * 成员找不到时不挂、返回 null；观察中只调用原方法并记录，[body] 不跑。[configure] 设优先级、异常模式等。
 */
fun XposedInterface.hook(
    hooks: SymbolHooks,
    symbol: MethodSymbol,
    configure: (XposedInterface.HookBuilder) -> Unit = {},
    body: (XposedInterface.Chain) -> Any?,
): XposedInterface.HookHandle? = hook(
    hooks = hooks,
    symbol = symbol,
    featureId = null,
    autoSnapshot = true,
    deoptimizeOnInstall = false,
    activeStack = null,
    configure = configure,
    body = body,
)

/** 完整参数的 API 102 挂钩入口（支持功能级熔断隔离、自动反优化与 [ActiveHookStack] 接入）。 */
fun XposedInterface.hook(
    hooks: SymbolHooks,
    symbol: MethodSymbol,
    featureId: String?,
    autoSnapshot: Boolean = true,
    deoptimizeOnInstall: Boolean = false,
    activeStack: ActiveHookStack? = null,
    configure: (XposedInterface.HookBuilder) -> Unit = {},
    body: (XposedInterface.Chain) -> Any?,
): XposedInterface.HookHandle? = hooks.hook(symbol, featureId) { member, gate ->
    if (deoptimizeOnInstall) {
        try {
            val _ = deoptimize(member)
        } catch (e: CancellationException) {
            throw e
        } catch (e: VirtualMachineError) {
            throw e
        } catch (_: Throwable) {
            // 反优化失败不阻断挂钩
        }
        val _ = deoptimizeCallers(hooks, symbol)
    }
    val builder = hook(member)
    val _ = builder.setId(symbol.id)
    configure(builder)
    builder.intercept(buildHooker(hooks, gate, autoSnapshot, activeStack, body))
}

/** 支持指向方法符号的 [AliasSymbol] 挂钩。 */
fun XposedInterface.hook(
    hooks: SymbolHooks,
    symbol: AliasSymbol,
    featureId: String? = null,
    autoSnapshot: Boolean = true,
    deoptimizeOnInstall: Boolean = false,
    activeStack: ActiveHookStack? = null,
    configure: (XposedInterface.HookBuilder) -> Unit = {},
    body: (XposedInterface.Chain) -> Any?,
): XposedInterface.HookHandle? = hooks.hook(symbol, featureId) { member, gate ->
    if (deoptimizeOnInstall) {
        try {
            val _ = deoptimize(member)
        } catch (e: CancellationException) {
            throw e
        } catch (e: VirtualMachineError) {
            throw e
        } catch (_: Throwable) {
            // 忽略反优化异常
        }
        val _ = deoptimizeCallers(hooks, symbol)
    }
    val builder = hook(member)
    val _ = builder.setId(symbol.id)
    configure(builder)
    builder.intercept(buildHooker(hooks, gate, autoSnapshot, activeStack, body))
}

/** 直接基于 [SafeHook.ChainCall] 与完整 [SafeHook.execute] 语义挂钩（便于业务仓零拷贝迁移 `SafeHook`）。 */
fun XposedInterface.hookSafe(
    hooks: SymbolHooks,
    symbol: MethodSymbol,
    featureId: String = symbol.id,
    autoSnapshot: Boolean = true,
    circuit: SafeHook.Circuit? = null,
    activeStack: ActiveHookStack? = null,
    onEvidence: ((SafeHook.HookEvidence) -> Unit)? = null,
    onError: ((Throwable) -> Unit)? = null,
    configure: (XposedInterface.HookBuilder) -> Unit = {},
    body: (SafeHook.ChainCall) -> Any?,
): XposedInterface.HookHandle? = installHookSafe(
    hooks = hooks,
    symbol = symbol,
    featureId = featureId,
    autoSnapshot = autoSnapshot,
    deoptimizeOnInstall = false,
    circuit = circuit,
    activeStack = activeStack,
    onEvidence = onEvidence,
    onError = onError,
    configure = configure,
    body = body,
)

/** 支持安装时自动反优化目标及调用方的 [MethodSymbol] 安全挂钩重载（100% 向后兼容）。 */
fun XposedInterface.hookSafe(
    hooks: SymbolHooks,
    symbol: MethodSymbol,
    featureId: String = symbol.id,
    autoSnapshot: Boolean = true,
    deoptimizeOnInstall: Boolean,
    circuit: SafeHook.Circuit? = null,
    activeStack: ActiveHookStack? = null,
    onEvidence: ((SafeHook.HookEvidence) -> Unit)? = null,
    onError: ((Throwable) -> Unit)? = null,
    configure: (XposedInterface.HookBuilder) -> Unit = {},
    body: (SafeHook.ChainCall) -> Any?,
): XposedInterface.HookHandle? = installHookSafe(
    hooks = hooks,
    symbol = symbol,
    featureId = featureId,
    autoSnapshot = autoSnapshot,
    deoptimizeOnInstall = deoptimizeOnInstall,
    circuit = circuit,
    activeStack = activeStack,
    onEvidence = onEvidence,
    onError = onError,
    configure = configure,
    body = body,
)

/** 支持指向方法符号的 [AliasSymbol] 安全挂钩（与 [MethodSymbol] `hookSafe` 语义及自动反优化完全对齐）。 */
fun XposedInterface.hookSafe(
    hooks: SymbolHooks,
    symbol: AliasSymbol,
    featureId: String = symbol.id,
    autoSnapshot: Boolean = true,
    deoptimizeOnInstall: Boolean = false,
    circuit: SafeHook.Circuit? = null,
    activeStack: ActiveHookStack? = null,
    onEvidence: ((SafeHook.HookEvidence) -> Unit)? = null,
    onError: ((Throwable) -> Unit)? = null,
    configure: (XposedInterface.HookBuilder) -> Unit = {},
    body: (SafeHook.ChainCall) -> Any?,
): XposedInterface.HookHandle? = hooks.hook(symbol, featureId) { member, gate ->
    if (deoptimizeOnInstall) {
        deoptimizeQuietly(member)
        val _ = deoptimizeCallers(hooks, symbol)
    }
    buildSafeHandle(
        hooks = hooks,
        symbolId = symbol.id,
        featureId = featureId,
        member = member,
        gate = gate,
        autoSnapshot = autoSnapshot,
        circuit = circuit,
        activeStack = activeStack,
        onEvidence = onEvidence,
        onError = onError,
        configure = configure,
        body = body,
    )
}

private fun XposedInterface.installHookSafe(
    hooks: SymbolHooks,
    symbol: MethodSymbol,
    featureId: String,
    autoSnapshot: Boolean,
    deoptimizeOnInstall: Boolean,
    circuit: SafeHook.Circuit?,
    activeStack: ActiveHookStack?,
    onEvidence: ((SafeHook.HookEvidence) -> Unit)?,
    onError: ((Throwable) -> Unit)?,
    configure: (XposedInterface.HookBuilder) -> Unit,
    body: (SafeHook.ChainCall) -> Any?,
): XposedInterface.HookHandle? = hooks.hook(symbol, featureId) { member, gate ->
    if (deoptimizeOnInstall) {
        deoptimizeQuietly(member)
        val _ = deoptimizeCallers(hooks, symbol)
    }
    buildSafeHandle(
        hooks = hooks,
        symbolId = symbol.id,
        featureId = featureId,
        member = member,
        gate = gate,
        autoSnapshot = autoSnapshot,
        circuit = circuit,
        activeStack = activeStack,
        onEvidence = onEvidence,
        onError = onError,
        configure = configure,
        body = body,
    )
}

private fun XposedInterface.deoptimizeQuietly(member: Executable) {
    try {
        val _ = deoptimize(member)
    } catch (e: CancellationException) {
        throw e
    } catch (e: VirtualMachineError) {
        throw e
    } catch (_: Throwable) {
        // 反优化失败不阻断挂钩
    }
}

private fun XposedInterface.buildSafeHandle(
    hooks: SymbolHooks,
    symbolId: String,
    featureId: String,
    member: Executable,
    gate: SymbolHooks.Gate,
    autoSnapshot: Boolean,
    circuit: SafeHook.Circuit?,
    activeStack: ActiveHookStack?,
    onEvidence: ((SafeHook.HookEvidence) -> Unit)?,
    onError: ((Throwable) -> Unit)?,
    configure: (XposedInterface.HookBuilder) -> Unit,
    body: (SafeHook.ChainCall) -> Any?,
): XposedInterface.HookHandle {
    val builder = hook(member)
    val _ = builder.setId(symbolId)
    configure(builder)
    // 提前构造快照包装器，避免高频热路径每次调用重复分配闭包对象
    val runBody: (SafeHook.ChainCall) -> Any? = if (autoSnapshot) {
        { c -> hooks.linker.withSnapshot { body(c) } }
    } else {
        body
    }
    return builder.intercept { chain ->
        if (!gate.contractOpen) {
            return@intercept XposedHostBoundary.proceed(chain).also {
                gate.record(chain.thisObject, chain.args, it, hooks.isMainThread())
            }
        }
        val call = SafeHook.ChainCall.ofBridge(chain.thisObject, chain.args, XposedHostBoundary, chain)
        SafeHook.execute(
            featureId = featureId,
            symbolId = symbolId,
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

/** 封装 API 102 `hookClassInitializer(Class<?>)`，安全拦截目标类静态初始化块 `<clinit>`。 */
fun XposedInterface.hookClassInitializer(
    hooks: SymbolHooks,
    symbol: ClassSymbol,
    featureId: String? = null,
    autoSnapshot: Boolean = true,
    activeStack: ActiveHookStack? = null,
    configure: (XposedInterface.HookBuilder) -> Unit = {},
    body: (XposedInterface.Chain) -> Any?,
): XposedInterface.HookHandle? {
    val clazz = hooks.linker.clazzOrNull(symbol) ?: return null
    val gate = hooks.gate(MethodSymbol(symbol.id, io.github.wzgrx.dexadapt.MethodQuery()), featureId)
    val builder = hookClassInitializer(clazz)
    val _ = builder.setId(symbol.id)
    configure(builder)
    return builder.intercept(buildHooker(hooks, gate, autoSnapshot, activeStack, body))
}

/** 支持指向类符号的 [AliasSymbol] 静态初始化块 `<clinit>` 挂钩。 */
fun XposedInterface.hookClassInitializer(
    hooks: SymbolHooks,
    symbol: AliasSymbol,
    featureId: String? = null,
    autoSnapshot: Boolean = true,
    activeStack: ActiveHookStack? = null,
    configure: (XposedInterface.HookBuilder) -> Unit = {},
    body: (XposedInterface.Chain) -> Any?,
): XposedInterface.HookHandle? {
    val clazz = hooks.linker.clazzOrNull(symbol) ?: return null
    val gate = hooks.gate(symbol, featureId)
    val builder = hookClassInitializer(clazz)
    val _ = builder.setId(symbol.id)
    configure(builder)
    return builder.intercept(buildHooker(hooks, gate, autoSnapshot, activeStack, body))
}

/** 封装 API 102 `deoptimize(Executable)`，破除 ART 方法内联以保证小方法 Hook 可靠触发。 */
fun XposedInterface.deoptimize(hooks: SymbolHooks, symbol: MethodSymbol): Boolean {
    val member = hooks.linker.methodOrNull(symbol) ?: return false
    return try {
        deoptimize(member)
    } catch (e: CancellationException) {
        throw e
    } catch (e: VirtualMachineError) {
        throw e
    } catch (_: Throwable) {
        false
    }
}

/** 支持指向方法的 [AliasSymbol] 反优化。 */
fun XposedInterface.deoptimize(hooks: SymbolHooks, symbol: AliasSymbol): Boolean {
    val member = hooks.linker.methodOrNull(symbol) ?: return false
    return try {
        deoptimize(member)
    } catch (e: CancellationException) {
        throw e
    } catch (e: VirtualMachineError) {
        throw e
    } catch (_: Throwable) {
        false
    }
}

/** 批量对一组符号（[MethodSymbol] 或指向方法的 [AliasSymbol]）执行反优化，返回 `symbolId -> 是否成功`。 */
fun XposedInterface.deoptimizeAll(hooks: SymbolHooks, symbols: Iterable<Symbol>): Map<String, Boolean> {
    val out = LinkedHashMap<String, Boolean>()
    for (sym in symbols) {
        out[sym.id] = when (sym) {
            is MethodSymbol -> deoptimize(hooks, sym)
            is AliasSymbol -> deoptimize(hooks, sym)
            else -> false
        }
    }
    return out
}

/**
 * ART 15–17 方法内联防御：对符号表中记录的 [symbol] 调用者列表（`SymbolTable.deoptimizeCallers`）逐一调用
 * API 102 `deoptimize(caller)`，破除调用方已将目标短方法内联进机器码导致的漏 Hook 问题。
 * 返回成功反优化的调用者数量。
 */
fun XposedInterface.deoptimizeCallers(hooks: SymbolHooks, symbol: MethodSymbol): Int =
    deoptimizeCallersById(hooks, symbol.id)

/** 面向指向方法的 [AliasSymbol] 的调用者批量反优化（优先查别名自身，缺失时回落目标符号 ID）。 */
fun XposedInterface.deoptimizeCallers(hooks: SymbolHooks, symbol: AliasSymbol): Int {
    val table = hooks.linker.table ?: return 0
    val targetId = if (symbol.id in table.deoptimizeCallers) symbol.id else (symbol.canonicalTarget()?.id ?: symbol.id)
    return deoptimizeCallersById(hooks, targetId)
}

private fun XposedInterface.deoptimizeCallersById(hooks: SymbolHooks, symbolId: String): Int {
    val signatures = hooks.linker.table?.deoptimizeCallers?.get(symbolId).orEmpty()
    if (signatures.isEmpty()) return 0
    var count = 0
    for (sig in signatures) {
        val executable = hooks.linker.resolveExecutableOrNull(sig) ?: continue
        val ok = try {
            deoptimize(executable)
        } catch (e: CancellationException) {
            throw e
        } catch (e: VirtualMachineError) {
            throw e
        } catch (_: Throwable) {
            false
        }
        if (ok) count++
    }
    return count
}

/** 封装 API 102 `getInvoker(Method)`，获取可绕过当前 Hook 链直调宿主原方法的调用器。 */
fun XposedInterface.methodInvoker(hooks: SymbolHooks, symbol: MethodSymbol): XposedInterface.Invoker<*, Method>? {
    val m = hooks.linker.methodOrNull(symbol) as? Method ?: return null
    return getInvoker(m)
}

/** 封装指向方法的 [AliasSymbol] 的 `getInvoker(Method)`。 */
fun XposedInterface.methodInvoker(hooks: SymbolHooks, symbol: AliasSymbol): XposedInterface.Invoker<*, Method>? {
    val m = hooks.linker.methodOrNull(symbol) as? Method ?: return null
    return getInvoker(m)
}

/** 封装 API 102 `getInvoker(Constructor)`，获取构造器原生调用器。 */
@Suppress("UNCHECKED_CAST")
fun XposedInterface.ctorInvoker(hooks: SymbolHooks, symbol: MethodSymbol): XposedInterface.CtorInvoker<Any>? {
    val c = hooks.linker.methodOrNull(symbol) as? Constructor<Any> ?: return null
    return getInvoker(c)
}

/** 封装指向构造器的 [AliasSymbol] 的 `getInvoker(Constructor)`。 */
@Suppress("UNCHECKED_CAST")
fun XposedInterface.ctorInvoker(hooks: SymbolHooks, symbol: AliasSymbol): XposedInterface.CtorInvoker<Any>? {
    val c = hooks.linker.methodOrNull(symbol) as? Constructor<Any> ?: return null
    return getInvoker(c)
}

/** 统一按 [MethodSymbol] 实际成员种类返回对应的 `Invoker`（普通方法或构造器）。 */
@Suppress("UNCHECKED_CAST")
fun XposedInterface.invoker(hooks: SymbolHooks, symbol: MethodSymbol): XposedInterface.Invoker<*, out Executable>? {
    return when (val member = hooks.linker.methodOrNull(symbol)) {
        is Method -> getInvoker(member)
        is Constructor<*> -> getInvoker(member as Constructor<Any>)
        else -> null
    }
}

/** 统一按 [AliasSymbol] 返回对应的 `Invoker`。 */
@Suppress("UNCHECKED_CAST")
fun XposedInterface.invoker(hooks: SymbolHooks, symbol: AliasSymbol): XposedInterface.Invoker<*, out Executable>? {
    return when (val member = hooks.linker.methodOrNull(symbol)) {
        is Method -> getInvoker(member)
        is Constructor<*> -> getInvoker(member as Constructor<Any>)
        else -> null
    }
}

/**
 * 封装 API 102 `HookHandle.replaceHook(Hooker)` 零空窗原子热替换：
 * 当目标 `Executable` 未变但业务配置/逻辑需更新时，原子替换拦截器而无需先 `unhook` 再 `hook`，彻底消除高并发漏拦截窗口。
 */
fun XposedInterface.HookHandle.replaceHook(
    hooks: SymbolHooks,
    symbol: MethodSymbol,
    featureId: String? = null,
    autoSnapshot: Boolean = true,
    activeStack: ActiveHookStack? = null,
    body: (XposedInterface.Chain) -> Any?,
): XposedInterface.HookHandle {
    val gate = hooks.gate(symbol, featureId)
    return replaceHook(buildHooker(hooks, gate, autoSnapshot, activeStack, body))
}

/** 面向 [AliasSymbol] 的 `HookHandle.replaceHook` 零空窗原子热替换。 */
fun XposedInterface.HookHandle.replaceHook(
    hooks: SymbolHooks,
    symbol: AliasSymbol,
    featureId: String? = null,
    autoSnapshot: Boolean = true,
    activeStack: ActiveHookStack? = null,
    body: (XposedInterface.Chain) -> Any?,
): XposedInterface.HookHandle {
    val gate = hooks.gate(symbol, featureId)
    return replaceHook(buildHooker(hooks, gate, autoSnapshot, activeStack, body))
}
