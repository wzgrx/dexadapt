package io.github.wzgrx.dexadapt.hooks.ezxhelper

import com.github.kyuubiran.ezxhelper.HookFactory
import com.github.kyuubiran.ezxhelper.HookFactory.`-Static`.createHook
import com.github.kyuubiran.ezxhelper.interfaces.IMethodHookCallback
import de.robv.android.xposed.XC_MethodHook
import io.github.wzgrx.dexadapt.AliasSymbol
import io.github.wzgrx.dexadapt.MethodSymbol
import io.github.wzgrx.dexadapt.hooks.ActiveHookStack
import io.github.wzgrx.dexadapt.hooks.SafeHook
import io.github.wzgrx.dexadapt.hooks.xposed.LegacyXposedBridge
import io.github.wzgrx.dexadapt.runtime.SymbolHooks
import java.lang.reflect.Constructor
import java.lang.reflect.Executable
import java.lang.reflect.Method

/**
 * EzXHelper：`hooks.createHook(symbol) { before { param -> }; after { param -> } }`，和 `method.createHook { }` 一样写；
 * 方法和构造方法都行。成员找不到时不挂、返回 null；观察中回调不跑，只记录原方法的调用；
 * 自动接入 `withSnapshot`、`hooks.isMainThread()`、`HookCircuitBreaker` 与三态闸门防错位保护。
 */
fun SymbolHooks.createHook(
    symbol: MethodSymbol,
    priority: Int = XC_MethodHook.PRIORITY_DEFAULT,
    block: EzHookScope.() -> Unit,
): XC_MethodHook.Unhook? = createHook(
    symbol = symbol,
    featureId = null,
    activeStack = null,
    autoSnapshot = true,
    priority = priority,
    block = block,
)

/** 完整参数的 EzXHelper 挂钩入口（支持功能级熔断隔离与 [ActiveHookStack] 接入）。 */
fun SymbolHooks.createHook(
    symbol: MethodSymbol,
    featureId: String?,
    activeStack: ActiveHookStack? = null,
    autoSnapshot: Boolean = true,
    priority: Int = XC_MethodHook.PRIORITY_DEFAULT,
    block: EzHookScope.() -> Unit,
): XC_MethodHook.Unhook? = hook(symbol, featureId) { member, gate ->
    installEzHook(this, member, gate, priority, autoSnapshot, activeStack, block)
}

/** 支持指向方法符号的 [AliasSymbol] EzXHelper 挂钩入口。 */
fun SymbolHooks.createHook(
    symbol: AliasSymbol,
    featureId: String? = null,
    activeStack: ActiveHookStack? = null,
    autoSnapshot: Boolean = true,
    priority: Int = XC_MethodHook.PRIORITY_DEFAULT,
    block: EzHookScope.() -> Unit,
): XC_MethodHook.Unhook? = hook(symbol, featureId) { member, gate ->
    installEzHook(this, member, gate, priority, autoSnapshot, activeStack, block)
}

/** 基于 `HookFactory.replace` + [SafeHook.execute] 的 EzXHelper 安全挂钩入口。 */
fun SymbolHooks.createHookSafe(
    symbol: MethodSymbol,
    featureId: String = symbol.id,
    autoSnapshot: Boolean = true,
    circuit: SafeHook.Circuit? = null,
    activeStack: ActiveHookStack? = null,
    priority: Int = XC_MethodHook.PRIORITY_DEFAULT,
    onEvidence: ((SafeHook.HookEvidence) -> Unit)? = null,
    onError: ((Throwable) -> Unit)? = null,
    body: (SafeHook.ChainCall) -> Any?,
): XC_MethodHook.Unhook? = hook(symbol, featureId) { member, gate ->
    installEzHookSafe(this, member, gate, featureId, priority, autoSnapshot, circuit, activeStack, onEvidence, onError, body)
}

/** 支持指向方法符号的 [AliasSymbol] EzXHelper 安全挂钩入口。 */
fun SymbolHooks.createHookSafe(
    symbol: AliasSymbol,
    featureId: String = symbol.id,
    autoSnapshot: Boolean = true,
    circuit: SafeHook.Circuit? = null,
    activeStack: ActiveHookStack? = null,
    priority: Int = XC_MethodHook.PRIORITY_DEFAULT,
    onEvidence: ((SafeHook.HookEvidence) -> Unit)? = null,
    onError: ((Throwable) -> Unit)? = null,
    body: (SafeHook.ChainCall) -> Any?,
): XC_MethodHook.Unhook? = hook(symbol, featureId) { member, gate ->
    installEzHookSafe(this, member, gate, featureId, priority, autoSnapshot, circuit, activeStack, onEvidence, onError, body)
}

private fun installEzHook(
    hooks: SymbolHooks,
    member: Executable,
    gate: SymbolHooks.Gate,
    priority: Int,
    autoSnapshot: Boolean,
    activeStack: ActiveHookStack?,
    block: EzHookScope.() -> Unit,
): XC_MethodHook.Unhook? {
    val scope = EzHookScope().apply(block)
    val states = LegacyXposedBridge.StateStore()
    val install: HookFactory.() -> Unit = {
        before(
            IMethodHookCallback { p ->
                LegacyXposedBridge.runBefore(hooks, gate, p, autoSnapshot, activeStack, scope.before, states)
            },
        )
        after(
            IMethodHookCallback { p ->
                LegacyXposedBridge.runAfter(hooks, gate, p, autoSnapshot, activeStack, scope.after, states)
            },
        )
    }
    return when (member) {
        is Method -> member.createHook(priority, install)
        is Constructor<*> -> member.createHook(priority, install)
        else -> null
    }
}

private fun installEzHookSafe(
    hooks: SymbolHooks,
    member: Executable,
    gate: SymbolHooks.Gate,
    featureId: String,
    priority: Int,
    autoSnapshot: Boolean,
    circuit: SafeHook.Circuit?,
    activeStack: ActiveHookStack?,
    onEvidence: ((SafeHook.HookEvidence) -> Unit)?,
    onError: ((Throwable) -> Unit)?,
    body: (SafeHook.ChainCall) -> Any?,
): XC_MethodHook.Unhook? {
    val runBody: (SafeHook.ChainCall) -> Any? = if (autoSnapshot) {
        { c -> hooks.linker.withSnapshot { body(c) } }
    } else {
        body
    }
    val install: HookFactory.() -> Unit = {
        replace { p ->
            LegacyXposedBridge.runSafeReplacement(
                hooks = hooks,
                gate = gate,
                param = p,
                featureId = featureId,
                circuit = circuit,
                activeStack = activeStack,
                onEvidence = onEvidence,
                onError = onError,
                runBody = runBody,
            )
        }
    }
    return when (member) {
        is Method -> member.createHook(priority, install)
        is Constructor<*> -> member.createHook(priority, install)
        else -> null
    }
}

/** [createHook] 里的写法：before、after 各一个。 */
class EzHookScope {
    internal var before: ((XC_MethodHook.MethodHookParam) -> Unit)? = null
    internal var after: ((XC_MethodHook.MethodHookParam) -> Unit)? = null
    fun before(block: (XC_MethodHook.MethodHookParam) -> Unit) { before = block }
    fun after(block: (XC_MethodHook.MethodHookParam) -> Unit) { after = block }
}
