package io.github.wzgrx.dexadapt.hooks.xposed

import de.robv.android.xposed.XC_MethodHook
import de.robv.android.xposed.XposedBridge
import io.github.wzgrx.dexadapt.AliasSymbol
import io.github.wzgrx.dexadapt.MethodSymbol
import io.github.wzgrx.dexadapt.hooks.ActiveHookStack
import io.github.wzgrx.dexadapt.hooks.SafeHook
import io.github.wzgrx.dexadapt.runtime.SymbolHooks

/** 中性短键（不再暴露库包名）；实际运行时通过 [LegacyXposedBridge.StateStore] 隔离单次调用状态。 */
internal const val OPEN_EXTRA = "__da_g"

/**
 * 传统 Xposed API（XposedBridge）：`hooks.hookMethod(symbol, before = { param -> }, after = { param -> })`。
 * 成员找不到时不挂、返回 null；观察中 [before]、[after] 都不跑，只记录原方法的调用；
 * 自动接入 `withSnapshot`、`hooks.isMainThread()`、`HookCircuitBreaker` 与三态闸门防错位保护。
 */
fun SymbolHooks.hookMethod(
    symbol: MethodSymbol,
    priority: Int = XC_MethodHook.PRIORITY_DEFAULT,
    before: (XC_MethodHook.MethodHookParam) -> Unit = {},
    after: (XC_MethodHook.MethodHookParam) -> Unit = {},
): XC_MethodHook.Unhook? = hookMethod(
    symbol = symbol,
    featureId = null,
    activeStack = null,
    autoSnapshot = true,
    priority = priority,
    before = before,
    after = after,
)

/** 完整参数的传统 Xposed API 挂钩入口（支持功能级熔断隔离与 [ActiveHookStack] 接入）。 */
fun SymbolHooks.hookMethod(
    symbol: MethodSymbol,
    featureId: String?,
    activeStack: ActiveHookStack? = null,
    autoSnapshot: Boolean = true,
    priority: Int = XC_MethodHook.PRIORITY_DEFAULT,
    before: (XC_MethodHook.MethodHookParam) -> Unit = {},
    after: (XC_MethodHook.MethodHookParam) -> Unit = {},
): XC_MethodHook.Unhook? = hook(symbol, featureId) { member, gate ->
    XposedBridge.hookMethod(
        member,
        LegacyXposedBridge.createMethodHook(
            hooks = this,
            gate = gate,
            priority = priority,
            autoSnapshot = autoSnapshot,
            activeStack = activeStack,
            before = before,
            after = after,
        ),
    )
}

/** 支持指向方法符号的 [AliasSymbol] 传统 Xposed API 挂钩入口。 */
fun SymbolHooks.hookMethod(
    symbol: AliasSymbol,
    featureId: String? = null,
    activeStack: ActiveHookStack? = null,
    autoSnapshot: Boolean = true,
    priority: Int = XC_MethodHook.PRIORITY_DEFAULT,
    before: (XC_MethodHook.MethodHookParam) -> Unit = {},
    after: (XC_MethodHook.MethodHookParam) -> Unit = {},
): XC_MethodHook.Unhook? = hook(symbol, featureId) { member, gate ->
    XposedBridge.hookMethod(
        member,
        LegacyXposedBridge.createMethodHook(
            hooks = this,
            gate = gate,
            priority = priority,
            autoSnapshot = autoSnapshot,
            activeStack = activeStack,
            before = before,
            after = after,
        ),
    )
}

/**
 * 基于 `XC_MethodReplacement` + [SafeHook.execute] 的传统 Xposed 安全挂钩入口：
 * 通过 [LegacyXposedHostBoundary] 精确截断宿主异常栈并完整支持 `SkipHook` / `ThrowToHost` / `Circuit` / 熔断降级。
 */
fun SymbolHooks.hookMethodSafe(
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
    XposedBridge.hookMethod(
        member,
        LegacyXposedBridge.createMethodReplacement(
            hooks = this,
            gate = gate,
            featureId = featureId,
            priority = priority,
            autoSnapshot = autoSnapshot,
            circuit = circuit,
            activeStack = activeStack,
            onEvidence = onEvidence,
            onError = onError,
            body = body,
        ),
    )
}

/** 支持指向方法符号的 [AliasSymbol] 传统 Xposed 安全挂钩入口。 */
fun SymbolHooks.hookMethodSafe(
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
    XposedBridge.hookMethod(
        member,
        LegacyXposedBridge.createMethodReplacement(
            hooks = this,
            gate = gate,
            featureId = featureId,
            priority = priority,
            autoSnapshot = autoSnapshot,
            circuit = circuit,
            activeStack = activeStack,
            onEvidence = onEvidence,
            onError = onError,
            body = body,
        ),
    )
}
