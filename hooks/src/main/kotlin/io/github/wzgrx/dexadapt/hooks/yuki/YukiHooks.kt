package io.github.wzgrx.dexadapt.hooks.yuki

import com.highcapable.yukihookapi.hook.core.YukiMemberHookCreator
import com.highcapable.yukihookapi.hook.core.api.priority.YukiHookPriority
import com.highcapable.yukihookapi.hook.param.HookParam
import com.highcapable.yukihookapi.hook.param.PackageParam
import io.github.wzgrx.dexadapt.MethodSymbol
import io.github.wzgrx.dexadapt.runtime.SymbolHooks
import java.util.Collections
import java.util.WeakHashMap
import java.util.concurrent.CancellationException

/**
 * YukiHookAPI（1.3）：在 `encApp { }` / `loadApp { }` 里写 `hookSymbol(hooks, symbol) { before { }; after { } }`，
 * 回调里的写法（`args`、`instance`、`result`）和 Yuki 的一样。成员找不到时不挂、返回 null；观察中回调不跑，只记录原方法的调用。
 *
 * v0.17.0 修复：
 * 彻底移除会因 `before` 抛异常或 `after` 缺失导致状态错位的 `ThreadLocal<ArrayDeque<Boolean>>`，
 * 改为优先绑定到当前调用专属的 `HookParam.dataExtra`（受限环境自动降级至按 `HookParam` 实例键控的弱引用表），
 * 并在 `before` 异常路径与 `after` 出口双清状态，根治异常栈泄漏。
 */
fun PackageParam.hookSymbol(
    hooks: SymbolHooks,
    symbol: MethodSymbol,
    priority: YukiHookPriority = YukiHookPriority.DEFAULT,
    block: YukiHookScope.() -> Unit,
): YukiMemberHookCreator.MemberHookCreator.Result? = hooks.hook(symbol) { member, gate ->
    val scope = YukiHookScope().apply(block)
    val stateStore = YukiGateStateStore()
    member.hook(priority) {
        before {
            val open = gate.open
            stateStore.put(this, open)
            if (open) {
                try {
                    scope.before?.invoke(this)
                } catch (t: Throwable) {
                    stateStore.clear(this)
                    throw t
                }
            }
        }
        after {
            val open = stateStore.take(this) ?: gate.open
            if (open) {
                scope.after?.invoke(this)
            } else if (throwable == null) {
                gate.record(instanceOrNull, args.toList(), result, hooks.isMainThread())
            }
        }
    }
}

/** 绑定到单次调用实例的无泄漏闸门状态存储器（避免 `ThreadLocal<ArrayDeque>` 在异常路径残留漂移）。 */
internal class YukiGateStateStore {
    private val fallback = Collections.synchronizedMap(WeakHashMap<Any, Boolean>())

    fun put(param: HookParam, open: Boolean) {
        val storedInBundle = try {
            val extra = param.dataExtra
            extra.putBoolean(YUKI_OPEN_EXTRA_KEY, open)
            extra.putBoolean(YUKI_OPEN_PRESENT_KEY, true)
            true
        } catch (e: CancellationException) {
            throw e
        } catch (e: VirtualMachineError) {
            throw e
        } catch (_: Throwable) {
            false
        }
        if (!storedInBundle) {
            fallback[param] = open
        }
    }

    fun take(param: HookParam): Boolean? {
        val fromBundle = try {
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
        } catch (e: VirtualMachineError) {
            throw e
        } catch (_: Throwable) {
            null
        }
        if (fromBundle != null) return fromBundle
        return fallback.remove(param)
    }

    fun clear(param: HookParam) {
        try {
            val extra = param.dataExtra
            extra.remove(YUKI_OPEN_EXTRA_KEY)
            extra.remove(YUKI_OPEN_PRESENT_KEY)
        } catch (e: CancellationException) {
            throw e
        } catch (e: VirtualMachineError) {
            throw e
        } catch (_: Throwable) {
            // 忽略非 Android 环境 Bundle stub 异常
        }
        val _ = fallback.remove(param)
    }

    /** 仅用于纯 JVM 单测验证无状态泄漏。 */
    internal fun putKeyForTest(key: Any, open: Boolean) {
        fallback[key] = open
    }

    internal fun takeKeyForTest(key: Any): Boolean? = fallback.remove(key)

    internal fun clearKeyForTest(key: Any) {
        val _ = fallback.remove(key)
    }

    internal fun fallbackSizeForTest(): Int = fallback.size

    companion object {
        private const val YUKI_OPEN_EXTRA_KEY = "io.github.wzgrx.dexadapt.yuki.open"
        private const val YUKI_OPEN_PRESENT_KEY = "io.github.wzgrx.dexadapt.yuki.open.present"
    }
}

/** [hookSymbol] 里的写法：before、after 各一个，接收者是 Yuki 的 [HookParam]。 */
class YukiHookScope {
    internal var before: (HookParam.() -> Unit)? = null
    internal var after: (HookParam.() -> Unit)? = null
    fun before(block: HookParam.() -> Unit) { before = block }
    fun after(block: HookParam.() -> Unit) { after = block }
}
