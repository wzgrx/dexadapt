package io.github.wzgrx.dexadapt.runtime

import io.github.wzgrx.dexadapt.AliasSymbol
import io.github.wzgrx.dexadapt.MethodSymbol
import io.github.wzgrx.dexadapt.SymbolTable
import java.lang.reflect.Executable
import java.lang.reflect.Method
import java.util.concurrent.CancellationException

/**
 * 和 Hook 框架无关的“符号 → Hook”（设计 11.2 第 8 点）：按符号表找到成员、找不到时跳过并说明原因、接上观察模式
 * （[ContractMonitor]）与生产级熔断保护（[HookCircuitBreaker]）。各框架的适配（dexadapt-hooks-libxposed、-xposed、
 * -yuki、-ezxhelper）只负责把 [Gate] 接到自己的回调上，模块原来的 Hook 写法不用改。
 *
 * [contracts] 每次调用时取（热适配换了表，观察器也跟着换）；没有观察器时所有契约闸门都是开的。
 * [circuitBreaker] 可选接入生产级熔断器，同时保护内置表与已通过观察（`PASSED`）的 Hook 点。
 */
class SymbolHooks @JvmOverloads constructor(
    val linker: SymbolLinker,
    private val contracts: () -> ContractMonitor? = { null },
    val circuitBreaker: HookCircuitBreaker? = null,
    private val mainThread: () -> Boolean = Companion::onMainThread,
    private val log: (String) -> Unit = {},
) {
    /** 兼容既有 3 参数构造调用（含尾随 lambda `SymbolHooks(linker, { monitor }) { log(it) }`）。 */
    constructor(
        linker: SymbolLinker,
        contracts: () -> ContractMonitor? = { null },
        log: (String) -> Unit,
    ) : this(linker, contracts, null, Companion::onMainThread, log)

    /** 判断当前线程是否为主线程（优先使用实例注入判定器，否则回落到静态缓存实现）。 */
    fun isMainThread(): Boolean = try {
        mainThread()
    } catch (e: InterruptedException) {
        Thread.currentThread().interrupt()
        throw e
    } catch (e: CancellationException) {
        throw e
    } catch (e: VirtualMachineError) {
        throw e
    } catch (_: Throwable) {
        false
    }

    /** 宿主换表或升级时同步复位关联的熔断器。 */
    fun onTableChanged(newTable: SymbolTable?): Boolean = circuitBreaker?.onTableChanged(newTable) == true

    /**
     * 一个 Hook 点的闸门：[open] 为假时（还在观察、契约不符或已熔断）模块的回调不该跑，适配层只调用原方法、
     * 观察期在原方法返回后调 [record] 记录这次调用。
     */
    inner class Gate internal constructor(
        val symbolId: String,
        val featureId: String? = null,
    ) {
        val breakerKey: String = HookCircuitBreaker.keyOf(symbolId, featureId)

        /** 契约观察是否处于放行态（不含熔断状态）。 */
        val contractOpen: Boolean
            get() = contracts()?.verdict(symbolId)?.let { it == ContractMonitor.Verdict.PASSED } ?: true

        /** 熔断器是否处于打开（阻断）态。 */
        val tripped: Boolean
            get() = circuitBreaker?.isTripped(breakerKey) == true

        /** 综合闸门是否放行（契约放行且未被熔断）。 */
        val open: Boolean
            get() = contractOpen && !tripped

        /** 申请一次受熔断器状态机（含 `HALF_OPEN` 探针控制）裁决的执行许可。 */
        fun allowExecution(): Boolean {
            if (!contractOpen) return false
            val breaker = circuitBreaker ?: return true
            return breaker.allowExecution(breakerKey, symbolId, featureId, linker.table)
        }

        /** 契约不符或熔断的原因（正常时为 null）。 */
        val problem: String?
            get() = contracts()?.takeIf { it.verdict(symbolId) == ContractMonitor.Verdict.VIOLATED }?.reason(symbolId)
                ?: if (tripped) "hook circuit breaker open ($breakerKey)" else null

        /** 记录本次 Hook 回调成功（用于重置连续失败与半开态恢复）。 */
        fun recordSuccess() {
            circuitBreaker?.recordSuccess(breakerKey, symbolId, featureId, linker.table)
        }

        /** 记录本次 Hook 回调失败并更新熔断状态。 */
        fun recordFailure(error: Throwable): HookCircuitBreaker.BreakerState =
            circuitBreaker?.recordFailure(breakerKey, error, symbolId, featureId, linker.table)
                ?: HookCircuitBreaker.BreakerState.CLOSED

        /** 释放被取消或 VM 异常中断的半开探针占位。 */
        fun releaseHalfOpenProbe() {
            circuitBreaker?.releaseHalfOpenProbe(breakerKey)
        }

        /** 受熔断器包裹的回调执行助手；若未放行或模块回调抛错则自动退回 [fallback]。 */
        fun <T> guard(fallback: () -> T, action: () -> T): T {
            if (!contractOpen) return fallback()
            val breaker = circuitBreaker ?: return action()
            return breaker.guard(
                key = breakerKey,
                symbolId = symbolId,
                featureId = featureId,
                table = linker.table,
                fallback = fallback,
                action = action,
            )
        }

        /** 原方法正常返回后调用（仅用于观察，透传取消、中断及虚拟机错误）。 */
        fun record(thisObject: Any?, args: List<Any?>, result: Any?, onMainThread: Boolean) {
            val m = contracts() ?: return
            if (m.verdict(symbolId) != ContractMonitor.Verdict.OBSERVING) return
            try {
                val _ = m.record(symbolId, thisObject, args, result, onMainThread)
            } catch (e: InterruptedException) {
                Thread.currentThread().interrupt()
                throw e
            } catch (e: CancellationException) {
                throw e
            } catch (e: VirtualMachineError) {
                throw e
            } catch (_: Throwable) {
                // 观察采样绝不干扰宿主正常执行
            }
        }
    }

    /**
     * 找到 [symbol] 的成员交给 [install]（框架的挂钩代码）；成员找不到时不挂，返回 null 并记一条日志，
     * 模块其余部分照常运行。
     */
    fun <R> hook(symbol: MethodSymbol, install: (Executable, Gate) -> R): R? = hook(symbol, null, install)

    /** 与 [hook] 相同，可附加 [featureId] 供熔断器按功能维度隔离。 */
    fun <R> hook(symbol: MethodSymbol, featureId: String?, install: (Executable, Gate) -> R): R? {
        val member = try {
            linker.method(symbol)
        } catch (e: CancellationException) {
            throw e
        } catch (e: VirtualMachineError) {
            throw e
        } catch (e: Exception) {
            log("hook ${symbol.id} skipped: ${e.message}")
            return null
        } catch (e: LinkageError) {
            log("hook ${symbol.id} skipped: ${e.message}")
            return null
        }
        return install(member, Gate(symbol.id, featureId))
    }

    /** 支持指向方法符号的 [AliasSymbol] 挂钩。 */
    fun <R> hook(symbol: AliasSymbol, install: (Executable, Gate) -> R): R? = hook(symbol, null, install)

    /** 支持指向方法符号的 [AliasSymbol] 挂钩，并按 [featureId] 隔离熔断状态。 */
    fun <R> hook(symbol: AliasSymbol, featureId: String?, install: (Executable, Gate) -> R): R? {
        val member = try {
            linker.method(symbol)
        } catch (e: CancellationException) {
            throw e
        } catch (e: VirtualMachineError) {
            throw e
        } catch (e: Exception) {
            log("hook ${symbol.id} skipped: ${e.message}")
            return null
        } catch (e: LinkageError) {
            log("hook ${symbol.id} skipped: ${e.message}")
            return null
        }
        return install(member, Gate(symbol.id, featureId))
    }

    /** 和 [hook] 一样，但只要闸门（例如框架自己找好了成员，只想接观察模式或熔断保护）。 */
    fun gate(symbol: MethodSymbol): Gate = Gate(symbol.id)

    /** 带功能隔离维度 [featureId] 的闸门获取入口。 */
    fun gate(symbol: MethodSymbol, featureId: String?): Gate = Gate(symbol.id, featureId)

    /** 面向 [AliasSymbol] 的闸门获取入口。 */
    fun gate(symbol: AliasSymbol, featureId: String? = null): Gate = Gate(symbol.id, featureId)

    companion object {
        private class LooperMethods(val myLooper: Method, val getMainLooper: Method)

        @Volatile
        private var externalMainThreadChecker: (() -> Boolean)? = null

        private val cachedLooperMethods: LooperMethods? by lazy(LazyThreadSafetyMode.PUBLICATION) {
            try {
                val looper = Class.forName("android.os.Looper")
                LooperMethods(
                    myLooper = looper.getMethod("myLooper"),
                    getMainLooper = looper.getMethod("getMainLooper"),
                )
            } catch (e: CancellationException) {
                throw e
            } catch (e: VirtualMachineError) {
                throw e
            } catch (_: Throwable) {
                null
            }
        }

        /**
         * 注入零反射主线程判定器（例如 Android 侧传入 `{ Looper.myLooper() === Looper.getMainLooper() }`）；
         * 传 null 恢复默认静态缓存反射探测。
         */
        fun setMainThreadChecker(checker: (() -> Boolean)?) {
            externalMainThreadChecker = checker
        }

        /** 当前线程是不是主线程（优先使用外部注入零反射判定器，否则复用 `by lazy` 缓存的 Looper Method）。 */
        fun onMainThread(): Boolean {
            externalMainThreadChecker?.let { checker ->
                return try {
                    checker()
                } catch (e: CancellationException) {
                    throw e
                } catch (e: VirtualMachineError) {
                    throw e
                } catch (_: Throwable) {
                    false
                }
            }
            val methods = cachedLooperMethods ?: return false
            return try {
                val main = methods.getMainLooper.invoke(null)
                main != null && methods.myLooper.invoke(null) === main
            } catch (e: java.lang.reflect.InvocationTargetException) {
                when (val cause = e.targetException) {
                    is CancellationException -> throw cause
                    is VirtualMachineError -> throw cause
                    else -> false
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: VirtualMachineError) {
                throw e
            } catch (_: Throwable) {
                false
            }
        }
    }
}
