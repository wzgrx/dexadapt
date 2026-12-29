package io.github.wzgrx.dexadapt.hooks

import io.github.libxposed.api.XposedInterface
import io.github.libxposed.api.XposedInterface.ExceptionMode.PASSTHROUGH
import io.github.libxposed.api.XposedInterface.ExceptionMode.PROTECTIVE
import io.github.wzgrx.dexadapt.AliasSymbol
import io.github.wzgrx.dexadapt.ClassQuery
import io.github.wzgrx.dexadapt.ClassSymbol
import io.github.wzgrx.dexadapt.Contract
import io.github.wzgrx.dexadapt.MethodQuery
import io.github.wzgrx.dexadapt.MethodSymbol
import io.github.wzgrx.dexadapt.Resolved
import io.github.wzgrx.dexadapt.SymbolTable
import io.github.wzgrx.dexadapt.hooks.libxposed.hook
import io.github.wzgrx.dexadapt.hooks.libxposed.hookClassInitializer
import io.github.wzgrx.dexadapt.hooks.libxposed.hookSafe
import io.github.wzgrx.dexadapt.runtime.ContractMonitor
import io.github.wzgrx.dexadapt.runtime.HookCircuitBreaker
import io.github.wzgrx.dexadapt.runtime.SymbolHooks
import io.github.wzgrx.dexadapt.runtime.SymbolLinker
import org.junit.Assert.assertEquals
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.lang.reflect.Proxy
import java.util.concurrent.CancellationException

class LibXposedPassthroughTest {
    private val method = MethodSymbol("abs", MethodQuery())
    private val clazz = ClassSymbol("math", ClassQuery())
    private val table = SymbolTable(
        versionCode = 1,
        dexSha256 = "a".repeat(64),
        entries = mapOf(
            method.id to Resolved.Method("java.lang.Math", "abs", listOf("int"), "int"),
            clazz.id to Resolved.Class("java.lang.Math"),
        ),
    )
    private val hooks = SymbolHooks(SymbolLinker(table, requireNotNull(javaClass.classLoader)))
    private val events = mutableListOf<Any>()
    private lateinit var interceptor: XposedInterface.Hooker
    private val handle = proxy<XposedInterface.HookHandle> { _, _, _ -> null }
    private val builder = proxy<XposedInterface.HookBuilder> { self, name, args ->
        when (name) {
            "intercept" -> {
                interceptor = args.single() as XposedInterface.Hooker
                events += "intercept"
                handle
            }
            "setId", "setExceptionMode" -> {
                events += requireNotNull(args.single())
                self
            }
            else -> error(name)
        }
    }
    private val api = proxy<XposedInterface> { _, name, _ ->
        check(name == "hook" || name == "hookClassInitializer")
        builder
    }

    private inline fun <reified T> proxy(crossinline invoke: (Any, String, Array<out Any?>) -> Any?): T =
        Proxy.newProxyInstance(javaClass.classLoader, arrayOf(T::class.java)) { self, m, args ->
            invoke(self, m.name, args.orEmpty())
        } as T

    @Test
    fun `所有安装入口均先设 ID 再透传且允许显式覆盖`() {
        val alias = AliasSymbol("alias", method)
        val classAlias = AliasSymbol("classAlias", clazz)
        fun checkDefault(id: String) {
            assertEquals(listOf(id, PASSTHROUGH, "intercept"), events)
            events.clear()
        }
        val _ = api.hook(hooks, method) { it.proceed() }
        checkDefault(method.id)
        val _ = api.hook(hooks, alias) { it.proceed() }
        checkDefault(alias.id)
        val _ = api.hookSafe(hooks, method) { it.proceed() }
        checkDefault(method.id)
        val _ = api.hookSafe(hooks, alias) { it.proceed() }
        checkDefault(alias.id)
        val _ = api.hookClassInitializer(hooks, clazz) { it.proceed() }
        checkDefault(clazz.id)
        val _ = api.hookClassInitializer(hooks, classAlias) { it.proceed() }
        checkDefault(classAlias.id)
        val _ = api.hook(hooks, method, configure = { val _ = it.setExceptionMode(PROTECTIVE) }) { it.proceed() }
        assertEquals(listOf(method.id, PASSTHROUGH, PROTECTIVE, "intercept"), events)
    }

    @Test
    fun `静态 proceedWith 传入空接收者仍保留替换参数且只执行一次`() {
        val replacement = arrayOf<Any?>(-27)
        var calls = 0
        val chain = proxy<XposedInterface.Chain> { _, name, args ->
            when (name) {
                "getThisObject" -> null
                "getArgs" -> listOf(1)
                "proceed" -> {
                    calls++
                    assertSame(replacement, args.single())
                    27
                }
                else -> error(name)
            }
        }
        // 模拟 Java 调用者传入 null，覆盖 API 102 非空注解之外的实参。
        val proceed = XposedInterface.Chain::class.java.getMethod("proceedWith", Any::class.java, Array<Any?>::class.java)
        val _ = api.hook(hooks, method) {
            val _ = proceed.invoke(it, null, replacement)
            it.proceed()
        }
        assertEquals(27, interceptor.intercept(chain))
        assertEquals(1, calls)
    }

    @Test
    fun `模块中断恢复线程状态且不回退执行原方法`() {
        val interrupted = InterruptedException()
        val _ = api.hook(hooks, method) { throw interrupted }
        val chain = proxy<XposedInterface.Chain> { _, name, _ -> error("不应调用 $name") }
        try {
            assertSame(interrupted, assertThrows(InterruptedException::class.java) { interceptor.intercept(chain) })
            assertTrue(Thread.currentThread().isInterrupted)
        } finally {
            val _ = Thread.interrupted()
        }
    }

    @Test
    fun `宿主异常和主动抛出均原样交付且虚拟机错误在回退时不丢失`() {
        var calls = 0
        var failure: Throwable = IllegalArgumentException()
        val chain = proxy<XposedInterface.Chain> { _, name, _ ->
            when (name) {
                "getThisObject" -> null
                "getArgs" -> listOf(1)
                "proceed" -> {
                    calls++
                    throw failure
                }
                else -> error(name)
            }
        }
        val _ = api.hook(hooks, method) { it.proceed() }
        assertSame(failure, assertThrows(IllegalArgumentException::class.java) { interceptor.intercept(chain) })
        val intended = IllegalStateException()
        val _ = api.hookSafe(hooks, method) { throw SafeHook.ThrowToHost(intended) }
        assertSame(intended, assertThrows(IllegalStateException::class.java) { interceptor.intercept(chain) })
        failure = OutOfMemoryError("测试")
        val _ = api.hook(hooks, method) {
            try {
                it.proceed()
            } catch (_: VirtualMachineError) {
                throw SafeHook.SkipHook()
            }
        }
        assertSame(failure, assertThrows(OutOfMemoryError::class.java) { interceptor.intercept(chain) })
        assertEquals(2, calls)
    }

    private fun install(safe: Boolean, target: SymbolHooks, stack: ActiveHookStack? = null) {
        if (safe) {
            val _ = api.hookSafe(target, method, featureId = method.id, activeStack = stack) { "module" }
        } else {
            val _ = api.hook(target, method, featureId = method.id, activeStack = stack) { "module" }
        }
    }

    private fun host(proceed: () -> Any?): XposedInterface.Chain = proxy { _, name, _ ->
        when (name) {
            "getThisObject" -> null
            "getArgs" -> listOf(-5)
            "proceed" -> proceed()
            else -> error(name)
        }
    }

    private fun observing() = ContractMonitor(mapOf(method.id to Contract(minCalls = 2)), "test", { null })

    @Test
    fun `闸门求值失败旁路且观测记录失败保留原结果和宿主异常`() {
        for (safe in listOf(false, true)) {
            for (observe in listOf(false, true)) {
                val monitor = observing()
                var reads = 0
                var calls = 0
                install(safe, SymbolHooks(hooks.linker, contracts = {
                    reads++
                    if (observe && reads == 1) monitor else error("外部契约异常")
                }))
                val result = Any()
                assertSame(result, interceptor.intercept(host { calls++; result }))
                assertEquals(if (observe) 2 else 1, reads)
                reads = 0
                val original = IllegalStateException("宿主异常")
                assertSame(original, assertThrows(IllegalStateException::class.java) {
                    interceptor.intercept(host { calls++; throw original })
                })
                assertEquals(1, reads)
                assertEquals(2, calls)
            }
        }
    }

    @Test
    fun `闸门和观测的取消中断及虚拟机错误不得降级`() {
        for (safe in listOf(false, true)) {
            for (observe in listOf(false, true)) {
                for (err in listOf(CancellationException(), InterruptedException(), OutOfMemoryError("测试"))) {
                    val monitor = observing()
                    var calls = 0
                    install(safe, SymbolHooks(hooks.linker, contracts = {
                        if (observe && calls == 0) monitor else throw err
                    }))
                    try {
                        assertSame(err, assertThrows(Throwable::class.java) {
                            interceptor.intercept(host { calls++; 5 })
                        })
                        assertEquals(if (observe) 1 else 0, calls)
                        assertEquals(err is InterruptedException, Thread.currentThread().isInterrupted)
                    } finally {
                        val _ = Thread.interrupted()
                    }
                }
            }
        }
    }

    @Test
    fun `许可获取失败只调用宿主一次且结算失败不覆盖原异常`() {
        val key = HookCircuitBreaker.keyOf(method.id, method.id)
        for (safe in listOf(false, true)) {
            var failClock = false
            var now = 0L
            val breaker = HookCircuitBreaker(
                policy = HookCircuitBreaker.BreakerPolicy(maxConsecutiveFailures = 1, cooldownMs = 1),
                telemetry = { },
                clockMs = { if (failClock) error("时钟故障") else now },
            )
            val _ = breaker.recordFailure(key, IllegalStateException())
            val target = SymbolHooks(hooks.linker, circuitBreaker = breaker)
            install(safe, target)
            failClock = true
            var calls = 0
            assertEquals(5, interceptor.intercept(host { calls++; 5 }))
            val original = IllegalArgumentException("宿主异常")
            assertSame(original, assertThrows(IllegalArgumentException::class.java) {
                interceptor.intercept(host { calls++; throw original })
            })
            assertEquals(2, calls)

            failClock = false
            now = 2L
            if (safe) {
                val _ = api.hookSafe(target, method) { it.proceed() }
            } else {
                val _ = api.hook(target, method, featureId = method.id) { it.proceed() }
            }
            assertSame(original, assertThrows(IllegalArgumentException::class.java) {
                interceptor.intercept(host { calls++; failClock = true; throw original })
            })
            assertEquals(3, calls)
        }
    }

    @Test
    fun `压栈失败回退后归还半开探针`() {
        val key = HookCircuitBreaker.keyOf(method.id, method.id)
        for (safe in listOf(false, true)) {
            var now = 1L
            val breaker = HookCircuitBreaker(
                HookCircuitBreaker.BreakerPolicy(maxConsecutiveFailures = 1, cooldownMs = 1),
                clockMs = { now },
            )
            val _ = breaker.recordFailure(key, IllegalStateException())
            now++
            val stack = ActiveHookStack()
            // 注入错误类型的线程槽，使 push 在取得许可后抛出类型转换异常。
            @Suppress("UNCHECKED_CAST")
            val slot = ActiveHookStack::class.java.getDeclaredField("localSlot").apply { isAccessible = true }
                .get(stack) as ThreadLocal<Any>
            slot.set(Any())
            try {
                install(safe, SymbolHooks(hooks.linker, circuitBreaker = breaker), stack)
                assertEquals(5, interceptor.intercept(host { 5 }))
                val probe = breaker.acquirePermit(key)
                assertTrue(probe.allowed && probe.isHalfOpenProbe)
                breaker.releaseHalfOpenProbe(key, probe)
            } finally {
                slot.remove()
            }
        }
    }

    @Test
    fun `观测回调中断透传且遥测中断不占用半开探针`() {
        val monitor = observing()
        val interrupted = InterruptedException()
        install(false, SymbolHooks(hooks.linker, contracts = { monitor }, mainThread = { throw interrupted }))
        fun checkInterrupt() {
            try {
                assertSame(interrupted, assertThrows(InterruptedException::class.java) { interceptor.intercept(host { 5 }) })
                assertTrue(Thread.currentThread().isInterrupted)
            } finally {
                val _ = Thread.interrupted()
            }
        }
        checkInterrupt()
        var now = 1L
        val breaker = HookCircuitBreaker(
            HookCircuitBreaker.BreakerPolicy(maxConsecutiveFailures = 1, cooldownMs = 1),
            telemetry = { if (it.newState == HookCircuitBreaker.BreakerState.HALF_OPEN) throw interrupted },
            clockMs = { now },
        )
        val key = HookCircuitBreaker.keyOf(method.id, method.id)
        val _ = breaker.recordFailure(key, IllegalStateException())
        now++
        install(true, SymbolHooks(hooks.linker, circuitBreaker = breaker))
        checkInterrupt()
        val probe = breaker.acquirePermit(key)
        assertTrue(probe.allowed && probe.isHalfOpenProbe)
        breaker.releaseHalfOpenProbe(key, probe)
    }
}
