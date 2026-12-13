package io.github.wzgrx.dexadapt.hooks

import io.github.libxposed.api.XposedInterface
import io.github.wzgrx.dexadapt.AliasSymbol
import io.github.wzgrx.dexadapt.ClassQuery
import io.github.wzgrx.dexadapt.ClassSymbol
import io.github.wzgrx.dexadapt.FieldQuery
import io.github.wzgrx.dexadapt.FieldSymbol
import io.github.wzgrx.dexadapt.MethodQuery
import io.github.wzgrx.dexadapt.MethodSymbol
import io.github.wzgrx.dexadapt.Resolved
import io.github.wzgrx.dexadapt.SymbolTable
import io.github.wzgrx.dexadapt.TypeRef
import io.github.wzgrx.dexadapt.hooks.kavaref.kavaClass
import io.github.wzgrx.dexadapt.hooks.kavaref.kavaConstructor
import io.github.wzgrx.dexadapt.hooks.kavaref.kavaField
import io.github.wzgrx.dexadapt.hooks.kavaref.kavaFieldOrNull
import io.github.wzgrx.dexadapt.hooks.kavaref.kavaMethod
import io.github.wzgrx.dexadapt.hooks.kavaref.kavaMethodOrNull
import io.github.wzgrx.dexadapt.hooks.libxposed.ctorInvoker
import io.github.wzgrx.dexadapt.hooks.libxposed.deoptimize
import io.github.wzgrx.dexadapt.hooks.libxposed.deoptimizeAll
import io.github.wzgrx.dexadapt.hooks.libxposed.hook
import io.github.wzgrx.dexadapt.hooks.libxposed.hookClassInitializer
import io.github.wzgrx.dexadapt.hooks.libxposed.hookSafe
import io.github.wzgrx.dexadapt.hooks.libxposed.invoker
import io.github.wzgrx.dexadapt.hooks.libxposed.methodInvoker
import io.github.wzgrx.dexadapt.hooks.libxposed.replaceHook
import io.github.wzgrx.dexadapt.hooks.yuki.YukiGateStateStore
import io.github.wzgrx.dexadapt.runtime.HookCircuitBreaker
import io.github.wzgrx.dexadapt.runtime.SymbolHooks
import io.github.wzgrx.dexadapt.runtime.SymbolLinker
import io.github.wzgrx.dexadapt.runtime.SymbolUnavailable
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.lang.reflect.Constructor
import java.lang.reflect.Executable
import java.lang.reflect.Method
import java.lang.reflect.Proxy
import java.util.concurrent.atomic.AtomicInteger

class V017HooksTest {
    @get:Rule
    val temp = TemporaryFolder()

    class KavaSample(private val seed: Int) {
        private var label: String = "init-$seed"
        fun compute(delta: Int): Int = seed + delta
        fun currentLabel(): String = label
    }

    class SideEffectEquals {
        var equalsCalled = false
        override fun equals(other: Any?): Boolean {
            equalsCalled = true
            return true
        }
        override fun hashCode(): Int = 1
    }

    @Test
    fun `SafeHook isolates host exceptions from hook failures, supports SkipHook, ThrowToHost, sameHookValue and InstallRecorder`() {
        val breaker = HookCircuitBreaker(HookCircuitBreaker.BreakerPolicy(maxConsecutiveFailures = 2))
        val circuit = SafeHook.Circuit(limit = 2)
        val stack = ActiveHookStack()
        val evidences = ArrayList<SafeHook.HookEvidence>()

        // 1. 宿主原方法抛出的异常经 HostThrew 透传，绝不计入熔断器故障
        val hostFailCall = SafeHook.ChainCall(null, emptyList()) { _, _ -> throw IllegalArgumentException("host biz error") }
        val thrown = assertThrows(IllegalArgumentException::class.java) {
            val _ = SafeHook.execute("feat.a", "sym.a", hostFailCall, breaker = breaker, circuit = circuit, activeStack = stack) { c ->
                c.proceed()
            }
        }
        assertEquals("host biz error", thrown.message)
        assertEquals(0, circuit.failures)
        assertFalse(breaker.isTripped(HookCircuitBreaker.keyOf("sym.a", "feat.a")))
        assertTrue(stack.snapshot().isEmpty())

        // 2. SkipHook 与 ThrowToHost 控制流不计入失败
        val skipCall = SafeHook.ChainCall(null, emptyList()) { _, _ -> "orig" }
        val skipOut = SafeHook.execute("feat.a", "sym.a", skipCall, breaker = breaker, circuit = circuit, onEvidence = evidences::add) {
            throw SafeHook.SkipHook()
        }
        assertEquals("orig", skipOut)
        assertFalse(evidences.last().changed)

        val throwToHostCall = SafeHook.ChainCall(null, emptyList()) { _, _ -> "orig" }
        val intended = assertThrows(UnsupportedOperationException::class.java) {
            val _ = SafeHook.execute("feat.a", "sym.a", throwToHostCall, breaker = breaker, circuit = circuit) {
                throw SafeHook.ThrowToHost(UnsupportedOperationException("blocked by module"))
            }
        }
        assertEquals("blocked by module", intended.message)
        assertEquals(0, circuit.failures)

        // 3. Hook 自身连续 2 次异常后熔断，并自动回退原方法（已 proceed 过的幂等不重复执行）
        val hostExecs = AtomicInteger(0)
        repeat(3) {
            val call = SafeHook.ChainCall(null, emptyList()) { _, _ -> "host-${hostExecs.incrementAndGet()}" }
            val out = SafeHook.execute("feat.b", "sym.b", call, breaker = breaker, circuit = circuit, onEvidence = evidences::add) { c ->
                val _ = c.proceed()
                throw IllegalStateException("hook bug")
            }
            assertTrue((out as String).startsWith("host-"))
        }
        assertEquals(3, hostExecs.get())
        assertTrue(circuit.isOpen)
        assertTrue(breaker.isTripped(HookCircuitBreaker.keyOf("sym.b", "feat.b")))

        // 4. sameHookValue 不调用宿主自定义 equals
        val a = SideEffectEquals()
        val b = SideEffectEquals()
        assertTrue(SafeHook.sameHookValue(a, a))
        assertFalse(SafeHook.sameHookValue(a, b))
        assertFalse(a.equalsCalled)
        assertFalse(b.equalsCalled)
        assertTrue(SafeHook.sameHookValue("abc", String("abc".toCharArray())))

        // 5. InstallRecorder 事务化逆序回滚
        val recorder = SafeHook.InstallRecorder()
        val order = ArrayList<String>()
        recorder.record { order += "base" }
        assertThrows(IllegalStateException::class.java) {
            recorder.installTransaction {
                record { order += "h1" }
                record { order += "h2" }
                throw IllegalStateException("install failed")
            }
        }
        assertEquals(listOf("h2", "h1"), order)
        assertEquals(1, recorder.size)
        recorder.uninstallAll()
        assertEquals(listOf("h2", "h1", "base"), order)
    }

    @Test
    fun `CrashGuard truncates at HOST_CALL_BOUNDARY, enforces 2-Strike quarantine with resetToken, and defends handler chain`() {
        val stack = ActiveHookStack()
        val moduleLoader = V017HooksTest::class.java.classLoader!!

        // 1. 宿主原方法在 ChainCall.proceed() 内部崩溃：必须归类为 HOST_OR_UNKNOWN，绝不误杀模块功能！
        val hostCrash = RuntimeException("host NPE inside original method").apply {
            stackTrace = arrayOf(
                StackTraceElement("com.host.app.FeedAdapter", "onBind", "FeedAdapter.java", 88),
                StackTraceElement(SafeHook.HOST_CALL_BOUNDARY, "proceed", "SafeHook.kt", 62),
                StackTraceElement(V017HooksTest::class.java.name, "myHookBody", "V017HooksTest.kt", 10),
            )
        }
        val hostAttr = stack.withFrame("feat.feed", "feed.bind") {
            CrashGuard.attribute(Thread.currentThread(), hostCrash, moduleLoader, activeStack = stack)
        }
        assertEquals(CrashGuard.AttributionLevel.HOST_OR_UNKNOWN, hostAttr.level)
        assertTrue(hostAttr.crossedHostBoundary)
        assertFalse(hostAttr.shouldQuarantine)

        // 2. 模块代码在边界之上直接崩溃：归类为 DIRECT_STACK 且应计入隔离
        val moduleCrash = IllegalStateException("token=secret123456 phone=13800138000").apply {
            stackTrace = arrayOf(
                StackTraceElement(V017HooksTest::class.java.name, "buggyHook", "V017HooksTest.kt", 42),
                StackTraceElement("com.host.app.MainActivity", "onResume", "MainActivity.java", 15),
            )
        }
        val modAttr = stack.withFrame("feat.feed", "feed.bind") {
            CrashGuard.attribute(Thread.currentThread(), moduleCrash, moduleLoader, activeStack = stack)
        }
        assertEquals(CrashGuard.AttributionLevel.DIRECT_STACK, modAttr.level)
        assertEquals("feat.feed", modAttr.featureId)
        assertTrue(modAttr.shouldQuarantine)
        assertFalse("secret123456" in modAttr.redactedSummary)
        assertFalse("13800138000" in modAttr.redactedSummary)

        // 3. 2-Strike 滑动窗口持久化隔离 + resetToken 幂等复位
        var now = 10_000L
        val qFile = temp.newFile("quarantine.json")
        val qStore = FeatureQuarantineStore(qFile, strikesToQuarantine = 2, strikeWindowMs = 60_000L, quarantineDurationMs = 300_000L, clockMs = { now })
        val s1 = qStore.recordStrike("feat.feed", modAttr.redactedSummary, now)
        assertFalse(s1.quarantined)
        assertFalse(qStore.isQuarantined("feat.feed", now))
        now += 10_000L
        val s2 = qStore.recordStrike("feat.feed", modAttr.redactedSummary, now)
        assertTrue(s2.quarantined)
        assertTrue(qStore.isQuarantined("feat.feed", now))
        // 重新从磁盘加载仍保持隔离
        val reloaded = FeatureQuarantineStore(qFile, strikesToQuarantine = 2, strikeWindowMs = 60_000L, quarantineDurationMs = 300_000L, clockMs = { now })
        assertTrue(reloaded.isQuarantined("feat.feed", now))
        // resetToken 清除隔离且同令牌幂等
        assertTrue(reloaded.applyResetToken("reset-2026-01"))
        assertFalse(reloaded.isQuarantined("feat.feed", now))
        assertFalse(reloaded.applyResetToken("reset-2026-01"))

        // 4. JavaCrashBlackboxHandler 防晚启动覆盖 + 链式回放 + 脱敏黑匣子
        var currentHandler: Thread.UncaughtExceptionHandler? = null
        val delegated = ArrayList<String>()
        val records = ArrayList<JavaCrashBlackboxHandler.BlackboxRecord>()
        currentHandler = Thread.UncaughtExceptionHandler { _, _ -> delegated += "original" }

        val blackbox = JavaCrashBlackboxHandler(
            moduleClassLoader = moduleLoader,
            activeStack = stack,
            quarantineStore = reloaded,
            onBlackboxRecord = { records += it },
            clockMs = { now },
            getDefaultHandler = { currentHandler },
            setDefaultHandler = { currentHandler = it },
        )
        blackbox.install()
        assertTrue(currentHandler === blackbox)
        // 模拟宿主 Bugly 晚启动覆盖默认处理器
        currentHandler = Thread.UncaughtExceptionHandler { _, _ -> delegated += "bugly" }
        assertTrue(blackbox.ensureTopOfChain())
        assertTrue(currentHandler === blackbox)
        stack.withFrame("feat.feed", "feed.bind") {
            blackbox.uncaughtException(Thread.currentThread(), moduleCrash)
        }
        assertEquals(listOf("bugly"), delegated)
        assertEquals(1, records.size)
        assertEquals(CrashGuard.AttributionLevel.DIRECT_STACK, records.single().attribution.level)
        blackbox.uninstall()

        // 5. DiagnosticRedact 脱敏核验
        val raw = "Authorization: Bearer abcdef1234567890 jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NSJ9.sgn123456789 email=user@example.com phone=13912345678"
        val clean = DiagnosticRedact.redact(raw)
        assertFalse("abcdef1234567890" in clean)
        assertFalse("eyJhbGciOiJIUzI1NiJ9" in clean)
        assertFalse("user@example.com" in clean)
        assertFalse("13912345678" in clean)
    }

    @Test
    fun `LibXposedHooks API 102 uses setId, withSnapshot, circuitBreaker, hookClassInitializer, deoptimize, invoker, replaceHook and AliasSymbol`() {
        val clsSym = ClassSymbol("ks.cls", ClassQuery(name = KavaSample::class.java.name))
        val ctorSym = MethodSymbol("ks.ctor", MethodQuery(owner = TypeRef.Of(clsSym)))
        val computeSym = MethodSymbol("ks.compute", MethodQuery(owner = TypeRef.Of(clsSym)))
        val aliasCompute = AliasSymbol("ks.computeAlias", computeSym)

        val table = SymbolTable(
            versionCode = 1,
            dexSha256 = "a".repeat(64),
            entries = mapOf(
                "ks.cls" to Resolved.Class(KavaSample::class.java.name),
                "ks.ctor" to Resolved.Method(KavaSample::class.java.name, "<init>", listOf("int"), "void"),
                "ks.compute" to Resolved.Method(KavaSample::class.java.name, "compute", listOf("int"), "int"),
            ),
        )
        val linker = SymbolLinker(table, KavaSample::class.java.classLoader!!)
        val breaker = HookCircuitBreaker(HookCircuitBreaker.BreakerPolicy(maxConsecutiveFailures = 2))
        val hooks = SymbolHooks(linker, circuitBreaker = breaker)

        val capturedIds = ArrayList<String>()
        val deoptimized = ArrayList<Executable>()
        var clinitClass: Class<*>? = null
        var currentHooker: XposedInterface.Hooker? = null
        var replaceHookCalls = 0
        var invokerMethodCalls = 0
        var invokerCtorCalls = 0

        lateinit var fakeHandle: XposedInterface.HookHandle
        fakeHandle = Proxy.newProxyInstance(
            XposedInterface.HookHandle::class.java.classLoader,
            arrayOf(XposedInterface.HookHandle::class.java),
        ) { _, method, args ->
            when (method.name) {
                "replaceHook" -> {
                    replaceHookCalls++
                    currentHooker = args?.get(0) as XposedInterface.Hooker
                    fakeHandle
                }
                "getId" -> capturedIds.lastOrNull()
                else -> null
            }
        } as XposedInterface.HookHandle

        val fakeBuilder = Proxy.newProxyInstance(
            XposedInterface.HookBuilder::class.java.classLoader,
            arrayOf(XposedInterface.HookBuilder::class.java),
        ) { proxy, method, args ->
            when (method.name) {
                "setId" -> {
                    capturedIds += args?.get(0) as String
                    proxy
                }
                "intercept" -> {
                    currentHooker = args?.get(0) as XposedInterface.Hooker
                    fakeHandle
                }
                else -> proxy
            }
        } as XposedInterface.HookBuilder

        val fakeInvoker = Proxy.newProxyInstance(
            XposedInterface.Invoker::class.java.classLoader,
            arrayOf(XposedInterface.Invoker::class.java),
        ) { proxy, _, _ -> proxy } as XposedInterface.Invoker<*, *>

        val fakeCtorInvoker = Proxy.newProxyInstance(
            XposedInterface.CtorInvoker::class.java.classLoader,
            arrayOf(XposedInterface.CtorInvoker::class.java),
        ) { proxy, _, _ -> proxy } as XposedInterface.CtorInvoker<*>

        val fakeXposed = Proxy.newProxyInstance(
            XposedInterface::class.java.classLoader,
            arrayOf(XposedInterface::class.java),
        ) { _, method, args ->
            when (method.name) {
                "hook" -> fakeBuilder
                "hookClassInitializer" -> {
                    clinitClass = args?.get(0) as Class<*>
                    fakeBuilder
                }
                "deoptimize" -> {
                    deoptimized += args?.get(0) as Executable
                    true
                }
                "getInvoker" -> when (args?.get(0)) {
                    is Method -> { invokerMethodCalls++; fakeInvoker }
                    is Constructor<*> -> { invokerCtorCalls++; fakeCtorInvoker }
                    else -> null
                }
                else -> null
            }
        } as XposedInterface

        // 1. AliasSymbol + setId + deoptimizeOnInstall + circuitBreaker 熔断
        val handle = fakeXposed.hook(hooks, aliasCompute, featureId = "feat.calc", deoptimizeOnInstall = true) { _ ->
            throw IllegalStateException("broken hook")
        }
        assertNotNull(handle)
        assertEquals("ks.computeAlias", capturedIds.last())
        assertEquals(1, deoptimized.size)

        val sample = KavaSample(10)
        fun chain(arg: Int): XposedInterface.Chain = Proxy.newProxyInstance(
            XposedInterface.Chain::class.java.classLoader,
            arrayOf(XposedInterface.Chain::class.java),
        ) { _, m, _ ->
            when (m.name) {
                "getThisObject" -> sample
                "getArgs" -> listOf<Any?>(arg)
                "proceed" -> sample.compute(arg)
                else -> null
            }
        } as XposedInterface.Chain

        // 连续 2 次抛错均安全退回原方法并打开熔断器
        val firstHooker = currentHooker!!
        assertEquals(15, firstHooker.intercept(chain(5)))
        assertEquals(16, firstHooker.intercept(chain(6)))
        assertTrue(breaker.isTripped(HookCircuitBreaker.keyOf("ks.computeAlias", "feat.calc")))

        // 2. replaceHook 零空窗原子热替换（复位熔断后立即生效新逻辑）
        breaker.resetAll()
        val replaced = handle!!.replaceHook(hooks, aliasCompute, featureId = "feat.calc") { c -> (c.proceed() as Int) * 2 }
        assertNotNull(replaced)
        assertEquals(1, replaceHookCalls)
        assertEquals(30, currentHooker.intercept(chain(5)))

        // 3. hookClassInitializer / deoptimizeAll / invoker / hookSafe
        assertNotNull(fakeXposed.hookClassInitializer(hooks, clsSym) { it.proceed() })
        assertEquals(KavaSample::class.java, clinitClass)
        val deoptMap = fakeXposed.deoptimizeAll(hooks, listOf(computeSym, aliasCompute))
        assertEquals(mapOf("ks.compute" to true, "ks.computeAlias" to true), deoptMap)
        assertNotNull(fakeXposed.methodInvoker(hooks, computeSym))
        assertNotNull(fakeXposed.ctorInvoker(hooks, ctorSym))
        assertNotNull(fakeXposed.invoker(hooks, computeSym))
        assertNotNull(fakeXposed.invoker(hooks, ctorSym))
        assertEquals(2, invokerMethodCalls)
        assertEquals(2, invokerCtorCalls)

        val safeHandle = fakeXposed.hookSafe(hooks, computeSym) { c -> (c.proceed() as Int) + 100 }
        assertNotNull(safeHandle)
        assertEquals(115, currentHooker.intercept(chain(5)))

        // 4. 回归：GuardedXposedChain 透传的宿主异常必须经过 SafeHook.HOST_CALL_BOUNDARY，CrashGuard 绝不误杀模块
        val stack = ActiveHookStack()
        val moduleLoader = V017HooksTest::class.java.classLoader!!
        var capturedHostStack: Array<StackTraceElement>? = null
        val _ = fakeXposed.hook(hooks, computeSym, featureId = "feat.boundary", activeStack = stack) { c ->
            c.proceed()
        }
        val throwingChain = Proxy.newProxyInstance(
            XposedInterface.Chain::class.java.classLoader,
            arrayOf(XposedInterface.Chain::class.java),
        ) { _, m, _ ->
            when (m.name) {
                "getThisObject" -> sample
                "getArgs" -> listOf<Any?>(1)
                "proceed" -> {
                    val err = IllegalStateException("host internal failure")
                    capturedHostStack = err.stackTrace
                    throw err
                }
                else -> null
            }
        } as XposedInterface.Chain
        val hostThrown = assertThrows(IllegalStateException::class.java) {
            val _ = currentHooker.intercept(throwingChain)
        }
        assertEquals("host internal failure", hostThrown.message)
        val realFrames = checkNotNull(capturedHostStack)
        val boundaryIdx = realFrames.indexOfFirst {
            it.className == SafeHook.HOST_CALL_BOUNDARY || it.className.startsWith("${SafeHook.HOST_CALL_BOUNDARY}$")
        }
        assertTrue("GuardedXposedChain stack must pass through SafeHook.HOST_CALL_BOUNDARY", boundaryIdx >= 0)
        // 用真实 boundary 及以下帧叠加宿主顶帧验证 CrashGuard 精准截断、绝不误杀外层模块 Hook
        val simulatedHostErr = IllegalStateException("host internal failure").apply {
            stackTrace = arrayOf(
                StackTraceElement("com.host.app.Target", "compute", "Target.java", 42),
            ) + realFrames.sliceArray(boundaryIdx until realFrames.size)
        }
        val attr = stack.withFrame("feat.boundary", "ks.compute") {
            CrashGuard.attribute(Thread.currentThread(), simulatedHostErr, moduleLoader, activeStack = stack)
        }
        assertTrue("GuardedXposedChain must cross HOST_CALL_BOUNDARY", attr.crossedHostBoundary)
        assertEquals(CrashGuard.AttributionLevel.HOST_OR_UNKNOWN, attr.level)
        assertFalse(attr.shouldQuarantine)

        // 5. 回归：HALF_OPEN 探针遇到 CancellationException 时必须释放探针占位，后续调用可恢复闭合
        var nowMs = 1_000L
        val halfOpenBreaker = HookCircuitBreaker(
            policy = HookCircuitBreaker.BreakerPolicy(maxConsecutiveFailures = 1, cooldownMs = 100L, halfOpenSuccessesToClose = 1),
            clockMs = { nowMs },
        )
        val key = HookCircuitBreaker.keyOf("sym.ho", "feat.ho")
        val failCall = SafeHook.ChainCall(null, emptyList()) { _, _ -> "orig" }
        val _ = SafeHook.execute("feat.ho", "sym.ho", failCall, breaker = halfOpenBreaker) { throw IllegalStateException("boom") }
        assertTrue(halfOpenBreaker.isTripped(key))
        nowMs += 200L
        assertThrows(java.util.concurrent.CancellationException::class.java) {
            val cancelCall = SafeHook.ChainCall(null, emptyList()) { _, _ -> "orig" }
            val _ = SafeHook.execute("feat.ho", "sym.ho", cancelCall, breaker = halfOpenBreaker) {
                throw java.util.concurrent.CancellationException("cancelled")
            }
        }
        val recoverCall = SafeHook.ChainCall(null, emptyList()) { _, _ -> "orig" }
        assertEquals("recovered", SafeHook.execute("feat.ho", "sym.ho", recoverCall, breaker = halfOpenBreaker) { "recovered" })
        assertEquals(HookCircuitBreaker.BreakerState.CLOSED, halfOpenBreaker.state(key))
    }

    @Test
    fun `YukiGateStateStore prevents state leakage across exception and recursive paths`() {
        val store = YukiGateStateStore()
        val p1 = Any()
        val p2 = Any()
        store.putKeyForTest(p1, true)
        store.putKeyForTest(p2, false)
        // 模拟 p1 before 抛异常清理，不影响 p2 状态
        store.clearKeyForTest(p1)
        assertNull(store.takeKeyForTest(p1))
        assertEquals(false, store.takeKeyForTest(p2))
        assertEquals(0, store.fallbackSizeForTest())
    }

    @Test
    fun `KavaRefBridge resolves Class, Method, Constructor, Field and AliasSymbol through KavaRef`() {
        val clsSym = ClassSymbol("kr.cls", ClassQuery(name = KavaSample::class.java.name))
        val ctorSym = MethodSymbol("kr.ctor", MethodQuery(owner = TypeRef.Of(clsSym)))
        val computeSym = MethodSymbol("kr.compute", MethodQuery(owner = TypeRef.Of(clsSym)))
        val labelSym = FieldSymbol("kr.label", FieldQuery(TypeRef.Of(clsSym)))
        val missingSym = MethodSymbol("kr.missing", MethodQuery(owner = TypeRef.Of(clsSym)))
        val aliasCompute = AliasSymbol("kr.computeAlias", computeSym)
        val aliasLabel = AliasSymbol("kr.labelAlias", labelSym)

        val table = SymbolTable(
            versionCode = 1,
            dexSha256 = "b".repeat(64),
            entries = mapOf(
                "kr.cls" to Resolved.Class(KavaSample::class.java.name),
                "kr.ctor" to Resolved.Method(KavaSample::class.java.name, "<init>", listOf("int"), "void"),
                "kr.compute" to Resolved.Method(KavaSample::class.java.name, "compute", listOf("int"), "int"),
                "kr.label" to Resolved.Field(KavaSample::class.java.name, "label", "java.lang.String"),
            ),
            missing = mapOf("kr.missing" to "no match"),
        )
        val linker = SymbolLinker(table, KavaSample::class.java.classLoader!!)

        // kavaClass + kavaConstructor + kavaMethod + kavaField
        assertNotNull(linker.kavaClass(clsSym))
        val instance = linker.kavaConstructor(ctorSym).create(20) as KavaSample
        assertEquals(25, linker.kavaMethod(computeSym).of(instance).invoke(5))
        assertEquals(27, linker.kavaMethod(aliasCompute).of(instance).invoke(7))

        val fieldResolver = linker.kavaField(labelSym).of(instance)
        assertEquals("init-20", fieldResolver.get())
        linker.kavaField(aliasLabel).of(instance).set("updated")
        assertEquals("updated", instance.currentLabel())

        // 错误类型成员与缺失符号严格遵循 SymbolUnavailable 语义
        assertThrows(SymbolUnavailable::class.java) { val _ = linker.kavaMethod(ctorSym) }
        assertThrows(SymbolUnavailable::class.java) { val _ = linker.kavaConstructor(computeSym) }
        assertNull(linker.kavaMethodOrNull(missingSym))
        assertNull(linker.kavaFieldOrNull(FieldSymbol("kr.none", FieldQuery(TypeRef.Of(clsSym)))))
    }
}
