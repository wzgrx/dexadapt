package io.github.wzgrx.dexadapt.hooks

import io.github.libxposed.api.XposedInterface
import io.github.wzgrx.dexadapt.AliasSymbol
import io.github.wzgrx.dexadapt.ClassQuery
import io.github.wzgrx.dexadapt.ClassSymbol
import io.github.wzgrx.dexadapt.Contract
import io.github.wzgrx.dexadapt.MethodQuery
import io.github.wzgrx.dexadapt.MethodSymbol
import io.github.wzgrx.dexadapt.Resolved
import io.github.wzgrx.dexadapt.SymbolTable
import io.github.wzgrx.dexadapt.TypeRef
import io.github.wzgrx.dexadapt.hooks.android.AndroidUpgradeEvents
import io.github.wzgrx.dexadapt.hooks.libxposed.XposedHostBoundary
import io.github.wzgrx.dexadapt.hooks.libxposed.hook
import io.github.wzgrx.dexadapt.hooks.libxposed.hookSafe
import io.github.wzgrx.dexadapt.hooks.xposed.LegacyXposedBridge
import io.github.wzgrx.dexadapt.hooks.yuki.YukiGateStateStore
import io.github.wzgrx.dexadapt.hooks.yuki.YukiHookRunner
import io.github.wzgrx.dexadapt.runtime.ContractMonitor
import io.github.wzgrx.dexadapt.runtime.HookCircuitBreaker
import io.github.wzgrx.dexadapt.runtime.SymbolHooks
import io.github.wzgrx.dexadapt.runtime.SymbolLinker
import io.github.wzgrx.dexadapt.runtime.UpgradeCoordinator
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.lang.reflect.Executable
import java.lang.reflect.Proxy
import java.util.Collections
import java.util.concurrent.CancellationException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

class V018HooksBehaviorTest {
    @get:Rule
    val temp = TemporaryFolder()

    class Target {
        fun echo(x: Int): Int = x * 2
    }

    private class FakeLegacyParam(
        val thisObj: Any?,
        val argList: List<Any?>,
        var res: Any? = null,
        var err: Throwable? = null,
    )

    private val fakeLegacyAdapter = object : LegacyXposedBridge.ParamAdapter<FakeLegacyParam> {
        override fun thisObject(param: FakeLegacyParam) = param.thisObj
        override fun args(param: FakeLegacyParam) = param.argList
        override fun result(param: FakeLegacyParam) = param.res
        override fun hasThrowable(param: FakeLegacyParam) = param.err != null
        override fun setThrowable(param: FakeLegacyParam, error: Throwable) {
            param.err = error
        }
    }

    private val fakeYukiAdapter = object : YukiHookRunner.ParamAdapter<FakeLegacyParam> {
        override fun instanceOrNull(param: FakeLegacyParam) = param.thisObj
        override fun args(param: FakeLegacyParam) = param.argList
        override fun result(param: FakeLegacyParam) = param.res
        override fun throwable(param: FakeLegacyParam) = param.err
        override fun throwToApp(param: FakeLegacyParam, error: Throwable) {
            param.err = error
        }
    }

    private object CustomBoundary : SafeHook.HostCallBridge {
        init {
            SafeHook.registerHostCallBoundary(CustomBoundary::class.java.name)
        }
        override fun invokeHost(target: Any?, arg1: Any?, arg2: Any?): Any? {
            throw IllegalStateException("host internal custom crash")
        }
    }

    @Test
    fun `P1-03 public SafeHook HostCallBridge and ChainCall ofBridge preserve CrashGuard host boundary`() {
        val stack = ActiveHookStack()
        val moduleLoader = checkNotNull(V018HooksBehaviorTest::class.java.classLoader)
        val call = SafeHook.ChainCall.ofBridge(null, emptyList(), CustomBoundary, null)
        val thrown = assertThrows(IllegalStateException::class.java) {
            val _ = SafeHook.execute("feat.ext", "sym.ext", call, activeStack = stack) { c -> c.proceed() }
        }
        val boundaryIdx = thrown.stackTrace.indexOfFirst { it.className == CustomBoundary::class.java.name }
        assertTrue("异常栈必须经过外部注册的 CustomBoundary", boundaryIdx >= 0)
        val hostCrash = IllegalStateException("host crash").apply {
            stackTrace = arrayOf(
                StackTraceElement("com.host.App", "run", "App.java", 12),
                *thrown.stackTrace.drop(boundaryIdx).toTypedArray(),
            )
        }
        val attr = stack.withFrame("feat.ext", "sym.ext") {
            CrashGuard.attribute(Thread.currentThread(), hostCrash, moduleLoader, activeStack = stack)
        }
        assertTrue(attr.crossedHostBoundary)
        assertEquals(CrashGuard.AttributionLevel.HOST_OR_UNKNOWN, attr.level)
        assertFalse(attr.shouldQuarantine)
    }

    @Test
    fun `P1-04 and P2-04 LibXposedHooks without breaker or activeStack still guards boundary and supports SkipHook, ThrowToHost, AliasSymbol hookSafe`() {
        val clsSym = ClassSymbol("t.cls", ClassQuery(name = Target::class.java.name))
        val mSym = MethodSymbol("t.echo", MethodQuery(owner = TypeRef.Of(clsSym)))
        val aliasSym = AliasSymbol("t.echoAlias", mSym)
        val table = SymbolTable(
            versionCode = 1L,
            dexSha256 = "a".repeat(64),
            entries = mapOf(
                "t.cls" to Resolved.Class(Target::class.java.name),
                "t.echo" to Resolved.Method(Target::class.java.name, "echo", listOf("int"), "int"),
            ),
        )
        val linker = SymbolLinker(table, checkNotNull(Target::class.java.classLoader))
        // 关键：breaker == null 且 activeStack == null！
        val hooks = SymbolHooks(linker, circuitBreaker = null)

        val hookers = ArrayList<XposedInterface.Hooker>()
        val deoptimized = ArrayList<Executable>()
        lateinit var handle: XposedInterface.HookHandle
        handle = Proxy.newProxyInstance(
            XposedInterface.HookHandle::class.java.classLoader,
            arrayOf(XposedInterface.HookHandle::class.java),
        ) { _, _, _ -> null } as XposedInterface.HookHandle
        val builder = Proxy.newProxyInstance(
            XposedInterface.HookBuilder::class.java.classLoader,
            arrayOf(XposedInterface.HookBuilder::class.java),
        ) { proxy, method, args ->
            if (method.name == "intercept") {
                hookers += args?.get(0) as XposedInterface.Hooker
                handle
            } else proxy
        } as XposedInterface.HookBuilder
        val xposed = Proxy.newProxyInstance(
            XposedInterface::class.java.classLoader,
            arrayOf(XposedInterface::class.java),
        ) { _, method, args ->
            when (method.name) {
                "hook" -> builder
                "deoptimize" -> { deoptimized += args?.get(0) as Executable; true }
                else -> null
            }
        } as XposedInterface

        val _ = xposed.hook(hooks, mSym) { throw SafeHook.SkipHook() }
        val _ = xposed.hook(hooks, mSym) { throw SafeHook.ThrowToHost(IllegalArgumentException("intended")) }
        val _ = xposed.hook(hooks, mSym) { it.proceed() }
        val aliasHandle = xposed.hookSafe(hooks, aliasSym, deoptimizeOnInstall = true) { c -> (c.proceed() as Int) + 1 }
        assertNotNull(aliasHandle)
        assertEquals(1, deoptimized.size)

        val sample = Target()
        fun chain(arg: Int, failHost: Boolean = false): XposedInterface.Chain = Proxy.newProxyInstance(
            XposedInterface.Chain::class.java.classLoader,
            arrayOf(XposedInterface.Chain::class.java),
        ) { _, m, _ ->
            when (m.name) {
                "getThisObject" -> sample
                "getArgs" -> listOf<Any?>(arg)
                "proceed" -> if (failHost) throw IllegalStateException("host err") else sample.echo(arg)
                else -> null
            }
        } as XposedInterface.Chain

        assertEquals("SkipHook 必须放行原方法而非泄漏异常", 10, hookers[0].intercept(chain(5)))
        val intended = assertThrows(IllegalArgumentException::class.java) {
            val _ = hookers[1].intercept(chain(5))
        }
        assertEquals("intended", intended.message)

        val hostErr = assertThrows(IllegalStateException::class.java) {
            val _ = hookers[2].intercept(chain(5, failHost = true))
        }
        assertTrue(
            "即使无 breaker/activeStack，宿主异常栈仍必须穿过 XposedHostBoundary",
            hostErr.stackTrace.any { it.className == XposedHostBoundary::class.java.name },
        )
        assertEquals(11, hookers[3].intercept(chain(5)))
    }

    @Test
    fun `P1-01 LegacyXposedBridge respects injected isMainThread, 3-state skipped before, circuitBreaker, and safe replacement`() {
        val mSym = MethodSymbol("t.echo", MethodQuery())
        val table = SymbolTable(1L, "a".repeat(64), mapOf("t.echo" to Resolved.Method(Target::class.java.name, "echo", listOf("int"), "int")))
        val linker = SymbolLinker(table, checkNotNull(Target::class.java.classLoader))
        val mainFlag = AtomicBoolean(true)
        val monitor = ContractMonitor(
            contracts = mapOf("t.echo" to Contract(minCalls = 1, mainThread = true)),
            tableKey = "legacy-t",
            classOf = { null },
        )
        val breaker = HookCircuitBreaker(HookCircuitBreaker.BreakerPolicy(maxConsecutiveFailures = 1))
        val activeStack = ActiveHookStack()
        val hooks = SymbolHooks(linker, contracts = { monitor }, mainThread = mainFlag::get, circuitBreaker = breaker)
        val gate = hooks.gate(mSym, "feat.legacy")
        val states = LegacyXposedBridge.StateStore()

        // 1. 跳过 before（模拟高优先级 Hook 早退）时，after 绝不得误调 gate.record()
        val skippedParam = FakeLegacyParam(Target(), listOf(1), res = 2)
        LegacyXposedBridge.runAfterGeneric(hooks, gate, skippedParam, fakeLegacyAdapter, true, activeStack, { }, states)
        assertEquals("跳过 before 后 after 绝不可误推进观察态契约", ContractMonitor.Verdict.OBSERVING, monitor.verdict("t.echo"))

        // 2. 正常观察流程：尊重实例注入的 hooks.isMainThread() == true
        val obsParam = FakeLegacyParam(Target(), listOf(2), res = 4)
        LegacyXposedBridge.runBeforeGeneric(hooks, gate, obsParam, fakeLegacyAdapter, true, activeStack, { }, states)
        LegacyXposedBridge.runAfterGeneric(hooks, gate, obsParam, fakeLegacyAdapter, true, activeStack, { }, states)
        assertEquals(ContractMonitor.Verdict.PASSED, monitor.verdict("t.echo"))

        // 3. before 抛出模块自身异常 -> 被隔离不崩宿主、触发熔断、且 after 不执行
        val afterRuns = AtomicInteger(0)
        val errParam = FakeLegacyParam(Target(), listOf(3), res = 6)
        LegacyXposedBridge.runBeforeGeneric(hooks, gate, errParam, fakeLegacyAdapter, true, activeStack, {
            assertFalse(activeStack.snapshot().isEmpty())
            throw IllegalStateException("module bug")
        }, states)
        LegacyXposedBridge.runAfterGeneric(hooks, gate, errParam, fakeLegacyAdapter, true, activeStack, {
            afterRuns.incrementAndGet()
        }, states)
        assertEquals(0, afterRuns.get())
        assertTrue(activeStack.snapshot().isEmpty())
        assertTrue(breaker.isTripped(gate.breakerKey))

        // 4. 熔断后 Safe replacement 自动回退原方法
        val safeBridge = SafeHook.HostCallBridge { _, _, _ -> 42 }
        val safeOut = LegacyXposedBridge.runSafeReplacementGeneric(
            hooks = hooks,
            gate = gate,
            param = FakeLegacyParam(Target(), listOf(21)),
            adapter = fakeLegacyAdapter,
            featureId = "feat.legacy",
            circuit = null,
            activeStack = activeStack,
            onEvidence = null,
            onError = null,
            runBody = { 999 },
            bridge = safeBridge,
        )
        assertEquals(42, safeOut)
    }

    @Test
    fun `P1-02 YukiHookRunner isolates before exception, prevents skipped-before fallback, and uses neutral extra keys`() {
        assertFalse(YukiGateStateStore.YUKI_OPEN_EXTRA_KEY.contains("dexadapt"))
        assertFalse(YukiGateStateStore.YUKI_OPEN_PRESENT_KEY.contains("dexadapt"))

        val mSym = MethodSymbol("t.echo", MethodQuery())
        val table = SymbolTable(1L, "a".repeat(64), mapOf("t.echo" to Resolved.Method(Target::class.java.name, "echo", listOf("int"), "int")))
        val linker = SymbolLinker(table, checkNotNull(Target::class.java.classLoader))
        val breaker = HookCircuitBreaker(HookCircuitBreaker.BreakerPolicy(maxConsecutiveFailures = 1))
        val hooks = SymbolHooks(linker, circuitBreaker = breaker)
        val gate = hooks.gate(mSym, "feat.yuki")
        val store = YukiGateStateStore()

        // 1. 跳过 before 时 after 不回退 gate.open、不执行业务 after
        val afterRan = AtomicInteger(0)
        val skipped = FakeLegacyParam(Target(), listOf(1), res = 2)
        YukiHookRunner.runAfterGeneric(hooks, gate, skipped, fakeYukiAdapter, true, null, { afterRan.incrementAndGet() }, store)
        assertEquals(0, afterRan.get())

        // 2. before 抛出模块异常被隔离且触发熔断，不泄漏到宿主
        val failing = FakeLegacyParam(Target(), listOf(1), res = 2)
        YukiHookRunner.runBeforeGeneric(hooks, gate, failing, fakeYukiAdapter, true, null, {
            throw RuntimeException("yuki module bug")
        }, store)
        assertNull("模块自身异常被隔离，不应写入 host throwable", failing.err)
        assertTrue(breaker.isTripped(gate.breakerKey))

        // 3. ThrowToHost 通过 throwToApp 写回 param.err
        breaker.resetAll()
        val intended = FakeLegacyParam(Target(), listOf(1), res = 2)
        YukiHookRunner.runBeforeGeneric(hooks, gate, intended, fakeYukiAdapter, true, null, {
            throw SafeHook.ThrowToHost(IllegalArgumentException("stop host"))
        }, store)
        assertEquals("stop host", intended.err?.message)
    }

    @Test
    fun `P1-05 and DA-1 P1-09 AndroidUpgradeEvents LifecycleController rolls back on enqueue failure and isolates broadcast errors`() {
        var registerCount = 0
        var unregisterCount = 0
        var failSecond = true
        val enqueued = ArrayList<Pair<String, UpgradeCoordinator.Trigger>>()
        lateinit var controller: AndroidUpgradeEvents.LifecycleController
        controller = AndroidUpgradeEvents.LifecycleController(
            hosts = linkedSetOf("com.a", "com.b"),
            register = { registerCount++ },
            unregister = { unregisterCount++ },
            enqueue = { pkg, trig ->
                if (pkg == "com.b" && failSecond) throw IllegalStateException("queue full")
                enqueued += pkg to trig
            },
        )

        // 第 2 个宿主 enqueue 失败 -> 必须回滚注销接收器且不残留 registered=true
        assertThrows(IllegalStateException::class.java) { controller.start() }
        assertEquals(1, registerCount)
        assertEquals(1, unregisterCount)
        assertFalse(controller.isRegistered)

        // 重试成功
        failSecond = false
        controller.start()
        assertTrue(controller.isRegistered)
        assertEquals(2, registerCount)

        // 广播内 enqueue 异常被隔离，不崩主线程
        val throwingController = AndroidUpgradeEvents.LifecycleController(
            hosts = setOf("com.a"),
            register = {},
            unregister = { throw IllegalArgumentException("already unregistered") },
            enqueue = { _, _ -> throw RuntimeException("transient") },
        )
        throwingController.onPackageBroadcast(AndroidUpgradeEvents.ACTION_REPLACED, "com.a", replacing = true)
        controller.close()
        controller.close() // 幂等
        assertEquals(2, unregisterCount)
    }

    @Test
    fun `P2-02 and P2-03 BootGuard selectBootMode is idempotent after markHealthy and BlackBoxFlightRecorder redacts processName`() {
        val dir = temp.newFolder("boot-p202")
        val now = AtomicLong(1_000L)
        val guard = BootGuard(dir, "com.host", generation = 1L, maxStrikes = 3, clockMs = now::get)
        assertEquals(BootMode.NORMAL, guard.selectBootMode())
        assertEquals(1, guard.currentState().strikes)
        assertTrue(guard.markHealthy())
        assertEquals(0, guard.currentState().strikes)
        // 同一进程会话内 markHealthy() 后重复调用 selectBootMode() 必须保持幂等且 strikes 仍为 0
        assertEquals(BootMode.NORMAL, guard.selectBootMode())
        assertEquals(0, guard.currentState().strikes)

        // BlackBoxFlightRecorder 对含敏感信息的 processName 脱敏
        val recDir = temp.newFolder("flight-p203")
        val rec = BlackBoxFlightRecorder(recDir, "com.host:token=secret123456789", clockMs = now::get)
        rec.record(BlackBoxFlightRecorder.Level.WARN, "boot", message = "ok")
        assertFalse("flight 日志中 processName 必须脱敏", rec.currentFlightFile.readText().contains("secret123456789"))
    }

    @Test
    fun `P1-02 AndroidUpgradeEvents LifecycleController prevents stale close or rollback from unregistering newer registration`() {
        // 1. start() 的 enqueue 抛异常前已发生 close() + 重新 start()：旧回滚校验代次失配，绝不可误解绑新注册实例
        run {
            val seq = AtomicInteger(0)
            val unregistered = Collections.synchronizedList(ArrayList<Int>())
            val failFirst = AtomicBoolean(true)
            lateinit var controller: AndroidUpgradeEvents.LifecycleController
            controller = AndroidUpgradeEvents.LifecycleController.withHandle(
                hosts = setOf("com.a"),
                register = { seq.incrementAndGet() },
                unregister = { handle -> unregistered += handle },
                enqueue = { _, _ ->
                    if (failFirst.compareAndSet(true, false)) {
                        // 在第 1 次 start() 的锁外 enqueue 期间同步 close() 并重新 start() 注册第 2 代接收器
                        controller.close()
                        controller.start()
                        throw IllegalStateException("first start enqueue boom")
                    }
                },
            )
            assertThrows(IllegalStateException::class.java) { controller.start() }
            assertEquals("应依次完成两次注册", 2, seq.get())
            assertEquals("只允许解绑第 1 代实例，绝不可误解绑第 2 代新实例", listOf(1), unregistered)
            assertTrue("第 2 代注册必须保持活跃", controller.isRegistered)
            assertEquals(2L, controller.activeGeneration)
            controller.close()
            assertEquals(listOf(1, 2), unregistered)
        }

        // 2. 线程 A 执行 close() 与线程 B 并发执行 start()：注册与解绑严格串行，绝不让旧 close() 在新 start() 后解绑新实例
        run {
            val seq = AtomicInteger(0)
            val events = Collections.synchronizedList(ArrayList<String>())
            val enteredUnregister1 = CountDownLatch(1)
            val releaseUnregister1 = CountDownLatch(1)
            val controller = AndroidUpgradeEvents.LifecycleController.withHandle(
                hosts = setOf("com.a"),
                register = {
                    val id = seq.incrementAndGet()
                    events += "reg:$id"
                    id
                },
                unregister = { id ->
                    events += "unreg:$id"
                    if (id == 1) {
                        enteredUnregister1.countDown()
                        val _ = releaseUnregister1.await(3, TimeUnit.SECONDS)
                    }
                },
                enqueue = { _, _ -> },
            )
            controller.start()
            val pool = Executors.newFixedThreadPool(2)
            try {
                val closeFuture = pool.submit { controller.close() }
                assertTrue("close 应进入旧实例解绑", enteredUnregister1.await(3, TimeUnit.SECONDS))
                val startFuture = pool.submit { controller.start() }
                Thread.sleep(40)
                // 在旧解绑尚未释放前，新注册不应抢跑完成；释放旧解绑后，新注册紧接完成
                releaseUnregister1.countDown()
                closeFuture.get(5, TimeUnit.SECONDS)
                startFuture.get(5, TimeUnit.SECONDS)
            } finally {
                val _ = pool.shutdownNow()
            }
            assertEquals(listOf("reg:1", "unreg:1", "reg:2"), events)
            assertTrue("最终第 2 代注册必须仍处于已注册态", controller.isRegistered)
            assertEquals(2L, controller.activeGeneration)
        }
    }

    @Test
    fun `B1-P1-09 YukiGateStateStore and YukiHookRunner protect half-open permit across clearAny and bundle exceptions`() {
        val mSym = MethodSymbol("t.echo", MethodQuery())
        val table = SymbolTable(1L, "a".repeat(64), mapOf("t.echo" to Resolved.Method(Target::class.java.name, "echo", listOf("int"), "int")))
        val linker = SymbolLinker(table, checkNotNull(Target::class.java.classLoader))
        val now = AtomicLong(1_000L)
        val breaker = HookCircuitBreaker(
            policy = HookCircuitBreaker.BreakerPolicy(
                maxConsecutiveFailures = 1,
                cooldownMs = 1_000L,
            ),
            clockMs = now::get,
        )
        val hooks = SymbolHooks(linker, circuitBreaker = breaker)
        val gate = hooks.gate(mSym, "feat.yuki.probe")

        // 先触发一次失败进入 OPEN，再推进时钟进入 HALF_OPEN（仅允许 1 个半开探针在飞）
        val failParam = FakeLegacyParam(Target(), listOf(1), res = 2)
        val normalStore = YukiGateStateStore()
        YukiHookRunner.runBeforeGeneric(hooks, gate, failParam, fakeYukiAdapter, true, null, {
            throw IllegalStateException("trip-breaker")
        }, normalStore)
        assertTrue(breaker.isTripped(gate.breakerKey))
        now.addAndGet(2_000L)

        // 1. before 抛出 CancellationException 且 clearAny 也抛 CancellationException：
        //    必须保留原始取消异常并在 finally 中释放半开探针，后续请求可重新获取探针
        val throwingClearStore = object : YukiGateStateStore() {
            override fun clearAny(param: Any) {
                super.clearAny(param)
                throw CancellationException("clear-bundle-cancelled")
            }
        }
        val cancelledParam = FakeLegacyParam(Target(), listOf(2), res = 4)
        val thrown = assertThrows(CancellationException::class.java) {
            YukiHookRunner.runBeforeGeneric(hooks, gate, cancelledParam, fakeYukiAdapter, true, null, {
                throw CancellationException("before-cancelled")
            }, throwingClearStore)
        }
        assertEquals("before-cancelled", thrown.message)
        assertTrue("次生清理异常应附加为 suppressed", thrown.suppressed.any { it.message == "clear-bundle-cancelled" })

        // 验证半开探针已释放：新调用仍可获取半开许可并完整跑通 before -> after -> 恢复 CLOSED
        val probeParam = FakeLegacyParam(Target(), listOf(3), res = 6)
        val afterRan = AtomicInteger(0)
        YukiHookRunner.runBeforeGeneric(hooks, gate, probeParam, fakeYukiAdapter, true, null, {}, normalStore)
        YukiHookRunner.runAfterGeneric(hooks, gate, probeParam, fakeYukiAdapter, true, null, { afterRan.incrementAndGet() }, normalStore)
        assertEquals("半开探针释放后，下一次探针必须正常放行并完成 after", 1, afterRan.get())
        assertFalse("探针成功后熔断器必须恢复 CLOSED", breaker.isTripped(gate.breakerKey))

        // 2. 验证 YukiGateStateStore.takeState 在 store 已命中含 permit 状态时，不因 readAndClearBundleFlag/clearBundleQuietly 异常而丢失探针
        now.addAndGet(1_000L)
        YukiHookRunner.runBeforeGeneric(hooks, gate, FakeLegacyParam(Target(), listOf(4), res = 8), fakeYukiAdapter, true, null, {
            throw IllegalStateException("trip-again")
        }, normalStore)
        now.addAndGet(2_000L)
        val halfOpenPermit = breaker.acquirePermit(gate.breakerKey, gate.symbolId, gate.featureId, table)
        assertTrue(halfOpenPermit.allowed && halfOpenPermit.isHalfOpenProbe)
        val bundleCalls = AtomicInteger(0)
        val hostileBundleStore = object : YukiGateStateStore() {
            override fun readAndClearBundleFlag(param: com.highcapable.yukihookapi.hook.param.HookParam): Boolean? {
                bundleCalls.incrementAndGet()
                throw CancellationException("bundle-read-boom")
            }
            override fun clearBundleQuietly(param: com.highcapable.yukihookapi.hook.param.HookParam) {
                bundleCalls.incrementAndGet()
                throw CancellationException("bundle-clear-boom")
            }
        }
        // 通过无参构造或 unsafe 跳过构造？直接验证内部存储：当 HookParam 实例可用时，若 store 命中带 permit 状态直接交付且不触发 bundle
        val ctor = com.highcapable.yukihookapi.hook.param.HookParam::class.java.declaredConstructors.firstOrNull { it.parameterCount == 0 }
        if (ctor != null) {
            ctor.isAccessible = true
            val hp = ctor.newInstance() as com.highcapable.yukihookapi.hook.param.HookParam
            hostileBundleStore.putState(hp, YukiGateStateStore.CallState(YukiGateStateStore.MODE_OPEN, halfOpenPermit))
            val taken = hostileBundleStore.takeState(hp)
            assertNotNull("携带 permit 的权威状态必须原样交付，不得因 dataExtra 异常遗失", taken)
            assertEquals(halfOpenPermit, taken?.permit)
            assertEquals("命中携带 permit 的 store 状态时不得访问 Bundle", 0, bundleCalls.get())
        }
        breaker.releaseHalfOpenProbe(gate.breakerKey, halfOpenPermit)
    }
}
