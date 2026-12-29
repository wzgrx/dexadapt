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
import io.github.wzgrx.dexadapt.hooks.libxposed.XposedHostBoundary
import io.github.wzgrx.dexadapt.hooks.libxposed.deoptimizeCallers
import io.github.wzgrx.dexadapt.hooks.libxposed.hook
import io.github.wzgrx.dexadapt.hooks.libxposed.hookSafe
import io.github.wzgrx.dexadapt.hooks.libxposed.replaceHookSafe
import io.github.wzgrx.dexadapt.runtime.ContractMonitor
import io.github.wzgrx.dexadapt.runtime.HookCircuitBreaker
import io.github.wzgrx.dexadapt.runtime.SymbolHooks
import io.github.wzgrx.dexadapt.runtime.SymbolLinker
import kotlinx.serialization.json.Json
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.lang.reflect.Executable
import java.lang.reflect.Proxy
import java.util.concurrent.CancellationException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

/**
 * Astra 审查修复与 DA-2.1 / DA-2.6 回归单测（`:hooks`）：
 * 覆盖 P0-S1（无 Lambda 宿主边界）、P0-S3（Seqlock 全屏障无撕裂）、P1-16（回滚取消不漏清理）、
 * P2-6（已改参回退保留 changed=true）、DA-2.1（BlackBoxFlightRecorder / BootGuard / MainThreadAnrWatchdog）
 * 与 DA-2.6（deoptimizeCallers）。
 */
class AstraHardeningHooksTest {
    @get:Rule
    val temp = TemporaryFolder()

    class InlineSample {
        fun helper(v: Int): Int = v + 1
        fun callerA(): Int = helper(1)
        fun callerB(x: Int): Int = helper(x)
    }

    private fun createMockXposed(
        onIntercept: (XposedInterface.Hooker) -> Unit,
        deoptimized: MutableList<Executable> = ArrayList(),
    ): XposedInterface {
        lateinit var handle: XposedInterface.HookHandle
        handle = Proxy.newProxyInstance(
            XposedInterface.HookHandle::class.java.classLoader,
            arrayOf(XposedInterface.HookHandle::class.java),
        ) { proxy, method, args ->
            when (method.name) {
                "getId" -> "mock"
                "replaceHook" -> {
                    onIntercept(args?.get(0) as XposedInterface.Hooker)
                    proxy
                }
                else -> null
            }
        } as XposedInterface.HookHandle

        val builder = Proxy.newProxyInstance(
            XposedInterface.HookBuilder::class.java.classLoader,
            arrayOf(XposedInterface.HookBuilder::class.java),
        ) { proxy, method, args ->
            when (method.name) {
                "intercept" -> {
                    onIntercept(args?.get(0) as XposedInterface.Hooker)
                    handle
                }
                else -> proxy
            }
        } as XposedInterface.HookBuilder

        return Proxy.newProxyInstance(
            XposedInterface::class.java.classLoader,
            arrayOf(XposedInterface::class.java),
        ) { _, method, args ->
            when (method.name) {
                "hook" -> builder
                "deoptimize" -> {
                    deoptimized += args?.get(0) as Executable
                    true
                }
                else -> null
            }
        } as XposedInterface
    }

    @Test
    fun `同一 Chain 拒绝重入且原子热替换保留安全回退与宿主异常`() {
        val method = MethodSymbol("helper", MethodQuery())
        val table = SymbolTable(
            versionCode = 1L, dexSha256 = "a".repeat(64),
            entries = mapOf(method.id to Resolved.Method(InlineSample::class.java.name, "helper", listOf("int"), "int")),
        )
        val hooks = SymbolHooks(SymbolLinker(table, checkNotNull(javaClass.classLoader)))
        val deoptimized = mutableListOf<Executable>()
        val hookers = mutableListOf<XposedInterface.Hooker>()
        val api = createMockXposed({ hookers += it }, deoptimized)
        lateinit var guarded: XposedInterface.Chain
        val handle = requireNotNull(api.hook(hooks, method, featureId = "f", deoptimizeOnInstall = true,
            configure = { assertTrue(deoptimized.isEmpty()) },
        ) {
            guarded = it
            it.proceed()
        })
        assertEquals(1, deoptimized.size)
        var host: () -> Any? = { guarded.proceed() }
        val chain = Proxy.newProxyInstance(javaClass.classLoader, arrayOf(XposedInterface.Chain::class.java)) { _, m, _ ->
            when (m.name) {
                "proceed" -> host()
                "getArgs" -> listOf(1)
                else -> null
            }
        } as XposedInterface.Chain
        val _ = assertThrows(IllegalStateException::class.java) { hookers.single().intercept(chain) }
        val circuit = SafeHook.Circuit(1)
        val replaced = handle.replaceHookSafe(hooks, method, circuit = circuit) { error("模块故障") }
        host = { 42 }
        assertEquals(42, hookers.last().intercept(chain))
        assertTrue(circuit.isOpen)
        val _ = replaced.replaceHookSafe(hooks, AliasSymbol("alias", method)) { it.proceed() }
        val failure = IllegalArgumentException()
        host = { throw failure }
        assertSame(failure, assertThrows(IllegalArgumentException::class.java) { hookers.last().intercept(chain) })
        assertEquals(3, hookers.size)
    }

    @Test
    fun `线程槽失去原线程引用后不继承旧帧且重试耗尽有独立标记`() {
        val stack = ActiveHookStack()
        val _ = stack.push("old", "old")
        val local = stack.javaClass.getDeclaredField("localSlot").apply { isAccessible = true }.get(stack) as ThreadLocal<*>
        val slot = checkNotNull(local.get())
        fun field(name: String) = slot.javaClass.getDeclaredField(name).apply { isAccessible = true }.get(slot)
        (field("seq") as AtomicLong).set(3L)
        assertSame(ActiveHookStack.RetryLimitReached, stack.snapshot())
        (field("seq") as AtomicLong).set(4L)
        (field("threadRef") as java.lang.ref.WeakReference<*>).clear()
        assertTrue(stack.snapshot().isEmpty())
        assertEquals(0, stack.push("new", "new"))
        assertEquals("new", stack.snapshot().single().symbolId)
    }

    @Test
    fun `临时加载异常不写入负缓存且下一次加载取消原样传播`() {
        val cancel = CancellationException()
        val loader = object : ClassLoader() {
            var attempts = 0
            override fun loadClass(name: String): Class<*> {
                if (++attempts == 1) error("加载器暂未就绪")
                throw cancel
            }
        }
        assertFalse(ActiveHookStack.isModuleClass("test.Sample", loader))
        assertSame(cancel, assertThrows(CancellationException::class.java) {
            val _ = ActiveHookStack.isModuleClass("test.Sample", loader)
        })
    }

    @Test
    fun `P0-S1 GuardedXposedChain 与 hookSafe 宿主异常栈绝不将模块 Lambda 帧落在宿主边界之上`() {
        val clsSym = ClassSymbol("s.cls", ClassQuery(name = InlineSample::class.java.name))
        val mSym = MethodSymbol("s.helper", MethodQuery(owner = TypeRef.Of(clsSym)))
        val table = SymbolTable(
            versionCode = 1L,
            dexSha256 = "a".repeat(64),
            entries = mapOf(
                "s.cls" to Resolved.Class(InlineSample::class.java.name),
                "s.helper" to Resolved.Method(InlineSample::class.java.name, "helper", listOf("int"), "int"),
            ),
        )
        val linker = SymbolLinker(table, checkNotNull(InlineSample::class.java.classLoader))
        val hooks = SymbolHooks(linker, circuitBreaker = HookCircuitBreaker())
        val activeStack = ActiveHookStack()
        val moduleLoader = checkNotNull(AstraHardeningHooksTest::class.java.classLoader)

        // 用真实调用路径验证 hook() -> GuardedXposedChain.proceed() 与 hookSafe() -> ChainCall.proceed()
        val capturedHookers = ArrayList<XposedInterface.Hooker>()
        val xposed = createMockXposed(onIntercept = { capturedHookers += it })

        val _ = xposed.hook(hooks, mSym, featureId = "feat.guard", activeStack = activeStack) { chain ->
            chain.proceed()
        }
        val _ = xposed.hookSafe(hooks, mSym, featureId = "feat.safe", activeStack = activeStack) { call ->
            call.proceed()
        }
        assertEquals(2, capturedHookers.size)

        val throwingChain = Proxy.newProxyInstance(
            XposedInterface.Chain::class.java.classLoader,
            arrayOf(XposedInterface.Chain::class.java),
        ) { _, method, _ ->
            when (method.name) {
                "proceed", "proceedWith" -> throw IllegalStateException("host internal failure")
                "getThisObject" -> InlineSample()
                "getArgs" -> listOf(1)
                else -> null
            }
        } as XposedInterface.Chain

        for (hooker in capturedHookers) {
            val thrown = assertThrows(IllegalStateException::class.java) {
                val _ = hooker.intercept(throwingChain)
            }
            val frames = thrown.stackTrace
            val boundaryIdx = frames.indexOfFirst { it.className == XposedHostBoundary::class.java.name }
            assertTrue("异常栈必须经过无 Lambda 的 XposedHostBoundary: ${frames.take(8).toList()}", boundaryIdx >= 0)
            // 验证从代理 proceed 帧到 XposedHostBoundary 之间不存在任何 GuardedXposedChain / LibXposedHooks / SafeHook Lambda 帧
            val aboveBoundary = frames.take(boundaryIdx)
            assertTrue(
                "边界之上绝不可出现 GuardedXposedChain 或 LibXposedHooks 帧: $aboveBoundary",
                aboveBoundary.none {
                    it.className.contains("GuardedXposedChain") ||
                        it.className.contains("LibXposedHooks") ||
                        it.className.contains("SafeHook")
                },
            )

            // 将真实 XposedHostBoundary 及以下栈帧与纯宿主顶帧组合，验证 CrashGuard 严格归类为 HOST_OR_UNKNOWN 且绝不隔离
            val hostRealStack = IllegalStateException("host crash").apply {
                stackTrace = arrayOf(
                    StackTraceElement("com.host.app.BizController", "handle", "BizController.java", 77),
                    *frames.drop(boundaryIdx).toTypedArray(),
                )
            }
            val attr = activeStack.withFrame("feat.guard", "s.helper") {
                CrashGuard.attribute(Thread.currentThread(), hostRealStack, moduleLoader, activeStack = activeStack)
            }
            assertEquals(CrashGuard.AttributionLevel.HOST_OR_UNKNOWN, attr.level)
            assertTrue(attr.crossedHostBoundary)
            assertFalse(attr.shouldQuarantine)
        }
    }

    @Test
    fun `P0-S3 ActiveHookStack Seqlock 高并发跨线程快照零撕裂`() {
        val stack = ActiveHookStack()
        val running = AtomicBoolean(true)
        val tornCount = AtomicInteger(0)
        val started = CountDownLatch(1)
        val writerThread = Thread {
            started.countDown()
            var seq = 1L
            while (running.get()) {
                val id = seq++
                val t0 = stack.push("feat-$id", "sym-$id", id)
                val t1 = stack.push("feat-${id + 1000}", "sym-${id + 1000}", id + 1000)
                stack.pop(t1)
                stack.pop(t0)
            }
        }
        writerThread.start()
        assertTrue(started.await(2, TimeUnit.SECONDS))
        try {
            repeat(8_000) {
                val frames = stack.snapshot(writerThread)
                for (f in frames) {
                    val expectedSym = f.featureId.replaceFirst("feat-", "sym-")
                    val expectedTs = f.featureId.removePrefix("feat-").toLongOrNull()
                    if (f.symbolId != expectedSym || f.enteredAtMs != expectedTs) {
                        tornCount.incrementAndGet()
                    }
                }
            }
        } finally {
            running.set(false)
            writerThread.join(2_000L)
        }
        assertEquals("Seqlock 跨线程快照不得出现任何字段撕裂", 0, tornCount.get())
    }

    @Test
    fun `P1-16 InstallRecorder rollbackTo 中途遇 CancellationException 仍清理全部剩余句柄`() {
        val recorder = SafeHook.InstallRecorder()
        val cleaned = ArrayList<String>()
        recorder.record { cleaned += "A" }
        recorder.record { cleaned += "B" }
        recorder.record {
            cleaned += "C"
            throw CancellationException("cancel during unhook C")
        }

        val thrown = assertThrows(CancellationException::class.java) {
            recorder.rollbackTo(0)
        }
        assertEquals("cancel during unhook C", thrown.message)
        assertEquals(listOf("C", "B", "A"), cleaned)
        assertEquals("取消的句柄保留供重试", 1, recorder.size)
    }

    @Test
    fun `P2-6 SafeHook 已修改参数执行原调用后遇到 SkipHook 或异常仍如实记录 changed=true`() {
        val evidences = ArrayList<SafeHook.HookEvidence>()

        val call1 = SafeHook.ChainCall(null, listOf("old")) { _, newArgs -> newArgs?.firstOrNull() ?: "old" }
        val out1 = SafeHook.execute("feat.p26", "sym.p26", call1, onEvidence = evidences::add) { c ->
            val _ = c.proceed(arrayOf("mutated"))
            throw SafeHook.SkipHook()
        }
        assertEquals("mutated", out1)
        assertTrue("SkipHook 前已 proceed(newArgs) 必须记录 changed=true", evidences.last().changed)

        val call2 = SafeHook.ChainCall(null, listOf("old")) { _, newArgs -> newArgs?.firstOrNull() ?: "old" }
        val out2 = SafeHook.execute("feat.p26", "sym.p26", call2, onEvidence = evidences::add) { c ->
            val _ = c.proceed(arrayOf("mutated2"))
            throw IllegalStateException("post-proceed hook bug")
        }
        assertEquals("mutated2", out2)
        assertTrue("异常前已 proceed(newArgs) 必须记录 changed=true", evidences.last().changed)
    }

    @Test
    fun `DA-2-1 BlackBoxFlightRecorder 冷启轮转、256 条面包屑环、脱敏与同步落盘`() {
        val dir = temp.newFolder("flight")
        val now = AtomicLong(10_000L)
        val firstSession = BlackBoxFlightRecorder(dir, "com.host.app", clockMs = now::get, infoThrottleMs = 1_000L)
        firstSession.record(BlackBoxFlightRecorder.Level.INFO, "boot", message = "session1 token=secret999")
        assertTrue(firstSession.currentFlightFile.isFile)
        assertFalse(firstSession.currentFlightFile.readText().contains("secret999"))

        // 下一次冷启：原子轮转 flight_current.jsonl -> flight_prev.jsonl（且幂等）
        val secondSession = BlackBoxFlightRecorder(dir, "com.host.app", clockMs = now::get, infoThrottleMs = 1_000L)
        assertTrue(secondSession.rotateSessionOnBoot())
        assertFalse(secondSession.rotateSessionOnBoot())
        assertTrue(secondSession.previousFlightFile.isFile)
        assertTrue(secondSession.previousFlightFile.readText().contains("session1"))

        // 压入 270 条面包屑，验证环形缓冲固定容量 256 且保留最新
        for (i in 1..270) {
            now.addAndGet(10L)
            secondSession.record(BlackBoxFlightRecorder.Level.INFO, "cat", featureId = "f$i", message = "msg-$i")
        }
        val crumbs = secondSession.snapshotBreadcrumbs(300)
        assertEquals(BlackBoxFlightRecorder.MAX_BREADCRUMBS, crumbs.size)
        assertEquals("f270", crumbs.last().featureId)
        assertEquals("f270", secondSession.latestBreadcrumb()?.featureId)

        // INFO 同 category 在节流期内被折叠，WARN/ERROR 绝不节流
        val linesBefore = secondSession.currentFlightFile.readLines().size
        secondSession.record(BlackBoxFlightRecorder.Level.WARN, "cat", message = "warn-1")
        secondSession.record(BlackBoxFlightRecorder.Level.ERROR, "cat", message = "err-1")
        assertEquals(linesBefore + 2, secondSession.currentFlightFile.readLines().size)

        // 崩溃黑匣子同步落盘
        val attr = CrashGuard.Attribution(
            level = CrashGuard.AttributionLevel.DIRECT_STACK,
            featureId = "feat.x",
            symbolId = "sym.x",
            moduleFrame = "Mod#f",
            crossedHostBoundary = false,
            activeFrames = emptyList(),
            redactedSummary = "RuntimeException: boom",
        )
        secondSession.writeCrashBlackboxSync(
            JavaCrashBlackboxHandler.BlackboxRecord("main", attr, true, "stack", now.get()),
            pid = 1234,
            hostVersion = "9.50.0",
        )
        assertTrue(secondSession.crashBlackboxFile.isFile)
        assertTrue(secondSession.crashBlackboxFile.readText().contains("\"recentBreadcrumbs\""))
    }

    @Test
    fun `DA-2-1 BootGuard 阶梯降级 NORMAL 到 CONSERVATIVE 到 BOOT_GUARD_TRIPPED 及代际清零`() {
        val dir = temp.newFolder("bootguard")
        val now = AtomicLong(1_000L)

        // 冷启 1：NORMAL（落盘 strikes=1）
        val g1 = BootGuard(dir, "com.host:main", generation = 10L, maxStrikes = 3, maxSelfStrikes = 2, clockMs = now::get)
        assertEquals(BootMode.NORMAL, g1.selectBootMode())
        assertEquals(1, g1.currentState().strikes)

        // 假定进程 1 未调 markHealthy 即猝死；冷启 2：strikes=1 < 2 -> NORMAL（落盘 strikes=2）
        val g2 = BootGuard(dir, "com.host:main", generation = 10L, maxStrikes = 3, maxSelfStrikes = 2, clockMs = now::get)
        assertEquals(BootMode.NORMAL, g2.selectBootMode())
        assertEquals(2, g2.currentState().strikes)

        // 冷启 3：strikes=2 == maxStrikes-1 -> CONSERVATIVE（落盘 strikes=3）
        val g3 = BootGuard(dir, "com.host:main", generation = 10L, maxStrikes = 3, maxSelfStrikes = 2, clockMs = now::get)
        assertEquals(BootMode.CONSERVATIVE, g3.selectBootMode())
        assertEquals(3, g3.currentState().strikes)

        // 冷启 4：strikes=3 >= maxStrikes -> BOOT_GUARD_TRIPPED（0 Hook）
        val g4 = BootGuard(dir, "com.host:main", generation = 10L, maxStrikes = 3, maxSelfStrikes = 2, clockMs = now::get)
        assertEquals(BootMode.BOOT_GUARD_TRIPPED, g4.selectBootMode())

        // 升级配置/模块代际 generation=11 -> 自动清零恢复 NORMAL
        val g5 = BootGuard(dir, "com.host:main", generation = 11L, maxStrikes = 3, maxSelfStrikes = 2, clockMs = now::get)
        assertEquals(BootMode.NORMAL, g5.selectBootMode())
        assertTrue(g5.markHealthy())
        assertEquals(0, g5.currentState().strikes)

        // 自身归因崩溃 fast-path：selfStrikes=1 -> CONSERVATIVE，selfStrikes=2 -> BOOT_GUARD_TRIPPED
        val loader = checkNotNull(javaClass.classLoader)
        assertTrue(g5.recordSelfAttributedCrash(Thread.currentThread(), RuntimeException("self"), loader, forceSelf = true))
        val g6 = BootGuard(dir, "com.host:main", generation = 11L, maxStrikes = 3, maxSelfStrikes = 2, clockMs = now::get)
        assertEquals(BootMode.CONSERVATIVE, g6.selectBootMode())
        assertTrue(g6.recordSelfAttributedCrash(Thread.currentThread(), RuntimeException("self2"), loader, forceSelf = true))
        val g7 = BootGuard(dir, "com.host:main", generation = 11L, maxStrikes = 3, maxSelfStrikes = 2, clockMs = now::get)
        assertEquals(BootMode.BOOT_GUARD_TRIPPED, g7.selectBootMode())
    }

    @Test
    fun `DA-2-1 MainThreadAnrWatchdog 后台零唤醒、2_5s 告警、4_5s 危急隔离与调试器跳过`() {
        val dir = temp.newFolder("anr")
        val now = AtomicLong(1_000L)
        val recorder = BlackBoxFlightRecorder(dir, "com.host", clockMs = now::get)
        val quarantine = FeatureQuarantineStore(temp.newFile("q.json"), strikesToQuarantine = 1, clockMs = now::get)
        val activeStack = ActiveHookStack()
        val debugger = AtomicBoolean(false)
        val postedTasks = ArrayList<Runnable>()
        val captured = ArrayList<MainThreadAnrWatchdog.AnrEvent>()

        val watchdog = MainThreadAnrWatchdog(
            processName = "com.host",
            moduleClassLoader = javaClass.classLoader,
            activeStack = activeStack,
            flightRecorder = recorder,
            quarantineStore = quarantine,
            warnThresholdMs = 2_500L,
            anrThresholdMs = 4_500L,
            pollIntervalMs = 50L,
            clockMs = now::get,
            isDebuggerConnected = debugger::get,
            mainThreadProvider = { Thread.currentThread() },
            postToMainThread = { r ->
                postedTasks += r
                true
            },
            onAnrCaptured = { captured += it },
        )
        assertTrue(MainThreadAnrWatchdog.DEFAULT_THREAD_NAME.toByteArray(Charsets.UTF_8).size <= 15)

        // 1. 后台态零探测
        assertNull(watchdog.tickOnce())
        assertTrue(postedTasks.isEmpty())

        // 2. 切回前台：首次 tick 发送探针
        watchdog.onForegroundChanged(true)
        assertNull(watchdog.tickOnce())
        assertEquals(1, postedTasks.size)

        // 模拟主线程卡死且正处于活跃 Hook 中
        val token = activeStack.push("feat.anr", "sym.anr", now.get())
        try {
            // 2.5s 触发 ANR_WARNING（仅发一次）
            now.addAndGet(2_600L)
            val warnEvent = watchdog.tickOnce()
            assertNotNull(warnEvent)
            assertEquals(MainThreadAnrWatchdog.Severity.ANR_WARNING, warnEvent?.severity)
            assertNull("同一阻塞周期内不重复告警", watchdog.tickOnce())

            // 4.5s 触发 ANR_CRITICAL（落盘黑匣子并隔离涉事功能）
            now.addAndGet(2_000L)
            val critEvent = watchdog.tickOnce()
            assertNotNull(critEvent)
            assertEquals(MainThreadAnrWatchdog.Severity.ANR_CRITICAL, critEvent?.severity)
            assertTrue(critEvent?.quarantinedNow == true)
            assertTrue(quarantine.isQuarantined("feat.anr", now.get()))
            assertTrue(recorder.anrBlackboxFile.isFile)
            assertEquals(2, recorder.anrBlackboxFile.readLines().size)
            assertEquals(2, captured.size)
            assertNull("同一阻塞周期内不重复危急落盘", watchdog.tickOnce())
        } finally {
            activeStack.pop(token)
        }

        // 3. 解除阻塞：执行探针 ack 后重置并进入下一轮探测
        postedTasks.removeAt(0).run()
        now.addAndGet(100L)
        assertNull(watchdog.tickOnce())
        assertEquals(1, postedTasks.size)

        // 4. 调试器连接时跳过误报
        debugger.set(true)
        now.addAndGet(10_000L)
        assertNull(watchdog.tickOnce())
        watchdog.close()
    }

    @Test
    fun `DA-2-6 LibXposedHooks deoptimizeCallers 按表内调用者签名批量反优化`() {
        val clsSym = ClassSymbol("s.cls", ClassQuery(name = InlineSample::class.java.name))
        val helperSym = MethodSymbol("s.helper", MethodQuery(owner = TypeRef.Of(clsSym)))
        val callerASig = "${InlineSample::class.java.name}#callerA()int"
        val callerBSig = "${InlineSample::class.java.name}#callerB(int)int"
        val table = SymbolTable(
            versionCode = 1L,
            dexSha256 = "c".repeat(64),
            entries = mapOf(
                "s.cls" to Resolved.Class(InlineSample::class.java.name),
                "s.helper" to Resolved.Method(InlineSample::class.java.name, "helper", listOf("int"), "int"),
            ),
            deoptimizeCallers = mapOf(
                "s.helper" to listOf(callerASig, callerBSig, "non.Existent#m()void"),
            ),
        )
        val linker = SymbolLinker(table, checkNotNull(InlineSample::class.java.classLoader))
        val hooks = SymbolHooks(linker)
        val deoptimized = ArrayList<Executable>()
        val xposed = createMockXposed(onIntercept = {}, deoptimized = deoptimized)

        val count = xposed.deoptimizeCallers(hooks, helperSym)
        assertEquals(2, count)
        assertEquals(setOf("callerA", "callerB"), deoptimized.map { it.name }.toSet())
    }

    @Test
    fun `P1-04 BootGuard 处于 BOOT_GUARD_TRIPPED 或未布防时 markHealthy 绝不清零熔断态 仅显式 reset 或新代际复位`() {
        val dir = temp.newFolder("bootguard_p104")
        val now = AtomicLong(2_000L)

        // 连续 2 次冷启失败触发 BOOT_GUARD_TRIPPED（maxStrikes = 2）
        val s1 = BootGuard(dir, "com.host:main", generation = 20L, maxStrikes = 2, maxSelfStrikes = 2, clockMs = now::get)
        assertEquals(BootMode.NORMAL, s1.selectBootMode())
        val s2 = BootGuard(dir, "com.host:main", generation = 20L, maxStrikes = 2, maxSelfStrikes = 2, clockMs = now::get)
        assertEquals(BootMode.CONSERVATIVE, s2.selectBootMode())
        val tripped = BootGuard(dir, "com.host:main", generation = 20L, maxStrikes = 2, maxSelfStrikes = 2, clockMs = now::get)
        assertEquals(BootMode.BOOT_GUARD_TRIPPED, tripped.selectBootMode())
        assertEquals(2, tripped.currentState().strikes)

        // 宿主完成首帧后统一生命周期调用 markHealthy：处于已熔断态必须返回 false 且保持故障计数不变
        assertFalse("BOOT_GUARD_TRIPPED 态 markHealthy 绝不可清零熔断", tripped.markHealthy())
        assertEquals(2, tripped.currentState().strikes)

        // 同代际再次冷启仍必须保持 BOOT_GUARD_TRIPPED，绝不重入冷启崩溃循环
        val nextSameGen = BootGuard(dir, "com.host:main", generation = 20L, maxStrikes = 2, maxSelfStrikes = 2, clockMs = now::get)
        assertEquals(BootMode.BOOT_GUARD_TRIPPED, nextSameGen.selectBootMode())

        // SAFE_MODE / MASTER_DISABLED 同样未布防，markHealthy 不得清除故障计数
        val safeModeGuard = BootGuard(dir, "com.host:main", generation = 20L, maxStrikes = 2, maxSelfStrikes = 2, clockMs = now::get)
        assertEquals(BootMode.SAFE_MODE, safeModeGuard.selectBootMode(manualSafeMode = true))
        assertFalse(safeModeGuard.markHealthy())
        assertEquals(2, safeModeGuard.currentState().strikes)

        // 显式 reset() 才允许在同代际下复位熔断态并恢复 NORMAL
        assertTrue(nextSameGen.reset())
        assertEquals(0, nextSameGen.currentState().strikes)
        assertEquals(BootMode.NORMAL, nextSameGen.selectBootMode())
        assertTrue(nextSameGen.markHealthy())
        assertFalse("重复调用 markHealthy 返回 false", nextSameGen.markHealthy())
    }

    @Test
    fun `P0-01 与 P1-03 MainThreadAnrWatchdog 工作线程顶层隔离诊断异常并将取消转为优雅退出 不击穿 UCEH`() {
        val prevHandler = Thread.getDefaultUncaughtExceptionHandler()
        val uncaught = java.util.Collections.synchronizedList(ArrayList<Throwable>())
        Thread.setDefaultUncaughtExceptionHandler { _, e -> uncaught += e }
        try {
            val now = AtomicLong(10_000L)
            val tickCalls = AtomicInteger(0)
            val cancelObserved = CountDownLatch(1)
            val watchdog = MainThreadAnrWatchdog(
                processName = "com.host",
                warnThresholdMs = 100L,
                anrThresholdMs = 200L,
                pollIntervalMs = 10L,
                clockMs = now::get,
                isDebuggerConnected = { false },
                mainThreadProvider = { throw IllegalStateException("diag read fail") },
                postToMainThread = {
                    val c = tickCalls.incrementAndGet()
                    when (c) {
                        1 -> throw RuntimeException("transient post error")
                        2 -> true
                        else -> {
                            cancelObserved.countDown()
                            throw CancellationException("loop cancel")
                        }
                    }
                },
                onAnrCaptured = { throw IllegalStateException("callback failure") },
            )
            watchdog.start(initiallyForeground = true)
            try {
                // 等待先经历第 1 次 RuntimeException 隔离并继续推进至第 2 次探针提交
                val deadline = System.currentTimeMillis() + 3_000L
                while (tickCalls.get() < 2 && System.currentTimeMillis() < deadline) {
                    Thread.sleep(10L)
                }
                assertTrue("单拍非致命异常后看门狗必须继续探测", tickCalls.get() >= 2)
                // 推进时钟触发 ANR_CRITICAL，验证 mainThreadProvider 与 onAnrCaptured 抛异常均被隔离
                now.addAndGet(300L)
                Thread.sleep(60L)
                // 通过前后台切换重置探针，令下一拍触发 postToMainThread 抛 CancellationException 优雅退出
                watchdog.onForegroundChanged(false)
                watchdog.onForegroundChanged(true)
                assertTrue("应触发取消路径并优雅退出", cancelObserved.await(3, TimeUnit.SECONDS))
                Thread.sleep(60L)
                assertTrue("后台看门狗线程绝不可将受控异常或取消泄漏至 UCEH: $uncaught", uncaught.isEmpty())
            } finally {
                watchdog.close()
            }
        } finally {
            Thread.setDefaultUncaughtExceptionHandler(prevHandler)
        }
    }

    @Test
    fun `P2-05 MainThreadAnrWatchdog 生命周期代际阻止退后台或关闭期间旧探针与旧事件落入`() {
        val now = AtomicLong(5_000L)
        val captured = ArrayList<MainThreadAnrWatchdog.AnrEvent>()
        lateinit var watchdog: MainThreadAnrWatchdog
        var switchBackgroundDuringPost = true
        watchdog = MainThreadAnrWatchdog(
            processName = "com.host",
            warnThresholdMs = 100L,
            anrThresholdMs = 200L,
            pollIntervalMs = 20L,
            clockMs = now::get,
            isDebuggerConnected = { false },
            mainThreadProvider = { Thread.currentThread() },
            postToMainThread = {
                if (switchBackgroundDuringPost) {
                    // 模拟发布探针期间主线程切入后台再切回前台（代际推进）
                    switchBackgroundDuringPost = false
                    watchdog.onForegroundChanged(false)
                    watchdog.onForegroundChanged(true)
                }
                true
            },
            onAnrCaptured = { captured += it },
        )
        watchdog.onForegroundChanged(true)
        // 本拍发布探针期间已切后台换代，旧探针必须被清除而非残留
        assertNull(watchdog.tickOnce())
        now.addAndGet(500L)
        // 下一拍因旧探针已作废，应重新发新探针而非按旧时间戳误报 ANR
        assertNull("换代后旧探针不得触发误报 ANR", watchdog.tickOnce())
        assertTrue(captured.isEmpty())
        watchdog.close()
    }

    @Test
    fun `P2-04 BlackBoxFlightRecorder 有界尾部裁剪不保留半行破损 JSON 且超长末行正确处理`() {
        val dir = temp.newFolder("flight_p204")
        val now = AtomicLong(1_000L)
        // 1. 常规超容裁剪：每行均为合法 JSON 且总大小不超过上限
        val recorder = BlackBoxFlightRecorder(
            dir = dir,
            processName = "com.host",
            clockMs = now::get,
            maxFlightBytes = 1_500L,
            infoThrottleMs = 0L,
        )
        for (i in 1..40) {
            now.addAndGet(1L)
            recorder.record(BlackBoxFlightRecorder.Level.WARN, "trim", message = "entry-$i-${"x".repeat(40)}")
        }
        val lines = recorder.currentFlightFile.readLines().filter { it.isNotBlank() }
        assertTrue(lines.isNotEmpty())
        assertTrue("裁剪后文件大小不得超过 maxFlightBytes", recorder.currentFlightFile.length() <= 1_500L)
        for (line in lines) {
            val _ = Json.parseToJsonElement(line)
        }

        // 2. 末行大于 2/3 窗口但小于等于 maxBytes 时完整保留该合法末行（不截断为半行 JSON）
        val dir2 = temp.newFolder("flight_p204_mid")
        val rec2 = BlackBoxFlightRecorder(
            dir = dir2,
            processName = "com.host",
            clockMs = now::get,
            maxFlightBytes = 1_400L,
            infoThrottleMs = 0L,
        )
        rec2.record(BlackBoxFlightRecorder.Level.WARN, "c", message = "a".repeat(450), detail = "b".repeat(450))
        rec2.record(BlackBoxFlightRecorder.Level.WARN, "c", message = "m".repeat(500), detail = "d".repeat(500))
        val midLines = rec2.currentFlightFile.readLines().filter { it.isNotBlank() }
        assertEquals("应保留唯一完整的最新记录", 1, midLines.size)
        val _ = Json.parseToJsonElement(midLines.single())
        assertTrue(midLines.single().contains("mmmm"))

        // 3. 单行自身超过 maxBytes 时直接清空避免残留半行破损 JSON
        val dir3 = temp.newFolder("flight_p204_huge")
        val rec3 = BlackBoxFlightRecorder(
            dir = dir3,
            processName = "com.host",
            clockMs = now::get,
            maxFlightBytes = 200L,
            infoThrottleMs = 0L,
        )
        rec3.record(BlackBoxFlightRecorder.Level.WARN, "c", message = "z".repeat(400))
        val hugeText = rec3.currentFlightFile.readText()
        assertEquals("单行超限时绝不残留半行 JSON", "", hugeText)
    }

    @Test
    fun `P2-02 LibXposedHooks 观察模式与熔断旁路统一经由 XposedHostBoundary 保持宿主异常归因一致`() {
        val clsSym = ClassSymbol("s.cls", ClassQuery(name = InlineSample::class.java.name))
        val mSym = MethodSymbol("s.helper", MethodQuery(owner = TypeRef.Of(clsSym)))
        val table = SymbolTable(
            versionCode = 1L,
            dexSha256 = "d".repeat(64),
            entries = mapOf(
                "s.cls" to Resolved.Class(InlineSample::class.java.name),
                "s.helper" to Resolved.Method(InlineSample::class.java.name, "helper", listOf("int"), "int"),
            ),
        )
        val linker = SymbolLinker(table, checkNotNull(InlineSample::class.java.classLoader))
        // 观察模式下（ContractMonitor 初始 OBSERVING -> contractOpen == false）
        val monitor = ContractMonitor(
            contracts = mapOf("s.helper" to Contract(minCalls = 3)),
            tableKey = "t-obs",
            classOf = { null },
        )
        val breaker = HookCircuitBreaker(HookCircuitBreaker.BreakerPolicy(maxConsecutiveFailures = 1))
        val hooksObserving = SymbolHooks(linker, contracts = { monitor }, circuitBreaker = breaker)
        val hooksTripped = SymbolHooks(linker, circuitBreaker = breaker)
        val _ = breaker.recordFailure(HookCircuitBreaker.keyOf("s.helper", "feat.trip"), RuntimeException("trip"))

        val capturedHookers = ArrayList<XposedInterface.Hooker>()
        val xposed = createMockXposed(onIntercept = { capturedHookers += it })
        val _ = xposed.hook(hooksObserving, mSym, featureId = "feat.obs") { it.proceed() }
        val _ = xposed.hookSafe(hooksObserving, mSym, featureId = "feat.obs") { it.proceed() }
        val _ = xposed.hook(hooksTripped, mSym, featureId = "feat.trip") { it.proceed() }
        assertEquals(3, capturedHookers.size)

        val throwingChain = Proxy.newProxyInstance(
            XposedInterface.Chain::class.java.classLoader,
            arrayOf(XposedInterface.Chain::class.java),
        ) { _, method, _ ->
            when (method.name) {
                "proceed", "proceedWith" -> throw IllegalStateException("host obs crash")
                "getThisObject" -> InlineSample()
                "getArgs" -> listOf(1)
                else -> null
            }
        } as XposedInterface.Chain

        for (hooker in capturedHookers) {
            val thrown = assertThrows(IllegalStateException::class.java) {
                val _ = hooker.intercept(throwingChain)
            }
            val frames = thrown.stackTrace
            val boundaryIdx = frames.indexOfFirst { it.className == XposedHostBoundary::class.java.name }
            assertTrue("观察模式与熔断旁路必须经过 XposedHostBoundary: ${frames.take(8).toList()}", boundaryIdx >= 0)
            val above = frames.take(boundaryIdx)
            assertTrue(
                "边界之上不得残留 LibXposedHooks 帧: $above",
                above.none { it.className.contains("LibXposedHooks") },
            )
        }
    }
}
