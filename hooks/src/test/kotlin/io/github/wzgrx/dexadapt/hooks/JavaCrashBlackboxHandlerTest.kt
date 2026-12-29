package io.github.wzgrx.dexadapt.hooks

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

class JavaCrashBlackboxHandlerTest {
    private val preallocatedOom = OutOfMemoryError("preallocated-simulated-oom")

    @get:org.junit.Rule val temp = org.junit.rules.TemporaryFolder()

    private fun JavaCrashBlackboxHandler.assertOomPropagated(original: Throwable) =
        assertSame(preallocatedOom, assertThrows(OutOfMemoryError::class.java) { uncaughtException(Thread.currentThread(), original) })

    private fun createHandler(
        initialPrev: Thread.UncaughtExceptionHandler?,
        stack: ActiveHookStack? = null,
        quarantineStore: FeatureQuarantineStore? = null,
        breadcrumbProvider: () -> CrashGuard.Breadcrumb? = { null },
        onRecord: (JavaCrashBlackboxHandler.BlackboxRecord) -> Unit = {},
        clockMs: () -> Long = { 10_000L },
        holder: AtomicReference<Thread.UncaughtExceptionHandler?> = AtomicReference(initialPrev),
    ): Pair<JavaCrashBlackboxHandler, AtomicReference<Thread.UncaughtExceptionHandler?>> {
        val handler = JavaCrashBlackboxHandler(
            moduleClassLoader = javaClass.classLoader ?: ClassLoader.getSystemClassLoader(),
            activeStack = stack,
            quarantineStore = quarantineStore,
            recentBreadcrumbProvider = breadcrumbProvider,
            onBlackboxRecord = onRecord,
            clockMs = clockMs,
            getDefaultHandler = { holder.get() },
            setDefaultHandler = { holder.set(it) },
        )
        return handler to holder
    }

    @Test
    fun recordThrowsOom_originalDelivered() {
        val delivered = AtomicReference<Throwable?>()
        val prev = Thread.UncaughtExceptionHandler { _, e -> delivered.set(e) }
        val (handler, _) = createHandler(prev, onRecord = { throw preallocatedOom })
        handler.install()
        val original = IllegalStateException("host-boom")
        handler.assertOomPropagated(original)
        assertSame(original, delivered.get())
    }

    @Test
    fun clockThrowsOom_originalDelivered() {
        val delivered = AtomicReference<Throwable?>()
        val prev = Thread.UncaughtExceptionHandler { _, e -> delivered.set(e) }
        val (handler, _) = createHandler(prev, clockMs = { throw preallocatedOom })
        handler.install()
        val original = RuntimeException("clock-oom-boom")
        handler.assertOomPropagated(original)
        assertSame(original, delivered.get())
    }

    @Test
    fun breadcrumbThrowsOom_originalDelivered() {
        val delivered = AtomicReference<Throwable?>()
        val prev = Thread.UncaughtExceptionHandler { _, e -> delivered.set(e) }
        val (handler, _) = createHandler(prev, breadcrumbProvider = { throw preallocatedOom })
        handler.install()
        val original = RuntimeException("crumb-oom-boom")
        handler.assertOomPropagated(original)
        assertSame(original, delivered.get())
    }

    @Test
    fun quarantineThrowsOom_originalDelivered() {
        val delivered = AtomicReference<Throwable?>()
        val prev = Thread.UncaughtExceptionHandler { _, e -> delivered.set(e) }
        val tmpDir = Files.createTempDirectory("da20-03-q").toFile()
        try {
            val store = FeatureQuarantineStore(File(tmpDir, "q.json"), clockMs = { throw preallocatedOom })
            val stack = ActiveHookStack()
            val tok = stack.push("feat.a", "sym.a")
            val holder = AtomicReference<Thread.UncaughtExceptionHandler?>(prev)
            val handler = JavaCrashBlackboxHandler(
                moduleClassLoader = javaClass.classLoader ?: ClassLoader.getSystemClassLoader(),
                activeStack = stack,
                quarantineStore = store,
                onBlackboxRecord = { throw preallocatedOom },
                clockMs = { 10_000L },
                getDefaultHandler = { holder.get() },
                setDefaultHandler = { holder.set(it) },
            )
            handler.install()
            val original = IllegalStateException("quarantine-oom-boom")
            try {
                handler.assertOomPropagated(original)
            } finally {
                stack.pop(tok)
            }
            assertSame(original, delivered.get())
        } finally {
            tmpDir.deleteRecursively()
        }
    }

    @Test
    fun handlerStateInitializationFails_originalDelivered() {
        val delivered = AtomicReference<Throwable?>()
        val prev = Thread.UncaughtExceptionHandler { _, e -> delivered.set(e) }
        val (handler, _) = createHandler(prev)
        handler.testPhaseStore = object : JavaCrashBlackboxHandler.PhaseStore {
            override fun get(): Int = throw preallocatedOom
            override fun set(phase: Int) = throw preallocatedOom
            override fun remove() = throw preallocatedOom
        }
        handler.install()
        val original = IllegalArgumentException("thread-local-oom")
        handler.assertOomPropagated(original)
        assertSame(original, delivered.get())
    }

    @Test
    fun originalOom_skipsHeavyRecording() {
        val delivered = AtomicReference<Throwable?>()
        val prev = Thread.UncaughtExceptionHandler { _, e -> delivered.set(e) }
        val clockCalls = AtomicInteger(0)
        val breadcrumbCalls = AtomicInteger(0)
        val recordCalls = AtomicInteger(0)
        val (handler, _) = createHandler(
            initialPrev = prev,
            clockMs = { clockCalls.incrementAndGet().toLong() },
            breadcrumbProvider = {
                breadcrumbCalls.incrementAndGet()
                null
            },
            onRecord = { recordCalls.incrementAndGet() },
        )
        handler.install()
        handler.uncaughtException(Thread.currentThread(), preallocatedOom)
        assertSame(preallocatedOom, delivered.get())
        assertEquals("原异常为 OOM 时不得执行 clock 采样", 0, clockCalls.get())
        assertEquals("原异常为 OOM 时不得执行面包屑采样", 0, breadcrumbCalls.get())
        assertEquals("原异常为 OOM 时不得执行黑匣子记录回调", 0, recordCalls.get())
    }

    @Test
    fun delegateThrows_notInvokedTwice() {
        val delegateCalls = AtomicInteger(0)
        val delegateBoom = IllegalStateException("delegate-failed")
        val prev = Thread.UncaughtExceptionHandler { _, _ ->
            delegateCalls.incrementAndGet()
            throw delegateBoom
        }
        val (handler, _) = createHandler(prev)
        handler.install()
        handler.uncaughtException(Thread.currentThread(), RuntimeException("orig"))
        assertEquals("代理抛出异常后禁止重复调用同一代理", 1, delegateCalls.get())
    }

    @Test
    fun failingDelegateFallsBackAndUninstalledReferenceOnlyForwards() {
        val stack = ActiveHookStack()
        val store = FeatureQuarantineStore(temp.newFile(), strikesToQuarantine = 1)
        val delivered = mutableListOf<Throwable>()
        val prev = Thread.UncaughtExceptionHandler { _, e -> delivered += e }
        val events = mutableListOf<String>()
        val (handler, holder) = createHandler(prev, stack, store, onRecord = { events += "记录" })
        handler.install()
        holder.set(Thread.UncaughtExceptionHandler { _, _ -> events += "委派"; error("委派故障") })
        assertTrue(handler.ensureTopOfChain())
        val first = IllegalStateException()
        handler.uncaughtException(Thread.currentThread(), first)
        assertSame(first, delivered.single())
        handler.uninstall()
        val second = IllegalArgumentException()
        stack.withFrame("f", "s") { handler.uncaughtException(Thread.currentThread(), second) }
        assertEquals(listOf(first, second), delivered)
        assertEquals(listOf("记录", "委派"), events)
        assertFalse(store.isQuarantined("f", 10_000L))
    }

    @Test
    fun delegateReenters_recordedOnce() {
        val fallbackCalls = AtomicInteger(0)
        val recordCalls = AtomicInteger(0)
        val initialPrev = Thread.UncaughtExceptionHandler { _, _ -> fallbackCalls.incrementAndGet() }
        val holder = AtomicReference<Thread.UncaughtExceptionHandler?>(initialPrev)
        val (handler, _) = createHandler(initialPrev, onRecord = { recordCalls.incrementAndGet() }, holder = holder)
        handler.install()
        // 第三方代理在回调中错误地重入 handler
        val thirdParty = Thread.UncaughtExceptionHandler { t, e -> handler.uncaughtException(t, e) }
        holder.set(thirdParty)
        assertTrue(handler.ensureTopOfChain())

        handler.uncaughtException(Thread.currentThread(), RuntimeException("reenter"))
        assertEquals("代理重入必须仅记录一次黑匣子", 1, recordCalls.get())
        assertEquals("代理重入应转交最初前任一次", 1, fallbackCalls.get())
    }

    @Test
    fun fallbackReenters_recursionBounded() {
        val fallbackCalls = AtomicInteger(0)
        val recordCalls = AtomicInteger(0)
        lateinit var handler: JavaCrashBlackboxHandler
        val loopingInitial = Thread.UncaughtExceptionHandler { t, e ->
            fallbackCalls.incrementAndGet()
            handler.uncaughtException(t, e)
        }
        val holder = AtomicReference<Thread.UncaughtExceptionHandler?>(loopingInitial)
        handler = createHandler(loopingInitial, onRecord = { recordCalls.incrementAndGet() }, holder = holder).first
        handler.install()
        val loopingThirdParty = Thread.UncaughtExceptionHandler { t, e ->
            handler.uncaughtException(t, e)
        }
        holder.set(loopingThirdParty)
        assertTrue(handler.ensureTopOfChain())

        handler.uncaughtException(Thread.currentThread(), RuntimeException("double-loop"))
        assertEquals(1, recordCalls.get())
        assertEquals("最初前任也回流时递归必须有界终止", 1, fallbackCalls.get())
    }

    @Test
    fun concurrentCrash_threadsRemainIndependent() {
        val deliveredCount = AtomicInteger(0)
        val recordCount = AtomicInteger(0)
        val prev = Thread.UncaughtExceptionHandler { _, _ -> deliveredCount.incrementAndGet() }
        val (handler, _) = createHandler(prev, onRecord = { recordCount.incrementAndGet() })
        handler.install()
        val start = CountDownLatch(1)
        val done = CountDownLatch(4)
        repeat(4) { idx ->
            Thread({
                start.await()
                handler.uncaughtException(Thread.currentThread(), RuntimeException("crash-$idx"))
                done.countDown()
            }, "crash-worker-$idx").start()
        }
        start.countDown()
        assertTrue(done.await(5, TimeUnit.SECONDS))
        assertEquals(4, deliveredCount.get())
        assertEquals(4, recordCount.get())
    }

    @Test
    fun installEnsureUninstall_preservesDocumentedContract() {
        val initialPrev = Thread.UncaughtExceptionHandler { _, _ -> }
        val holder = AtomicReference<Thread.UncaughtExceptionHandler?>(initialPrev)
        val (handler, _) = createHandler(initialPrev, holder = holder)
        handler.install()
        assertSame(handler, holder.get())
        assertFalse(handler.ensureTopOfChain())

        // 第三方接管后，ensureTopOfChain 重新置顶
        val bugly = Thread.UncaughtExceptionHandler { _, _ -> }
        holder.set(bugly)
        assertTrue(handler.ensureTopOfChain())
        assertSame(handler, holder.get())

        // 若被第三方再次接管后调用 uninstall，不得覆盖后来者
        val laterSdk = Thread.UncaughtExceptionHandler { _, _ -> }
        holder.set(laterSdk)
        handler.uninstall()
        assertSame("卸载不得覆盖后来接管的第三方处理器", laterSdk, holder.get())

        // 自己位于栈顶时卸载应恢复最初前任
        holder.set(initialPrev)
        handler.install()
        assertSame(handler, holder.get())
        handler.uninstall()
        assertSame(initialPrev, holder.get())
    }

    @Test
    fun indirectDexAdaptChainLoop_detectedByContainsSelf() {
        val base = Thread.UncaughtExceptionHandler { _, _ -> }
        val holder = AtomicReference<Thread.UncaughtExceptionHandler?>(base)
        val (h1, _) = createHandler(base, holder = holder)
        val (h2, _) = createHandler(base, holder = holder)
        h1.install()
        h2.install() // h2.delegate == h1
        // h1 重新置顶时应识别 h2 -> h1 环路，避免把 h2 设为 h1 的 delegate
        assertTrue(h1.ensureTopOfChain())
        assertFalse(h1.dispatchState.delegate === h2)
    }

    @Test
    fun threadName_isRedactedInBlackboxRecord() {
        val captured = AtomicReference<JavaCrashBlackboxHandler.BlackboxRecord?>()
        val prev = Thread.UncaughtExceptionHandler { _, _ -> }
        val (handler, _) = createHandler(prev, onRecord = { captured.set(it) })
        handler.install()
        val t = Thread("worker-token=secret999-email=a@b.com")
        handler.uncaughtException(t, IllegalStateException("fail"))
        val rec = requireNotNull(captured.get())
        assertFalse(rec.threadName.contains("secret999"))
        assertFalse(rec.threadName.contains("a@b.com"))
    }

    @Test
    fun phaseStorePersistentOomWithLateDelegate_noInfiniteRecursionAndForwardsInitial() {
        val initialCalls = AtomicInteger(0)
        val lateDelegateCalls = AtomicInteger(0)
        val delivered = AtomicReference<Throwable?>()
        val initialPrev = Thread.UncaughtExceptionHandler { _, e ->
            initialCalls.incrementAndGet()
            delivered.set(e)
        }
        val holder = AtomicReference<Thread.UncaughtExceptionHandler?>(initialPrev)
        val (handler, _) = createHandler(initialPrev, holder = holder)
        handler.install()

        // 模拟后安装的第三方代理 D 保留 H 为前任
        val lateDelegate = Thread.UncaughtExceptionHandler { t, e ->
            lateDelegateCalls.incrementAndGet()
            handler.uncaughtException(t, e)
        }
        holder.set(lateDelegate)
        assertTrue(handler.ensureTopOfChain())

        // 持续抛出 OOM 的相位存储：不得反复保持 IDLE 造成 H -> D -> H 无限回流
        handler.testPhaseStore = object : JavaCrashBlackboxHandler.PhaseStore {
            override fun get(): Int = throw preallocatedOom
            override fun set(phase: Int) = throw preallocatedOom
            override fun remove() = throw preallocatedOom
        }

        val original = IllegalStateException("persistent-tl-oom")
        handler.assertOomPropagated(original)
        assertEquals("相位存储不可用时应直接转发可信最初前任一次", 1, initialCalls.get())
        assertEquals("相位存储不可用时不得重新进入后装代理链造成无限回流", 0, lateDelegateCalls.get())
        assertSame(original, delivered.get())
    }

    @Test
    fun originalVme_neverTouchesPhaseStoreAndBreaksLoop() {
        val phaseCalls = AtomicInteger(0)
        val initialCalls = AtomicInteger(0)
        lateinit var handler: JavaCrashBlackboxHandler
        val loopingInitial = Thread.UncaughtExceptionHandler { t, e ->
            initialCalls.incrementAndGet()
            handler.uncaughtException(t, e)
        }
        val holder = AtomicReference<Thread.UncaughtExceptionHandler?>(loopingInitial)
        handler = createHandler(loopingInitial, holder = holder).first
        handler.testPhaseStore = object : JavaCrashBlackboxHandler.PhaseStore {
            override fun get(): Int {
                phaseCalls.incrementAndGet()
                return 0
            }
            override fun set(phase: Int) {
                phaseCalls.incrementAndGet()
            }
            override fun remove() {
                phaseCalls.incrementAndGet()
            }
        }
        handler.install()

        handler.uncaughtException(Thread.currentThread(), preallocatedOom)
        assertEquals("VME 最小路径严禁访问可能分配的 ThreadLocal / PhaseStore", 0, phaseCalls.get())
        assertEquals("VME 最小路径遇前任回流必须零分配单跳终止", 1, initialCalls.get())
    }

    @Test
    fun nullInitial_lateDelegate_phaseReadOom_forwardsOriginal() {
        val lateDelegateCalls = AtomicInteger(0)
        val delivered = AtomicReference<Throwable?>()
        val holder = AtomicReference<Thread.UncaughtExceptionHandler?>(null)
        val (handler, _) = createHandler(initialPrev = null, holder = holder)
        handler.install()

        lateinit var lateDelegate: Thread.UncaughtExceptionHandler
        lateDelegate = Thread.UncaughtExceptionHandler { t, e ->
            lateDelegateCalls.incrementAndGet()
            delivered.set(e)
            // 故意模拟后装代理回流 handler，验证零分配线程槽守卫单跳拦截
            handler.uncaughtException(t, e)
        }
        holder.set(lateDelegate)
        assertTrue(handler.ensureTopOfChain())

        handler.testPhaseStore = object : JavaCrashBlackboxHandler.PhaseStore {
            override fun get(): Int = throw preallocatedOom
            override fun set(phase: Int) = throw preallocatedOom
            override fun remove() = throw preallocatedOom
        }

        val original = IllegalStateException("null-initial-read-oom")
        handler.assertOomPropagated(original)
        assertSame("initial 为空且 readPhase OOM 时必须转发给后装 primaryDelegate", original, delivered.get())
        assertEquals("经零分配线程环路守卫后装代理必须仅调用一次", 1, lateDelegateCalls.get())
    }

    @Test
    fun nullInitial_lateDelegate_phaseWriteOom_forwardsOriginal() {
        val lateDelegateCalls = AtomicInteger(0)
        val delivered = AtomicReference<Throwable?>()
        val holder = AtomicReference<Thread.UncaughtExceptionHandler?>(null)
        val (handler, _) = createHandler(initialPrev = null, holder = holder)
        handler.install()

        val lateDelegate = Thread.UncaughtExceptionHandler { t, e ->
            lateDelegateCalls.incrementAndGet()
            delivered.set(e)
            handler.uncaughtException(t, e)
        }
        holder.set(lateDelegate)
        assertTrue(handler.ensureTopOfChain())

        // 模拟 PHASE_RECORDING 写入成功、但 PHASE_FORWARDING 写入抛 OOM 的路径
        val phaseBox = AtomicInteger(0)
        handler.testPhaseStore = object : JavaCrashBlackboxHandler.PhaseStore {
            override fun get(): Int = phaseBox.get()
            override fun set(phase: Int) {
                if (phase == 2) throw preallocatedOom
                phaseBox.set(phase)
            }
            override fun remove() {
                phaseBox.set(0)
            }
        }

        val original = IllegalArgumentException("null-initial-write-oom")
        handler.assertOomPropagated(original)
        assertSame("initial 为空且 writePhase(FORWARDING) OOM 时必须转发给后装 primaryDelegate", original, delivered.get())
        assertEquals("经零分配线程环路守卫后装代理必须仅调用一次", 1, lateDelegateCalls.get())
    }

    @Test
    fun minimalForward_slotExhaustion_doesNotRecurse() {
        val allSlotsEntered = CountDownLatch(16)
        val releaseSlots = CountDownLatch(1)
        val extraThreadCalls = AtomicInteger(0)
        val extraThreadError = AtomicReference<Throwable?>()
        val extraThreadRef = AtomicReference<Thread?>()
        lateinit var handler: JavaCrashBlackboxHandler
        val loopingInitial = Thread.UncaughtExceptionHandler { t, e ->
            if (t === extraThreadRef.get()) {
                extraThreadCalls.incrementAndGet()
                handler.uncaughtException(t, e)
            } else {
                allSlotsEntered.countDown()
                val _ = releaseSlots.await(5, TimeUnit.SECONDS)
            }
        }
        val holder = AtomicReference<Thread.UncaughtExceptionHandler?>(loopingInitial)
        handler = createHandler(loopingInitial, holder = holder).first
        handler.install()

        val blockers = (0 until 16).map { idx ->
            Thread({
                handler.uncaughtException(Thread.currentThread(), preallocatedOom)
            }, "minimal-slot-blocker-$idx").apply { start() }
        }
        try {
            assertTrue("16 个预分配槽位应全部被占用", allSlotsEntered.await(5, TimeUnit.SECONDS))
            val extraDone = CountDownLatch(1)
            val extra = Thread({
                try {
                    handler.uncaughtException(Thread.currentThread(), preallocatedOom)
                } catch (t: Throwable) {
                    extraThreadError.set(t)
                } finally {
                    extraDone.countDown()
                }
            }, "minimal-slot-extra")
            extraThreadRef.set(extra)
            extra.start()
            assertTrue("槽位耗尽时最小转发路径必须有界返回，不得陷入无限递归", extraDone.await(5, TimeUnit.SECONDS))
            assertEquals("槽位耗尽时不得抛出 StackOverflowError 或其他异常", null, extraThreadError.get())
            assertEquals("槽位耗尽时 fail-closed 不触发无守卫递归调用", 0, extraThreadCalls.get())
        } finally {
            releaseSlots.countDown()
            blockers.forEach { it.join(5_000L) }
        }
    }
}
