package io.github.wzgrx.dexadapt.hooks

import io.github.wzgrx.dexadapt.hooks.stealth.StealthHookInstaller
import io.github.wzgrx.dexadapt.runtime.stealth.StackTraceSanitizer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

class MainThreadAnrWatchdogRaceTest {
    @get:Rule
    val temp = TemporaryFolder()

    @Test
    fun mainThreadPosterReusesOneHandlerForAcknowledgedProbes() {
        var creations = 0
        var posts = 0
        val post = MainThreadAnrWatchdog.cachedMainThreadPoster {
            creations++
            { task: Runnable ->
                posts++
                task.run()
                true
            }
        }
        val wd = MainThreadAnrWatchdog(isDebuggerConnected = { false }, postToMainThread = post)
        assertEquals(0, creations)
        wd.onForegroundChanged(true)
        repeat(3) { assertNull(wd.tickOnce()) }
        assertEquals(3, posts)
        assertEquals(1, creations)
    }

    @Test
    fun handlesCloseAndFailedBatchRollsBackInReverse() {
        val policy = StealthHookInstaller.Policy(StackTraceSanitizer())
        val closed = mutableListOf<Int>()
        var installed = 0
        val handles = StealthHookInstaller.installAllHandles(policy) { _, _ ->
            val id = ++installed
            AutoCloseable { closed += id }
        }
        assertTrue(installed > 2)
        assertEquals(StealthHookInstaller.install(policy) { _, _ -> }, handles.size)
        handles.asReversed().forEach { it.close() }
        assertEquals((installed downTo 1).toList(), closed)

        val recorder = SafeHook.InstallRecorder()
        recorder.record { closed += 0 }
        closed.clear()
        installed = 0
        val _ = assertThrows(IllegalStateException::class.java) {
            val _ = StealthHookInstaller.installAllHandles(policy, recorder) { _, _ ->
                val id = ++installed
                if (id == 3) error("第三项安装失败")
                AutoCloseable { closed += id }
            }
        }
        assertEquals(listOf(2, 1), closed)
        recorder.uninstallAll()
        assertEquals(listOf(2, 1, 0), closed)
    }

    @Test
    fun closeDuringPost_noStaleEmission() {
        val now = AtomicLong(1_000L)
        val events = ArrayList<MainThreadAnrWatchdog.AnrEvent>()
        lateinit var wd: MainThreadAnrWatchdog
        wd = MainThreadAnrWatchdog(
            warnThresholdMs = 100L,
            anrThresholdMs = 200L,
            clockMs = now::get,
            isDebuggerConnected = { false },
            mainThreadProvider = { Thread.currentThread() },
            postToMainThread = {
                wd.close()
                true
            },
            onAnrCaptured = { events += it },
        )
        wd.onForegroundChanged(true)
        assertNull(wd.tickOnce())
        now.addAndGet(500L)
        assertNull(wd.tickOnce())
        assertTrue(events.isEmpty())
    }

    @Test
    fun backgroundDuringCapture_noStaleEmission() {
        val now = AtomicLong(1_000L)
        val events = ArrayList<MainThreadAnrWatchdog.AnrEvent>()
        val stack = ActiveHookStack()
        val store = FeatureQuarantineStore(temp.newFile(), strikesToQuarantine = 1)
        val recorder = BlackBoxFlightRecorder(temp.newFolder(), "main", clockMs = now::get)
        lateinit var wd: MainThreadAnrWatchdog
        wd = MainThreadAnrWatchdog(
            moduleClassLoader = javaClass.classLoader,
            activeStack = stack,
            quarantineStore = store,
            flightRecorder = recorder,
            warnThresholdMs = 100L,
            anrThresholdMs = 200L,
            clockMs = now::get,
            isDebuggerConnected = { false },
            mainThreadProvider = {
                // 采集阶段切后台又回前台，旧探针仍须作废。
                if (now.get() == 1_300L) {
                    wd.onForegroundChanged(false)
                    wd.onForegroundChanged(true)
                }
                Thread.currentThread()
            },
            postToMainThread = { true },
            onAnrCaptured = { events += it },
        )
        wd.onForegroundChanged(true)
        assertNull(wd.tickOnce())
        stack.withFrame("f", "s") {
            now.addAndGet(300L)
            assertNull(wd.tickOnce())
            assertTrue(events.isEmpty())
            assertFalse(store.isQuarantined("f", now.get()))
            assertFalse(recorder.anrBlackboxFile.exists())
            assertNull(wd.tickOnce())
            now.addAndGet(300L)
            assertTrue(wd.tickOnce()?.quarantinedNow == true)
            assertTrue(store.isQuarantined("f", now.get()))
            assertEquals(1, recorder.anrBlackboxFile.readLines().size)
        }
    }

    @Test
    fun backgroundFromBlackboxCallback_stopsFurtherWrites() {
        val now = AtomicLong(0L)
        lateinit var wd: MainThreadAnrWatchdog
        val recorder = BlackBoxFlightRecorder(temp.newFolder(), "main", onPermissions = {
            wd.onForegroundChanged(false)
        })
        wd = MainThreadAnrWatchdog(
            flightRecorder = recorder,
            clockMs = now::get,
            isDebuggerConnected = { false },
            mainThreadProvider = { Thread.currentThread() },
            postToMainThread = { true },
        )
        wd.onForegroundChanged(true)
        assertNull(wd.tickOnce())
        now.set(MainThreadAnrWatchdog.DEFAULT_ANR_THRESHOLD_MS)
        assertNull(wd.tickOnce())
        assertTrue(recorder.anrBlackboxFile.isFile)
        assertFalse(recorder.currentFlightFile.exists())
        assertTrue(recorder.snapshotBreadcrumbs().isEmpty())
    }

    @Test
    fun ackImmediatelyBeforeEmission_noFalsePositive() {
        val now = AtomicLong(1_000L)
        val events = ArrayList<MainThreadAnrWatchdog.AnrEvent>()
        val pendingAck = AtomicReference<Runnable?>()
        val wd = MainThreadAnrWatchdog(
            warnThresholdMs = 100L,
            anrThresholdMs = 200L,
            clockMs = now::get,
            isDebuggerConnected = { false },
            mainThreadProvider = {
                // 在发射前主线程刚好确认了探针：绝不可误报 ANR
                pendingAck.get()?.run()
                Thread.currentThread()
            },
            postToMainThread = { r ->
                pendingAck.set(r)
                true
            },
            onAnrCaptured = { events += it },
        )
        wd.onForegroundChanged(true)
        assertNull(wd.tickOnce())
        now.addAndGet(300L)
        assertNull(wd.tickOnce())
        assertTrue(events.isEmpty())
    }

    @Test
    fun criticalEmittedOncePerProbe() {
        val now = AtomicLong(1_000L)
        val events = ArrayList<MainThreadAnrWatchdog.AnrEvent>()
        val wd = MainThreadAnrWatchdog(
            warnThresholdMs = 100L,
            anrThresholdMs = 200L,
            clockMs = now::get,
            isDebuggerConnected = { false },
            mainThreadProvider = { Thread.currentThread() },
            postToMainThread = { true },
            onAnrCaptured = { events += it },
        )
        wd.onForegroundChanged(true)
        assertNull(wd.tickOnce())
        now.addAndGet(150L)
        assertEquals(MainThreadAnrWatchdog.Severity.ANR_WARNING, wd.tickOnce()?.severity)
        assertNull(wd.tickOnce())
        now.addAndGet(100L)
        assertEquals(MainThreadAnrWatchdog.Severity.ANR_CRITICAL, wd.tickOnce()?.severity)
        now.addAndGet(500L)
        assertNull("同一阻塞周期 CRITICAL 至多发射一次", wd.tickOnce())
        assertEquals(2, events.size)
    }

    @Test
    fun interruptDuringPost_pendingClearedAndPropagates() {
        val now = AtomicLong(1_000L)
        val failure = AtomicReference<Throwable?>()
        val t = Thread({
            try {
                var throwOnFirst = true
                val wd = MainThreadAnrWatchdog(
                    warnThresholdMs = 100L,
                    anrThresholdMs = 200L,
                    clockMs = now::get,
                    isDebuggerConnected = { false },
                    mainThreadProvider = { Thread.currentThread() },
                    postToMainThread = {
                        if (throwOnFirst) {
                            throwOnFirst = false
                            throw InterruptedException("post-interrupted")
                        }
                        true
                    },
                )
                wd.onForegroundChanged(true)
                var caught = false
                try {
                    val _ = wd.tickOnce()
                } catch (_: InterruptedException) {
                    caught = true
                }
                assertTrue("投递期间中断必须传播", caught)
                assertTrue(Thread.currentThread().isInterrupted)
                // 清除测试线程中断位后推进时间，不应因残留旧探针误报 ANR
                val _ = Thread.interrupted()
                now.addAndGet(500L)
                assertNull("中断时已清空 pendingProbe，不得误发 ANR", wd.tickOnce())
            } catch (e: Throwable) {
                failure.set(e)
            }
        }, "wd-post-int")
        t.start()
        t.join(5_000L)
        failure.get()?.let { throw it }
    }

    @Test
    fun interruptDuringTick_workerExits() {
        val postEntered = CountDownLatch(1)
        val ticks = AtomicInteger(0)
        val wd = MainThreadAnrWatchdog(
            warnThresholdMs = 100L,
            anrThresholdMs = 200L,
            pollIntervalMs = 10L,
            isDebuggerConnected = { false },
            mainThreadProvider = { Thread.currentThread() },
            postToMainThread = {
                ticks.incrementAndGet()
                postEntered.countDown()
                throw InterruptedException("tick-stop")
            },
        )
        wd.start(initiallyForeground = true)
        assertTrue(postEntered.await(5, TimeUnit.SECONDS))
        Thread.sleep(60L)
        val snapshot = ticks.get()
        Thread.sleep(60L)
        assertEquals("tickOnce 抛 InterruptedException 后工作线程必须退出，不再继续循环", snapshot, ticks.get())
        wd.close()
        wd.close() // 幂等
    }

    @Test
    fun background_hasNoPeriodicWakeupsAndCloseRepeatedlyIdempotent() {
        val posts = AtomicInteger(0)
        val wd = MainThreadAnrWatchdog(
            warnThresholdMs = 50L,
            anrThresholdMs = 100L,
            pollIntervalMs = 10L,
            isDebuggerConnected = { false },
            mainThreadProvider = { Thread.currentThread() },
            postToMainThread = {
                posts.incrementAndGet()
                true
            },
        )
        wd.start(initiallyForeground = false)
        Thread.sleep(80L)
        assertEquals("后台态必须保持 0 唤醒", 0, posts.get())
        wd.close()
        wd.close()
        assertFalse(Thread.currentThread().isInterrupted)
    }

    @Test
    fun foregroundEpochChanged_oldAckIgnored() {
        val now = AtomicLong(1_000L)
        val acks = Collections.synchronizedList(ArrayList<Runnable>())
        val wd = MainThreadAnrWatchdog(
            warnThresholdMs = 100L,
            anrThresholdMs = 200L,
            clockMs = now::get,
            isDebuggerConnected = { false },
            mainThreadProvider = { Thread.currentThread() },
            postToMainThread = { r ->
                acks += r
                true
            },
        )
        wd.onForegroundChanged(true)
        assertNull(wd.tickOnce()) // epoch 1 探针
        wd.onForegroundChanged(false) // epoch 2
        wd.onForegroundChanged(true)  // epoch 3
        assertNull(wd.tickOnce()) // epoch 3 探针
        // 旧 epoch 1 的 ack 迟到，不影响 epoch 3 探针阻塞判定
        acks[0].run()
        now.addAndGet(150L)
        assertEquals(MainThreadAnrWatchdog.Severity.ANR_WARNING, wd.tickOnce()?.severity)
    }
}
