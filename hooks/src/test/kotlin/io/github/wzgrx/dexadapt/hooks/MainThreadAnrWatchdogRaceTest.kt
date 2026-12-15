package io.github.wzgrx.dexadapt.hooks

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

class MainThreadAnrWatchdogRaceTest {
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
        lateinit var wd: MainThreadAnrWatchdog
        wd = MainThreadAnrWatchdog(
            warnThresholdMs = 100L,
            anrThresholdMs = 200L,
            clockMs = now::get,
            isDebuggerConnected = { false },
            mainThreadProvider = {
                // 采集阶段切到后台：不得发出告警
                wd.onForegroundChanged(false)
                Thread.currentThread()
            },
            postToMainThread = { true },
            onAnrCaptured = { events += it },
        )
        wd.onForegroundChanged(true)
        assertNull(wd.tickOnce()) // 发探针
        now.addAndGet(300L)
        assertNull(wd.tickOnce())
        assertTrue(events.isEmpty())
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
