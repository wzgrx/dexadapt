package io.github.wzgrx.dexadapt.runtime

import io.github.wzgrx.dexadapt.runtime.stealth.AdSdkSensorClassifier
import io.github.wzgrx.dexadapt.runtime.stealth.EnvironmentConcealmentPolicy
import io.github.wzgrx.dexadapt.runtime.stealth.StackTraceSanitizer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executor
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

class V022RuntimeAutoAdaptAndStealthTest {

    @Test
    fun autoAdaptCoordinatorCoalescesBurstsAndRecoversAfterFailure() {
        val exec = Executors.newSingleThreadExecutor()
        try {
            val failures = ArrayList<Pair<String, String>>()
            val coord = AutoAdaptCoordinator(exec) { key, err ->
                synchronized(failures) {
                    failures.add(key to (err.message ?: err.javaClass.simpleName))
                }
            }
            val started = CountDownLatch(1)
            val unblock = CountDownLatch(1)
            val doneReplay = CountDownLatch(1)
            val steps = ArrayList<Int>()

            assertTrue(
                coord.submit("kuwo") {
                    started.countDown()
                    assertTrue(unblock.await(5, TimeUnit.SECONDS))
                    synchronized(steps) { steps.add(1) }
                    throw IllegalStateException("first_scan_failed")
                },
            )
            assertTrue(started.await(5, TimeUnit.SECONDS))
            // 运行中连续投递两次升级请求：仅保留最后一次（step 3）
            assertTrue(coord.submit("kuwo") { synchronized(steps) { steps.add(2) } })
            assertTrue(
                coord.submit("kuwo") {
                    synchronized(steps) { steps.add(3) }
                    doneReplay.countDown()
                },
            )
            assertEquals(setOf("kuwo"), coord.pendingReplayKeys())

            unblock.countDown()
            assertTrue(doneReplay.await(5, TimeUnit.SECONDS))
            // 等待单线程执行器排空 finally 释放槽位屏障，证明真正恢复空闲（而非走合并路径）
            val barrier = CountDownLatch(1)
            exec.execute { barrier.countDown() }
            assertTrue(barrier.await(5, TimeUnit.SECONDS))
            assertEquals(0, coord.activeTargetCount)
            assertEquals(listOf(1, 3), synchronized(steps) { steps.toList() })
            assertEquals(listOf("kuwo" to "first_scan_failed"), synchronized(failures) { failures.toList() })

            // 失败与重放收尾后，下一轮全新升级必须走全新槽位派发并正常完成
            val afterRecovery = CountDownLatch(1)
            assertTrue(coord.submit("kuwo") { afterRecovery.countDown() })
            assertTrue(afterRecovery.await(5, TimeUnit.SECONDS))
            val barrier2 = CountDownLatch(1)
            exec.execute { barrier2.countDown() }
            assertTrue(barrier2.await(5, TimeUnit.SECONDS))
            assertEquals(0, coord.activeTargetCount)
        } finally {
            exec.shutdownNow()
        }
    }

    @Test
    fun autoAdaptCoordinatorTrampolinePreventsInlineStackOverflowAndHandlesRejection() {
        val inlineExec = Executor { it.run() }
        val runs = AtomicInteger(0)
        val coord = AutoAdaptCoordinator(inlineExec)

        fun selfResubmit() {
            val n = runs.incrementAndGet()
            if (n < 2500) {
                coord.submit("xhs", ::selfResubmit)
            }
        }

        assertTrue(coord.submit("xhs", ::selfResubmit))
        assertEquals(2500, runs.get())
        assertEquals(0, coord.activeTargetCount)

        // P1-04: 2500 次连续【不同 targetKey】在同步直跑执行器内嵌套提交也不得发生 StackOverflowError
        val crossKeyRuns = AtomicInteger(0)
        fun crossKeyChain(idx: Int) {
            crossKeyRuns.incrementAndGet()
            if (idx < 2500) {
                assertTrue(coord.submit("target-$idx") { crossKeyChain(idx + 1) })
            }
        }
        assertTrue(coord.submit("target-0") { crossKeyChain(1) })
        assertEquals(2500, crossKeyRuns.get())
        assertEquals(0, coord.activeTargetCount)

        val rejectingSettled = AtomicInteger(0)
        val rejecting = AutoAdaptCoordinator(Executor { throw RejectedExecutionException("busy") })
        assertFalse(rejecting.submit("bili", onSettled = { rejectingSettled.incrementAndGet() }) {})
        assertEquals("派发拒绝时也必须恰好触发一次 onSettled", 1, rejectingSettled.get())
        assertEquals(0, rejecting.activeTargetCount)
    }

    @Test
    fun autoAdaptCoordinatorHandlesOnFailureAbortAndPreWorkerCancellationWithoutSlotLeak() {
        // P1-02: onFailure 抛出 CancellationException 时必须清理槽位，后续提交仍可正常执行
        val abortingCoord = AutoAdaptCoordinator(
            executor = Executor { it.run() },
            onFailure = { _, _ -> throw java.util.concurrent.CancellationException("abort_in_onFailure") },
        )
        val settled1 = AtomicInteger(0)
        var failureAbortPropagated = false
        try {
            abortingCoord.submit("kuwo", onSettled = { settled1.incrementAndGet() }) {
                throw IllegalStateException("task_boom")
            }
        } catch (_: java.util.concurrent.CancellationException) {
            failureAbortPropagated = true
        }
        assertTrue(failureAbortPropagated)
        assertEquals(1, settled1.get())
        assertEquals("onFailure 异常退出后不得残留单飞槽位", 0, abortingCoord.activeTargetCount)
        val recovered = AtomicInteger(0)
        assertTrue(abortingCoord.submit("kuwo") { recovered.incrementAndGet() })
        assertEquals(1, recovered.get())

        // P1-03: 执行器在进入 worker 之前抛出 CancellationException 必须原样重抛、释放槽位并结算 onSettled
        var throwOnDispatch = true
        val preCancelSettled = AtomicInteger(0)
        val preCancelCoord = AutoAdaptCoordinator(
            Executor { r ->
                if (throwOnDispatch) {
                    throw java.util.concurrent.CancellationException("executor_cancelled")
                }
                r.run()
            },
        )
        var preCancelCaught = false
        try {
            preCancelCoord.submit("sogou", onSettled = { preCancelSettled.incrementAndGet() }) {}
        } catch (_: java.util.concurrent.CancellationException) {
            preCancelCaught = true
        }
        assertTrue("派发前 CancellationException 不得被吞为 false", preCancelCaught)
        assertEquals(1, preCancelSettled.get())
        assertEquals(0, preCancelCoord.activeTargetCount)
        throwOnDispatch = false
        val postCancelRan = AtomicInteger(0)
        assertTrue(preCancelCoord.submit("sogou") { postCancelRan.incrementAndGet() })
        assertEquals(1, postCancelRan.get())

        // Round-3 P1-01: close() 期间首个任务的 onSettled 抛出 CancellationException 时，其余排队任务的 onSettled 仍必须全部执行
        val deferred = ArrayDeque<Runnable>()
        val closeCoord = AutoAdaptCoordinator(Executor { r -> deferred.addLast(r) })
        val secondSettled = AtomicInteger(0)
        assertTrue(
            closeCoord.submit("first", onSettled = { throw java.util.concurrent.CancellationException("settled_cancel") }) {},
        )
        assertTrue(
            closeCoord.submit("second", onSettled = { secondSettled.incrementAndGet() }) {},
        )
        var closeCancelCaught = false
        try {
            closeCoord.close()
        } catch (_: java.util.concurrent.CancellationException) {
            closeCancelCaught = true
        }
        assertTrue(closeCancelCaught)
        assertEquals("首个 onSettled 异常不得中断后续任务结算", 1, secondSettled.get())
    }

    @Test
    fun autoAdaptCoordinatorSupportsCrossKeyAwaitAndPropagatesCancellationAndErrorsCleanly() {
        // 1. 跨目标嵌套提交并等待完成（2 线程池下绝不死锁）
        val pool = Executors.newFixedThreadPool(2)
        try {
            val coord = AutoAdaptCoordinator(pool)
            val outerDone = CountDownLatch(1)
            assertTrue(
                coord.submit("targetA") {
                    val innerDone = CountDownLatch(1)
                    assertTrue(coord.submit("targetB") { innerDone.countDown() })
                    assertTrue("跨目标提交不得被当前线程本地队列阻塞", innerDone.await(3, TimeUnit.SECONDS))
                    outerDone.countDown()
                },
            )
            assertTrue(outerDone.await(5, TimeUnit.SECONDS))
        } finally {
            pool.shutdownNow()
        }

        // 2. 同步执行器内抛出 CancellationException 与 LinkageError 必须原样传播且不泄漏任何槽位
        val syncCoord = AutoAdaptCoordinator(Executor { it.run() })
        val bRan = AtomicInteger(0)
        var cancelledPropagated = false
        try {
            syncCoord.submit("cancelA") {
                assertTrue(syncCoord.submit("independentB") { bRan.incrementAndGet() })
                throw java.util.concurrent.CancellationException("cancelled_by_caller")
            }
        } catch (_: java.util.concurrent.CancellationException) {
            cancelledPropagated = true
        }
        assertTrue("同步执行器必须原样传播 CancellationException", cancelledPropagated)
        assertEquals(1, bRan.get())
        assertEquals(0, syncCoord.activeTargetCount)

        var linkagePropagated = false
        try {
            syncCoord.submit("errorA") {
                throw LinkageError("missing_symbol")
            }
        } catch (_: LinkageError) {
            linkagePropagated = true
        }
        assertTrue("非 VirtualMachineError 的 Error 也必须原样重抛且释放槽位", linkagePropagated)
        assertEquals(0, syncCoord.activeTargetCount)
    }

    @Test
    fun stackTraceSanitizerStripsHooksAndProtectsHostAndSystemFrames() {
        val sanitizer = StackTraceSanitizer(
            modulePrefixes = setOf("io.github.wzgrx.custommod"),
            protectedHostPrefixes = setOf("com.xingin.xhs", "tv.danmaku.bili"),
            moduleArtifactPaths = setOf("/data/app/~~abc/io.github.wzgrx.custommod-1/base.apk"),
        )
        val cleanFrames = arrayOf(
            StackTraceElement("com.xingin.xhs.feed.FeedController", "load", "FeedController.kt", 42),
            StackTraceElement("android.app.Activity", "performResume", "Activity.java", 8120),
        )
        // 无敏感帧时零拷贝返回原数组
        assertSame(cleanFrames, sanitizer.sanitizeStackTrace(cleanFrames))

        val mixed = arrayOf(
            cleanFrames[0],
            StackTraceElement("LSPHooker_abc123", "hook", "Unknown", 0),
            StackTraceElement("io.github.libxposed.api.XposedInterface", "proceed", "XposedInterface.java", 12),
            StackTraceElement("org.luckypray.dexkit.DexKitBridge", "create", "DexKitBridge.kt", 20),
            StackTraceElement("io.github.wzgrx.custommod.HookMain", "intercept", "HookMain.kt", 55),
            cleanFrames[1],
        )
        val sanitized = sanitizer.sanitizeStackTrace(mixed)
        assertEquals(2, sanitized.size)
        assertEquals("com.xingin.xhs.feed.FeedController", sanitized[0].className)
        assertEquals("android.app.Activity", sanitized[1].className)

        assertTrue(sanitizer.shouldHidePackage("org.lsposed.manager"))
        assertTrue(sanitizer.shouldHidePackage("io.github.wzgrx.custommod"))
        assertFalse(sanitizer.shouldHidePackage("com.xingin.xhs"))
        assertFalse(sanitizer.shouldHidePackage("android"))

        val rawMaps = """
            7a000000-7a001000 r-xp 00000000 /apex/com.android.art/lib64/libart.so
            7b000000-7b002000 r--p 00000000 /data/adb/lspd/framework/lspd.dex
            7c000000-7c003000 r--p 00000000 /data/app/~~abc/io.github.wzgrx.custommod-1/base.apk
        """.trimIndent()
        val cleanMaps = sanitizer.sanitizeProcLines(rawMaps)
        assertEquals("7a000000-7a001000 r-xp 00000000 /apex/com.android.art/lib64/libart.so", cleanMaps)
    }

    @Test
    fun adSdkSensorClassifierBlocksShakeAdsAndPreservesLegitimateSensors() {
        val adStack = listOf(
            "android.hardware.SensorManager",
            "com.bytedance.sdk.openadsdk.core.shake.ShakeHelper",
            "android.app.Activity",
        )
        assertTrue(
            AdSdkSensorClassifier.shouldBlockRegistration(
                sensorType = AdSdkSensorClassifier.TYPE_ACCELEROMETER,
                callerClassNames = adStack,
            ),
        )
        assertTrue(
            AdSdkSensorClassifier.shouldBlockRegistration(
                sensorType = AdSdkSensorClassifier.TYPE_GYROSCOPE,
                callerClassNames = listOf("com.kwad.sdk.core.view.TwistView"),
            ),
        )
        // 光线传感器（type=5）不属摇一摇运动传感器，恒放行
        assertFalse(
            AdSdkSensorClassifier.shouldBlockRegistration(
                sensorType = 5,
                callerClassNames = adStack,
            ),
        )
        // 正常播放器重力方向监听放行
        val playerStack = listOf("tv.danmaku.bili.player.OrientationController")
        assertFalse(
            AdSdkSensorClassifier.shouldBlockRegistration(
                sensorType = AdSdkSensorClassifier.TYPE_ACCELEROMETER,
                callerClassNames = playerStack,
            ),
        )
        // 严格模式仍遵守豁免前缀，且单次消费 Iterable 仅允许遍历一次
        val consumed = AtomicInteger(0)
        val singleUseIterable = Iterable {
            check(consumed.incrementAndGet() == 1) { "Iterable 不得被重复遍历" }
            playerStack.iterator()
        }
        assertFalse(
            AdSdkSensorClassifier.shouldBlockRegistration(
                sensorType = AdSdkSensorClassifier.TYPE_ACCELEROMETER,
                callerClassNames = singleUseIterable,
                strictBlockAllMotion = true,
                exemptPrefixes = setOf("tv.danmaku.bili.player"),
            ),
        )
        assertEquals(1, consumed.get())
    }

    @Test
    fun environmentConcealmentPolicySpoofsAdbAndSelectiveAccessibility() {
        assertEquals(
            "0",
            EnvironmentConcealmentPolicy.spoofSettingsString(
                key = EnvironmentConcealmentPolicy.KEY_ADB_ENABLED,
                original = "1",
                hideDeveloperAndAdb = true,
                hideAccessibility = false,
            ),
        )
        assertEquals(
            0,
            EnvironmentConcealmentPolicy.spoofSettingsInt(
                key = EnvironmentConcealmentPolicy.KEY_DEVELOPMENT_SETTINGS_ENABLED,
                hideDeveloperAndAdb = true,
                hideAccessibility = false,
            ),
        )
        assertEquals(
            "com.google.android.marvin.talkback/.TalkBackService",
            EnvironmentConcealmentPolicy.spoofSettingsString(
                key = EnvironmentConcealmentPolicy.KEY_ENABLED_ACCESSIBILITY_SERVICES,
                original = "io.github.wzgrx.weclear/.AutoService:com.google.android.marvin.talkback/.TalkBackService",
                hideDeveloperAndAdb = false,
                hideAccessibility = true,
                hiddenAccessibilityPackages = setOf("io.github.wzgrx.weclear"),
            ),
        )
        // 定向隐藏后仍有合法 TalkBack 服务时，总开关保持系统原值（返回 null 不伪装为 0）
        assertNull(
            EnvironmentConcealmentPolicy.spoofSettingsInt(
                key = EnvironmentConcealmentPolicy.KEY_ACCESSIBILITY_ENABLED,
                hideDeveloperAndAdb = false,
                hideAccessibility = true,
                hiddenAccessibilityPackages = setOf("io.github.wzgrx.weclear"),
                remainingEnabledServicesRaw = "io.github.wzgrx.weclear/.AutoService:com.google.android.marvin.talkback/.TalkBackService",
            ),
        )
        // 定向隐藏后已无任何剩余服务时，总开关同步伪装为 0，保持状态自洽
        assertEquals(
            0,
            EnvironmentConcealmentPolicy.spoofSettingsInt(
                key = EnvironmentConcealmentPolicy.KEY_ACCESSIBILITY_ENABLED,
                hideDeveloperAndAdb = false,
                hideAccessibility = true,
                hiddenAccessibilityPackages = setOf("io.github.wzgrx.weclear"),
                remainingEnabledServicesRaw = "io.github.wzgrx.weclear/.AutoService",
            ),
        )
        assertNull(
            EnvironmentConcealmentPolicy.spoofSettingsString(
                key = "android_id",
                original = "abcdef0123456789",
                hideDeveloperAndAdb = true,
                hideAccessibility = true,
            ),
        )
    }
}
