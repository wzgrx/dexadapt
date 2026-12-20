package io.github.wzgrx.dexadapt.android

import io.github.wzgrx.dexadapt.runtime.AutoAdaptCoordinator
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.Closeable
import java.util.concurrent.Executor
import java.util.concurrent.atomic.AtomicBoolean

class V022PackageUpgradePreAdapterTest {

    private class FakeRegistrar : PackageUpgradePreAdapter.ReceiverRegistrar {
        var handler: ((String?, String?, Boolean, () -> Unit) -> Boolean)? = null
        var registerCalls: Int = 0
        var unregisterCalls: Int = 0

        override fun register(
            onEvent: (action: String?, packageName: String?, replacing: Boolean, onSettled: () -> Unit) -> Boolean,
        ): Closeable {
            registerCalls++
            handler = onEvent
            return Closeable {
                if (handler === onEvent) {
                    handler = null
                }
                unregisterCalls++
            }
        }

        fun deliver(action: String?, packageName: String?, replacing: Boolean): AtomicBoolean {
            val active = handler ?: error("receiver not registered")
            val settled = AtomicBoolean(false)
            val finishOnce: () -> Unit = { settled.set(true) }
            val asyncDispatched = active(action, packageName, replacing, finishOnce)
            if (!asyncDispatched) {
                finishOnce()
            }
            return settled
        }
    }

    @Test
    fun filtersIntermediateReplacingAddRoutesRotatedPackagesAndHonorsStartAndCloseLifecycle() {
        assertFalse(PackageUpgradePreAdapter.shouldHandleBroadcast(PackageUpgradePreAdapter.ACTION_ADDED, "com.xingin.xhs", replacing = true))
        assertTrue(PackageUpgradePreAdapter.shouldHandleBroadcast(PackageUpgradePreAdapter.ACTION_ADDED, "com.xingin.xhs", replacing = false))
        assertTrue(PackageUpgradePreAdapter.shouldHandleBroadcast(PackageUpgradePreAdapter.ACTION_REPLACED, "com.xingin.xhs", replacing = true))
        assertFalse(PackageUpgradePreAdapter.shouldHandleBroadcast(PackageUpgradePreAdapter.ACTION_REMOVED, "com.xingin.xhs", replacing = false))

        val registrar = FakeRegistrar()
        val deferredQueue = ArrayDeque<Runnable>()
        val deferredExec = Executor { r -> deferredQueue.addLast(r) }
        val events = ArrayList<Triple<String, String?, String>>()
        val invalidated = ArrayList<String>()
        val removed = ArrayList<String>()
        val dynamicPackages = linkedSetOf("com.xingin.xhs")
        val coordinator = AutoAdaptCoordinator(deferredExec)
        val preAdapter = PackageUpgradePreAdapter(
            coordinator = coordinator,
            acceptPackage = { pkg -> pkg in dynamicPackages },
            resolveTargetKey = { pkg -> if (pkg == "org.miffn.vgzxiq") "hgdj" else pkg },
            onPackageInvalidate = { pkg -> invalidated.add(pkg) },
            onPackageRemoved = { pkg -> removed.add(pkg) },
            adaptTarget = { key, pkg, reason -> events.add(Triple(key, pkg, reason)) },
            registrar = registrar,
        )

        // 0. 幂等 start() 注册广播接收器并触发启动补偿巡检
        assertTrue(preAdapter.start(startupTargets = listOf("com.xingin.xhs"), startupReason = "startup"))
        assertTrue(preAdapter.isRegistered)
        assertEquals(1, registrar.registerCalls)
        assertNotNull(registrar.handler)
        assertFalse("重复 start() 不得重复注册广播接收器", preAdapter.start())
        assertEquals(1, registrar.registerCalls)
        while (deferredQueue.isNotEmpty()) deferredQueue.removeFirst().run()
        assertEquals(1, events.size)
        assertEquals(Triple("com.xingin.xhs", null, "startup"), events[0])

        // 1. 升级中间态 ACTION_ADDED(replacing=true) 与 ACTION_REMOVED(replacing=true) 不触发预适配且立即结束广播生命周期
        val ignoredAddSettled = registrar.deliver(PackageUpgradePreAdapter.ACTION_ADDED, "com.xingin.xhs", replacing = true)
        val ignoredRemoveSettled = registrar.deliver(PackageUpgradePreAdapter.ACTION_REMOVED, "com.xingin.xhs", replacing = true)
        assertTrue(ignoredAddSettled.get())
        assertTrue(ignoredRemoveSettled.get())
        assertEquals(1, events.size)

        // 2. 升级完成 ACTION_REPLACED 连续三次同包广播（A 在队列待跑，B 入槽，C 覆盖 B）：
        // 被覆盖的 B 必须立即回调 onSettled 释放 goAsync，A 与 C 在跑完后各自回调 onSettled
        val replacedASettled = registrar.deliver(PackageUpgradePreAdapter.ACTION_REPLACED, "com.xingin.xhs", replacing = true)
        val replacedBSettled = registrar.deliver(PackageUpgradePreAdapter.ACTION_REPLACED, "com.xingin.xhs", replacing = true)
        assertFalse("A 尚未执行时不得提前释放", replacedASettled.get())
        assertFalse("B 作为最新待重放任务尚未被覆盖或执行时不得提前释放", replacedBSettled.get())
        val replacedCSettled = registrar.deliver(PackageUpgradePreAdapter.ACTION_REPLACED, "com.xingin.xhs", replacing = true)
        assertTrue("B 被更新广播 C 合并覆盖后必须立即回调 onSettled，杜绝 PendingResult 泄漏", replacedBSettled.get())
        assertFalse("C 仍待重放执行，不得提前释放", replacedCSettled.get())
        while (deferredQueue.isNotEmpty()) deferredQueue.removeFirst().run()
        assertTrue("A 执行完成后必须回调 onSettled", replacedASettled.get())
        assertTrue("C 重放执行完成后必须回调 onSettled", replacedCSettled.get())
        assertEquals(3, invalidated.size)
        assertEquals(3, events.size) // startup + A + C（中间 B 已合并）
        assertEquals("com.xingin.xhs", events[1].first)
        assertEquals("com.xingin.xhs", events[2].first)

        // 3. 动态加入换包宿主后，新装广播自动归并到 targetKey = "hgdj"
        dynamicPackages.add("org.miffn.vgzxiq")
        val rotatedSettled = registrar.deliver(PackageUpgradePreAdapter.ACTION_ADDED, "org.miffn.vgzxiq", replacing = false)
        assertFalse(rotatedSettled.get())
        while (deferredQueue.isNotEmpty()) deferredQueue.removeFirst().run()
        assertTrue(rotatedSettled.get())
        assertEquals(4, events.size)
        assertEquals("hgdj", events[3].first)
        assertEquals("org.miffn.vgzxiq", events[3].second)

        // 4. 真实卸载 ACTION_REMOVED(replacing=false) 仅通知失效与移除回调，不启动扫描且同步释放广播窗口
        val removeSettled = registrar.deliver(PackageUpgradePreAdapter.ACTION_REMOVED, "com.xingin.xhs", replacing = false)
        assertTrue(removeSettled.get())
        assertEquals(listOf("com.xingin.xhs"), removed)
        assertEquals(4, events.size)

        // 5. close() 注销广播接收器，且即使外部执行器立即停止（不再运行队列任务），close() 也必须当场结算尚未开始的 onSettled！
        val closingSettled = registrar.deliver(PackageUpgradePreAdapter.ACTION_REPLACED, "org.miffn.vgzxiq", replacing = true)
        assertEquals(1, deferredQueue.size)
        assertFalse(closingSettled.get())
        preAdapter.close()
        assertFalse(preAdapter.isRegistered)
        assertEquals(1, registrar.unregisterCalls)
        assertNull(registrar.handler)
        assertTrue("即使执行器未排空（如 shutdownNow），preAdapter.close() 也必须立即结算尚未开始的 PendingResult", closingSettled.get())
        while (deferredQueue.isNotEmpty()) deferredQueue.removeFirst().run()
        assertEquals("close() 后已排队的闭包不得执行过期 adaptTarget", 4, events.size)
        assertFalse(preAdapter.onBroadcastReceived(PackageUpgradePreAdapter.ACTION_REPLACED, "com.xingin.xhs", replacing = true))
    }
}
