package io.github.wzgrx.dexadapt.runtime

import io.github.wzgrx.dexadapt.Resolved
import io.github.wzgrx.dexadapt.SymbolTable
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executor
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

class UpgradeCoordinatorConcurrencyTest {
    private val sha1 = "1".repeat(64)
    private val sha2 = "2".repeat(64)
    private val id1 = HostCodeIdentity("com.pkg.a", 10L, sha1)
    private val id2 = HostCodeIdentity("com.pkg.a", 11L, sha2)
    private val idB = HostCodeIdentity("com.pkg.b", 20L, sha1)
    private val feat = setOf(UpgradeCoordinator.Feature("f1", setOf("s1")))

    private fun tableFor(id: HostCodeIdentity, catalog: String = "cat1") = SymbolTable(
        versionCode = id.versionCode,
        dexSha256 = id.dexSha256,
        entries = mapOf("s1" to Resolved.Class("a.Cls${id.versionCode}")),
        packageName = id.packageName,
        catalog = catalog,
        partial = false,
        staged = false,
    )

    private fun emptyStore(onSave: (HostCodeIdentity, SymbolTable) -> Unit = { _, _ -> }) = object : AdaptationStore {
        override fun local(identity: HostCodeIdentity, catalog: String): SymbolTable? = null
        override fun bundled(identity: HostCodeIdentity): SymbolTable? = null
        override fun save(identity: HostCodeIdentity, table: SymbolTable) = onSave(identity, table)
    }

    @Test
    fun executorRejects_pendingCanBeRescheduledByDuplicateRequest() {
        val reject = AtomicBoolean(true)
        val reports = Collections.synchronizedList(ArrayList<UpgradeCoordinator.Report>())
        val coord = UpgradeCoordinator(
            executor = Executor { task ->
                if (reject.get()) throw RejectedExecutionException("busy")
                task.run()
            },
            currentIdentity = { id1 },
            tables = emptyStore(),
            scan = { req, _, _ -> tableFor(req.identity, req.catalog) },
            install = { it.ready },
            observe = { reports += it },
        )
        val req = UpgradeCoordinator.Request(id1, "cat1", feat, UpgradeCoordinator.Trigger.PERIODIC)
        try {
            val _ = coord.submit(req)
            fail("预期传播 RejectedExecutionException")
        } catch (_: RejectedExecutionException) {
        }
        assertEquals(0, reports.size)

        // 执行器恢复后，即使是重复请求也必须重新触发排空调度，不得长期滞留
        reject.set(false)
        val accepted = coord.submit(req)
        assertFalse("重复请求仍返回 false 语义，但必须唤醒未调度的队列", accepted)
        assertEquals(1, reports.size)
        assertEquals(UpgradeCoordinator.Outcome.SCANNED, reports.single().outcome)
        assertEquals(0, coord.commitQueue.activeSlotCountForTest())
    }

    @Test
    fun directExecutor_noRecursiveDrainOverflow() {
        val reports = ArrayList<UpgradeCoordinator.Report>()
        val scanCalls = AtomicInteger(0)
        val currentVersion = AtomicInteger(1)
        lateinit var coord: UpgradeCoordinator
        coord = UpgradeCoordinator(
            executor = Executor { task -> task.run() },
            currentIdentity = { pkg ->
                HostCodeIdentity(pkg, currentVersion.get().toLong(), sha1)
            },
            tables = emptyStore(),
            scan = { req, _, _ ->
                val n = scanCalls.incrementAndGet()
                // 同步执行器内嵌套提交大量后继任务，检验队列迭代而非无限递归
                if (n < 50) {
                    currentVersion.set(n + 1)
                    val nextId = HostCodeIdentity(req.identity.packageName, (n + 1).toLong(), sha1)
                    val _ = coord.submit(UpgradeCoordinator.Request(nextId, "cat1", feat, UpgradeCoordinator.Trigger.HOST_PACKAGE_CHANGED))
                }
                tableFor(req.identity, req.catalog)
            },
            install = { it.ready },
            observe = { reports += it },
        )
        val _ = coord.submit(UpgradeCoordinator.Request(HostCodeIdentity("com.pkg.a", 1L, sha1), "cat1", feat, UpgradeCoordinator.Trigger.HOST_FIRST_OPEN))
        assertEquals(50, scanCalls.get())
        assertEquals(50, reports.size)
        assertEquals(UpgradeCoordinator.Outcome.SCANNED, reports.last().outcome)
    }

    @Test
    fun observeInterrupted_propagatesAndRestoresInterruptFlag() {
        val errRef = AtomicReference<Throwable?>()
        val interruptedAfter = AtomicBoolean(false)
        val t = Thread({
            try {
                val coord = UpgradeCoordinator(
                    executor = Executor { task -> task.run() },
                    currentIdentity = { id1 },
                    tables = emptyStore(),
                    scan = { req, _, _ -> tableFor(req.identity, req.catalog) },
                    install = { it.ready },
                    observe = { throw InterruptedException("observe-interrupted") },
                )
                try {
                    val _ = coord.submit(UpgradeCoordinator.Request(id1, "cat1", feat, UpgradeCoordinator.Trigger.MANUAL_SCAN))
                    fail("observe 抛出 InterruptedException 必须传播")
                } catch (_: InterruptedException) {
                    interruptedAfter.set(Thread.currentThread().isInterrupted)
                }
            } catch (e: Throwable) {
                errRef.set(e)
            }
        }, "uc-obs-int")
        t.start()
        t.join(5_000L)
        errRef.get()?.let { throw it }
        assertTrue(interruptedAfter.get())
        assertFalse(Thread.currentThread().isInterrupted)
    }

    @Test
    fun scanInterrupted_propagatesInsteadOfConvertingToFailed() {
        val reports = Collections.synchronizedList(ArrayList<UpgradeCoordinator.Report>())
        val errRef = AtomicReference<Throwable?>()
        val caughtInterrupt = AtomicBoolean(false)
        val flagSet = AtomicBoolean(false)
        val t = Thread({
            try {
                val coord = UpgradeCoordinator(
                    executor = Executor { task -> task.run() },
                    currentIdentity = { id1 },
                    tables = emptyStore(),
                    scan = { _, _, _ -> throw InterruptedException("scan-stop") },
                    install = { it.ready },
                    observe = { reports += it },
                )
                try {
                    val _ = coord.submit(UpgradeCoordinator.Request(id1, "cat1", feat, UpgradeCoordinator.Trigger.MANUAL_SCAN))
                    fail("扫描中断不得被吞噬为 FAILED")
                } catch (_: InterruptedException) {
                    caughtInterrupt.set(true)
                    flagSet.set(Thread.currentThread().isInterrupted)
                }
            } catch (e: Throwable) {
                errRef.set(e)
            }
        }, "uc-scan-int")
        t.start()
        t.join(5_000L)
        errRef.get()?.let { throw it }
        assertTrue(caughtInterrupt.get())
        assertTrue(flagSet.get())
        assertTrue("扫描中断不得产出 FAILED 报告", reports.isEmpty())
    }

    @Test
    fun installReentersSamePackage_andSupersededDuringInstallNotPersisted() {
        val saved = Collections.synchronizedList(ArrayList<HostCodeIdentity>())
        val reports = Collections.synchronizedList(ArrayList<UpgradeCoordinator.Report>())
        val curId = AtomicReference(id1)
        lateinit var coord: UpgradeCoordinator
        coord = UpgradeCoordinator(
            executor = Executor { task -> task.run() },
            currentIdentity = { curId.get() },
            tables = emptyStore { id, _ -> saved += id },
            scan = { req, _, _ -> tableFor(req.identity, req.catalog) },
            install = { pub ->
                if (pub.request.identity == id1) {
                    // 在 install 回调中同步切换身份并投递同包新版本：不得死锁，且旧代际不得落盘
                    curId.set(id2)
                    val _ = coord.submit(UpgradeCoordinator.Request(id2, "cat1", feat, UpgradeCoordinator.Trigger.HOST_PACKAGE_CHANGED))
                }
                pub.ready
            },
            observe = { reports += it },
        )
        val _ = coord.submit(UpgradeCoordinator.Request(id1, "cat1", feat, UpgradeCoordinator.Trigger.HOST_FIRST_OPEN))
        assertEquals("仅新代际 id2 允许落盘，已被取代的 id1 不得落盘", listOf(id2), saved)
        assertEquals(2, reports.size)
        assertEquals(UpgradeCoordinator.Outcome.SUPERSEDED, reports[0].outcome)
        assertEquals(UpgradeCoordinator.Outcome.SCANNED, reports[1].outcome)
        assertEquals(0, coord.commitQueue.activeSlotCountForTest())
    }

    @Test
    fun crossPackageNestedSubmission_noCircularWait() {
        val pool = Executors.newFixedThreadPool(2)
        try {
            val enteredInstall = CountDownLatch(2)
            val completed = CountDownLatch(2)
            val errors = Collections.synchronizedList(ArrayList<Throwable>())
            lateinit var coord: UpgradeCoordinator
            coord = UpgradeCoordinator(
                executor = Executor { task -> pool.execute(task) },
                currentIdentity = { pkg -> if (pkg == id1.packageName) id1 else idB },
                tables = emptyStore(),
                scan = { req, _, _ -> tableFor(req.identity, req.catalog) },
                install = { pub ->
                    enteredInstall.countDown()
                    // 两个包并发进入各自 install 回调时互投对端包的事件，验证零循环等待
                    val peer = if (pub.request.identity.packageName == id1.packageName) idB else id1
                    val _ = coord.submit(UpgradeCoordinator.Request(peer, "cat1", feat, UpgradeCoordinator.Trigger.PERIODIC))
                    completed.countDown()
                    pub.ready
                },
                observe = {},
            )
            val f1 = pool.submit {
                try {
                    val _ = coord.submit(UpgradeCoordinator.Request(id1, "cat1", feat, UpgradeCoordinator.Trigger.HOST_FIRST_OPEN))
                } catch (t: Throwable) {
                    errors += t
                }
            }
            val f2 = pool.submit {
                try {
                    val _ = coord.submit(UpgradeCoordinator.Request(idB, "cat1", feat, UpgradeCoordinator.Trigger.HOST_FIRST_OPEN))
                } catch (t: Throwable) {
                    errors += t
                }
            }
            f1.get(5, TimeUnit.SECONDS)
            f2.get(5, TimeUnit.SECONDS)
            assertTrue("跨包嵌套提交必须在超时内完成，零死锁", completed.await(5, TimeUnit.SECONDS))
            assertTrue(errors.isEmpty())
        } finally {
            pool.shutdownNow()
        }
    }

    @Test
    fun supersededBeforeInstall_notDelivered() {
        val installCalls = AtomicInteger(0)
        val reports = Collections.synchronizedList(ArrayList<UpgradeCoordinator.Report>())
        val curId = AtomicReference(id1)
        lateinit var coord: UpgradeCoordinator
        coord = UpgradeCoordinator(
            executor = Executor { task -> task.run() },
            currentIdentity = { curId.get() },
            tables = emptyStore(),
            scan = { req, _, _ ->
                if (req.identity == id1) {
                    curId.set(id2)
                    val _ = coord.submit(UpgradeCoordinator.Request(id2, "cat1", feat, UpgradeCoordinator.Trigger.HOST_PACKAGE_CHANGED))
                }
                tableFor(req.identity, req.catalog)
            },
            install = { pub ->
                installCalls.incrementAndGet()
                assertEquals("已被取代的 id1 不得进入 install", id2, pub.request.identity)
                pub.ready
            },
            observe = { reports += it },
        )
        val _ = coord.submit(UpgradeCoordinator.Request(id1, "cat1", feat, UpgradeCoordinator.Trigger.HOST_FIRST_OPEN))
        assertEquals(1, installCalls.get())
        assertEquals(listOf(UpgradeCoordinator.Outcome.SUPERSEDED, UpgradeCoordinator.Outcome.SCANNED), reports.map { it.outcome })
        assertEquals(0, coord.commitQueue.activeSlotCountForTest())
    }

    @Test
    fun currentIdentityCallbackSupersedesGenerationWithSameDexIdentity_doesNotInstallOldTable() {
        val installedCatalogs = Collections.synchronizedList(ArrayList<String>())
        val reports = Collections.synchronizedList(ArrayList<UpgradeCoordinator.Report>())
        val identityCalls = AtomicInteger(0)
        val triggeredSupersede = AtomicBoolean(false)
        lateinit var coord: UpgradeCoordinator
        coord = UpgradeCoordinator(
            executor = Executor { task -> task.run() },
            currentIdentity = {
                val callIdx = identityCalls.incrementAndGet()
                // 第 3 次 currentIdentity 位于 commitOwnership 内、install() 调用之前：
                // 同步投递同宿主新目录指纹（DEX 身份不变），旧代际必须在 install() 前复验代际并中止安装
                if (callIdx == 3 && triggeredSupersede.compareAndSet(false, true)) {
                    val _ = coord.submit(UpgradeCoordinator.Request(id1, "cat2", feat, UpgradeCoordinator.Trigger.HOST_PACKAGE_CHANGED))
                }
                id1
            },
            tables = emptyStore(),
            scan = { req, _, _ -> tableFor(req.identity, req.catalog) },
            install = { pub ->
                installedCatalogs += pub.request.catalog
                pub.ready
            },
            observe = { reports += it },
        )
        val _ = coord.submit(UpgradeCoordinator.Request(id1, "cat1", feat, UpgradeCoordinator.Trigger.HOST_FIRST_OPEN))
        assertTrue("应在 install 前的 currentIdentity 回调中触发同步换代", triggeredSupersede.get())
        assertEquals("仅新代际 cat2 允许执行 install，旧代际 cat1 绝不可安装", listOf("cat2"), installedCatalogs)
        assertEquals(listOf(UpgradeCoordinator.Outcome.SUPERSEDED, UpgradeCoordinator.Outcome.SCANNED), reports.map { it.outcome })
        assertEquals(0, coord.commitQueue.activeSlotCountForTest())
    }
}
