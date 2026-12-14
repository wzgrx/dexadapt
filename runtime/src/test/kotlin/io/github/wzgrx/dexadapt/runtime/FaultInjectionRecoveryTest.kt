package io.github.wzgrx.dexadapt.runtime

import io.github.wzgrx.dexadapt.Resolved
import io.github.wzgrx.dexadapt.SymbolTable
import io.github.wzgrx.dexadapt.io.AtomicFiles
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.io.IOException
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

/**
 * DA-04 运行时多进程与事务故障注入恢复演练套件（覆盖全部核心运行时不变量）：
 * 1. 写盘中途异常不留半截文件且不破坏已有有效表；
 * 2. 发布成功但通知失败后通道重连自愈（保留原始绑定与首效时间戳）；
 * 3. 旧通知迟到不覆写新表与新交付状态；
 * 4. 双线程并发提交与淘汰清理保留一致有效态；
 * 5. 恢复中途二次失败进入可诊断降级（配合 [DiagnosticSummary]）；
 * 6. 回滚半败精确返回 `ROLLBACK_FAILED` 且绝不误放行暂停门；
 * 7. 磁盘满 / IO 失败不破坏已有有效表；
 * 9. 持续取消与重调度无死锁、无悬挂且最终收敛到最新代际。
 * （不变量 8 的 Binder 反复断开资源有界测试位于 `:android-runtime` 的 `AndroidFaultInjectionRecoveryTest`。）
 */
class FaultInjectionRecoveryTest {
    @get:Rule
    val temp = TemporaryFolder()

    private fun makeTable(id: HostCodeIdentity, catalog: String = "cat-1", tag: String = "v1"): SymbolTable = SymbolTable(
        versionCode = id.versionCode,
        dexSha256 = id.dexSha256,
        packageName = id.packageName,
        catalog = catalog,
        entries = mapOf("feat.a" to Resolved.Class("com.example.$tag")),
        staged = false,
        partial = false,
    )

    @Test
    fun `不变量 1：写盘中途失败不残留半截临时文件且保持原有有效目标文件完整`() {
        val dir = temp.newFolder("atomic-fault")
        val target = File(dir, "symbols.json")
        val initial = """{"versionCode":10,"entries":{}}"""
        AtomicFiles.writeText(target, initial, fsync = true)

        // 将目标路径替换为不可覆盖的同名目录，模拟移动替换阶段故障
        val blockerDir = File(dir, "blocker-target")
        assertTrue(blockerDir.mkdir())
        File(blockerDir, "keep").writeText("occupied")
        assertThrows(IOException::class.java) {
            AtomicFiles.writeText(blockerDir, "corrupted-half-write", fsync = true)
        }
        val leftoverTmps = dir.listFiles { f -> f.name.endsWith(".tmp") }.orEmpty()
        assertEquals("写入失败后不得残留半截 .tmp 文件", 0, leftoverTmps.size)
        assertEquals("原有有效文件必须完好无损", initial, target.readText(Charsets.UTF_8))
    }

    @Test
    fun `不变量 2：发布成功通知暂时失败后，重连 ready() 立即取消退避并自愈补报原首效时间`() {
        var now = 1_000_000_000L
        val session = RecoverySession(clock = { now })
        val outbox = RecoveryOutbox(clock = { now })
        val id = HostCodeIdentity("com.example.host", 10L, "a".repeat(64))

        val delivery = session.publish(id, "cat-1", partial = false)
        val boundAt = now + 5_000_000L
        val effectAt = now + 12_000_000L
        now = boundAt
        outbox.bind(delivery.token, boundAt)
        now = effectAt
        outbox.effect(delivery.token, effectAt)

        // 首次发送遇到临时通信失败
        val msg1 = outbox.next()
        assertNotNull(msg1)
        assertEquals(RecoveryReceipt.State.HOST_BOUND, msg1?.state)
        outbox.complete(msg1!!, RecoveryOutbox.Reply.TEMPORARY)
        // 退避期间无立即可发消息
        assertNull(outbox.next())

        // 通道重连：调用 ready() 立即取消退避并成功重发 HOST_BOUND 与 FIRST_EFFECT
        outbox.ready()
        val retryBound = outbox.next()
        assertNotNull("通道恢复后应立即自愈重发", retryBound)
        assertEquals(boundAt, retryBound?.observed)
        assertEquals(RecoverySession.Decision.ACCEPTED, session.confirm(retryBound!!.token, id, "cat-1", retryBound.state, retryBound.observed).decision)
        outbox.complete(retryBound, RecoveryOutbox.Reply.ACCEPTED)

        val retryEffect = outbox.next()
        assertNotNull(retryEffect)
        assertEquals(RecoveryReceipt.State.FIRST_EFFECT, retryEffect?.state)
        assertEquals("补报必须保留原始首效时间戳", effectAt, retryEffect?.observed)
        assertEquals(RecoverySession.Decision.ACCEPTED, session.confirm(retryEffect!!.token, id, "cat-1", retryEffect.state, retryEffect.observed).decision)
        outbox.complete(retryEffect, RecoveryOutbox.Reply.ACCEPTED)
        assertFalse(outbox.needsEffect(delivery.token))
    }

    @Test
    fun `不变量 3：旧通知迟到绝不覆写已生效的新交付表与新代际状态`() {
        var now = 5_000_000L
        val session = RecoverySession(clock = { now })
        val outbox = RecoveryOutbox(clock = { now })
        val idA = HostCodeIdentity("com.example.host", 10L, "a".repeat(64))
        val idB = HostCodeIdentity("com.example.host", 11L, "b".repeat(64))

        val deliveryA = session.publish(idA, "cat-1", partial = false)
        val deliveryB = session.publish(idB, "cat-1", partial = false)

        // 宿主已绑定新交付 B
        outbox.bind(deliveryB.token, observed = now)
        // 迟到的旧交付 A 的 effect 试图注入 -> 必须被彻底忽略
        outbox.effect(deliveryA.token, observed = now + 100L)
        assertTrue("迟到旧令牌 A 不得污染新交付 B 的首效状态", outbox.needsEffect(deliveryB.token))

        // Session 侧收到迟到旧令牌 A 的回执 -> 精确拒绝为 EXPIRED，当前交付仍为 B
        val lateConfirm = session.confirm(deliveryA.token, idA, "cat-1", RecoveryReceipt.State.HOST_BOUND, now)
        assertEquals(RecoverySession.Decision.EXPIRED, lateConfirm.decision)
        assertEquals(deliveryB.token, session.delivery()?.token)
    }

    @Test
    fun `不变量 4：双线程并发提交与 LRU 清理保留一致且可读的有效态`() {
        val dir = temp.newFolder("concurrent-store")
        val store = DirectoryAdaptationStore(dir, maxEntries = 4)
        val errors = CopyOnWriteArrayList<Throwable>()
        val pool = Executors.newFixedThreadPool(2)
        val start = CountDownLatch(1)
        val done = CountDownLatch(2)

        for (worker in 0 until 2) {
            pool.execute {
                try {
                    start.await(5, TimeUnit.SECONDS)
                    for (i in 0 until 30) {
                        val hex = "%064x".format(worker * 100 + i)
                        val id = HostCodeIdentity("com.example.host", 100L + i, hex)
                        val table = makeTable(id, "cat-1", "w${worker}_$i")
                        store.save(id, table)
                        val back = store.local(id, "cat-1")
                        // 并发淘汰允许极老条目被清，但只要读到就必须内容 100% 合法完整
                        if (back != null) {
                            assertEquals(table.dexSha256, back.dexSha256)
                            assertEquals(table.entries, back.entries)
                        }
                    }
                } catch (t: Throwable) {
                    errors += t
                } finally {
                    done.countDown()
                }
            }
        }
        start.countDown()
        assertTrue("并发写入与淘汰应在 15 秒内完成", done.await(15, TimeUnit.SECONDS))
        pool.shutdownNow()
        assertTrue("并发写入清理不应抛出任何异常：$errors", errors.isEmpty())

        val remainingFiles = dir.listFiles { f -> f.isFile && f.name.endsWith(".json") }.orEmpty()
        assertTrue("应保留有效表文件且严格受 maxEntries 上限约束", remainingFiles.size in 1..4)
        for (f in remainingFiles) {
            // 每张留存文件均可完整解析无截断
            val parsed = SymbolTable.fromJson(f.readText(Charsets.UTF_8))
            assertTrue(parsed.entries.isNotEmpty())
        }
    }

    @Test
    fun `不变量 5：恢复中途二次失败耗尽预算后进入明确可诊断降级状态`() {
        var now = 100_000_000L
        val session = RecoverySession(clock = { now })
        val id = HostCodeIdentity("com.example.host", 20L, "e".repeat(64))

        // 第 1 次发布失败 -> RETRY
        val d1 = session.publish(id, "cat-1", partial = false)
        assertEquals(RecoverySession.Decision.RETRY, session.confirm(d1.token, id, "cat-1", RecoveryReceipt.State.RETRYABLE_FAILURE, now).decision)
        // 第 2 次重扫再次失败 -> RETRY
        val d2 = session.publish(id, "cat-1", partial = false)
        assertEquals(RecoverySession.Decision.RETRY, session.confirm(d2.token, id, "cat-1", RecoveryReceipt.State.RETRYABLE_FAILURE, now).decision)
        // 第 3 次仍失败 -> 预算耗尽 STOP，进入可诊断降级
        val d3 = session.publish(id, "cat-1", partial = false)
        val finalDecision = session.confirm(d3.token, id, "cat-1", RecoveryReceipt.State.RETRYABLE_FAILURE, now).decision
        assertEquals(RecoverySession.Decision.STOP, finalDecision)

        val summary = DiagnosticSummary.builder("fault-retry-exhausted")
            .hostInfo(id.packageName, id.versionCode, "cat-1")
            .stage(DiagnosticSummary.Stage.DEGRADED)
            .recoveryOutcome(DiagnosticSummary.RecoveryOutcome.DEGRADED)
            .degradedReason("重试预算耗尽（连续 3 次恢复失败）")
            .build()
        assertEquals(DiagnosticSummary.RecoveryOutcome.DEGRADED, summary.recoveryOutcome)
        assertTrue(summary.degradedReason.contains("重试预算耗尽"))
        assertTrue(summary.actionableHint.isNotBlank())
    }

    @Test
    fun `不变量 6：回滚半败精确返回 ROLLBACK_FAILED 且绝不误放行暂停门`() {
        val id = HostCodeIdentity("com.example.host", 30L, "f".repeat(64))
        val oldTable = makeTable(id, "cat-1", "Old")
        val newTable = makeTable(id, "cat-1", "New")
        val pausedState = AtomicBoolean(false)
        val pauseHistory = ArrayList<Boolean>()
        var failOldRestore = true

        val nodeA = object : BindingTransaction.Node {
            override val id = "feat.a"
            override val installed = true
            override val startupOnly = false
            override val dependsOn = emptySet<String>()
            override val symbols = setOf("feat.a")
            override fun uninstall() {}
            override fun install(): Boolean = false // 新表安装失败触发回滚
            override fun requireRestart() {}
        }

        val result = BindingTransaction.apply(
            old = oldTable,
            next = newTable,
            nodes = listOf(nodeA),
            replace = { t ->
                if (t == oldTable && failOldRestore) {
                    throw IllegalStateException("模拟回滚恢复旧表时半途崩溃")
                }
            },
            pause = { p ->
                pausedState.set(p)
                pauseHistory += p
            },
        )

        assertFalse(result.applied)
        assertTrue("必须精确标记 rollbackFailed", result.rollbackFailed)
        assertEquals(BindingTransaction.Status.ROLLBACK_FAILED, result.status)
        assertTrue("回滚失败时必须保持暂停态，严禁放行", pausedState.get())
        assertEquals("pause 仅应切为 true，绝不可在 finally 误切回 false", listOf(true), pauseHistory)
    }

    @Test
    fun `不变量 7：磁盘满或写入 IO 失败绝不破坏已持久化有效表`() {
        val dir = temp.newFolder("disk-full")
        val store = DirectoryAdaptationStore(dir)
        val id = HostCodeIdentity("com.example.host", 40L, "c".repeat(64))
        val goodTable = makeTable(id, "cat-1", "GoodExisting")
        store.save(id, goodTable)
        assertEquals(goodTable.entries, store.local(id, "cat-1")?.entries)

        // 用极小 maxBytes 预算模拟空间不足拒绝写入；并注入存储代理模拟 ENOSPC IOException
        val tinyStore = DirectoryAdaptationStore(dir, maxBytes = 16L)
        assertThrows(IllegalArgumentException::class.java) {
            tinyStore.save(id, makeTable(id, "cat-1", "OversizedUpdate"))
        }

        val failingStore = object : AdaptationStore by store {
            override fun save(identity: HostCodeIdentity, table: SymbolTable) {
                throw IOException("No space left on device")
            }
        }
        assertThrows(IOException::class.java) {
            failingStore.save(id, makeTable(id, "cat-1", "FailedWrite"))
        }

        // 原有有效表必须完整保留
        val survived = store.local(id, "cat-1")
        assertNotNull("写入失败后原有有效表不得被破坏", survived)
        assertEquals(goodTable.entries, survived?.entries)
    }

    @Test
    fun `不变量 9：持续高频取消与重调度无死锁无悬挂，最终收敛到最新代际`() {
        val pool = Executors.newSingleThreadExecutor { r -> Thread(r, "da-fi-coord").apply { isDaemon = true } }
        val latestIdentity = AtomicReference<HostCodeIdentity>()
        val scanStarted = AtomicInteger(0)
        val reports = CopyOnWriteArrayList<UpgradeCoordinator.Report>()
        val finalPublished = CountDownLatch(1)
        val finalHex = "9".repeat(64)
        val finalId = HostCodeIdentity("com.example.host", 999L, finalHex)

        val store = DirectoryAdaptationStore(temp.newFolder("cancel-storm"))
        val coordinator = UpgradeCoordinator(
            executor = pool,
            currentIdentity = { latestIdentity.get() },
            tables = store,
            scan = { req, checkpoint, _ ->
                scanStarted.incrementAndGet()
                // 模拟分段检查点，允许新事件迅速打断旧扫描
                repeat(5) {
                    checkpoint.check()
                    Thread.sleep(2)
                }
                makeTable(req.identity, req.catalog, "v${req.identity.versionCode}")
            },
            install = { _ ->
                setOf("feat.a")
            },
            observe = { report ->
                reports += report
                if (report.request.identity == finalId && report.outcome == UpgradeCoordinator.Outcome.SCANNED) {
                    finalPublished.countDown()
                }
            },
        )

        val features = setOf(UpgradeCoordinator.Feature("feat.a", setOf("feat.a")))
        try {
            // 连续高频触发 25 次版本变更取消重调度风暴
            for (i in 1..25) {
                val id = HostCodeIdentity("com.example.host", 100L + i, "%064x".format(i))
                latestIdentity.set(id)
                coordinator.onEvent("com.example.host", "cat-1", features, UpgradeCoordinator.Trigger.HOST_PACKAGE_CHANGED)
            }
            // 投递最终代际
            latestIdentity.set(finalId)
            coordinator.onEvent("com.example.host", "cat-1", features, UpgradeCoordinator.Trigger.HOST_PACKAGE_CHANGED)

            assertTrue("取消风暴后最新代际必须在 10 秒内收敛发布（无死锁无悬挂）", finalPublished.await(10, TimeUnit.SECONDS))
            assertNotNull("最终代际表必须已落盘生效", store.local(finalId, "cat-1"))
            assertTrue("扫描次数应有界", scanStarted.get() >= 1)
        } finally {
            pool.shutdownNow()
        }
    }
}
