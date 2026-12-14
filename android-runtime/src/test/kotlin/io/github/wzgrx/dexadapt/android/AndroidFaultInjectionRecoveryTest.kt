package io.github.wzgrx.dexadapt.android

import io.github.wzgrx.dexadapt.Resolved
import io.github.wzgrx.dexadapt.SymbolTable
import io.github.wzgrx.dexadapt.runtime.HostCodeIdentity
import io.github.wzgrx.dexadapt.runtime.StageNotice
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/**
 * DA-04 `:android-runtime` 侧多进程通道故障注入演练：
 * - 不变量 3：旧序列号 [StageNotice] 迟到不覆写新阶段通知；
 * - 不变量 4 & 7：`RemoteFileTableChannel` 并发同步与磁盘满写失败保持有效表完整；
 * - 不变量 8：Binder 反复注册/死亡断开 200 轮后订阅表与回调资源严格有界无泄漏。
 */
class AndroidFaultInjectionRecoveryTest {

    @Test
    fun `不变量 8：Binder 反复断开重连 200 轮资源与活跃端点数严格有界`() {
        val attachedCount = AtomicInteger(0)
        val detachedCount = AtomicInteger(0)
        val deathHooks = CopyOnWriteArrayList<() -> Unit>()

        val registry = StageChannel.TargetRegistry<Any>(
            maxPerPackage = 4,
            onAttach = { _, onDeath ->
                attachedCount.incrementAndGet()
                deathHooks += onDeath
            },
            onDetach = { _ ->
                detachedCount.incrementAndGet()
            },
        )

        val pkg = "com.example.multiprocess"
        // 连续 200 轮订阅 + 死亡断连风暴
        for (cycle in 1..200) {
            val endpoint = Any()
            registry.subscribe(pkg, endpoint)
            assertTrue("活跃端点数绝不得超出 maxPerPackage=4", registry.count(pkg) <= 4)
            if (cycle % 2 == 0 && deathHooks.isNotEmpty()) {
                val triggerDeath = deathHooks.removeAt(0)
                triggerDeath()
            }
        }
        // 触发全部剩余死亡回调 -> 包桶必须彻底清空归零
        while (deathHooks.isNotEmpty()) {
            deathHooks.removeAt(0).invoke()
        }
        assertEquals("全部 Binder 断开后订阅必须归零无泄漏", 0, registry.count(pkg))
        assertEquals("每次 attach 都应有配对的 detach/清理", attachedCount.get(), detachedCount.get())
    }

    @Test
    fun `不变量 3：迟到旧序列号 StageNotice 不覆写新序列号`() {
        val id = HostCodeIdentity("com.example.host", 100L, "a".repeat(64))
        val newer = StageNotice(
            server = "epoch-1",
            sequence = 10L,
            packageName = id.packageName,
            versionCode = id.versionCode,
            dexSha256 = id.dexSha256,
            catalog = "cat-1",
            partial = false,
            publishedNanos = 1_000_000L,
        )
        val stale = newer.copy(sequence = 5L, partial = true)
        val chosen = StageChannel.selectNewer(newer, stale)
        assertEquals(10L, chosen.sequence)
        assertFalse(chosen.partial)
    }

    @Test
    fun `不变量 4 与 7：RemoteFileTableChannel 并发同步与写失败保留原有有效表`() {
        val files = java.util.concurrent.ConcurrentHashMap<String, String>()
        val injectWriteFail = AtomicBoolean(false)
        val backend = object : RemoteFileTableChannel.Backend {
            override fun listFiles(): List<String> = files.keys.sorted()
            override fun readText(name: String): String? = files[name]
            override fun writeText(name: String, text: String): Boolean {
                if (injectWriteFail.get()) throw IOException("simulated disk full")
                files[name] = text
                return true
            }
            override fun delete(name: String): Boolean = files.remove(name) != null
        }

        val ch = RemoteFileTableChannel(backend)
        val id1 = HostCodeIdentity("com.example.host", 101L, "1".repeat(64))
        val goodTable = SymbolTable(
            versionCode = 101L,
            dexSha256 = id1.dexSha256,
            packageName = id1.packageName,
            catalog = "cat-1",
            entries = mapOf("k" to Resolved.Class("com.example.Good")),
            staged = false,
            partial = false,
        )
        assertTrue(ch.syncTable(id1, goodTable, channel = "cn").written)

        // 注入写入失败（磁盘满）-> 抛出异常或返回失败，且原有有效表未被破坏
        injectWriteFail.set(true)
        var failedWrite = false
        try {
            val res = ch.syncTable(id1, goodTable.copy(entries = mapOf("k" to Resolved.Class("com.example.New"))), channel = "cn")
            failedWrite = !res.written
        } catch (_: IOException) {
            failedWrite = true
        }
        assertTrue("磁盘满注入应阻止写入", failedWrite)
        val survived = ch.readVerifiedTable(id1, "cat-1", channel = "cn")
        assertNotNull("原有有效远程表必须完好无损", survived)
        assertEquals(Resolved.Class("com.example.Good"), survived?.entries?.get("k"))

        // 恢复写能力，双线程并发同步与清理，保留有效表
        injectWriteFail.set(false)
        val pool = Executors.newFixedThreadPool(2)
        val latch = CountDownLatch(2)
        val errors = CopyOnWriteArrayList<Throwable>()
        for (t in 0 until 2) {
            pool.execute {
                try {
                    for (v in 0 until 20) {
                        val ver = 200L + v
                        val hid = HostCodeIdentity("com.example.host", ver, "%064x".format(ver))
                        val tbl = goodTable.copy(versionCode = ver, dexSha256 = hid.dexSha256)
                        ch.syncTable(hid, tbl, channel = "cn", cleanStaleForScope = true)
                    }
                } catch (e: Throwable) {
                    errors += e
                } finally {
                    latch.countDown()
                }
            }
        }
        assertTrue(latch.await(10, TimeUnit.SECONDS))
        pool.shutdownNow()
        assertTrue("并发远程同步清理不应报错：$errors", errors.isEmpty())
        assertTrue("同步结束后至少留存一份最新有效表", files.values.any { SymbolTable.fromJson(it).entries.isNotEmpty() })
    }
}
