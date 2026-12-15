package io.github.wzgrx.dexadapt.runtime

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

class IdentityTicketConcurrencyTest {
    private val sha1 = "a".repeat(64)

    private fun tempApk(dir: File): File = File(dir, "base.apk").apply {
        writeText("dummy-apk-payload")
        val _ = setLastModified(System.currentTimeMillis() - 10_000L)
    }

    @Test
    fun interruptBeforeDigest_noRead() {
        val dir = Files.createTempDirectory("da20-12-pre").toFile()
        try {
            val apk = tempApk(dir)
            val digestCalls = AtomicInteger(0)
            val cache = InstalledDexIdentityCache(
                snapshot = { InstalledDexIdentityCache.Installation(10L, 100L, listOf(apk)) },
                directory = File(dir, "cache"),
                digest = {
                    digestCalls.incrementAndGet()
                    sha1
                },
            )
            val caught = AtomicBoolean(false)
            val flagPreserved = AtomicBoolean(false)
            val failure = AtomicReference<Throwable?>()
            val t = Thread({
                try {
                    Thread.currentThread().interrupt()
                    try {
                        val _ = cache.current("com.pkg.pre")
                        fail("中断线程不得继续计算摘要")
                    } catch (_: InterruptedException) {
                        caught.set(true)
                        flagPreserved.set(Thread.currentThread().isInterrupted)
                    }
                } catch (e: Throwable) {
                    failure.set(e)
                }
            }, "id-pre-int")
            t.start()
            t.join(5_000L)
            failure.get()?.let { throw it }
            assertTrue(caught.get())
            assertTrue(flagPreserved.get())
            assertEquals("线程已中断时绝不得触发摘要读取", 0, digestCalls.get())
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun interruptDuringTicketWait_doesNotComputeDigest() {
        val dir = Files.createTempDirectory("da20-12-wait").toFile()
        try {
            val apk = tempApk(dir)
            val digestCalls = AtomicInteger(0)
            val readEntered = CountDownLatch(1)
            val cache = InstalledDexIdentityCache(
                snapshot = { InstalledDexIdentityCache.Installation(10L, 100L, listOf(apk)) },
                directory = File(dir, "cache"),
                digest = {
                    digestCalls.incrementAndGet()
                    sha1
                },
            ).withPackageTickets(
                read = { _, name ->
                    if (name.endsWith(".pending")) {
                        readEntered.countDown()
                        val stamp = name.removePrefix("ticket-").removeSuffix(".pending")
                        DigestReadLease(stamp, System.nanoTime() + 2_500_000_000L).toJson()
                    } else {
                        null
                    }
                },
            )
            val caught = AtomicBoolean(false)
            val flagPreserved = AtomicBoolean(false)
            val failure = AtomicReference<Throwable?>()
            val worker = Thread({
                try {
                    try {
                        val _ = cache.current("com.pkg.wait")
                    } catch (_: InterruptedException) {
                        caught.set(true)
                        flagPreserved.set(Thread.currentThread().isInterrupted)
                    }
                } catch (e: Throwable) {
                    failure.set(e)
                }
            }, "id-wait-int")
            worker.start()
            // 若在无 POSIX ctime 的 Windows 上不走 ticket 等待，则直接中断；有 ctime 时在等待期间中断
            if (readEntered.await(500, TimeUnit.MILLISECONDS)) {
                worker.interrupt()
                worker.join(5_000L)
                failure.get()?.let { throw it }
                assertTrue("等待票据期间中断必须终止任务", caught.get())
                assertTrue(flagPreserved.get())
                assertEquals("票据等待中断后绝不得回退执行重型摘要计算", 0, digestCalls.get())
            } else {
                worker.join(5_000L)
                failure.get()?.let { throw it }
            }
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun generationChangedDuringCapture_oldEntryNotPublished() {
        val dir = Files.createTempDirectory("da20-12-gen").toFile()
        try {
            val apk = tempApk(dir)
            val publishedCount = AtomicInteger(0)
            lateinit var cache: InstalledDexIdentityCache
            cache = InstalledDexIdentityCache(
                snapshot = { InstalledDexIdentityCache.Installation(10L, 100L, listOf(apk)) },
                directory = File(dir, "cache"),
                digest = {
                    // 摘要计算期间并发触发 invalidate，旧代际绝不可落盘、发布票据或返回旧结果
                    cache.invalidate("com.pkg.gen")
                    sha1
                },
            ).withPackageTicketsChecked(
                publish = { _, name, _ ->
                    if (!name.endsWith(".pending")) publishedCount.incrementAndGet()
                    true
                },
            )
            assertNull("计算期间代际变更必须丢弃旧计算结果", cache.current("com.pkg.gen"))
            assertNull(cache.cachedTicket("com.pkg.gen"))
            assertEquals("旧代际不得发布已完成票据", 0, publishedCount.get())
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun frozenClock_waitBounded() {
        val dir = Files.createTempDirectory("da20-12-frozen").toFile()
        try {
            val apk = tempApk(dir)
            val frozenNow = 1_000_000_000L
            val cache = InstalledDexIdentityCache(
                snapshot = { InstalledDexIdentityCache.Installation(10L, 100L, listOf(apk)) },
                directory = File(dir, "cache"),
                digest = { sha1 },
            ).withPackageTickets(
                read = { _, name ->
                    if (name.endsWith(".pending")) {
                        val stamp = name.removePrefix("ticket-").removeSuffix(".pending")
                        // 静止时钟下租约始终未到期，必须受本地单调预算/最大迭代次数约束在 4 秒内结束
                        DigestReadLease(stamp, frozenNow + 2_000_000_000L).toJson()
                    } else {
                        null
                    }
                },
                leaseClock = { frozenNow },
            )
            val start = System.nanoTime()
            val res = cache.current("com.pkg.frozen")
            val elapsedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start)
            assertEquals(sha1, res?.dexSha256)
            assertTrue("静止时钟等待必须有界终止（实际 ${elapsedMs}ms）", elapsedMs < 5_000L)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun expiredLease_doesNotWait() {
        val dir = Files.createTempDirectory("da20-12-expired").toFile()
        try {
            val apk = tempApk(dir)
            val now = 5_000_000_000L
            val cache = InstalledDexIdentityCache(
                snapshot = { InstalledDexIdentityCache.Installation(10L, 100L, listOf(apk)) },
                directory = File(dir, "cache"),
                digest = { sha1 },
            ).withPackageTickets(
                read = { _, name ->
                    if (name.endsWith(".pending")) {
                        val stamp = name.removePrefix("ticket-").removeSuffix(".pending")
                        DigestReadLease(stamp, now - 1L).toJson()
                    } else {
                        null
                    }
                },
                leaseClock = { now },
            )
            val start = System.nanoTime()
            val res = cache.current("com.pkg.exp")
            val elapsedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start)
            assertEquals(sha1, res?.dexSha256)
            assertTrue("已过期租约不得进入睡眠等待（实际 ${elapsedMs}ms）", elapsedMs < 500L)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun concurrentInvalidation_noOldGenerationReturn() {
        val dir = Files.createTempDirectory("da20-12-conc").toFile()
        try {
            val apk = tempApk(dir)
            val shaOld = "1".repeat(64)
            val shaNew = "2".repeat(64)
            val currentSha = AtomicReference(shaOld)
            val inDigest = CountDownLatch(1)
            val proceedDigest = CountDownLatch(1)
            val cache = InstalledDexIdentityCache(
                snapshot = { InstalledDexIdentityCache.Installation(10L, 100L, listOf(apk)) },
                directory = File(dir, "cache"),
                digest = {
                    val v = currentSha.get()
                    if (v == shaOld) {
                        inDigest.countDown()
                        proceedDigest.await(5, TimeUnit.SECONDS)
                    }
                    v
                },
            )
            val oldResult = AtomicReference<HostCodeIdentity?>(HostCodeIdentity("com.pkg.c", 1L, shaOld))
            val t = Thread({
                oldResult.set(cache.current("com.pkg.c"))
            }, "id-conc-old")
            t.start()
            assertTrue(inDigest.await(5, TimeUnit.SECONDS))
            currentSha.set(shaNew)
            cache.invalidate("com.pkg.c")
            proceedDigest.countDown()
            t.join(5_000L)
            assertNull("并发失效后旧计算不得返回过期结果", oldResult.get())
            assertEquals(shaNew, cache.current("com.pkg.c")?.dexSha256)
        } finally {
            dir.deleteRecursively()
        }
    }
}
