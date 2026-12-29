package io.github.wzgrx.dexadapt.runtime

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Assume.assumeTrue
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

    private fun extractPendingStamp(name: String): String? =
        name.takeIf { it.startsWith("identity-pending-v1-") && it.endsWith(".json") }
            ?.removePrefix("identity-pending-v1-")
            ?.removeSuffix(".json")

    private fun isCompletedTicketName(name: String): Boolean =
        name.startsWith("identity-ticket-v1-") && name.endsWith(".json")

    private fun supportsReusableTickets(cache: InstalledDexIdentityCache, pkg: String): Boolean =
        cache.ticketName(pkg) != null

    @Test
    fun `同版本覆盖安装不能把旧摘要绑到新安装记录`() {
        val dir = Files.createTempDirectory("identity-reinstall").toFile()
        try {
            val old = InstalledDexIdentityCache.Installation(10L, 100L, listOf(tempApk(dir)))
            val next = old.copy(lastUpdateTime = 200L)
            var captures = 0
            val cache = InstalledDexIdentityCache(
                snapshot = { if (++captures <= 2) old else next },
                digest = { if (captures <= 2) sha1 else "b".repeat(64) },
            )
            val first = checkNotNull(cache.getOrComputeTicket("pkg"))
            val second = checkNotNull(cache.getOrComputeTicket("pkg"))
            assertEquals(sha1, first.dexSha256)
            assertEquals("b".repeat(64), second.dexSha256)
            assertFalse(first.installation == second.installation)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun `等待共享摘要超时或中断后不再读通道`() {
        val dir = Files.createTempDirectory("identity-await").toFile()
        val release = CountDownLatch(1)
        val entered = CountDownLatch(1)
        val reads = AtomicInteger()
        val apk = tempApk(dir)
        val cache = InstalledDexIdentityCache(
            snapshot = { InstalledDexIdentityCache.Installation(1L, 1L, listOf(apk)) },
            digest = {
                entered.countDown()
                check(release.await(5, TimeUnit.SECONDS))
                sha1
            },
        ).withTickets(read = { reads.incrementAndGet(); null })
        val producer = Thread { val _ = cache.current("pkg") }
        producer.start()
        try {
            assertTrue(entered.await(2, TimeUnit.SECONDS))
            val before = reads.get()
            assertNull(cache.awaitTicket("pkg", 20L))
            val interrupted = AtomicBoolean()
            val waiter = Thread {
                try {
                    val _ = cache.awaitTicket("pkg")
                } catch (_: InterruptedException) {
                    interrupted.set(Thread.currentThread().isInterrupted)
                }
            }
            waiter.start()
            waiter.interrupt()
            waiter.join(1_000)
            assertTrue(interrupted.get())
            assertEquals(before, reads.get())
        } finally {
            release.countDown()
            producer.join(2_000)
            dir.deleteRecursively()
        }
    }

    @Test
    fun `通道读后复核安装记录且慢读取受总预算限制`() {
        val dir = Files.createTempDirectory("identity-channel").toFile()
        try {
            val old = InstalledDexIdentityCache.Installation(1L, 1L, listOf(tempApk(dir)))
            val producer = InstalledDexIdentityCache(snapshot = { old }, digest = { sha1 })
            assumeTrue("requires POSIX file attributes (unix:fileKey/ctime)", supportsReusableTickets(producer, "pkg"))
            val raw = checkNotNull(producer.getOrComputeTicket("pkg")).toJson()
            val installed = AtomicReference(old)
            val reader = InstalledDexIdentityCache(snapshot = { installed.get() }).withTickets(read = {
                installed.set(old.copy(lastUpdateTime = 2L))
                raw
            })
            assertNull(reader.awaitTicket("pkg"))
            assertEquals(2L, installed.get().lastUpdateTime)

            val slow = InstalledDexIdentityCache(snapshot = { old }).withTickets(read = {
                val _ = CountDownLatch(1).await(3, TimeUnit.SECONDS)
                raw
            })
            val start = System.nanoTime()
            assertNull(slow.awaitTicket("pkg", 50L))
            assertTrue(System.nanoTime() - start < TimeUnit.SECONDS.toNanos(1))
        } finally {
            dir.deleteRecursively()
        }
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
                    val stamp = extractPendingStamp(name)
                    if (stamp != null) {
                        readEntered.countDown()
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
            // 通过生产代码 ticketName() 精确判断当前文件系统与 APK 是否满足复用票据条件
            val ticketReusable = supportsReusableTickets(cache, "com.pkg.wait")
            val waited = readEntered.await(1_000, TimeUnit.MILLISECONDS)
            if (ticketReusable) {
                assertTrue("满足可复用票据条件时必须进入 pending 票据读取路径", waited)
            }
            if (waited) {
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
                    if (isCompletedTicketName(name)) publishedCount.incrementAndGet()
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
            val pendingReads = AtomicInteger(0)
            val cache = InstalledDexIdentityCache(
                snapshot = { InstalledDexIdentityCache.Installation(10L, 100L, listOf(apk)) },
                directory = File(dir, "cache"),
                digest = { sha1 },
            ).withPackageTickets(
                read = { _, name ->
                    val stamp = extractPendingStamp(name)
                    if (stamp != null) {
                        pendingReads.incrementAndGet()
                        // 静止时钟下租约始终未到期，必须受本地单调预算/最大迭代次数约束在有界时间内结束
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
            if (supportsReusableTickets(cache, "com.pkg.frozen")) {
                assertEquals("满足可复用票据条件时必须实际触发 pending 租约等待路径", 1, pendingReads.get())
                assertTrue("实际进入静止时钟租约等待应耗时 >= 1500ms（实际 ${elapsedMs}ms）", elapsedMs >= 1_500L)
            }
            assertTrue("静止时钟等待必须有界终止（实际 ${elapsedMs}ms）", elapsedMs < 8_000L)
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
                    val stamp = extractPendingStamp(name)
                    if (stamp != null) {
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
