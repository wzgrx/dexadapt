package io.github.wzgrx.dexadapt.android

import io.github.wzgrx.dexadapt.runtime.HostCodeIdentity
import io.github.wzgrx.dexadapt.runtime.RecoveryOutbox
import io.github.wzgrx.dexadapt.runtime.StageNotice
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.CyclicBarrier
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.ScheduledThreadPoolExecutor
import java.util.concurrent.TimeUnit

class AndroidRuntimeChannelTest {
    @Before
    fun reset() {
        DigestChannel.clearAttemptsForTest()
    }

    @Test
    fun `DigestChannel validates ticket names strictly and rejects traversal or malformed names`() {
        val valid = "identity-ticket-v1-${"a0".repeat(32)}.json"
        assertTrue(DigestChannel.isValidTicketName(valid))
        assertFalse(DigestChannel.isValidTicketName("../$valid"))
        assertFalse(DigestChannel.isValidTicketName("identity-ticket-v1-${"A0".repeat(32)}.json"))
        assertFalse(DigestChannel.isValidTicketName("identity-ticket-v1-short.json"))
        assertFalse(DigestChannel.isValidTicketName("identity-ticket-v2-${"a0".repeat(32)}.json"))
        assertFalse(DigestChannel.isValidTicketName(""))
    }

    @Test
    fun `DigestChannel verifies certificate digests, reply size bounds and retry throttle`() {
        val certBytes = "signing-cert-payload".toByteArray()
        val expectedHex = DigestChannel.sha256Hex(certBytes)
        assertEquals(64, expectedHex.length)
        assertTrue(DigestChannel.matchesCertificate(listOf("other".toByteArray(), certBytes), expectedHex))
        assertFalse(DigestChannel.matchesCertificate(listOf("other".toByteArray()), expectedHex))
        assertFalse(DigestChannel.matchesCertificate(emptyList(), expectedHex))

        assertEquals("ok", DigestChannel.acceptReply("ok"))
        assertEquals("x".repeat(DigestChannel.MAX_REPLY_BYTES), DigestChannel.acceptReply("x".repeat(DigestChannel.MAX_REPLY_BYTES)))
        assertNull(DigestChannel.acceptReply("x".repeat(DigestChannel.MAX_REPLY_BYTES + 1)))
        val full = "é".repeat(DigestChannel.MAX_REPLY_BYTES / 2)
        assertEquals(full, DigestChannel.acceptReply(full))
        assertNull(DigestChannel.acceptReply(full + "界"))
        assertNull(DigestChannel.acceptReply(null))

        val ticket = "identity-ticket-v1-${"1".repeat(64)}.json"
        assertTrue(DigestChannel.tryAcquireAttemptSlot(ticket, 10_000L))
        assertFalse(DigestChannel.tryAcquireAttemptSlot(ticket, 11_000L))
        assertFalse(DigestChannel.tryAcquireAttemptSlot(ticket, 12_999L))
        assertTrue(DigestChannel.tryAcquireAttemptSlot(ticket, 13_000L))
    }

    @Test
    fun `并发淘汰节流记录后同名请求能重新执行`() {
        val pool = Executors.newFixedThreadPool(6)
        val barrier = CyclicBarrier(6)
        DigestChannel.setExecutor { it.run() }
        try {
            val jobs = (1..6).map { id ->
                pool.submit {
                    repeat(8) { round ->
                        barrier.await(5, TimeUnit.SECONDS)
                        repeat(64) { i ->
                            val now = round * 20_000L + id * 3_000L
                            val result = DigestChannel.executeSingleFlight("$id-$i", now) { "$round" }
                            assertEquals("$round", result)
                        }
                    }
                }
            }
            jobs.forEach { it.get(15, TimeUnit.SECONDS) }
        } finally {
            pool.shutdownNow()
            DigestChannel.setExecutor(null)
        }
    }

    @Test
    fun `两个过期调用收到中断但仍阻塞时可重新获取同名票据`() {
        val interrupted = CountDownLatch(2)
        val release = CountDownLatch(1)
        try {
            repeat(2) { id ->
                assertNull(DigestChannel.executeSingleFlight("blocked$id", 0, timeoutMs = 10) {
                    try {
                        release.await(6, TimeUnit.SECONDS)
                    } catch (_: InterruptedException) {
                        interrupted.countDown()
                        release.await(6, TimeUnit.SECONDS)
                    }
                    "late"
                })
            }
            assertTrue(interrupted.await(5, TimeUnit.SECONDS))
            assertEquals("new", DigestChannel.executeSingleFlight("blocked0", 4_000) { "new" })
        } finally {
            release.countDown()
        }
    }

    @Test
    fun `登记死亡监听时同步死亡只移除当次端点`() {
        val alive = Any()
        val dead = Any()
        val detached = mutableListOf<Any>()
        val registry = StageChannel.TargetRegistry<Any>(1, { endpoint, death ->
            if (endpoint === dead) death()
        }, { detached += it })
        registry.subscribe("pkg", alive)
        registry.subscribe("pkg", dead)
        assertEquals(listOf(alive), registry.endpointsOf("pkg"))
        assertEquals(listOf(dead), detached)
    }

    @Test
    fun `启动被拒可重试且排空时保持顺序并隔离同 epoch 旧订阅`() {
        val scheduler = object : ScheduledThreadPoolExecutor(1) {
            var reject = true
            override fun schedule(command: Runnable, delay: Long, unit: TimeUnit): ScheduledFuture<*> {
                if (reject) throw RejectedExecutionException()
                return super.schedule(command, delay, unit)
            }
        }
        val id = HostCodeIdentity("pkg", 1, "a".repeat(64))
        fun notice(n: Long) = StageNotice("ep", n, "pkg", 1, id.dexSha256, "cat", false, n)
        val subscription = HostRuntimeAdapterClient.Subscription("ep")
        val callbacks = mutableListOf<(StageNotice) -> Unit>()
        val transport = object : HostRuntimeAdapterClient.Transport {
            override fun subscribe(onNotice: (StageNotice) -> Unit, onDisconnected: () -> Unit): HostRuntimeAdapterClient.Subscription {
                callbacks += onNotice
                if (callbacks.size == 1) {
                    onNotice(notice(1))
                    onNotice(notice(2))
                    onDisconnected()
                } else {
                    onNotice(notice(4))
                }
                return subscription
            }
            override fun sendReceipt(message: RecoveryOutbox.Message) = RecoveryOutbox.Reply.ACCEPTED
        }
        val received = mutableListOf<Long>()
        val reconnected = CountDownLatch(1)
        val client = HostRuntimeAdapterClient(id, "cat", transport, {
            received += it.sequence
            if (it.sequence == 1L) callbacks.first()(notice(3))
            if (it.sequence == 4L) reconnected.countDown()
        }, scheduler, ownsScheduler = true)
        try {
            client.start()
            scheduler.reject = false
            client.start()
            assertTrue(reconnected.await(3, TimeUnit.SECONDS))
            scheduler.submit {}.get(3, TimeUnit.SECONDS)
            callbacks.first()(notice(99))
            callbacks.last()(notice(5))
            assertEquals(listOf(1L, 2L, 3L, 4L, 5L), received)
        } finally {
            client.close()
        }
    }

    @Test
    fun `StageChannel enforces trusted UID authorization and monotonic sequence merging`() {
        val notice = StageNotice(
            server = "epoch-1",
            sequence = 5L,
            packageName = "com.demo.host",
            versionCode = 123L,
            dexSha256 = "b".repeat(64),
            catalog = "0123456789abcdef",
            partial = true,
            publishedNanos = 42L,
        )
        val raw = notice.toJson()

        assertNull(StageChannel.acceptNotice(callingUid = 10099, trustedUid = 10042, raw = raw))
        assertNull(StageChannel.acceptNotice(callingUid = 10042, trustedUid = 10042, raw = null))
        assertNull(StageChannel.acceptNotice(callingUid = 10042, trustedUid = 10042, raw = "{bad"))

        val parsed = StageChannel.acceptNotice(callingUid = 10042, trustedUid = 10042, raw = raw)
        assertNotNull(parsed)
        assertEquals(notice, parsed)

        val older = notice.copy(sequence = 4L)
        val newer = notice.copy(sequence = 6L, partial = false)
        assertEquals(notice, StageChannel.selectNewer(null, notice))
        assertEquals(notice, StageChannel.selectNewer(notice, older))
        assertEquals(newer, StageChannel.selectNewer(notice, newer))
        assertEquals("adapt.stage.subscribe.v1", StageChannel.METHOD)
    }
}
