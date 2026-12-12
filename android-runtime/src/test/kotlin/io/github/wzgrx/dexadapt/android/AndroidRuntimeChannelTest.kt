package io.github.wzgrx.dexadapt.android

import io.github.wzgrx.dexadapt.runtime.StageNotice
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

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
        assertNull(DigestChannel.acceptReply(null))

        val ticket = "identity-ticket-v1-${"1".repeat(64)}.json"
        assertTrue(DigestChannel.tryAcquireAttemptSlot(ticket, 10_000L))
        assertFalse(DigestChannel.tryAcquireAttemptSlot(ticket, 11_000L))
        assertFalse(DigestChannel.tryAcquireAttemptSlot(ticket, 12_999L))
        assertTrue(DigestChannel.tryAcquireAttemptSlot(ticket, 13_000L))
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
