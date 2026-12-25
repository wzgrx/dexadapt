package io.github.wzgrx.dexadapt.android

import io.github.wzgrx.dexadapt.runtime.StageNotice
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class V023MultiUserRuntimeTest {
    @get:Rule
    val temp = TemporaryFolder()

    @Test
    fun `AndroidMultiUser handles MIUI DualApp 999 and work profile UIDs while rejecting system UID spoofing`() {
        val primaryAppUid = 10234
        val dualAppUid = AndroidMultiUser.uidForUser(999, 10234)
        assertEquals(99910234, dualAppUid)
        assertEquals(0, AndroidMultiUser.userIdOf(primaryAppUid))
        assertEquals(999, AndroidMultiUser.userIdOf(dualAppUid))
        assertEquals(10234, AndroidMultiUser.appIdOf(dualAppUid))
        assertFalse(AndroidMultiUser.isSecondaryUser(primaryAppUid))
        assertTrue(AndroidMultiUser.isSecondaryUser(dualAppUid))

        assertTrue(AndroidMultiUser.isSameApp(primaryAppUid, dualAppUid, allowCrossUser = true))
        assertFalse(AndroidMultiUser.isSameApp(primaryAppUid, dualAppUid, allowCrossUser = false))
        assertFalse(AndroidMultiUser.isSameApp(primaryAppUid, 99910235, allowCrossUser = true))

        // System (1000) / Shell (2000) must NEVER match across users even when appId == 1000
        assertFalse(AndroidMultiUser.isSameApp(1000, 99901000, allowCrossUser = true))
        assertFalse(AndroidMultiUser.isSameApp(2000, 1002000, allowCrossUser = true))

        val parsed = AndroidMultiUser.parseAuthority("0@io.github.wzgrx.shuclear.bridge")
        assertEquals(0, parsed.userId)
        assertEquals("io.github.wzgrx.shuclear.bridge", parsed.authority)

        val plain = AndroidMultiUser.parseAuthority("io.github.wzgrx.shuclear.bridge")
        assertNull(plain.userId)
        assertEquals("io.github.wzgrx.shuclear.bridge", plain.authority)

        assertEquals(
            listOf("io.github.wzgrx.shuclear.bridge"),
            AndroidMultiUser.candidateProviderAuthorities("io.github.wzgrx.shuclear.bridge", primaryAppUid),
        )
        assertEquals(
            listOf("io.github.wzgrx.shuclear.bridge", "0@io.github.wzgrx.shuclear.bridge"),
            AndroidMultiUser.candidateProviderAuthorities("io.github.wzgrx.shuclear.bridge", dualAppUid),
        )
    }

    @Test
    fun `StageChannel acceptNotice supports cross-user same-app notices only when explicitly enabled`() {
        val notice = StageNotice(
            server = "ep1",
            sequence = 7L,
            packageName = "com.xingin.xhs",
            versionCode = 9601801L,
            dexSha256 = "b".repeat(64),
            catalog = "cat1",
            partial = false,
            publishedNanos = 123456L,
        )
        val raw = notice.toJson()

        assertNull(StageChannel.acceptNotice(callingUid = 10234, trustedUid = 99910234, raw = raw, allowCrossUserSameApp = false))
        val accepted = StageChannel.acceptNotice(callingUid = 10234, trustedUid = 99910234, raw = raw, allowCrossUserSameApp = true)
        assertNotNull(accepted)
        assertEquals(7L, accepted!!.sequence)
        assertNull(StageChannel.acceptNotice(callingUid = 10235, trustedUid = 99910234, raw = raw, allowCrossUserSameApp = true))
    }

    @Test
    fun `PreFlightScanner orderedCluster prioritizes true base apk without split attribute and HostVersion tracks split changes`() {
        val splitApk = createTestApk(File(temp.root, "ad_split.apk"), split = "ad_split", contentSeed = 1)
        val baseApk = createTestApk(File(temp.root, "com.xingin.xhs.apk"), split = null, contentSeed = 2)

        val ordered = PreFlightScanner.orderedCluster(listOf(splitApk, baseApk))
        assertEquals(listOf(baseApk, splitApk), ordered)

        val idBefore = HostVersion.installationIdentityOfFiles(listOf(baseApk, splitApk), 1000L)
        assertNotNull(idBefore)

        // Updating only the feature split (growing its size) changes installationIdentity even when base.apk & lastUpdateTime stay identical
        val updatedSplit = createTestApk(File(temp.root, "ad_split.apk"), split = "ad_split", contentSeed = 3, extraBytes = 64)
        val idAfter = HostVersion.installationIdentityOfFiles(listOf(baseApk, updatedSplit), 1000L)
        assertNotEquals(idBefore, idAfter)
    }

    private fun createTestApk(target: File, split: String?, contentSeed: Int, extraBytes: Int = 0): File {
        val strings = mutableListOf("manifest", "package", "com.xingin.xhs", "versionCode", "versionName", "9.60.1")
        if (split != null) strings += listOf("split", split)
        val strData = ByteArrayOutputStream()
        val offsets = IntArray(strings.size)
        strings.forEachIndexed { idx, s ->
            offsets[idx] = strData.size()
            val utf8 = s.toByteArray(Charsets.UTF_8)
            strData.write(s.length); strData.write(utf8.size); strData.write(utf8); strData.write(0)
        }
        while (strData.size() % 4 != 0) strData.write(0)
        val stringsStart = 28 + strings.size * 4
        val poolSize = stringsStart + strData.size()
        val pool = ByteArray(poolSize)
        ByteBuffer.wrap(pool).order(ByteOrder.LITTLE_ENDIAN).apply {
            putShort(0, 0x0001); putShort(2, 28); putInt(4, poolSize)
            putInt(8, strings.size); putInt(16, 1 shl 8); putInt(20, stringsStart)
            offsets.forEachIndexed { i, off -> putInt(28 + i * 4, off) }
        }
        System.arraycopy(strData.toByteArray(), 0, pool, stringsStart, strData.size())
        val attrCount = if (split != null) 4 else 3
        val startElem = ByteArray(16 + 20 + attrCount * 20)
        ByteBuffer.wrap(startElem).order(ByteOrder.LITTLE_ENDIAN).apply {
            putShort(0, 0x0102); putShort(2, 16); putInt(4, startElem.size)
            putInt(8, 1); putInt(12, -1); putInt(16, -1); putInt(20, 0)
            putShort(24, 20); putShort(26, 20); putShort(28, attrCount.toShort())
            fun attr(i: Int, n: Int, r: Int, t: Int, d: Int) {
                val p = 36 + i * 20
                putInt(p, -1); putInt(p + 4, n); putInt(p + 8, r); putShort(p + 12, 8); put(p + 15, t.toByte()); putInt(p + 16, d)
            }
            attr(0, 1, 2, 0x03, 2); attr(1, 3, -1, 0x10, 9601801); attr(2, 4, 5, 0x03, 5)
            if (split != null) attr(3, 6, 7, 0x03, 7)
        }
        val endElem = ByteArray(24)
        ByteBuffer.wrap(endElem).order(ByteOrder.LITTLE_ENDIAN).apply {
            putShort(0, 0x0103); putShort(2, 16); putInt(4, 24); putInt(8, 2); putInt(12, -1); putInt(16, -1); putInt(20, 0)
        }
        val xml = ByteArray(8 + pool.size + startElem.size + endElem.size)
        ByteBuffer.wrap(xml).order(ByteOrder.LITTLE_ENDIAN).apply {
            putShort(0, 0x0003); putShort(2, 8); putInt(4, xml.size)
        }
        System.arraycopy(pool, 0, xml, 8, pool.size)
        System.arraycopy(startElem, 0, xml, 8 + pool.size, startElem.size)
        System.arraycopy(endElem, 0, xml, 8 + pool.size + startElem.size, endElem.size)

        ZipOutputStream(target.outputStream()).use { z ->
            z.putNextEntry(ZipEntry("AndroidManifest.xml"))
            z.write(xml)
            z.closeEntry()
            z.putNextEntry(ZipEntry("classes.dex"))
            z.write("dex\n035\u0000".toByteArray(Charsets.US_ASCII) + ByteArray(104 + extraBytes) { contentSeed.toByte() })
            z.closeEntry()
        }
        return target
    }
}
