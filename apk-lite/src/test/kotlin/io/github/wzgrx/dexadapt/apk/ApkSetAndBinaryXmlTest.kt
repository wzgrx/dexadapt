package io.github.wzgrx.dexadapt.apk

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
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

class ApkSetAndBinaryXmlTest {
    @get:Rule
    val temp = TemporaryFolder()

    @Test
    fun `ApkSet opens single apk, split directory, and apks bundle with content-addressed extraction`() {
        val baseApk = createZipApk(File(temp.root, "base.apk"), "com.demo.lite", 101, "1.0.1", withDex = true)
        val single = ApkSet.open(baseApk)
        assertEquals(baseApk, single.base)
        assertEquals(1, single.files.size)

        // 拆分包目录
        val splitDir = temp.newFolder("splits")
        baseApk.copyTo(File(splitDir, "base.apk"))
        createZipApk(File(splitDir, "split_config.arm64_v8a.apk"), "com.demo.lite", 101, "1.0.1", withDex = false)
        val dirSet = ApkSet.open(splitDir)
        assertEquals("base.apk", dirSet.base.name)
        assertEquals(2, dirSet.files.size)
        val codeApks = ApkLiteInspector.codeApks(dirSet.files)
        assertEquals(1, codeApks.size)
        assertEquals("base.apk", codeApks.single().name)

        // .apks 容器解包与复用
        val bundle = File(temp.root, "app.apks")
        ZipOutputStream(bundle.outputStream()).use { z ->
            z.putNextEntry(ZipEntry("splits/base-master.apk"))
            z.write(baseApk.readBytes())
            z.closeEntry()
        }
        val bundleSet = ApkSet.open(bundle)
        assertTrue(bundleSet.base.isFile)
        val summary = ApkLiteInspector.readManifestSummary(bundleSet.base)
        assertNotNull(summary)
        assertEquals("com.demo.lite", summary!!.packageName)
        assertEquals(101L, summary.versionCode)
        assertEquals("1.0.1", summary.versionName)
    }

    @Test
    fun `BinaryXml parses valid manifest and rejects malformed or truncated binary xml cleanly`() {
        val validXml = buildManifestXml("com.demo.xml", 42, "4.2.0")
        val doc = BinaryXml.parse(validXml)
        assertEquals("manifest", doc.name)
        assertEquals("com.demo.xml", doc.attrs["package"])
        assertEquals("42", doc.attrs["versionCode"])
        assertEquals("4.2.0", doc.attrs["versionName"])

        // 截断或非法魔数不应崩溃 OOM，应抛参数异常
        assertThrows(IllegalArgumentException::class.java) {
            BinaryXml.parse(byteArrayOf(0x00, 0x01, 0x02))
        }
        // 超出 32 位范围的 SDK 字段不会静默截断
        val hugeSdk = buildManifestXml("com.demo.xml", 1, "1.0", minSdkRaw = "99999999999")
        val parsed = ApkLiteInspector.readManifestSummary(createZipWithRawManifest(File(temp.root, "huge.apk"), hugeSdk))
        assertNotNull(parsed)
        assertNull("越界 minSdk 必须返回 null 而非 32 位截断", parsed!!.minSdk)
    }

    private fun createZipApk(target: File, pkg: String, versionCode: Int, versionName: String, withDex: Boolean): File {
        ZipOutputStream(target.outputStream()).use { z ->
            z.putNextEntry(ZipEntry("AndroidManifest.xml"))
            z.write(buildManifestXml(pkg, versionCode, versionName))
            z.closeEntry()
            if (withDex) {
                z.putNextEntry(ZipEntry("classes.dex"))
                z.write("dex\n035\u0000".toByteArray(Charsets.US_ASCII) + ByteArray(104))
                z.closeEntry()
            }
        }
        return target
    }

    private fun createZipWithRawManifest(target: File, manifest: ByteArray): File {
        ZipOutputStream(target.outputStream()).use { z ->
            z.putNextEntry(ZipEntry("AndroidManifest.xml"))
            z.write(manifest)
            z.closeEntry()
        }
        return target
    }

    private fun buildManifestXml(pkg: String, versionCode: Int, versionName: String, minSdkRaw: String? = null): ByteArray {
        val strings = mutableListOf("manifest", "package", pkg, "versionCode", "versionName", versionName)
        if (minSdkRaw != null) {
            strings += listOf("uses-sdk", "minSdkVersion", minSdkRaw)
        }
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

        val body = ByteArrayOutputStream()
        val startElem = ByteArray(16 + 20 + 60)
        ByteBuffer.wrap(startElem).order(ByteOrder.LITTLE_ENDIAN).apply {
            putShort(0, 0x0102); putShort(2, 16); putInt(4, startElem.size)
            putInt(8, 1); putInt(12, -1); putInt(16, -1); putInt(20, 0)
            putShort(24, 20); putShort(26, 20); putShort(28, 3)
            fun attr(i: Int, n: Int, r: Int, t: Int, d: Int) {
                val p = 36 + i * 20
                putInt(p, -1); putInt(p + 4, n); putInt(p + 8, r); putShort(p + 12, 8); put(p + 15, t.toByte()); putInt(p + 16, d)
            }
            attr(0, 1, 2, 0x03, 2); attr(1, 3, -1, 0x10, versionCode); attr(2, 4, 5, 0x03, 5)
        }
        body.write(startElem)
        if (minSdkRaw != null) {
            val sdkStart = ByteArray(16 + 20 + 20)
            ByteBuffer.wrap(sdkStart).order(ByteOrder.LITTLE_ENDIAN).apply {
                putShort(0, 0x0102); putShort(2, 16); putInt(4, sdkStart.size)
                putInt(8, 2); putInt(12, -1); putInt(16, -1); putInt(20, 6)
                putShort(24, 20); putShort(26, 20); putShort(28, 1)
                putInt(36, -1); putInt(40, 7); putInt(44, 8); putShort(48, 8); put(51, 0x03); putInt(52, 8)
            }
            val sdkEnd = ByteArray(24)
            ByteBuffer.wrap(sdkEnd).order(ByteOrder.LITTLE_ENDIAN).apply {
                putShort(0, 0x0103); putShort(2, 16); putInt(4, 24); putInt(8, 2); putInt(12, -1); putInt(16, -1); putInt(20, 6)
            }
            body.write(sdkStart)
            body.write(sdkEnd)
        }
        val endElem = ByteArray(24)
        ByteBuffer.wrap(endElem).order(ByteOrder.LITTLE_ENDIAN).apply {
            putShort(0, 0x0103); putShort(2, 16); putInt(4, 24); putInt(8, 3); putInt(12, -1); putInt(16, -1); putInt(20, 0)
        }
        body.write(endElem)
        val bodyBytes = body.toByteArray()
        val out = ByteArray(8 + pool.size + bodyBytes.size)
        ByteBuffer.wrap(out).order(ByteOrder.LITTLE_ENDIAN).apply {
            putShort(0, 0x0003); putShort(2, 8); putInt(4, out.size)
        }
        System.arraycopy(pool, 0, out, 8, pool.size)
        System.arraycopy(bodyBytes, 0, out, 8 + pool.size, bodyBytes.size)
        return out
    }
}
