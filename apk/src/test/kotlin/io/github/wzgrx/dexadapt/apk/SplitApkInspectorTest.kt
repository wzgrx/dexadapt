package io.github.wzgrx.dexadapt.apk

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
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

class SplitApkInspectorTest {
    @get:Rule
    val temp = TemporaryFolder()

    companion object {
        /** 构造极简合法 Android 二进制 XML（AndroidManifest.xml）。 */
        fun minimalManifestXml(packageName: String, versionCode: Int, versionName: String): ByteArray {
            val strings = listOf("manifest", "package", packageName, "versionCode", "versionName", versionName)
            val strData = ByteArrayOutputStream()
            val offsets = IntArray(strings.size)
            strings.forEachIndexed { idx, s ->
                offsets[idx] = strData.size()
                val utf8 = s.toByteArray(Charsets.UTF_8)
                strData.write(s.length)
                strData.write(utf8.size)
                strData.write(utf8)
                strData.write(0)
            }
            while (strData.size() % 4 != 0) strData.write(0)
            val poolHeaderSize = 28
            val stringsStart = poolHeaderSize + strings.size * 4
            val poolSize = stringsStart + strData.size()
            val pool = ByteArray(poolSize)
            ByteBuffer.wrap(pool).order(ByteOrder.LITTLE_ENDIAN).apply {
                putShort(0, 0x0001) // RES_STRING_POOL
                putShort(2, poolHeaderSize.toShort())
                putInt(4, poolSize)
                putInt(8, strings.size)
                putInt(12, 0)
                putInt(16, 1 shl 8) // UTF8_FLAG
                putInt(20, stringsStart)
                putInt(24, 0)
                offsets.forEachIndexed { i, off -> putInt(poolHeaderSize + i * 4, off) }
            }
            System.arraycopy(strData.toByteArray(), 0, pool, stringsStart, strData.size())

            // START_ELEMENT for <manifest package=... versionCode=... versionName=...>
            val attrCount = 3
            val startElemSize = 16 + 20 + attrCount * 20
            val startElem = ByteArray(startElemSize)
            ByteBuffer.wrap(startElem).order(ByteOrder.LITTLE_ENDIAN).apply {
                putShort(0, 0x0102) // RES_XML_START_ELEMENT
                putShort(2, 16)
                putInt(4, startElemSize)
                putInt(8, 1) // line
                putInt(12, -1) // comment
                putInt(16, -1) // ns
                putInt(20, 0) // "manifest"
                putShort(24, 20) // attrStart
                putShort(26, 20) // attrSize
                putShort(28, attrCount.toShort())

                fun attr(i: Int, nameIdx: Int, rawIdx: Int, type: Int, data: Int) {
                    val p = 36 + i * 20
                    putInt(p, -1)
                    putInt(p + 4, nameIdx)
                    putInt(p + 8, rawIdx)
                    putShort(p + 12, 8)
                    put(p + 14, 0)
                    put(p + 15, type.toByte())
                    putInt(p + 16, data)
                }
                attr(0, 1, 2, 0x03, 2) // package = packageName
                attr(1, 3, -1, 0x10, versionCode) // versionCode = int
                attr(2, 4, 5, 0x03, 5) // versionName = versionName
            }

            val endElem = ByteArray(24)
            ByteBuffer.wrap(endElem).order(ByteOrder.LITTLE_ENDIAN).apply {
                putShort(0, 0x0103) // RES_XML_END_ELEMENT
                putShort(2, 16)
                putInt(4, 24)
                putInt(8, 1)
                putInt(12, -1)
                putInt(16, -1)
                putInt(20, 0)
            }

            val total = 8 + pool.size + startElem.size + endElem.size
            val out = ByteArray(total)
            ByteBuffer.wrap(out).order(ByteOrder.LITTLE_ENDIAN).apply {
                putShort(0, 0x0003) // RES_XML
                putShort(2, 8)
                putInt(4, total)
            }
            var pos = 8
            System.arraycopy(pool, 0, out, pos, pool.size); pos += pool.size
            System.arraycopy(startElem, 0, out, pos, startElem.size); pos += startElem.size
            System.arraycopy(endElem, 0, out, pos, endElem.size)
            return out
        }
    }

    @Test
    fun `ApkInspector separates splitDex from extraDex and checks split signature consistency`() {
        val dir = temp.newFolder("splits-test")
        File(dir, "base.apk").also { f ->
            ZipOutputStream(f.outputStream()).use { z ->
                z.putNextEntry(ZipEntry("AndroidManifest.xml")); z.write(minimalManifestXml("com.demo.split", 8080, "8.0.80")); z.closeEntry()
                z.putNextEntry(ZipEntry("classes.dex")); z.write(byteArrayOf(1, 2, 3)); z.closeEntry()
                z.putNextEntry(ZipEntry("assets/plugin.dex")); z.write(byteArrayOf(4, 5, 6)); z.closeEntry()
            }
        }
        File(dir, "split_delivery.apk").also { f ->
            ZipOutputStream(f.outputStream()).use { z ->
                z.putNextEntry(ZipEntry("classes.dex")); z.write(byteArrayOf(7, 8, 9)); z.closeEntry()
                z.putNextEntry(ZipEntry("classes2.dex")); z.write(byteArrayOf(10, 11)); z.closeEntry()
                z.putNextEntry(ZipEntry("assets/hidden.dex")); z.write(byteArrayOf(12)); z.closeEntry()
            }
        }
        File(dir, "split_config.arm64_v8a.apk").also { f ->
            ZipOutputStream(f.outputStream()).use { z ->
                z.putNextEntry(ZipEntry("lib/arm64-v8a/libdemo.so")); z.write(byteArrayOf(0x7f, 'E'.code.toByte(), 'L'.code.toByte(), 'F'.code.toByte())); z.closeEntry()
            }
        }

        val info = ApkInspector.inspect(ApkSet.open(dir))
        assertEquals("com.demo.split", info.packageName)
        assertEquals(8080L, info.versionCode)
        assertEquals(listOf("classes.dex"), info.dex.map { it.name })
        // 代码 split 的 classes*.dex 单独进入 splitDex，不再污染 extraDex！
        assertEquals(listOf("split_delivery.apk!classes.dex", "split_delivery.apk!classes2.dex"), info.splitDex.map { it.name })
        assertEquals(listOf("assets/plugin.dex", "split_delivery.apk!assets/hidden.dex"), info.extraDex.map { it.name })
        // 未签名的拆分包会被签名一致性检查检出
        assertFalse(info.splitSignaturesConsistent)
        assertEquals(2, info.splitSignatureErrors.size)
        assertTrue(info.splitSignatureErrors.any { "split_delivery.apk" in it })
    }
}
