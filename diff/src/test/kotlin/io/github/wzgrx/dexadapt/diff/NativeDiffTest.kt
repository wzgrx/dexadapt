package io.github.wzgrx.dexadapt.diff

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.zip.CRC32
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/** 原生库差异测试：含样本 APK 冒烟、多 ABI 共同库遍历与 `st_size` 零值对称性回归。 */
class NativeDiffTest {
    @get:Rule
    val temp = TemporaryFolder()

    private val dir = File(System.getenv("DEXADAPT_SAMPLES")?.takeIf { it.isNotBlank() } ?: (System.getProperty("user.home") + "/projects/xhs-apks"))

    private fun minimalElf(exports: List<Pair<String, Long>>): ByteArray {
        val strOut = ByteArrayOutputStream().apply { write(0) }
        fun addStr(s: String): Int {
            val o = strOut.size()
            strOut.write(s.toByteArray(Charsets.UTF_8))
            strOut.write(0)
            return o
        }
        val symSpecs = exports.mapIndexed { i, (n, sz) -> Triple(addStr(n), (0x2000 + i * 0x100).toLong(), sz) }
        val strBytes = strOut.toByteArray()
        val totalSize = 0x2000
        val bytes = ByteArray(totalSize)
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        val strOff = 0x400
        val symOff = 0x800
        val hashOff = 0x1000
        val dynOff = 0x1200

        bytes[0] = 0x7f; bytes[1] = 'E'.code.toByte(); bytes[2] = 'L'.code.toByte(); bytes[3] = 'F'.code.toByte()
        bytes[4] = 2; bytes[5] = 1; bytes[6] = 1
        buf.putShort(0x10, 3); buf.putShort(0x12, 183); buf.putInt(0x14, 1)
        buf.putLong(0x20, 0x40L)
        buf.putShort(0x34, 64); buf.putShort(0x36, 56); buf.putShort(0x38, 2)
        strBytes.copyInto(bytes, strOff)
        symSpecs.forEachIndexed { i, (nOff, v, sz) ->
            val p = symOff + (i + 1) * 24
            buf.putInt(p, nOff)
            bytes[p + 4] = ((1 shl 4) or 2).toByte()
            buf.putShort(p + 6, 1)
            buf.putLong(p + 8, v)
            buf.putLong(p + 16, sz)
        }
        buf.putInt(hashOff, 1)
        buf.putInt(hashOff + 4, symSpecs.size + 1)
        val dynEntries = listOf(5L to strOff.toLong(), 10L to strBytes.size.toLong(), 6L to symOff.toLong(), 4L to hashOff.toLong(), 0L to 0L)
        dynEntries.forEachIndexed { i, (t, v) ->
            buf.putLong(dynOff + i * 16, t)
            buf.putLong(dynOff + i * 16 + 8, v)
        }
        fun putPhdr(idx: Int, type: Int, off: Long, size: Long) {
            val p = 0x40 + idx * 56
            buf.putInt(p, type); buf.putInt(p + 4, 5)
            buf.putLong(p + 8, off); buf.putLong(p + 16, off); buf.putLong(p + 24, off)
            buf.putLong(p + 32, size); buf.putLong(p + 40, size); buf.putLong(p + 48, 0x1000L)
        }
        putPhdr(0, 1, 0L, totalSize.toLong())
        putPhdr(1, 2, dynOff.toLong(), (dynEntries.size * 16).toLong())
        return bytes
    }

    private fun packApk(file: File, entries: Map<String, ByteArray>) {
        ZipOutputStream(file.outputStream()).use { z ->
            for ((name, content) in entries) {
                z.putNextEntry(
                    ZipEntry(name).apply {
                        method = ZipEntry.STORED
                        size = content.size.toLong()
                        compressedSize = content.size.toLong()
                        crc = CRC32().apply { update(content) }.value
                    },
                )
                z.write(content)
                z.closeEntry()
            }
        }
    }

    @Test
    fun `lists export changes between two versions`() {
        val a = File(dir, "cn-9491803-device.apk")
        val b = File(dir, "cn-9500803-device.apk")
        assumeTrue(a.isFile && b.isFile)
        val d = NativeDiff.of(listOf(a), listOf(b))
        d.changed.take(8).forEach { System.err.println("  $it") }
        System.err.println("${d.changed.size} libraries changed exports or dependencies")
        assertTrue(d.changed.all { "：" in it })
        assertTrue(NativeDiff.of(listOf(b), listOf(b)).empty)
    }

    @Test
    fun `首选 ABI 无共同库时仍遍历其他共同 ABI 并在行中保留 ABI 标识`() {
        val oldSo = minimalElf(listOf("Java_com_demo_Native_run" to 64L))
        val newSo = minimalElf(listOf("Java_com_demo_Native_run" to 192L, "extra_export" to 32L))
        val apkA = temp.newFile("multi-abi-old.apk").also {
            packApk(
                it,
                mapOf(
                    "lib/arm64-v8a/libonly_old.so" to oldSo,
                    "lib/armeabi-v7a/libshared.so" to oldSo,
                ),
            )
        }
        val apkB = temp.newFile("multi-abi-new.apk").also {
            packApk(
                it,
                mapOf(
                    "lib/arm64-v8a/libonly_new.so" to newSo,
                    "lib/armeabi-v7a/libshared.so" to newSo,
                ),
            )
        }
        val diff = NativeDiff.of(listOf(apkA), listOf(apkB))
        assertEquals(1, diff.changed.size)
        val line = diff.changed.single()
        assertTrue("结果行应标明共同 ABI 名称", line.startsWith("armeabi-v7a/libshared.so："))
        assertTrue(line.contains("extra_export"))
    }

    @Test
    fun `st_size 零值变化在正反两个方向上表现对称`() {
        assertTrue(NativeDiff.isSignificantSizeDrift(0L, 64L))
        assertTrue(NativeDiff.isSignificantSizeDrift(64L, 0L))
        assertFalse(NativeDiff.isSignificantSizeDrift(0L, 16L))
        assertFalse(NativeDiff.isSignificantSizeDrift(16L, 0L))
        assertFalse(NativeDiff.isSignificantSizeDrift(0L, 0L))
    }
}
