package io.github.wzgrx.dexadapt.apk

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.concurrent.TimeUnit
import java.util.zip.ZipFile

/** 和 readelf 的结果逐个比：导出符号、导入符号、依赖库、soname。需要样本 APK 和 binutils 的 readelf。 */
class ElfTest {
    private val apk = File(System.getenv("DEXADAPT_SAMPLES")?.takeIf { it.isNotBlank() } ?: (System.getProperty("user.home") + "/projects/xhs-apks"), "cn-9500803-device.apk")

    @Test
    fun `ELF64 的每个加载段都须满足 16 KiB 页对齐`() {
        val buf = ByteBuffer.allocate(256).order(ByteOrder.LITTLE_ENDIAN)
        buf.putInt(0, 0x464c457f).put(4, 2).put(5, 1)
        buf.putLong(0x20, 64).putShort(0x36, 56).putShort(0x38, 2)
        fun parse() = Elf.parse(buf.array())
        assertFalse(parse().is16KbPageAligned)

        fun load(ph: Int, offset: Long, vaddr: Long, align: Long) {
            buf.putInt(ph, 1).putLong(ph + 8, offset).putLong(ph + 16, vaddr)
            buf.putLong(ph + 32, 16).putLong(ph + 40, 16).putLong(ph + 48, align)
        }
        load(64, 0, 0, 0x4000)
        load(120, 0xc0, 0x40c0, 0x1000)
        assertEquals(0x1000L, parse().loads.last().align)
        assertFalse(parse().is16KbPageAligned)
        load(120, 0xc0, 0x40c0, 0x4000)
        assertTrue(parse().is16KbPageAligned)
        load(120, 0xc0, 0x50c0, 0x4000)
        assertFalse(parse().is16KbPageAligned)
    }

    @Test
    fun `ARM64 序言回溯保留 BTI 和 PAC 前缀并区分 Dart 栈指针`() {
        val buf = Arm64InsnDecoder.littleEndian(ByteArray(16))
        buf.putInt(0xD503245F.toInt()).putInt(0xD503233F.toInt())
        buf.putInt(0xA9BF7BFD.toInt()).putInt(0xA9BF79FD.toInt())
        assertTrue(Arm64InsnDecoder.isBti(buf.getInt(0)))
        assertTrue(Arm64InsnDecoder.isPac(buf.getInt(4)))
        assertTrue(Arm64InsnDecoder.isFrameSetup(buf, 8))
        assertEquals(0, Arm64InsnDecoder.findPrologue(buf, 8, 0))
        assertFalse(Arm64InsnDecoder.isFrameSetup(buf, 12))
        assertTrue(Arm64InsnDecoder.isFrameSetup(buf, 12, dartAot = true))
    }

    @Test
    fun `ADRP 负页偏移与 ADD 跨页配对后清除被覆盖的寄存器`() {
        val tracker = Arm64InsnDecoder.AddressTracker()
        assertNull(tracker.decode(0xF0FFFFE0.toInt(), 0x2ffc)) // ADRP X0, 0x1000
        assertEquals(0x1120L, tracker.decode(0x91048000.toInt(), 0x3000)) // ADD X0, X0, #0x120
        assertEquals(0x2ffcL, tracker.adrpPc)
        assertNull(tracker.decode(0x91048000.toInt(), 0x3004))
    }

    private fun readelf(vararg args: String, file: File): List<String> {
        val p = ProcessBuilder(listOf("readelf", "-W") + args + file.path).redirectErrorStream(true).start()
        val out = p.inputStream.bufferedReader().readLines()
        p.waitFor(30, TimeUnit.SECONDS)
        return out
    }

    @Test
    fun `matches readelf on real libraries`() {
        assumeTrue(apk.isFile && runCatching { ProcessBuilder("readelf", "--version").start().waitFor() == 0 }.getOrDefault(false))
        val dir = java.nio.file.Files.createTempDirectory("elf").toFile()
        try {
            var checked = 0
            ZipFile(apk).use { zip ->
                val libs = zip.entries().asSequence().filter { it.name.startsWith("lib/arm64-v8a/") && it.name.endsWith(".so") }.sortedBy { it.size }.toList()
                for (e in libs.take(40)) {
                    val bytes = zip.getInputStream(e).readBytes()
                    val f = File(dir, e.name.substringAfterLast('/')).apply { writeBytes(bytes) }
                    val elf = Elf.parse(bytes)
                    // readelf --dyn-syms：Num Value Size Type Bind Vis Ndx Name
                    val rows = readelf("--dyn-syms", file = f).map { it.trim().split(Regex("\\s+")) }.filter { it.size >= 8 && it[0].endsWith(":") && it[0] != "Num:" }
                    val names = rows.filter { it.size >= 8 }.map { it[7].substringBefore('@') to it[6] }.filter { it.first.isNotEmpty() }
                    val exported = names.filter { (n, ndx) -> ndx != "UND" && rows.first { r -> r[7].substringBefore('@') == n }[4] != "LOCAL" }.map { it.first }.toSortedSet()
                    val imported = names.filter { it.second == "UND" }.map { it.first }.toSortedSet()
                    assertEquals(e.name, exported, elf.exported.toSortedSet())
                    assertEquals(e.name, imported, elf.imported.toSortedSet())
                    val needed = readelf("-d", file = f).mapNotNull { Regex("\\(NEEDED\\).*\\[(.+)]").find(it)?.groupValues?.get(1) }
                    assertEquals(e.name, needed, elf.needed)
                    checked++
                }
            }
            System.err.println("compared $checked libraries with readelf")
        } finally {
            dir.deleteRecursively()
        }
    }
}
