package io.github.wzgrx.dexadapt.libs

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.objectweb.asm.ClassWriter
import org.objectweb.asm.Opcodes
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/**
 * `JarIndex` 回归测试：覆盖 JAR/大写 AAR 读取、目录条目跳过以及单条目/总字节/条目数/嵌套共享预算 ZIP 炸弹防护。
 */
class JarIndexTest {
    @get:Rule
    val temp = TemporaryFolder()

    private fun sampleClassBytes(internalName: String, constantText: String): ByteArray {
        val cw = ClassWriter(0)
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object", arrayOf("java/lang/Runnable"))
        cw.visitField(Opcodes.ACC_PRIVATE, "tag", "Ljava/lang/String;", null, null)?.visitEnd()
        val mv = cw.visitMethod(Opcodes.ACC_PUBLIC, "run", "()V", null, null)
        mv.visitCode()
        mv.visitLdcInsn(constantText)
        mv.visitVarInsn(Opcodes.ALOAD, 0)
        mv.visitFieldInsn(Opcodes.PUTFIELD, internalName, "tag", "Ljava/lang/String;")
        mv.visitInsn(Opcodes.RETURN)
        mv.visitMaxs(2, 1)
        mv.visitEnd()
        cw.visitEnd()
        return cw.toByteArray()
    }

    private fun zipBytes(entries: List<Pair<String, ByteArray?>>): ByteArray =
        ByteArrayOutputStream().apply {
            ZipOutputStream(this).use { z ->
                for ((name, data) in entries) {
                    z.putNextEntry(ZipEntry(name))
                    if (data != null) z.write(data)
                    z.closeEntry()
                }
            }
        }.toByteArray()

    @Test
    fun `支持 JAR 与大写 AAR 读取并自动跳过目录和元数据条目`() {
        val clsBytes = sampleClassBytes("com/demo/NetClient", "hello_jar_index_marker!")
        val jarBytes = zipBytes(
            listOf(
                "com/" to null,
                "com/demo/" to null,
                "META-INF/MANIFEST.MF" to "Manifest-Version: 1.0\n".toByteArray(),
                "module-info.class" to ByteArray(4),
                "com/demo/NetClient.class" to clsBytes,
            ),
        )
        val jarFile = temp.newFile("demo.jar").apply { writeBytes(jarBytes) }
        val jarClasses = JarIndex.load(jarFile)
        assertEquals(1, jarClasses.size)
        val c = jarClasses.single()
        assertEquals("com.demo.NetClient", c.name)
        assertTrue("hello_jar_index_marker!" in c.methods.single().strings)
        assertTrue("com.demo.NetClient#tag" in c.methods.single().fieldRefs)

        // 大写 .AAR 后缀同样识别并解析内嵌 classes.jar
        val aarFile = temp.newFile("DEMO.AAR").apply {
            writeBytes(
                zipBytes(
                    listOf(
                        "res/" to null,
                        "AndroidManifest.xml" to "<manifest/>".toByteArray(),
                        "classes.jar" to jarBytes,
                    ),
                ),
            )
        }
        val aarClasses = JarIndex.load(aarFile)
        assertEquals(1, aarClasses.size)
        assertEquals("com.demo.NetClient", aarClasses.single().name)
    }

    @Test
    fun `单条目超限、条目数超限、忽略条目炸弹与内外层共享总预算超限均抛 IOException`() {
        val clsBytes = sampleClassBytes("com/demo/Tiny", "tiny_ok!")

        // 1. 单条目超出 maxEntryBytes
        val bigClassJar = temp.newFile("big-entry.jar").apply {
            writeBytes(zipBytes(listOf("com/demo/Big.class" to ByteArray(4096))))
        }
        assertThrows(IOException::class.java) {
            JarIndex.load(bigClassJar, maxEntries = 100, maxEntryBytes = 1024L, maxTotalBytes = 65_536L)
        }

        // 2. 条目数超出 maxEntries
        val manyEntriesJar = temp.newFile("many.jar").apply {
            writeBytes(zipBytes((0 until 15).map { i -> "res/f$i.txt" to "x".toByteArray() }))
        }
        assertThrows(IOException::class.java) {
            JarIndex.load(manyEntriesJar, maxEntries = 10, maxEntryBytes = 1024L, maxTotalBytes = 65_536L)
        }

        // 3. 被忽略的普通资源条目展开字节也计入总预算，阻断静默排空 ZIP 炸弹
        val skippedBombJar = temp.newFile("skipped-bomb.jar").apply {
            writeBytes(
                zipBytes(
                    listOf(
                        "res/ignored_bomb.bin" to ByteArray(8192),
                        "com/demo/Tiny.class" to clsBytes,
                    ),
                ),
            )
        }
        assertThrows(IOException::class.java) {
            JarIndex.load(skippedBombJar, maxEntries = 100, maxEntryBytes = 4096L, maxTotalBytes = 4096L)
        }

        // 4. AAR 外层读取内嵌 JAR 与内层解压共享总展开字节预算
        val innerJar = zipBytes(
            listOf(
                "com/demo/Tiny.class" to clsBytes,
                "assets/pad.bin" to ByteArray(3000),
            ),
        )
        val nestedAar = File(temp.root, "nested.aar").apply {
            writeBytes(zipBytes(listOf("classes.jar" to innerJar)))
        }
        assertThrows(IOException::class.java) {
            JarIndex.load(nestedAar, maxEntries = 100, maxEntryBytes = 16_384L, maxTotalBytes = 3200L)
        }
    }

    @Test
    fun `P0-03 保留 v0_17 JarIndex load(File) 精确 JVM 二进制入口`() {
        val clsBytes = sampleClassBytes("com/demo/Compat", "compat_v017_marker!")
        val jarFile = temp.newFile("compat.jar").apply {
            writeBytes(zipBytes(listOf("com/demo/Compat.class" to clsBytes)))
        }
        // 通过精确 JVM 反射描述符调用 v0.17.0 单参 load(File) 入口，验证二进制调用方绝不抛 NoSuchMethodError
        val legacyLoad = JarIndex::class.java.getDeclaredMethod("load", File::class.java)
        @Suppress("UNCHECKED_CAST")
        val loaded = legacyLoad.invoke(JarIndex, jarFile) as List<io.github.wzgrx.dexadapt.dexlib.ClassInfo>
        assertEquals(1, loaded.size)
        assertEquals("com.demo.Compat", loaded.single().name)
    }
}
