package io.github.wzgrx.dexadapt.dexlib

import org.junit.*
import org.junit.Assert.*
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.io.File
import java.io.IOException
import java.security.MessageDigest
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class CacheIntegrityTest {
    private lateinit var dir:File
    private val keys=listOf("dexadapt.cache.dir","dexadapt.cache.maxEntries","dexadapt.cache.maxBytes")
    private lateinit var old:Map<String,String?>
    @Before fun setup(){dir=kotlin.io.path.createTempDirectory("dex-cache-").toFile();old=keys.associateWith(System::getProperty);System.setProperty(keys[0],dir.path);System.clearProperty(keys[1]);System.clearProperty(keys[2])}
    @After fun cleanup(){old.forEach { (k,v)->if(v==null)System.clearProperty(k) else System.setProperty(k,v) };dir.deleteRecursively()}
    @Test fun `eleven package workset survives and explicit budgets evict oldest`() {
        fun write(digest: String): File {
            val key = IndexCache.keyForDigest(digest)
            IndexCache.write(key, DexIndex.assemble(emptyList(), digest))
            return File(dir, "$key.dxi")
        }
        repeat(12) { i -> write("dex$i").setLastModified(1000L + i) }
        assertEquals(12,dir.listFiles()!!.count { it.extension=="dxi" })
        System.setProperty(keys[1], "3")
        assertTrue(write("new").isFile)
        assertEquals(3, dir.listFiles()!!.count { it.extension == "dxi" })
        assertFalse(File(dir, "${IndexCache.keyForDigest("dex0")}.dxi").exists())
        System.setProperty(keys[2], "1")
        assertFalse(write("too-big").exists())
        // P1-12：单条超预算记录放弃发布，已有 3 条有效缓存保持完好且不残留临时文件
        assertEquals(3,dir.listFiles()!!.count { it.extension=="dxi" })
        assertEquals(0,dir.listFiles()!!.count { it.name.endsWith(".tmp") })
    }
    @Test fun `corrupt payload and wrong code identity cannot be reused`() {
        val index = DexIndex.assemble(emptyList(), "expected")
        val key = IndexCache.keyForDigest(index.dexSha256)
        val other = IndexCache.keyForDigest("other")
        IndexCache.write(other, index)
        assertTrue(dir.listFiles()!!.isEmpty())
        IndexCache.write(key, index)
        assertNull(IndexCache.read(key, "other"))
        assertNotNull(IndexCache.read(key, "expected"))
        val f = File(dir, "$key.dxi")
        val misplaced = f.copyTo(File(dir, "$other.dxi"))
        assertNull(IndexCache.readMetadataOnly(other))
        assertFalse(misplaced.exists())
        val bytes = f.readBytes()
        bytes[8] = (bytes[8].toInt() xor 1).toByte()
        f.writeBytes(bytes)
        assertNull(IndexCache.read(key))
        assertFalse(f.exists())
    }

    @Test fun `瞬时读取错误保留缓存且损坏清理不误删已替换的新文件`() {
        val index = DexIndex.assemble(emptyList(), "dex")
        val key = IndexCache.keyForDigest(index.dexSha256)
        IndexCache.write(key, index)
        try {
            IndexCache.readHookForTest = { throw IOException("读取暂时失败") }
            assertNull(IndexCache.read(key))
            val file = File(dir, "$key.dxi")
            assertTrue(file.isFile)
            file.writeBytes(ByteArray(65))
            IndexCache.readHookForTest = { IndexCache.write(key, index) }
            assertNull(IndexCache.read(key))
        } finally {
            IndexCache.readHookForTest = null
        }
        assertNotNull(IndexCache.read(key))
    }
    @Test
    fun `畸形变长整数和超大长度即使摘要正确也会被清理`() {
        val header = ByteArrayOutputStream().apply {
            DataOutputStream(this).use { out ->
                out.writeInt(0x44584149)
                out.writeInt(IndexCache.FORMAT)
                out.writeUTF("dex")
            }
        }.toByteArray()
        val huge = byteArrayOf(-1, -1, -1, -1, 7)
        val cases = mapOf(
            "过长整数" to byteArrayOf(-128, -128, -128, -128, -128, 0, 0, 0),
            "第五字节溢出" to byteArrayOf(-128, -128, -128, -128, 16, 0, 0),
            "负长度" to byteArrayOf(-1, -1, -1, -1, 15),
            "字符串表" to huge,
            "字符串" to byteArrayOf(1) + huge,
            "类表" to byteArrayOf(0) + huge,
            // 一个空字符串、一个类：接口列表长度后只剩 5 字节
            "接口列表" to byteArrayOf(1, 0, 1, 0, 0) + huge + ByteArray(5),
        )
        val key = IndexCache.keyForDigest("dex")
        val file = File(dir, "$key.dxi")
        for ((name, body) in cases) {
            val sec1 = header + body
            val sec1Sha = MessageDigest.getInstance("SHA-256").digest(sec1)
            val sec2 = byteArrayOf(0, 0)
            val sec2Sha = MessageDigest.getInstance("SHA-256").apply {
                update(sec1Sha)
                update(sec2)
            }.digest()
            file.writeBytes(sec1 + sec1Sha + sec2 + sec2Sha)
            assertNull(name, IndexCache.read(key))
            assertFalse(name, file.exists())
        }
        // Section 1 合法而 Section 2 操作码表声明超大计数时，完整读取同样必须拒绝并清理
        val validSec1 = header + byteArrayOf(0, 0)
        val validSec1Sha = MessageDigest.getInstance("SHA-256").digest(validSec1)
        val badSec2 = byteArrayOf(0) + huge
        val badSec2Sha = MessageDigest.getInstance("SHA-256").apply {
            update(validSec1Sha)
            update(badSec2)
        }.digest()
        file.writeBytes(validSec1 + validSec1Sha + badSec2 + badSec2Sha)
        assertNull("Section2操作码表", IndexCache.read(key))
        assertFalse("Section2操作码表", file.exists())
    }

    @Test
    fun `合法长字符串跨越预读缓冲区且保留五字节标志位`() {
        val text = "中".repeat(70000) + "\u0000\uD800"
        val cls = ClassInfo("Demo", null, emptyList(), -1, sourceFile = text)
        val key = IndexCache.keyForDigest("dex")
        IndexCache.write(key, DexIndex.assemble(listOf(cls), "dex"))
        val result = checkNotNull(IndexCache.read(key, "dex")).classes.getValue("Demo")
        assertEquals(-1, result.flags)
        assertEquals(text, result.sourceFile)
    }

    @Test fun `code content identifies cache while repackaging does not`() {
        fun apk(name:String,dex:ByteArray,extra:String):File=File(dir,name).also { f->ZipOutputStream(f.outputStream()).use { z->
            z.putNextEntry(ZipEntry("classes.dex"));z.write(dex);z.closeEntry();z.putNextEntry(ZipEntry("META-INF/test"));z.write(extra.toByteArray());z.closeEntry()
        } }
        val a=apk("a.apk",byteArrayOf(1,2,3),"old");val b=apk("b.apk",byteArrayOf(1,2,3),"new");val c=apk("c.apk",byteArrayOf(1,2,4),"old")
        val regex=Regex("classes\\d*\\.dex");assertEquals(IndexCache.key(a,regex),IndexCache.key(b,regex));assertNotEquals(IndexCache.key(a,regex),IndexCache.key(c,regex))
    }
}
