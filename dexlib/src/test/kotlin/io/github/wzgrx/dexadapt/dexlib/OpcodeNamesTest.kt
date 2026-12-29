package io.github.wzgrx.dexadapt.dexlib

import com.android.tools.smali.dexlib2.Opcode
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.util.concurrent.Callable
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors

/**
 * `OpcodeNames` 并发与超限回归、`IndexCache` 操作码往返及软链/有界读防护测试。
 */
class OpcodeNamesTest {
    private lateinit var tempDir: File
    private lateinit var cacheDir: File
    private var oldCacheDir: String? = null

    @Before
    fun setup() {
        OpcodeNames.resetDynamicForTest()
        tempDir = kotlin.io.path.createTempDirectory("opcode-names-test-").toFile()
        cacheDir = File(tempDir, "cache")
        oldCacheDir = System.getProperty("dexadapt.cache.dir")
        System.setProperty("dexadapt.cache.dir", cacheDir.path)
    }

    @After
    fun tearDown() {
        OpcodeNames.resetDynamicForTest()
        val prev = oldCacheDir
        if (prev == null) {
            System.clearProperty("dexadapt.cache.dir")
        } else {
            System.setProperty("dexadapt.cache.dir", prev)
        }
        tempDir.deleteRecursively()
    }

    @Test
    fun `全部标准非 ODEX 操作码均在静态表内并确定性往返`() {
        val standardOps = Opcode.entries.filter { !it.odexOnly() }.map { it.name }
        assertEquals(OpcodeNames.STATIC_COUNT, standardOps.size)
        for (opName in standardOps) {
            val id = OpcodeNames.id(opName)
            val unsigned = id.toInt() and 0xff
            assertTrue("标准操作码 $opName 应位于静态表内，实际槽位=$unsigned", unsigned < OpcodeNames.STATIC_COUNT)
            assertEquals(opName, OpcodeNames.name(id))
        }
        // 标准查询不会占用动态扩展槽
        assertEquals(OpcodeNames.STATIC_COUNT, OpcodeNames.snapshot().size)
    }

    @Test
    fun `8 线程并发读写与 256 超限不崩溃且保持映射一致`() {
        val threads = 8
        val pool = Executors.newFixedThreadPool(threads)
        val ready = CountDownLatch(threads)
        val go = CountDownLatch(1)
        val standardSample = listOf(
            "nop",
            "const-string",
            "invoke-virtual",
            "invoke-polymorphic",
            "const-method-handle",
            "const-method-type",
            "packed-switch-payload",
        )
        // 构造远超 256 槽位的动态扩展名（60 个），触发 227..254 占满并回落哨兵槽 255
        val customOps = (0 until 60).map { "custom-ext-op-$it" }
        try {
            val futures = (0 until threads).map { worker ->
                pool.submit(Callable {
                    ready.countDown()
                    go.await()
                    val observedDynamic = HashMap<String, Byte>()
                    repeat(200) { round ->
                        val std = standardSample[(worker + round) % standardSample.size]
                        val stdId = OpcodeNames.id(std)
                        assertEquals(std, OpcodeNames.name(stdId))

                        val custom = customOps[(worker * 7 + round) % customOps.size]
                        val id = OpcodeNames.id(custom)
                        val resolved = OpcodeNames.name(id)
                        if (id == OpcodeNames.UNKNOWN_ID) {
                            assertEquals(OpcodeNames.UNKNOWN_NAME, resolved)
                        } else {
                            assertEquals(custom, resolved)
                            val prev = observedDynamic.putIfAbsent(custom, id)
                            if (prev != null) {
                                assertEquals("同一扩展名 $custom 在并发下必须保持稳定槽位", prev, id)
                            }
                        }

                        if (round % 20 == 0) {
                            val snap = OpcodeNames.snapshot()
                            assertTrue(snap.size in OpcodeNames.STATIC_COUNT..256)
                        }
                    }
                    observedDynamic
                })
            }
            ready.await()
            go.countDown()
            val allObserved = futures.map { it.get() }
            // 验证不同线程对同一非哨兵扩展名观察到完全相同的 id
            val merged = HashMap<String, Byte>()
            for (map in allObserved) {
                for ((op, id) in map) {
                    val prev = merged.putIfAbsent(op, id)
                    if (prev != null) {
                        assertEquals("跨线程扩展名 $op 编号不一致", prev, id)
                    }
                }
            }
            // 动态槽位（227..254 共 28 槽）已满且后续扩展名稳定落入哨兵槽 255
            assertEquals(OpcodeNames.UNKNOWN_SLOT - OpcodeNames.STATIC_COUNT, merged.size)
            assertEquals(OpcodeNames.UNKNOWN_ID, OpcodeNames.id("overflow-op-after-full"))
            assertEquals(OpcodeNames.UNKNOWN_NAME, OpcodeNames.name(OpcodeNames.UNKNOWN_ID))
            val fullSnap = OpcodeNames.snapshot()
            assertEquals(256, fullSnap.size)
            assertEquals(OpcodeNames.UNKNOWN_NAME, fullSnap[OpcodeNames.UNKNOWN_SLOT])
        } finally {
            pool.shutdownNow()
        }
    }

    @Test
    fun `含动态扩展与哨兵槽 255 的方法经 IndexCache 往返保持一致`() {
        // 填满动态槽并触发超限哨兵槽 255
        val extFirst = OpcodeNames.id("ext-kept-op")
        repeat(40) { i -> OpcodeNames.id("ext-fill-$i") }
        val overflowId = OpcodeNames.id("ext-overflow-op")
        assertEquals(OpcodeNames.UNKNOWN_ID, overflowId)

        val stdId = OpcodeNames.id("invoke-static")
        val method = MethodInfo(
            owner = "com.demo.OpSample",
            name = "run",
            params = emptyList(),
            returns = "void",
            flags = 1,
            strings = setOf("hello"),
            calls = emptySet(),
            fieldRefs = emptySet(),
            opcodeIds = byteArrayOf(stdId, extFirst, overflowId),
        )
        val cls = ClassInfo("com.demo.OpSample", "java.lang.Object", emptyList(), 1).apply {
            methods += method
        }
        val index = DexIndex.assemble(listOf(cls), "sha-op-roundtrip")
        val key = IndexCache.keyForDigest(index.dexSha256)
        IndexCache.write(key, index)

        // 清空动态槽模拟跨进程重启后再读缓存
        OpcodeNames.resetDynamicForTest()
        val restored = IndexCache.read(key, "sha-op-roundtrip")
        assertNotNull(restored)
        val restoredOps = checkNotNull(restored).classes.getValue("com.demo.OpSample").methods.single().opcodes
        assertEquals(listOf("invoke-static", "ext-kept-op", OpcodeNames.UNKNOWN_NAME), restoredOps)
    }

    @Test
    fun `DexIndex 有界读取拒绝超限 DEX 字节流`() {
        val raw = ByteArray(1024) { 1 }
        assertEquals(1024, DexIndex.readBoundedBytes(ByteArrayInputStream(raw), 1024, "classes.dex").size)
        assertThrows(IOException::class.java) {
            DexIndex.readBoundedBytes(ByteArrayInputStream(raw), 512, "classes.dex")
        }
        assertThrows(IOException::class.java) {
            DexIndex.readBoundedBytes(ByteArrayInputStream(ByteArray(0)), 512, "classes.dex", declaredSize = 1024L)
        }
    }

    @Test
    fun `IndexCache 读取时拒绝符号链接缓存文件`() {
        val index = DexIndex.assemble(listOf(ClassInfo("com.demo.Sym", null, emptyList(), 1)), "sha-sym")
        val key = IndexCache.keyForDigest(index.dexSha256)
        IndexCache.write(key, index)
        val linkFile = File(cacheDir, "$key.dxi")
        val realFile = File(tempDir, "real-target.dxi")
        assertTrue(linkFile.renameTo(realFile))
        val created = try {
            Files.createSymbolicLink(linkFile.toPath(), realFile.toPath())
            true
        } catch (_: Exception) {
            false
        }
        assumeTrue("当前环境不支持创建符号链接，跳过软链断言", created)
        assertNull("符号链接缓存文件必须被拒绝读取", IndexCache.read(key, "sha-sym"))
        assertTrue(Files.isSymbolicLink(linkFile.toPath()))
        assertTrue("拒绝符号链接不得删除真实目标文件", realFile.isFile)
    }
}
