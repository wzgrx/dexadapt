package io.github.wzgrx.dexadapt.dexlib

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import java.io.File

/**
 * 索引记录读回来要和直接解析的一模一样（类、字段、方法的每一项）。
 * 若存在 `DEXADAPT_SAMPLES` 真实样本 APK 则直接验证大包，否则自动回落至自建多 DEX 开放 APK 夹具（0 跳过）；
 * 两个分支统一使用独立临时缓存目录并在写入前验证缓存未命中，杜绝复用历史残留缓存的假绿风险。
 */
class IndexCacheTest {
    private val samples = File(System.getenv("DEXADAPT_SAMPLES")?.takeIf { it.isNotBlank() } ?: (System.getProperty("user.home") + "/projects/xhs-apks"))

    @Test
    fun `record round trips the whole index`() {
        val sampleApk = File(samples, "cn-9500803-device.apk")
        val tempDir = kotlin.io.path.createTempDirectory("index-cache-isolated-").toFile()
        val oldCacheDir = System.getProperty("dexadapt.cache.dir")
        try {
            System.setProperty("dexadapt.cache.dir", File(tempDir, "cache").path)
            val apk = if (sampleApk.isFile) {
                sampleApk
            } else {
                OpenApkFixtures.buildMultiDexMultiVersion(tempDir).v1.apkFiles.single()
            }
            val t0 = System.currentTimeMillis()
            val parsed = DexIndex.load(apk, cache = false)
            val t1 = System.currentTimeMillis()
            val key = checkNotNull(IndexCache.key(apk, Regex("classes\\d*\\.dex"))) { "应成功计算索引缓存键" }
            assertEquals(IndexCache.keyForDigest(parsed.dexSha256), key)
            assertNull("写入前独立临时缓存目录必须处于未命中状态", IndexCache.read(key))
            IndexCache.write(key, parsed)
            val t2 = System.currentTimeMillis()
            val back = checkNotNull(IndexCache.read(key)) { "应成功读回刚写入的索引缓存" }
            val t3 = System.currentTimeMillis()
            System.err.println("parse ${(t1 - t0) / 1000.0}s, write ${(t2 - t1) / 1000.0}s, read ${(t3 - t2) / 1000.0}s (${apk.name})")
            assertEquals(parsed.dexSha256, back.dexSha256)
            assertEquals(parsed.classes.keys, back.classes.keys)
            for ((name, a) in parsed.classes) {
                val b = back.classes.getValue(name)
                assertEquals(name, listOf(a.superName, a.interfaces, a.flags, a.sourceFile, a.annotations), listOf(b.superName, b.interfaces, b.flags, b.sourceFile, b.annotations))
                assertEquals(name, a.fields.map { listOf(it.name, it.type, it.flags) }, b.fields.map { listOf(it.name, it.type, it.flags) })
                assertEquals(name, a.methods.size, b.methods.size)
                a.methods.zip(b.methods).forEach { (x, y) ->
                    assertEquals(x.orderedStrings, y.orderedStrings)
                    assertEquals(x.signature, listOf(x.signature, x.flags, x.strings, x.calls, x.fieldRefs, x.opcodes, x.numbers, x.annotations), listOf(y.signature, y.flags, y.strings, y.calls, y.fieldRefs, y.opcodes, y.numbers, y.annotations))
                }
            }
            assertEquals(parsed.methodsByString.keys, back.methodsByString.keys)
            assertEquals(parsed.methodsByString.mapValues { (_, v) -> v.map { it.signature }.toSet() }, back.methodsByString.mapValues { (_, v) -> v.map { it.signature }.toSet() })
        } finally {
            if (oldCacheDir == null) System.clearProperty("dexadapt.cache.dir")
            else System.setProperty("dexadapt.cache.dir", oldCacheDir)
            val _ = tempDir.deleteRecursively()
        }
    }
}
