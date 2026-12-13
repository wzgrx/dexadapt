package io.github.wzgrx.dexadapt.dexkit

import io.github.wzgrx.dexadapt.ClassQuery
import io.github.wzgrx.dexadapt.ClassSymbol
import io.github.wzgrx.dexadapt.MethodQuery
import io.github.wzgrx.dexadapt.MethodShape
import io.github.wzgrx.dexadapt.TypeRef
import io.github.wzgrx.dexadapt.type
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.luckypray.dexkit.query.enums.UsingType
import java.io.File
import java.net.URLClassLoader
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/**
 * DexAdapt v0.17.0 `:dexkit` 升级单测：覆盖 DexKitConfig、DexKit 2.3.1 原生下推、
 * 多 Split 摘要免重算与 DynamicDexIdentity。
 */
class DexKitV017Test {
    @get:Rule
    val temp = TemporaryFolder()

    @Test
    fun `DexKitConfig 参数校验与合理默认值`() {
        val def = DexKitConfig()
        assertTrue(def.threadNum in 2..4)
        assertEquals(2, def.maxConcurrentQueries)
        assertFalse(def.initFullCache)
        assertEquals(2048, def.classCacheMaxEntries)

        assertThrows(IllegalArgumentException::class.java) { val _ = DexKitConfig(threadNum = 0) }
        assertThrows(IllegalArgumentException::class.java) { val _ = DexKitConfig(maxConcurrentQueries = 0) }
        assertThrows(IllegalArgumentException::class.java) { val _ = DexKitConfig(classCacheMaxEntries = 32) }
    }

    @Test
    fun `buildFindClass 完整下推 excludePackages、not、anyOf、addAnnotation、count 且安全跳过复合 TypeRef`() {
        val enumSym = ClassSymbol("t.e", ClassQuery(name = "com.demo.E"))
        val q = ClassQuery(
            packagePrefix = "com.demo",
            excludePackagePrefixes = listOf("com.demo.legacy", "com.demo.debug"),
            superclass = TypeRef.OneOf(listOf(type("com.demo.BaseA"), type("com.demo.BaseB"))),
            strings = listOf("req_str"),
            anyStrings = listOf("or_1", "or_2"),
            stringEndsWith = listOf("_suffix"),
            excludeStrings = listOf("bad_str"),
            excludeStringContains = listOf("debug_"),
            excludeSuperclasses = listOf(type("com.demo.ForbiddenBase")),
            annotations = listOf("kotlin.Metadata", "k=1"),
            minMethods = 2,
            maxMethods = 10,
            minFields = 1,
            maxFields = 5,
            fieldTypes = listOf(TypeRef.SubtypeOf(TypeRef.Of(enumSym))),
        )
        val find = DexKitSource.buildFindClass(q) { (it as TypeRef.Exact).name }
        assertEquals(listOf("com.demo"), find.searchPackages?.toList())
        assertEquals(listOf("com.demo.legacy", "com.demo.debug"), find.excludePackages?.toList())

        val matcher = checkNotNull(find.matcher)
        assertNotNull(matcher.usingStringsMatcher)
        assertEquals(2, matcher.usingStringsMatcher?.size) // req_str + _suffix
        assertNotNull(matcher.allOfMatchers) // anyStrings + annotation("kotlin.Metadata")
        assertEquals(2, matcher.allOfMatchers?.size)
        assertNotNull(matcher.noneOfMatchers) // excludeStrings + excludeStringContains + excludeSuperclasses
        assertEquals(3, matcher.noneOfMatchers?.size)
        assertNotNull(matcher.methodsMatcher)
        assertNotNull(matcher.fieldsMatcher)
    }

    @Test
    fun `buildFindMethod 完整下推通配 ParametersMatcher、UsingType 读写分离、usingNumbers、addCaller、not 与 OpCodesMatcher`() {
        val q = MethodQuery(
            packagePrefix = "com.demo",
            excludeOwnerPrefixes = listOf("com.demo.test"),
            shape = MethodShape(
                params = listOf(type("int"), TypeRef.Any, type("java.lang.String")),
                returns = type("boolean"),
                anyStrings = listOf("a1", "a2"),
                excludeStrings = listOf("forbid"),
                excludeStringContains = listOf("tmp_"),
                numbers = listOf(42L, 0x1_0000_0005L),
                annotations = listOf("retrofit2.http.GET"),
                opcodes = listOf("const-string", "invoke-virtual", "return"),
                minOpcodes = 5,
            ),
        )
        val find = DexKitSource.buildFindMethod(
            packagePrefix = "com.demo",
            q = q,
            typeName = { (it as TypeRef.Exact).name },
            calls = listOf("com.demo.Api#ping()void"),
            fields = listOf("com.demo.Cfg#anyField", "com.demo.Cfg#readField"),
            readFields = listOf("com.demo.Cfg#readField"),
            writeFields = listOf("com.demo.Cfg#writeField"),
            excludeCalls = listOf("com.demo.Api#bad()void"),
            callers = listOf("com.demo.Entry#start()void"),
        )
        assertEquals(listOf("com.demo.test"), find.excludePackages?.toList())
        val mm = checkNotNull(find.matcher)

        // 带通配占位符的 ParametersMatcher（3 个参数，中间为通配）
        val pm = checkNotNull(mm.paramsMatcher)
        assertEquals(3, pm.paramsMatcher?.size)
        assertNotNull(pm.paramsMatcher?.get(0)?.typeMatcher)
        assertEquals(null, pm.paramsMatcher?.get(1)?.typeMatcher)
        assertNotNull(pm.paramsMatcher?.get(2)?.typeMatcher)

        // UsingType 精确分离 Read / Write / Any
        val uf = checkNotNull(mm.usingFieldsMatcher)
        assertEquals(3, uf.size)
        assertEquals(setOf(UsingType.Read, UsingType.Write, UsingType.Any), uf.map { it.usingType }.toSet())

        // addCaller 与 excludeCalls / excludeStrings / excludeStringContains
        assertNotNull(mm.callerMethodsMatcher)
        assertNotNull(mm.invokeMethodsMatcher)
        assertEquals(3, mm.noneOfMatchers?.size)

        // 64 位长整型直推 usingNumbers；32 位 Int + anyStrings + annotation 走 allOf(anyOf)
        assertEquals(1, mm.usingNumbersMatcher?.size)
        assertEquals(3, mm.allOfMatchers?.size)

        // OpCodesMatcher.sizeMin(5)
        val opm = checkNotNull(mm.opCodesMatcher)
        assertEquals(5, opm.rangeMatcher?.min)
    }

    @Test
    fun `DexKitScan resolveDigest 免重复计算与 RecyclableScan 键含内容摘要`() {
        fun zipApk(name: String, content: ByteArray): File = temp.newFile(name).apply {
            ZipOutputStream(outputStream()).use { z ->
                z.putNextEntry(ZipEntry("classes.dex"))
                z.write(content)
                z.closeEntry()
            }
        }
        val a = zipApk("base.apk", byteArrayOf(1, 2, 3))
        val b = zipApk("split.apk", byteArrayOf(4, 5, 6))
        val preverified = "a".repeat(64)
        // preverifiedDigest=true 直接信任已校验的 64 位摘要，不再重算 DexDigest.of(code)
        assertEquals(preverified, DexKitScan.resolveDigest(listOf(a, b), preverified, preverifiedDigest = true))
        // preverifiedDigest=false 仍按实际多 split 计算完整复合摘要
        assertNotEquals(preverified, DexKitScan.resolveDigest(listOf(a, b), preverified, preverifiedDigest = false))

        val keyWithDigest = RecyclableScan.cacheKeyFor(a, preverified)
        val keyWithoutDigest = RecyclableScan.cacheKeyFor(a, "short")
        assertTrue(keyWithDigest.endsWith(preverified.take(16)))
        assertFalse(keyWithoutDigest.endsWith(preverified.take(16)))
    }

    @Test
    fun `DynamicDexIdentity 为内存 DEX 与 ClassLoader 生成合法 64 位小写 SHA-256 确定性身份`() {
        val dexId = DynamicDexIdentity.ofDexBytes(listOf(byteArrayOf(0x64, 0x65, 0x78), byteArrayOf(1, 2, 3)))
        assertTrue(DynamicDexIdentity.isValidSha256(dexId))
        assertEquals(dexId, DynamicDexIdentity.ofDexBytes(listOf(byteArrayOf(0x64, 0x65, 0x78), byteArrayOf(1, 2, 3))))

        val f1 = temp.newFile("plugin1.dex").apply { writeBytes(byteArrayOf(10, 20, 30)) }
        val f2 = temp.newFile("plugin2.dex").apply { writeBytes(byteArrayOf(40, 50, 60)) }
        URLClassLoader(arrayOf(f1.toURI().toURL()), null).use { l1 ->
            URLClassLoader(arrayOf(f1.toURI().toURL()), null).use { l1Dup ->
                URLClassLoader(arrayOf(f2.toURI().toURL()), null).use { l2 ->
                    val id1 = DynamicDexIdentity.ofClassLoader(l1)
                    val id1Dup = DynamicDexIdentity.ofClassLoader(l1Dup)
                    val id2 = DynamicDexIdentity.ofClassLoader(l2)
                    assertTrue(DynamicDexIdentity.isValidSha256(id1))
                    assertNotEquals("classloader", id1)
                    assertEquals(id1, id1Dup)
                    assertNotEquals(id1, id2)
                }
            }
        }
    }
}
