package io.github.wzgrx.dexadapt.dexkit

import io.github.wzgrx.dexadapt.ClassQuery
import io.github.wzgrx.dexadapt.MethodQuery
import io.github.wzgrx.dexadapt.MethodShape
import io.github.wzgrx.dexadapt.TypeRef
import io.github.wzgrx.dexadapt.resolve.AccessFlag
import io.github.wzgrx.dexadapt.resolve.DexDigest
import io.github.wzgrx.dexadapt.type
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class DexKitUnitTest {
    @get:Rule
    val temp = TemporaryFolder()

    @Test
    fun `descriptor and methodDescriptor handle primitives, arrays, classes and invalid input`() {
        assertEquals("V", DexKitSource.descriptor("void"))
        assertEquals("I", DexKitSource.descriptor("int"))
        assertEquals("[I", DexKitSource.descriptor("int[]"))
        assertEquals("[[Ljava/lang/String;", DexKitSource.descriptor("java.lang.String[][]"))
        assertEquals("La;", DexKitSource.descriptor("a"))

        assertEquals(
            "Lcom/demo/Foo;->bar(ILjava/lang/String;)[B",
            DexKitSource.methodDescriptor("com.demo.Foo#bar(int,java.lang.String)byte[]"),
        )
        assertEquals(
            "Lcom/demo/Foo;-><init>()V",
            DexKitSource.methodDescriptor("com.demo.Foo#<init>()void"),
        )
        assertNull(DexKitSource.methodDescriptor("broken"))
        assertNull(DexKitSource.methodDescriptor("com.demo.Foo#bar()"))
    }

    @Test
    fun `buildMethodMatcher pushes down fields, calls, string patterns, paramCount and modifiers`() {
        val query = MethodQuery(
            packagePrefix = "com.demo",
            shape = MethodShape(
                name = "run",
                returns = type("boolean"),
                isStatic = true,
                paramCount = 2,
                strings = listOf("exact_s"),
                stringPrefixes = listOf("pre_"),
                stringContains = listOf("mid_"),
                requiredModifiers = AccessFlag.PUBLIC,
            ),
        )
        val matcher = DexKitSource.buildMethodMatcher(
            q = query,
            typeName = { (it as TypeRef.Exact).name },
            calls = listOf("com.demo.Api#call(int)void"),
            fields = listOf("com.demo.State#ready", "com.demo.State#count"),
        )
        assertNotNull(matcher.usingFieldsMatcher)
        assertEquals(2, matcher.usingFieldsMatcher!!.size)
        assertNotNull(matcher.invokeMethodsMatcher)
        assertNotNull(matcher.usingStringsMatcher)
        assertEquals(3, matcher.usingStringsMatcher!!.size)
        assertNotNull(matcher.modifiersMatcher)
        assertNotNull(matcher.paramsMatcher)
    }

    @Test
    fun `buildClassMatcher pushes down sourceFile, modifiers, superclass, interfaces and fields`() {
        val query = ClassQuery(
            packagePrefix = "com.demo",
            superclass = type("com.demo.Base"),
            interfaces = listOf(type("java.lang.Runnable")),
            fieldNames = listOf("id"),
            fieldTypes = listOf(type("java.lang.String")),
            sourceFile = "Demo.kt",
            isAbstract = true,
            methods = listOf(MethodShape(name = "exec", returns = type("void"), isStatic = false)),
        )
        val matcher = DexKitSource.buildClassMatcher(query) { (it as TypeRef.Exact).name }
        assertNotNull(matcher.superClassMatcher)
        assertNotNull(matcher.interfacesMatcher)
        assertNotNull(matcher.fieldsMatcher)
        assertNotNull(matcher.methodsMatcher)
        assertNotNull(matcher.sourceMatcher)
        assertEquals("Demo.kt", matcher.sourceMatcher!!.value)
        assertNotNull(matcher.modifiersMatcher)
    }

    @Test
    fun `fieldMatcherForKey rejects malformed keys and builds matcher for valid keys`() {
        assertNull(DexKitSource.fieldMatcherForKey("nohash"))
        assertNull(DexKitSource.fieldMatcherForKey("#leading"))
        assertNull(DexKitSource.fieldMatcherForKey("trailing#"))
        assertNotNull(DexKitSource.fieldMatcherForKey("com.demo.A#flag"))
    }

    @Test
    fun `DexKitScan filterCodeApks skips resource and abi splits and rejects empty dex sets`() {
        fun zipApk(name: String, entries: Map<String, ByteArray>): File = temp.newFile(name).apply {
            ZipOutputStream(outputStream()).use { z ->
                for ((k, v) in entries) {
                    z.putNextEntry(ZipEntry(k)); z.write(v); z.closeEntry()
                }
            }
        }
        val base = zipApk("base.apk", mapOf("classes.dex" to byteArrayOf(1, 2, 3)))
        val resSplit = zipApk("split_config.zh.apk", mapOf("resources.arsc" to byteArrayOf(4, 5)))
        val abiSplit = zipApk("split_config.arm64_v8a.apk", mapOf("lib/arm64-v8a/libapp.so" to byteArrayOf(6, 7)))
        val codeSplit = zipApk("split_delivery.apk", mapOf("classes.dex" to byteArrayOf(8, 9, 10)))

        val filtered = DexKitScan.filterCodeApks(listOf(base, resSplit, abiSplit, codeSplit))
        assertEquals(listOf(base, codeSplit), filtered)
        assertEquals(DexDigest.combine(listOf(DexDigest.of(base), DexDigest.of(codeSplit))), DexDigest.of(listOf(base, resSplit, abiSplit, codeSplit)))

        val noCodeErr = runCatching { DexKitScan.filterCodeApks(listOf(resSplit, abiSplit)) }.exceptionOrNull()
        assertTrue(noCodeErr is IllegalArgumentException)
        assertTrue(noCodeErr!!.message!!.contains("DEX"))

        val recyclableErr = runCatching { RecyclableScan.run("test", listOf(resSplit), "0".repeat(64)) { it.dexSha256 } }.exceptionOrNull()
        assertTrue(recyclableErr is IllegalArgumentException)
        RecyclableScan.releaseAll()
    }
}
