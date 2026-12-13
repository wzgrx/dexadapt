package io.github.wzgrx.dexadapt.jadx

import io.github.wzgrx.dexadapt.ClassQuery
import io.github.wzgrx.dexadapt.ClassSymbol
import io.github.wzgrx.dexadapt.FieldQuery
import io.github.wzgrx.dexadapt.FieldSymbol
import io.github.wzgrx.dexadapt.MethodQuery
import io.github.wzgrx.dexadapt.MethodShape
import io.github.wzgrx.dexadapt.MethodSymbol
import io.github.wzgrx.dexadapt.Resolved
import io.github.wzgrx.dexadapt.TypeRef
import io.github.wzgrx.dexadapt.type
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class PluginTest {
    @get:Rule
    val temp = TemporaryFolder()

    @Test
    fun `raw method ids become locations`() {
        assertEquals(
            Resolved.Method("a.b.C\$D", "show", listOf("java.lang.String", "int", "long[]", "a.b.E[][]"), "void"),
            DexAdaptJadxPlugin.method("a.b.C\$D.show(Ljava/lang/String;I[J[[La/b/E;)V"),
        )
        assertEquals(Resolved.Method("x.Y", "<init>", emptyList(), "void"), DexAdaptJadxPlugin.method("x.Y.<init>()V"))
    }

    @Test
    fun `renders both YAML and Kotlin DSL cleanly for class, method, and field queries`() {
        val owner = ClassSymbol("jadx.feed__owner", ClassQuery(strings = listOf("feed_anchor"), excludeStrings = listOf("ad_only")))
        val method = MethodSymbol(
            "jadx.bind",
            MethodQuery(
                owner = TypeRef.Of(owner),
                shape = MethodShape(params = listOf(type("java.lang.String"), TypeRef.Any), returns = type("void")),
                callsExact = listOf("android.view.View#setVisibility"),
            ),
        )
        val field = FieldSymbol("jadx.tag", FieldQuery(TypeRef.Of(owner), type = type("java.lang.String"), readIn = listOf(method)))
        val symbols = listOf(owner, method, field)

        val yaml = DexAdaptJadxPlugin.renderYaml(symbols)
        assertTrue(yaml.contains("jadx.bind"))
        assertTrue(yaml.contains("feed_anchor"))

        val dsl = DexAdaptJadxPlugin.renderKotlinDsl(symbols)
        assertTrue(dsl.contains("SymbolGroup(\"jadx\")"))
        assertTrue(dsl.contains("ClassQuery(strings = listOf(\"feed_anchor\"), excludeStrings = listOf(\"ad_only\"))"))
        assertTrue(dsl.contains("MethodQuery(owner = TypeRef.Of(feed__owner)"))
        assertTrue(dsl.contains("callsExact = listOf(\"android.view.View#setVisibility\")"))
        assertTrue(dsl.contains("FieldQuery(owner = TypeRef.Of(feed__owner), type = type(\"java.lang.String\"), readIn = listOf(bind))"))
    }

    @Test
    fun `detects split APK setups and emits friendly hints`() {
        val base = temp.newFile("base.apk")
        ZipOutputStream(base.outputStream()).use { z ->
            z.putNextEntry(ZipEntry("AndroidManifest.xml")); z.write(byteArrayOf(1)); z.closeEntry()
            z.putNextEntry(ZipEntry("classes.dex")); z.write(byteArrayOf(2)); z.closeEntry()
        }
        val split = temp.newFile("split_feature.apk")
        ZipOutputStream(split.outputStream()).use { z ->
            z.putNextEntry(ZipEntry("classes.dex")); z.write(byteArrayOf(3)); z.closeEntry()
        }

        // 多包同时打开：自动合并且给出 Split-APK 合并提示
        val multi = DexAdaptJadxPlugin.inspectInputFiles(listOf(split, base))
        assertTrue(multi.isSplitSetup)
        assertEquals(listOf(base, split), multi.codeInputs)
        assertNotNull(multi.hint)
        assertTrue(multi.hint!!.contains("Split-APK"))

        // 仅打开单个拆分包：给出补加 base.apk 友好提示
        val singleSplit = DexAdaptJadxPlugin.inspectInputFiles(listOf(split))
        assertTrue(singleSplit.isSplitSetup)
        assertNotNull(singleSplit.hint)
        assertTrue(singleSplit.hint!!.contains("base.apk"))

        // 单独打开普通完整 APK：无干扰提示
        val normal = DexAdaptJadxPlugin.inspectInputFiles(listOf(base))
        assertFalse(normal.isSplitSetup)
        assertEquals(null, normal.hint)
    }
}
