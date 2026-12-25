package io.github.wzgrx.dexadapt.synth

import io.github.wzgrx.dexadapt.Catalog
import io.github.wzgrx.dexadapt.ClassQuery
import io.github.wzgrx.dexadapt.ClassSymbol
import io.github.wzgrx.dexadapt.FieldSymbol
import io.github.wzgrx.dexadapt.MethodSymbol
import io.github.wzgrx.dexadapt.Resolved
import io.github.wzgrx.dexadapt.SymbolTable
import io.github.wzgrx.dexadapt.apk.ArscTable
import io.github.wzgrx.dexadapt.apk.withArsc
import io.github.wzgrx.dexadapt.dexlib.ClassInfo
import io.github.wzgrx.dexadapt.dexlib.DexIndex
import io.github.wzgrx.dexadapt.dexlib.FieldInfo
import io.github.wzgrx.dexadapt.dexlib.MethodInfo
import io.github.wzgrx.dexadapt.resolve.CandidateLookup
import io.github.wzgrx.dexadapt.resolve.MultiSource
import io.github.wzgrx.dexadapt.resolve.SymbolResolver
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.ByteBuffer
import java.nio.ByteOrder

class V023WarmStartAndSuggesterTest {
    @Test
    fun `DexIndex and withArsc expose CandidateLookup for WarmStart reuse`() {
        val c1 = ClassInfo("com.demo.A", "java.lang.Object", emptyList(), 1).apply {
            methods += MethodInfo("com.demo.A", "go", emptyList(), "void", 1, setOf("anchor_a_unique"), emptySet(), emptySet())
        }
        val dex = DexIndex.of(listOf(c1))
        val arsc = ArscTable.parse(minimalEmptyArscBytes())
        val wrapped = dex.withArsc(arsc)

        assertEquals(true, dex.contains(Resolved.Class("com.demo.A")))
        assertTrue(wrapped is CandidateLookup)
        assertEquals(true, (wrapped as CandidateLookup).contains(Resolved.Class("com.demo.A")))
        assertEquals(false, wrapped.contains(Resolved.Class("com.demo.Missing")))

        val sym = ClassSymbol("demo.a", ClassQuery(strings = listOf("anchor_a_unique")))
        val catalog = Catalog(listOf(sym))
        val seed = SymbolTable(
            versionCode = 100L,
            dexSha256 = wrapped.dexSha256,
            entries = mapOf("demo.a" to Resolved.Class("com.demo.A")),
        )
        val table = SymbolResolver(wrapped, 101L).tableIncrementally(
            catalog = catalog,
            seed = seed,
            priorityIds = emptySet(),
            onStage = {},
            onProgress = { _, _ -> },
        )
        assertEquals(Resolved.Class("com.demo.A"), table.entries["demo.a"])
    }

    @Test
    fun `Suggester synthesizes cross-class calledBy and readIn on ARSC-wrapped DexIndex and MultiSource splits`() {
        // Obfuscated target class with two identical-signature fields & two identical-shape methods
        val modelCls = ClassInfo("a.b.c", "java.lang.Object", emptyList(), 1).apply {
            methods += MethodInfo("a.b.c", "<init>", emptyList(), "void", 1, setOf("model_unique_tag_1234"), emptySet(), emptySet())
            methods += MethodInfo("a.b.c", "a", listOf("int"), "void", 1, setOf("shared_m_tag"), emptySet(), emptySet())
            methods += MethodInfo("a.b.c", "b", listOf("int"), "void", 1, setOf("shared_m_tag"), emptySet(), emptySet())
            fields += FieldInfo("a.b.c", "f1", "java.lang.String", 1)
            fields += FieldInfo("a.b.c", "f2", "java.lang.String", 1)
        }
        // Separate split class calling a.b.c#b(int)void and reading a.b.c#f2
        val callerCls = ClassInfo("a.b.caller", "java.lang.Object", emptyList(), 1).apply {
            methods += MethodInfo(
                owner = "a.b.caller",
                name = "invokeTarget",
                params = emptyList(),
                returns = "void",
                flags = 1,
                strings = setOf("caller_unique_anchor_5678"),
                calls = setOf("a.b.c#b(int)void"),
                fieldRefs = setOf("a.b.c#f2"),
                fieldReads = setOf("a.b.c#f2"),
                fieldWrites = emptySet(),
            )
        }

        // 1. ARSC-wrapped single DexIndex (standard CLI Engines.open path)
        val arscWrapped = DexIndex.of(listOf(modelCls, callerCls)).withArsc(ArscTable.parse(minimalEmptyArscBytes()))
        val arscFieldSug = Suggester(arscWrapped).suggest(Resolved.Field("a.b.c", "f2", "java.lang.String"), "feat.f2")
        val f2Sym = arscFieldSug.query as? FieldSymbol
        assertNotNull("ARSC-wrapped DexIndex must synthesize cross-class readIn for f2", f2Sym)
        assertTrue(f2Sym!!.query.readIn.isNotEmpty())
        val resolvedArsc = SymbolResolver(arscWrapped, 1L).table(Catalog(arscFieldSug.extra + f2Sym))
        assertEquals(Resolved.Field("a.b.c", "f2", "java.lang.String"), resolvedArsc.entries["feat.f2"])

        // 2. MultiSource Split-APK (base + split)
        val splitMulti = MultiSource(listOf(DexIndex.of(listOf(modelCls)), DexIndex.of(listOf(callerCls))))
        val splitMethodSug = Suggester(splitMulti).suggest(Resolved.Method("a.b.c", "b", listOf("int"), "void"), "feat.mb")
        val mbSym = splitMethodSug.query as? MethodSymbol
        assertNotNull("MultiSource Split-APK must synthesize cross-class calledBy for b(int)", mbSym)
        assertTrue(mbSym!!.query.calledBy.isNotEmpty())
        val resolvedSplitM = SymbolResolver(splitMulti, 1L).table(Catalog(splitMethodSug.extra + mbSym))
        assertEquals(Resolved.Method("a.b.c", "b", listOf("int"), "void"), resolvedSplitM.entries["feat.mb"])

        val splitFieldSug = Suggester(splitMulti).suggest(Resolved.Field("a.b.c", "f2", "java.lang.String"), "feat.f2_split")
        val f2SplitSym = splitFieldSug.query as? FieldSymbol
        assertNotNull("MultiSource Split-APK must synthesize cross-class readIn for f2", f2SplitSym)
        val resolvedSplitF = SymbolResolver(splitMulti, 1L).table(Catalog(splitFieldSug.extra + f2SplitSym!!))
        assertEquals(Resolved.Field("a.b.c", "f2", "java.lang.String"), resolvedSplitF.entries["feat.f2_split"])
    }

    private fun minimalEmptyArscBytes(): ByteArray {
        val bytes = ByteArray(12)
        ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN).apply {
            putShort(0, 0x0002)
            putShort(2, 12)
            putInt(4, 12)
            putInt(8, 0)
        }
        return bytes
    }
}
