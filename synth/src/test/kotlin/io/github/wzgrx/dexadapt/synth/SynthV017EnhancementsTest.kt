package io.github.wzgrx.dexadapt.synth

import io.github.wzgrx.dexadapt.ClassQuery
import io.github.wzgrx.dexadapt.ClassSymbol
import io.github.wzgrx.dexadapt.FieldSymbol
import io.github.wzgrx.dexadapt.MethodQuery
import io.github.wzgrx.dexadapt.MethodShape
import io.github.wzgrx.dexadapt.MethodSymbol
import io.github.wzgrx.dexadapt.Resolved
import io.github.wzgrx.dexadapt.dexlib.ClassInfo
import io.github.wzgrx.dexadapt.dexlib.DexIndex
import io.github.wzgrx.dexadapt.dexlib.FieldInfo
import io.github.wzgrx.dexadapt.dexlib.MethodInfo
import io.github.wzgrx.dexadapt.resolve.AccessFlag
import io.github.wzgrx.dexadapt.resolve.AnnotationText
import io.github.wzgrx.dexadapt.resolve.SymbolResolver
import io.github.wzgrx.dexadapt.type
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SynthV017EnhancementsTest {
    @Test
    fun `Suggester disambiguates sibling classes and methods with exclude constraints and calledBy`() {
        // 三个混淆类共享同一个正锚点字符串，需要借助 ambiguityDiffs 自动生成 excludeStrings / excludeSuperclasses
        val cTarget = ClassInfo("ab.t", "android.app.Activity", emptyList(), AccessFlag.PUBLIC).apply {
            methods += MethodInfo("ab.t", "a", emptyList(), "void", AccessFlag.PUBLIC, setOf("shared_feed_tag"), emptySet(), emptySet())
        }
        val cSib1 = ClassInfo("ab.s1", "android.app.Activity", emptyList(), AccessFlag.PUBLIC).apply {
            methods += MethodInfo("ab.s1", "a", emptyList(), "void", AccessFlag.PUBLIC, setOf("shared_feed_tag", "sibling_banner_only"), emptySet(), emptySet())
        }
        val cSib2 = ClassInfo("ab.s2", "android.app.Service", emptyList(), AccessFlag.PUBLIC).apply {
            methods += MethodInfo("ab.s2", "a", emptyList(), "void", AccessFlag.PUBLIC, setOf("shared_feed_tag"), emptySet(), emptySet())
        }

        // 同类内三个兄弟方法：
        // - mTarget 与 mNoiseStr 共享字符串，靠 excludeStrings 区分；
        // - mTwin1 与 mTwin2 完全同形无独特字符串/调用，靠 calledBy 关系锚点区分；
        // - mCallTarget 与 mCallNoise 共享字符串，靠 excludeCallsExact 区分。
        val host = ClassInfo("com.demo.Host", "java.lang.Object", emptyList(), AccessFlag.PUBLIC).apply {
            methods += MethodInfo("com.demo.Host", "a1", listOf("int"), "void", AccessFlag.PUBLIC, setOf("shared_op_log"), emptySet(), emptySet())
            methods += MethodInfo("com.demo.Host", "a2", listOf("int"), "void", AccessFlag.PUBLIC, setOf("shared_op_log", "noise_branch_log"), emptySet(), emptySet())
            methods += MethodInfo("com.demo.Host", "b1", listOf("long"), "void", AccessFlag.PUBLIC, setOf("shared_call_log"), emptySet(), emptySet())
            methods += MethodInfo("com.demo.Host", "b2", listOf("long"), "void", AccessFlag.PUBLIC, setOf("shared_call_log"), setOf("android.util.Log#w(java.lang.String,java.lang.String)int"), emptySet())
            methods += MethodInfo("com.demo.Host", "c1", listOf("boolean"), "void", AccessFlag.PUBLIC, setOf("twin_shared"), emptySet(), emptySet())
            methods += MethodInfo("com.demo.Host", "c2", listOf("boolean"), "void", AccessFlag.PUBLIC, setOf("twin_shared"), emptySet(), emptySet())
            methods += MethodInfo("com.demo.Host", "entryCaller", emptyList(), "void", AccessFlag.PUBLIC, setOf("unique_entry_caller"), setOf("com.demo.Host#c1(boolean)void"), emptySet())
        }

        val idx = DexIndex.of(listOf(cTarget, cSib1, cSib2, host))
        val suggester = Suggester(idx)

        val clsSug = suggester.suggest(Resolved.Class("ab.t"), "demo.cls")
        val clsSym = clsSug.query as? ClassSymbol
        assertNotNull(clsSym)
        assertTrue(clsSym!!.query.excludeStrings.contains("sibling_banner_only"))
        assertTrue(clsSym.query.excludeSuperclasses.contains(type("android.app.Service")))
        assertEquals(Resolved.Class("ab.t"), SymbolResolver(idx, 1).resolve(clsSym).getOrNull())

        val mStrSug = suggester.suggest(Resolved.Method("com.demo.Host", "a1", listOf("int"), "void"), "demo.mStr")
        val mStrSym = mStrSug.query as? MethodSymbol
        assertNotNull(mStrSym)
        assertTrue(mStrSym!!.query.shape.excludeStrings.contains("noise_branch_log"))
        assertEquals(Resolved.Method("com.demo.Host", "a1", listOf("int"), "void"), SymbolResolver(idx, 1).resolve(mStrSym).getOrNull())

        val mCallSug = suggester.suggest(Resolved.Method("com.demo.Host", "b1", listOf("long"), "void"), "demo.mCall")
        val mCallSym = mCallSug.query as? MethodSymbol
        assertNotNull(mCallSym)
        assertTrue(mCallSym!!.query.excludeCallsExact.contains("android.util.Log#w"))
        assertEquals(Resolved.Method("com.demo.Host", "b1", listOf("long"), "void"), SymbolResolver(idx, 1).resolve(mCallSym).getOrNull())

        val mTwinSug = suggester.suggest(Resolved.Method("com.demo.Host", "c1", listOf("boolean"), "void"), "demo.mTwin")
        val mTwinSym = mTwinSug.query as? MethodSymbol
        assertNotNull(mTwinSym)
        assertTrue(mTwinSym!!.query.calledBy.isNotEmpty())
        assertEquals(Resolved.Method("com.demo.Host", "c1", listOf("boolean"), "void"), SymbolResolver(idx, 1).resolve(mTwinSym).getOrNull())
    }

    @Test
    fun `Suggester synthesizes field queries using annotations, constantValue, readIn and writeIn`() {
        val model = ClassInfo("com.demo.Model", "java.lang.Object", emptyList(), AccessFlag.PUBLIC).apply {
            fields += FieldInfo("com.demo.Model", "a", "java.lang.String", AccessFlag.PRIVATE, annotations = listOf(AnnotationText.of("com.google.gson.annotations.SerializedName", listOf("value" to "note_id"))))
            fields += FieldInfo("com.demo.Model", "b", "java.lang.String", AccessFlag.PRIVATE)
            fields += FieldInfo("com.demo.Model", "c", "java.lang.String", AccessFlag.PUBLIC or AccessFlag.STATIC or AccessFlag.FINAL, constantValue = "FEED_CONST_V1")
            fields += FieldInfo("com.demo.Model", "d", "int", AccessFlag.PRIVATE)
            fields += FieldInfo("com.demo.Model", "e", "int", AccessFlag.PRIVATE)
            methods += MethodInfo(
                "com.demo.Model", "readD", emptyList(), "int", AccessFlag.PUBLIC,
                strings = setOf("read_d_marker"), calls = emptySet(), fieldRefs = setOf("com.demo.Model#d"),
                fieldReads = setOf("com.demo.Model#d"), fieldWrites = emptySet(),
            )
            methods += MethodInfo(
                "com.demo.Model", "writeE", listOf("int"), "void", AccessFlag.PUBLIC,
                strings = setOf("write_e_marker"), calls = emptySet(), fieldRefs = setOf("com.demo.Model#e"),
                fieldReads = emptySet(), fieldWrites = setOf("com.demo.Model#e"),
            )
        }
        val idx = DexIndex.of(listOf(model))
        val suggester = Suggester(idx)

        val fAnno = suggester.suggest(Resolved.Field("com.demo.Model", "a", "java.lang.String"), "f.anno").query as? FieldSymbol
        assertNotNull(fAnno)
        assertTrue(fAnno!!.query.annotations.any { "note_id" in it })
        assertEquals(Resolved.Field("com.demo.Model", "a", "java.lang.String"), SymbolResolver(idx, 1).resolve(fAnno).getOrNull())

        val fConst = suggester.suggest(Resolved.Field("com.demo.Model", "c", "java.lang.String"), "f.const").query as? FieldSymbol
        assertNotNull(fConst)
        assertEquals("FEED_CONST_V1", fConst!!.query.constantValue)
        assertEquals(Resolved.Field("com.demo.Model", "c", "java.lang.String"), SymbolResolver(idx, 1).resolve(fConst).getOrNull())

        val fRead = suggester.suggest(Resolved.Field("com.demo.Model", "d", "int"), "f.read").query as? FieldSymbol
        assertNotNull(fRead)
        assertTrue(fRead!!.query.readIn.isNotEmpty())
        assertEquals(Resolved.Field("com.demo.Model", "d", "int"), SymbolResolver(idx, 1).resolve(fRead).getOrNull())

        val fWrite = suggester.suggest(Resolved.Field("com.demo.Model", "e", "int"), "f.write").query as? FieldSymbol
        assertNotNull(fWrite)
        assertTrue(fWrite!!.query.writeIn.isNotEmpty())
        assertEquals(Resolved.Field("com.demo.Model", "e", "int"), SymbolResolver(idx, 1).resolve(fWrite).getOrNull())
    }

    @Test
    fun `Repair disambiguates new-version ambiguity via ambiguityDiffs and handles param count drift`() {
        // 场景 1：新版新增带新日志的同形兄弟方法导致 status == "ambiguous"，Repair 利用 ambiguityDiffs 追加 excludeStrings 并双版回归通过
        val oldAmbig = DexIndex.of(
            listOf(
                ClassInfo("com.demo.Player", "java.lang.Object", emptyList(), AccessFlag.PUBLIC).apply {
                    methods += MethodInfo("com.demo.Player", "a", listOf("boolean"), "void", AccessFlag.PUBLIC, setOf("player_start"), emptySet(), emptySet())
                },
            ),
        )
        val newAmbig = DexIndex.of(
            listOf(
                ClassInfo("com.demo.Player", "java.lang.Object", emptyList(), AccessFlag.PUBLIC).apply {
                    methods += MethodInfo("com.demo.Player", "a", listOf("boolean"), "void", AccessFlag.PUBLIC, setOf("player_start"), emptySet(), emptySet())
                    methods += MethodInfo("com.demo.Player", "b", listOf("boolean"), "void", AccessFlag.PUBLIC, setOf("player_start", "preview_only_tag"), emptySet(), emptySet())
                },
            ),
        )
        val ambigSym = MethodSymbol(
            "player.start",
            MethodQuery(owner = type("com.demo.Player"), shape = MethodShape(params = listOf(type("boolean")), returns = type("void"), strings = listOf("player_start"))),
        )
        val ambigFix = Repair(oldAmbig, newAmbig, 100, 200, "OLD", "NEW").repair(ambigSym)
        assertNotNull(ambigFix.yaml)
        val fixedAmbigSym = ambigFix.candidate as? MethodSymbol
        assertNotNull(fixedAmbigSym)
        assertTrue(fixedAmbigSym!!.query.shape.excludeStrings.contains("preview_only_tag"))
        assertEquals(Resolved.Method("com.demo.Player", "a", listOf("boolean"), "void"), SymbolResolver(newAmbig, 200).resolve(fixedAmbigSym).getOrNull())

        // 场景 2：新版目标末尾新增参数（String, int -> String, int, boolean），且存在另一个同字符串重载导致直接去掉 params 歧义，
        // Repair 识别瓶颈为 params 并自动生成 paramsAt + minParamCount 方案且双版回归通过！
        val oldDrift = DexIndex.of(
            listOf(
                ClassInfo("com.demo.Gallery", "java.lang.Object", emptyList(), AccessFlag.PUBLIC).apply {
                    methods += MethodInfo("com.demo.Gallery", "open", listOf("java.lang.String", "int"), "void", AccessFlag.PUBLIC, setOf("openGallery"), emptySet(), emptySet())
                    methods += MethodInfo("com.demo.Gallery", "openSimple", listOf("long"), "void", AccessFlag.PUBLIC, setOf("openGallery"), emptySet(), emptySet())
                },
            ),
        )
        val newDrift = DexIndex.of(
            listOf(
                ClassInfo("com.demo.Gallery", "java.lang.Object", emptyList(), AccessFlag.PUBLIC).apply {
                    methods += MethodInfo("com.demo.Gallery", "open", listOf("java.lang.String", "int", "boolean"), "void", AccessFlag.PUBLIC, setOf("openGallery"), emptySet(), emptySet())
                    methods += MethodInfo("com.demo.Gallery", "openSimple", listOf("long"), "void", AccessFlag.PUBLIC, setOf("openGallery"), emptySet(), emptySet())
                },
            ),
        )
        val driftSym = MethodSymbol(
            "gallery.open",
            MethodQuery(
                owner = type("com.demo.Gallery"),
                shape = MethodShape(
                    params = listOf(type("java.lang.String"), type("int")),
                    returns = type("void"),
                    strings = listOf("openGallery"),
                ),
            ),
        )
        val driftFix = Repair(oldDrift, newDrift, 100, 200, "OLD", "NEW").repair(driftSym)
        assertNotNull(driftFix.yaml)
        val fixedDriftSym = driftFix.candidate as? MethodSymbol
        assertNotNull(fixedDriftSym)
        assertTrue(driftFix.action.contains("paramsAt"))
        assertEquals(2, fixedDriftSym!!.query.shape.minParamCount)
        assertEquals(type("java.lang.String"), fixedDriftSym.query.shape.paramsAt[0])
        assertEquals(type("int"), fixedDriftSym.query.shape.paramsAt[1])
        assertEquals(Resolved.Method("com.demo.Gallery", "open", listOf("java.lang.String", "int"), "void"), SymbolResolver(oldDrift, 100).resolve(fixedDriftSym).getOrNull())
        assertEquals(Resolved.Method("com.demo.Gallery", "open", listOf("java.lang.String", "int", "boolean"), "void"), SymbolResolver(newDrift, 200).resolve(fixedDriftSym).getOrNull())

        // 场景 3：新版参数在头部插入且存在同长度干扰重载，paramsAt+minParamCount 无法唯一区分，自动落入 MethodVariant 方案！
        val oldVar = DexIndex.of(
            listOf(
                ClassInfo("com.demo.Router", "java.lang.Object", emptyList(), AccessFlag.PUBLIC).apply {
                    methods += MethodInfo("com.demo.Router", "go", listOf("java.lang.String"), "void", AccessFlag.PUBLIC, setOf("route_tag"), emptySet(), emptySet())
                    methods += MethodInfo("com.demo.Router", "goAlt", listOf("int", "int"), "void", AccessFlag.PUBLIC, setOf("route_tag"), emptySet(), emptySet())
                },
            ),
        )
        val newVar = DexIndex.of(
            listOf(
                ClassInfo("com.demo.Router", "java.lang.Object", emptyList(), AccessFlag.PUBLIC).apply {
                    methods += MethodInfo("com.demo.Router", "go", listOf("boolean", "java.lang.String"), "void", AccessFlag.PUBLIC, setOf("route_tag"), emptySet(), emptySet())
                    methods += MethodInfo("com.demo.Router", "goAlt", listOf("int", "int"), "void", AccessFlag.PUBLIC, setOf("route_tag"), emptySet(), emptySet())
                },
            ),
        )
        val varSym = MethodSymbol(
            "router.go",
            MethodQuery(
                owner = type("com.demo.Router"),
                shape = MethodShape(params = listOf(type("java.lang.String")), returns = type("void"), strings = listOf("route_tag")),
            ),
        )
        val varFix = Repair(oldVar, newVar, 100, 200, "OLD", "NEW").repair(varSym, guess = Resolved.Method("com.demo.Router", "go", listOf("boolean", "java.lang.String"), "void"))
        assertNotNull(varFix.yaml)
        val fixedVarSym = varFix.candidate as? MethodSymbol
        assertNotNull(fixedVarSym)
        assertTrue(varFix.action.contains("MethodVariant"))
        assertEquals(1, fixedVarSym!!.query.variants.size)
        assertEquals(Resolved.Method("com.demo.Router", "go", listOf("java.lang.String"), "void"), SymbolResolver(oldVar, 100).resolve(fixedVarSym).getOrNull())
        assertEquals(Resolved.Method("com.demo.Router", "go", listOf("boolean", "java.lang.String"), "void"), SymbolResolver(newVar, 200).resolve(fixedVarSym).getOrNull())
    }
}
