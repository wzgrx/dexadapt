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
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * `:synth` 回归测试：
 * - DA-3 P1-15：首个候选在旧版命中错误目标被拒后继续搜索并找到真正保持旧目标的后续候选；
 * - DA-3 P2-09：兄弟字符串含逗号时不按逗号拆成伪造片段，直接整串排斥；
 * - DA-3 P2-10：同 DEX 类存在同名不同类型字段时按名称+类型精确选取字段视图并跳过歧义关系；
 * - DA-3 P0-05：多行字段常量写入 `Suggestion.why` 时转义换行避免源码注释逃逸。
 */
class SuggesterAndRepairHardeningTest {
    @Test
    fun `Repair 重生成遇到首个旧版错目标候选后继续搜索并找到正确候选`() {
        // 旧版：目标方法为 targetOld（含 true_anchor），另一无关方法 wrongOld 恰好含有更长的 decoy_longer_wrong_string
        val oldIdx = DexIndex.of(
            listOf(
                ClassInfo("ab.HostOld", "java.lang.Object", emptyList(), AccessFlag.PUBLIC).apply {
                    methods += MethodInfo(
                        owner = "ab.HostOld",
                        name = "targetOld",
                        params = listOf("int"),
                        returns = "void",
                        flags = AccessFlag.PUBLIC,
                        strings = setOf("old_removed_only", "true_anchor"),
                        calls = emptySet(),
                        fieldRefs = emptySet(),
                    )
                    methods += MethodInfo(
                        owner = "ab.HostOld",
                        name = "wrongOld",
                        params = listOf("java.lang.String"),
                        returns = "void",
                        flags = AccessFlag.PUBLIC,
                        strings = setOf("decoy_longer_wrong_string_first_picked"),
                        calls = emptySet(),
                        fieldRefs = emptySet(),
                    )
                },
            ),
        )
        // 新版：目标方法改名为 targetNew，旧锚点 old_removed_only 被删，同时拥有更长的 decoy（在旧版属于 wrongOld）与 true_anchor（在旧版属于 targetOld）
        val newIdx = DexIndex.of(
            listOf(
                ClassInfo("zq.HostNew", "java.lang.Object", emptyList(), AccessFlag.PUBLIC).apply {
                    methods += MethodInfo(
                        owner = "zq.HostNew",
                        name = "targetNew",
                        params = listOf("int"),
                        returns = "void",
                        flags = AccessFlag.PUBLIC,
                        strings = setOf("decoy_longer_wrong_string_first_picked", "true_anchor"),
                        calls = emptySet(),
                        fieldRefs = emptySet(),
                    )
                },
            ),
        )

        val broken = MethodSymbol(
            "demo.target",
            MethodQuery(shape = MethodShape(strings = listOf("old_removed_only"))),
        )
        val guess = Resolved.Method("zq.HostNew", "targetNew", listOf("int"), "void")
        val fix = Repair(oldIdx, newIdx, 100, 200, "OLD", "NEW").repair(broken, guess = guess)

        assertNotNull("不应因首个旧版错目标候选而提前放弃", fix.yaml)
        val cand = checkNotNull(fix.candidate as? MethodSymbol)
        assertEquals(Resolved.Method("ab.HostOld", "targetOld", listOf("int"), "void"), SymbolResolver(oldIdx, 100).resolve(cand).getOrNull())
        assertEquals(guess, SymbolResolver(newIdx, 200).resolve(cand).getOrNull())
        assertTrue(cand.query.shape.strings.contains("true_anchor"))
    }

    @Test
    fun `含逗号字符串在 Suggester 与 Repair 负向排斥中完整保留而不被逗号拆分`() {
        val targetCls = ClassInfo("ab.t", "java.lang.Object", emptyList(), AccessFlag.PUBLIC).apply {
            methods += MethodInfo("ab.t", "a", emptyList(), "void", AccessFlag.PUBLIC, setOf("shared_comma_anchor"), emptySet(), emptySet())
        }
        val sibCls = ClassInfo("ab.s", "java.lang.Object", emptyList(), AccessFlag.PUBLIC).apply {
            methods += MethodInfo(
                "ab.s", "a", emptyList(), "void", AccessFlag.PUBLIC,
                setOf("shared_comma_anchor", "alpha,beta,gamma"),
                emptySet(), emptySet(),
            )
        }
        val oldIdx = DexIndex.of(listOf(targetCls))
        val newIdx = DexIndex.of(listOf(targetCls, sibCls))

        val sug = Suggester(newIdx).suggest(Resolved.Class("ab.t"), "demo.commaCls")
        val clsSym = checkNotNull(sug.query as? ClassSymbol)
        assertTrue(
            "Suggester 应排斥完整含逗号字符串 alpha,beta,gamma，实际=${clsSym.query.excludeStrings}",
            "alpha,beta,gamma" in clsSym.query.excludeStrings,
        )
        assertEquals(Resolved.Class("ab.t"), SymbolResolver(newIdx, 1).resolve(clsSym).getOrNull())

        val orig = ClassSymbol("demo.commaCls", ClassQuery(strings = listOf("shared_comma_anchor")))
        val fix = Repair(oldIdx, newIdx, 100, 200, "OLD", "NEW").repair(orig)
        assertNotNull(fix.yaml)
        val repaired = checkNotNull(fix.candidate as? ClassSymbol)
        assertTrue(
            "Repair 应排斥完整含逗号字符串 alpha,beta,gamma，实际=${repaired.query.excludeStrings}",
            "alpha,beta,gamma" in repaired.query.excludeStrings,
        )
    }

    @Test
    fun `同名不同类型字段按名称和类型准确选取字段视图且多行常量安全清洗 why`() {
        val owner = ClassInfo("com.demo.DualFields", "java.lang.Object", emptyList(), AccessFlag.PUBLIC).apply {
            // 同名字段 "a"：第一个是实例 int（无注解、无常量），第二个是静态 String（带多行常量与注解），且另有一个 String 字段迫使使用注解/常量区分
            fields += FieldInfo("com.demo.DualFields", "a", "int", AccessFlag.PRIVATE)
            fields += FieldInfo(
                owner = "com.demo.DualFields",
                name = "a",
                type = "java.lang.String",
                flags = AccessFlag.PUBLIC or AccessFlag.STATIC or AccessFlag.FINAL,
                annotations = listOf(AnnotationText.of("com.demo.Tag", listOf("value" to "second_field"))),
                constantValue = "line1\nval injected = evil()",
            )
            fields += FieldInfo(
                owner = "com.demo.DualFields",
                name = "b",
                type = "java.lang.String",
                flags = AccessFlag.PUBLIC or AccessFlag.STATIC or AccessFlag.FINAL,
                constantValue = "other_const",
            )
        }
        val idx = DexIndex.of(listOf(owner))
        val target = Resolved.Field("com.demo.DualFields", "a", "java.lang.String")
        val sug = Suggester(idx).suggest(target, "demo.dualField")
        val sym = checkNotNull(sug.query as? FieldSymbol) { "必须基于同名 String 字段自身的注解/静态属性生成唯一查询" }
        assertEquals(target, SymbolResolver(idx, 1).resolve(sym).getOrNull())
        assertEquals(true, sym.query.isStatic)
        assertEquals(type("java.lang.String"), sym.query.type)
        assertFalse("why 中不得包含原始换行", '\n' in sug.why || '\r' in sug.why)

        // 验证仅有静态多行常量可区分时，why 也严格单行无换行逃逸
        val ownerConstOnly = ClassInfo("com.demo.MultiLineConst", "java.lang.Object", emptyList(), AccessFlag.PUBLIC).apply {
            fields += FieldInfo("com.demo.MultiLineConst", "a", "java.lang.String", AccessFlag.PUBLIC or AccessFlag.STATIC, constantValue = "hello\nworld")
            fields += FieldInfo("com.demo.MultiLineConst", "b", "java.lang.String", AccessFlag.PUBLIC or AccessFlag.STATIC, constantValue = "other")
        }
        val idx2 = DexIndex.of(listOf(ownerConstOnly))
        val sug2 = Suggester(idx2).suggest(Resolved.Field("com.demo.MultiLineConst", "a", "java.lang.String"), "demo.ml")
        assertNotNull(sug2.query)
        assertFalse("多行常量说明不得含原始换行", '\n' in sug2.why || '\r' in sug2.why)
    }

    @Test
    fun `P0-03 Suggester retains v0_17 two-arg and Kotlin default constructors`() {
        val idx = DexIndex.of(listOf(ClassInfo("com.demo.CompatTarget", "java.lang.Object", emptyList(), AccessFlag.PUBLIC)))
        val markerClass = Class.forName("kotlin.jvm.internal.DefaultConstructorMarker")
        val twoArg = Suggester::class.java.getDeclaredConstructor(
            io.github.wzgrx.dexadapt.resolve.SymbolSource::class.java,
            List::class.java,
        )
        assertNotNull(twoArg.newInstance(idx, emptyList<io.github.wzgrx.dexadapt.resolve.SymbolSource>()))
        val legacyDefault = Suggester::class.java.getDeclaredConstructor(
            io.github.wzgrx.dexadapt.resolve.SymbolSource::class.java,
            List::class.java,
            Int::class.javaPrimitiveType,
            markerClass,
        )
        assertNotNull(legacyDefault.newInstance(idx, null, 0b10, null))
    }
}
