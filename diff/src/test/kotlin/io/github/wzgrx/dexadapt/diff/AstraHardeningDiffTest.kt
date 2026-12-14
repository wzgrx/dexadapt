package io.github.wzgrx.dexadapt.diff

import io.github.wzgrx.dexadapt.Resolved
import io.github.wzgrx.dexadapt.SymbolTable
import io.github.wzgrx.dexadapt.dexlib.ClassInfo
import io.github.wzgrx.dexadapt.dexlib.DexIndex
import io.github.wzgrx.dexadapt.dexlib.FieldInfo
import io.github.wzgrx.dexadapt.dexlib.MethodInfo
import io.github.wzgrx.dexadapt.resolve.AccessFlag
import io.github.wzgrx.dexadapt.resolve.ClassView
import io.github.wzgrx.dexadapt.resolve.FieldView
import io.github.wzgrx.dexadapt.resolve.MethodView
import io.github.wzgrx.dexadapt.resolve.R8MergeDetector
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * DA-2.6 回归单测（`:diff`）：验证 `HookRisk.Kind.R8_MERGED_CLASS`（含显式与二次混淆鉴别字段）与
 * `SymbolDiff.Row.deoptimizeCandidates`（基于 `DexIndex.callersByCallee` 静态推导 ART 15–17 需反优化调用者）。
 */
class AstraHardeningDiffTest {
    @Test
    fun `SymbolDiff 与 HookRisk 输出 R8_MERGED_CLASS 枚举及高内联风险方法 deoptimizeCandidates`() {
        val mergedClass = ClassInfo("p.Merged", "java.lang.Object", emptyList(), AccessFlag.PUBLIC).apply {
            fields += FieldInfo("p.Merged", R8MergeDetector.CLASS_ID_FIELD, "int", AccessFlag.PUBLIC or AccessFlag.FINAL)
            methods += MethodInfo(
                owner = "p.Merged",
                name = "<init>",
                params = listOf("int"),
                returns = "void",
                flags = AccessFlag.PUBLIC,
                strings = emptySet(),
                calls = emptySet(),
                fieldRefs = setOf("p.Merged#${R8MergeDetector.CLASS_ID_FIELD}"),
                fieldWrites = setOf("p.Merged#${R8MergeDetector.CLASS_ID_FIELD}"),
            )
            methods += MethodInfo(
                owner = "p.Merged",
                name = "dispatch",
                params = emptyList(),
                returns = "void",
                flags = AccessFlag.FINAL,
                strings = emptySet(),
                calls = emptySet(),
                fieldRefs = setOf("p.Merged#${R8MergeDetector.CLASS_ID_FIELD}"),
                fieldReads = setOf("p.Merged#${R8MergeDetector.CLASS_ID_FIELD}"),
            )
        }
        val callerClass = ClassInfo("p.Entry", "java.lang.Object", emptyList(), AccessFlag.PUBLIC).apply {
            methods += MethodInfo(
                owner = "p.Entry",
                name = "runA",
                params = emptyList(),
                returns = "void",
                flags = AccessFlag.PUBLIC,
                strings = emptySet(),
                calls = setOf("p.Merged#dispatch()void"),
                fieldRefs = emptySet(),
            )
            methods += MethodInfo(
                owner = "p.Entry",
                name = "runB",
                params = listOf("int"),
                returns = "void",
                flags = AccessFlag.PUBLIC,
                strings = emptySet(),
                calls = setOf("p.Merged#dispatch()void"),
                fieldRefs = emptySet(),
            )
        }

        val idx = DexIndex.of(listOf(mergedClass, callerClass))
        val targetMethod = Resolved.Method("p.Merged", "dispatch", emptyList(), "void")
        val oldTable = SymbolTable(1L, "a".repeat(64), mapOf("s.dispatch" to targetMethod))
        val newTable = SymbolTable(2L, "b".repeat(64), mapOf("s.dispatch" to targetMethod))

        val diff = SymbolDiff.of(oldTable, newTable, mapping = null, oldIndex = idx, newIndex = idx)
        val row = diff.rows.single()
        assertTrue(HookRisk.Kind.INLINE_RISK in row.riskKinds)
        assertTrue(HookRisk.Kind.R8_MERGED_CLASS in row.riskKinds)
        assertEquals(
            listOf("p.Entry#runA()void", "p.Entry#runB(int)void"),
            row.deoptimizeCandidates,
        )
        assertEquals(row.deoptimizeCandidates, HookRisk.deoptimizeCandidatesOf(mergedClass.methods[1], idx))

        // 验证二次混淆后 `$r8$classId` 改名为 `a` 时，HookRisk 仍可通过 `<init>(int)` + `packed-switch` 识别 R8 水平合并类
        val obfuscatedMerged = object : ClassView {
            override val name = "p.ObfMerged"
            override val superName = "java.lang.Object"
            override val interfaces = emptyList<String>()
            override val flags = AccessFlag.PUBLIC
            override val fields: List<FieldView> = listOf(
                FieldInfo("p.ObfMerged", "a", "int", AccessFlag.PUBLIC or AccessFlag.FINAL),
            )
            override val methods: List<MethodView> = listOf(
                object : MethodView {
                    override val owner = "p.ObfMerged"
                    override val name = "<init>"
                    override val params = listOf("int")
                    override val returns = "void"
                    override val flags = AccessFlag.PUBLIC
                    override val strings = emptySet<String>()
                    override val calls = emptySet<String>()
                    override val fieldRefs = setOf("p.ObfMerged#a")
                    override val fieldWrites = setOf("p.ObfMerged#a")
                },
                object : MethodView {
                    override val owner = "p.ObfMerged"
                    override val name = "run"
                    override val params = emptyList<String>()
                    override val returns = "void"
                    override val flags = AccessFlag.FINAL
                    override val strings = emptySet<String>()
                    override val calls = emptySet<String>()
                    override val fieldRefs = setOf("p.ObfMerged#a")
                    override val fieldReads = setOf("p.ObfMerged#a")
                    override val opcodes = listOf("iget", "packed-switch", "return-void")
                },
            )
        }
        assertTrue(HookRisk.isR8MergedClass(obfuscatedMerged))
        assertTrue(HookRisk.Kind.R8_MERGED_CLASS in HookRisk.kindsOf(obfuscatedMerged.methods[1], 1, obfuscatedMerged))
    }
}
