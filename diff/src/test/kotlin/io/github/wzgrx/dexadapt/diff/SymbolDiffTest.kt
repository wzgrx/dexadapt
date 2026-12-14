package io.github.wzgrx.dexadapt.diff

import io.github.wzgrx.dexadapt.dexlib.ClassInfo
import io.github.wzgrx.dexadapt.dexlib.DexIndex
import io.github.wzgrx.dexadapt.dexlib.MethodInfo
import io.github.wzgrx.dexadapt.resolve.AccessFlag
import io.github.wzgrx.dexadapt.resolve.MethodView
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * `SymbolDiff`、`MappingWriter` 与 `HookRisk` 一致性回归测试。
 */
class SymbolDiffTest {
    private fun methodView(name: String, flags: Int, opcodeCount: Int): MethodView = object : MethodView {
        override val owner = "com.demo.Target"
        override val name = name
        override val params = emptyList<String>()
        override val returns = "void"
        override val flags = flags
        override val strings = emptySet<String>()
        override val calls = emptySet<String>()
        override val fieldRefs = emptySet<String>()
        override val opcodes = List(opcodeCount) { "const/4" }
    }

    @Test
    fun `MappingWriter_proguard 类名不变时保留其内部方法改名映射`() {
        val oldCls = ClassInfo("com.demo.StableHost", "java.lang.Object", emptyList(), AccessFlag.PUBLIC).apply {
            methods += MethodInfo(
                owner = "com.demo.StableHost",
                name = "a",
                params = listOf("java.lang.String"),
                returns = "int",
                flags = AccessFlag.PUBLIC,
                strings = setOf("unique_stable_host_method_anchor"),
                calls = emptySet(),
                fieldRefs = emptySet(),
            )
            methods += MethodInfo(
                owner = "com.demo.StableHost",
                name = "keepSame",
                params = emptyList(),
                returns = "void",
                flags = AccessFlag.PUBLIC,
                strings = emptySet(),
                calls = emptySet(),
                fieldRefs = emptySet(),
            )
        }
        val newCls = ClassInfo("com.demo.StableHost", "java.lang.Object", emptyList(), AccessFlag.PUBLIC).apply {
            methods += MethodInfo(
                owner = "com.demo.StableHost",
                name = "b",
                params = listOf("java.lang.String"),
                returns = "int",
                flags = AccessFlag.PUBLIC,
                strings = setOf("unique_stable_host_method_anchor"),
                calls = emptySet(),
                fieldRefs = emptySet(),
            )
            methods += MethodInfo(
                owner = "com.demo.StableHost",
                name = "keepSame",
                params = emptyList(),
                returns = "void",
                flags = AccessFlag.PUBLIC,
                strings = emptySet(),
                calls = emptySet(),
                fieldRefs = emptySet(),
            )
        }
        val matched = ClassMatcher(DexIndex.of(listOf(oldCls)), DexIndex.of(listOf(newCls))).run()
        val mapping = MappingWriter.proguard(matched)
        assertTrue(
            "类名相同时仍应输出内部改名方法",
            mapping.contains("com.demo.StableHost -> com.demo.StableHost:\n    int a(java.lang.String) -> b\n"),
        )
        assertFalse("未改名方法不应写入映射", mapping.contains("keepSame"))
    }

    @Test
    fun `HookRisk 告警文本与 riskKinds 对 clinit 和零调用者短非虚方法判定一致`() {
        val clinit = methodView("<clinit>", AccessFlag.STATIC, opcodeCount = 3)
        assertFalse(HookRisk.isInlineRisk(clinit, callers = 0))
        assertTrue(HookRisk.kindsOf(clinit, callers = 0).isEmpty())
        assertNull("短 <clinit> 不应报文字内联告警", HookRisk.of(clinit, callers = 0))

        val privateMedium = methodView("helper", AccessFlag.PRIVATE, opcodeCount = 12)
        assertTrue(HookRisk.isInlineRisk(privateMedium, callers = 0))
        assertTrue(HookRisk.Kind.INLINE_RISK in HookRisk.kindsOf(privateMedium, callers = 0))
        assertNotNull("11–16 指令零调用者 private 方法应同步产出文字内联告警", HookRisk.of(privateMedium, callers = 0))

        val finalMedium = methodView("compute", AccessFlag.FINAL, opcodeCount = 14)
        assertTrue(HookRisk.isInlineRisk(finalMedium, callers = 1))
        assertTrue(HookRisk.Kind.INLINE_RISK in HookRisk.kindsOf(finalMedium, callers = 1))
        assertNotNull(HookRisk.of(finalMedium, callers = 1))
        assertFalse(HookRisk.isInlineRisk(finalMedium, callers = 2))
        assertNull(HookRisk.of(finalMedium, callers = 2))
    }
}
