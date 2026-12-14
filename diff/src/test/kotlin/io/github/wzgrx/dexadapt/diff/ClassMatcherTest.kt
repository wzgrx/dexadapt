package io.github.wzgrx.dexadapt.diff

import io.github.wzgrx.dexadapt.dexlib.ClassInfo
import io.github.wzgrx.dexadapt.dexlib.DexIndex
import io.github.wzgrx.dexadapt.dexlib.FieldInfo
import io.github.wzgrx.dexadapt.dexlib.MethodInfo
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ClassMatcherTest {
    private fun cls(name: String, superName: String = "java.lang.Object", fields: List<Pair<String, String>> = emptyList(), methods: List<MethodInfo> = emptyList()) =
        ClassInfo(name, superName, emptyList(), 1).apply {
            fields.forEach { (n, t) -> this.fields += FieldInfo(name, n, t, 2) }
            this.methods += methods.map { m -> MethodInfo(name, m.name, m.params, m.returns, m.flags, m.strings, m.calls, m.fieldRefs) }
        }

    private fun m(name: String, params: List<String> = emptyList(), returns: String = "void", strings: Set<String> = emptySet(), calls: Set<String> = emptySet()) =
        MethodInfo("?", name, params, returns, 1, strings, calls, emptySet())

    @Test
    fun `four stages pair renamed classes`() {
        // 旧版：稳定的 Activity；混淆的 Bean（有独特的 toString 字符串）；Bean 的父类（只能靠传播）；一个只有结构的工具类。
        val old = DexIndex.of(listOf(
            cls("com.example.MainActivity", "android.app.Activity", methods = listOf(m("onCreate", listOf("android.os.Bundle")))),
            cls("ab.c", "ab.d", fields = listOf("id" to "int"), methods = listOf(m("toString", returns = "java.lang.String", strings = setOf("FeedBean(id=")))),
            cls("ab.d", methods = listOf(m("a", listOf("int"), "boolean"))),
            cls("ab.e", fields = listOf("x" to "long", "y" to "java.lang.String"), methods = listOf(m("a", listOf("long", "java.lang.String"), "int", calls = setOf("android.util.Log#d(java.lang.String,java.lang.String)int")))),
            cls("ab.gone", methods = listOf(m("b", strings = setOf("only in old version")))),
        ))
        val new = DexIndex.of(listOf(
            cls("com.example.MainActivity", "android.app.Activity", methods = listOf(m("onCreate", listOf("android.os.Bundle")))),
            cls("zq.k", "zq.m", fields = listOf("id" to "int"), methods = listOf(m("toString", returns = "java.lang.String", strings = setOf("FeedBean(id=")))),
            cls("zq.m", methods = listOf(m("b", listOf("int"), "boolean"))),
            cls("zq.n", fields = listOf("x" to "long", "y" to "java.lang.String"), methods = listOf(m("c", listOf("long", "java.lang.String"), "int", calls = setOf("android.util.Log#d(java.lang.String,java.lang.String)int")))),
            cls("zq.fresh", methods = listOf(m("c", strings = setOf("only in new version")))),
        ))
        val r = ClassMatcher(old, new).run()
        val byOld = r.classes.associateBy { it.old }
        assertEquals(ClassPair.How.SAME_NAME, byOld.getValue("com.example.MainActivity").how)
        assertEquals("zq.k", byOld.getValue("ab.c").new)
        assertEquals(ClassPair.How.RARE_STRING, byOld.getValue("ab.c").how)
        assertEquals("zq.m", byOld.getValue("ab.d").new)
        assertEquals(ClassPair.How.PROPAGATED, byOld.getValue("ab.d").how)
        assertEquals("zq.n", byOld.getValue("ab.e").new)
        assertEquals(ClassPair.How.STRUCTURE, byOld.getValue("ab.e").how)
        assertNull("功能删掉的类不硬配", byOld["ab.gone"])
        // 配上的类里按形状唯一对应的方法也配上。
        assertTrue(r.methods.any { it.old.startsWith("ab.e#a(") && it.new.startsWith("zq.n#c(") })
        // ProGuard 映射：旧名 → 新名，方法名一起。
        val mapping = MappingWriter.proguard(r)
        assertTrue(mapping.contains("ab.e -> zq.n:\n    int a(long,java.lang.String) -> c\n"))
        assertFalse("同名的不写", mapping.contains("MainActivity"))
    }

    @Test
    fun `obfuscation heuristics`() {
        assertTrue(Obfuscation.looksObfuscated("sa9.g0"))
        assertTrue(Obfuscation.looksObfuscated("mna.c"))
        assertTrue(Obfuscation.looksObfuscated("com.xingin.a.b"))
        assertTrue(Obfuscation.looksObfuscated("X"))
        assertFalse(Obfuscation.looksObfuscated("com.xingin.matrix.v2.collection.PortfolioService"))
        assertFalse(Obfuscation.looksObfuscated("com.xingin.entities.notedetail.NoteFeed\$Companion"))
        assertFalse(Obfuscation.looksObfuscated("okhttp3.OkHttpClient"))
        assertTrue(Obfuscation.memberObfuscated("a"))
        assertTrue(Obfuscation.memberObfuscated("h2"))
        assertFalse(Obfuscation.memberObfuscated("onCreate"))
    }

    @Test
    fun `relatives 正确处理默认包往返且不截断首字符或拼出前导点`() {
        // 默认包 -> 命名包：2 个稀有字符串锚点建立 "" -> "np" 包投票，第三类 "xy" 靠亲属配到 "np.xy"
        val oldToNamed = DexIndex.of(
            listOf(
                cls("a1", methods = listOf(m("run", strings = setOf("anchor_pkg_vote_1")))),
                cls("a2", methods = listOf(m("run", strings = setOf("anchor_pkg_vote_2")))),
                cls("xy", fields = listOf("f" to "int"), methods = listOf(m("work", listOf("int"), "boolean"))),
            ),
        )
        val newNamed = DexIndex.of(
            listOf(
                cls("np.a1", methods = listOf(m("run", strings = setOf("anchor_pkg_vote_1")))),
                cls("np.a2", methods = listOf(m("run", strings = setOf("anchor_pkg_vote_2")))),
                cls("np.xy", fields = listOf("f" to "int"), methods = listOf(m("work", listOf("int"), "boolean"))),
            ),
        )
        val r1 = ClassMatcher(oldToNamed, newNamed).run()
        assertEquals("np.xy", r1.byOld["xy"])
        assertEquals(ClassPair.How.RELATIVE, r1.classes.first { it.old == "xy" }.how)

        // 命名包 -> 默认包："np" -> "" 投票，第三类 "np.xy" 配到 "xy"（而非 ".xy"）
        val r2 = ClassMatcher(newNamed, oldToNamed).run()
        assertEquals("xy", r2.byOld["np.xy"])
        assertEquals(ClassPair.How.RELATIVE, r2.classes.first { it.old == "np.xy" }.how)
    }

    @Test
    fun `换序混淆接口不按列表位置盲配且高维数组与大类流式方法配对正常`() {
        val oldI1 = ClassInfo("ab.i1", "java.lang.Object", emptyList(), 0x601).apply {
            methods += MethodInfo("ab.i1", "onAlpha", listOf("int"), "void", 0x401, emptySet(), emptySet(), emptySet())
        }
        val oldI2 = ClassInfo("ab.i2", "java.lang.Object", emptyList(), 0x601).apply {
            methods += MethodInfo("ab.i2", "onBeta", listOf("java.lang.String", "long"), "boolean", 0x401, emptySet(), emptySet(), emptySet())
        }
        val oldHost = ClassInfo("com.demo.ImplHost", "java.lang.Object", listOf("ab.i1", "ab.i2"), 1).apply {
            // 3D 数组字段传播测试
            fields += FieldInfo("com.demo.ImplHost", "cube", "ab.i1[][][]", 2)
        }
        val newI1 = ClassInfo("zq.j1", "java.lang.Object", emptyList(), 0x601).apply {
            methods += MethodInfo("zq.j1", "onAlpha", listOf("int"), "void", 0x401, emptySet(), emptySet(), emptySet())
        }
        val newI2 = ClassInfo("zq.j2", "java.lang.Object", emptyList(), 0x601).apply {
            methods += MethodInfo("zq.j2", "onBeta", listOf("java.lang.String", "long"), "boolean", 0x401, emptySet(), emptySet(), emptySet())
        }
        // 新版接口顺序互换：[zq.j2, zq.j1]
        val newHost = ClassInfo("com.demo.ImplHost", "java.lang.Object", listOf("zq.j2", "zq.j1"), 1).apply {
            fields += FieldInfo("com.demo.ImplHost", "cube", "zq.j1[][][]", 2)
        }
        val r = ClassMatcher(
            DexIndex.of(listOf(oldI1, oldI2, oldHost)),
            DexIndex.of(listOf(newI1, newI2, newHost)),
        ).run()
        assertEquals("zq.j1", r.byOld["ab.i1"])
        assertEquals("zq.j2", r.byOld["ab.i2"])

        // 超过 MAX_HUNGARIAN_SIZE (64) 的大类走无矩阵流式路径，仍可准确配对带独有字符串的方法
        val bigOld = ClassInfo("com.demo.BigClass", "java.lang.Object", emptyList(), 1).apply {
            repeat(70) { idx ->
                methods += MethodInfo(
                    owner = "com.demo.BigClass",
                    name = "a$idx",
                    params = listOf("int"),
                    returns = "void",
                    flags = 1,
                    strings = setOf("unique_big_method_token_$idx"),
                    calls = emptySet(),
                    fieldRefs = emptySet(),
                )
            }
        }
        val bigNew = ClassInfo("com.demo.BigClass", "java.lang.Object", emptyList(), 1).apply {
            repeat(70) { idx ->
                methods += MethodInfo(
                    owner = "com.demo.BigClass",
                    name = "b$idx",
                    params = listOf("int", "boolean"),
                    returns = "void",
                    flags = 1,
                    strings = setOf("unique_big_method_token_$idx"),
                    calls = emptySet(),
                    fieldRefs = emptySet(),
                )
            }
        }
        val bigRes = ClassMatcher(DexIndex.of(listOf(bigOld)), DexIndex.of(listOf(bigNew))).run()
        assertEquals(70, bigRes.methods.size)
        assertTrue(bigRes.methods.any { it.old == "com.demo.BigClass#a0(int)void" && it.new == "com.demo.BigClass#b0(int,boolean)void" })
    }
}
