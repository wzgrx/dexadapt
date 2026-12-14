package io.github.wzgrx.dexadapt.libs

import io.github.wzgrx.dexadapt.dexlib.MethodInfo
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.MessageDigest

/**
 * `MethodPrint` 回归测试：覆盖固定 UTF-8 哈希、长度前缀防 NUL 分隔符碰撞、平台类型保留与噪声调用过滤。
 */
class MethodPrintTest {
    private fun method(
        name: String = "a",
        params: List<String> = emptyList(),
        returns: String = "void",
        flags: Int = 1,
        strings: Set<String> = emptySet(),
        calls: Set<String> = emptySet(),
    ): MethodInfo = MethodInfo("com.demo.A", name, params, returns, flags, strings, calls, emptySet())

    @Test
    fun `含 NUL 单字符串与拆分为两字符串不会发生指纹碰撞`() {
        val mSingle = method(strings = setOf("alpha\u0000beta"))
        val mSplit = method(strings = setOf("alpha", "beta"))
        val t1 = checkNotNull(MethodPrint.text(mSingle))
        val t2 = checkNotNull(MethodPrint.text(mSplit))
        assertTrue("指纹明文应带格式版本前缀", t1.startsWith("v${MethodPrint.FORMAT}|"))
        assertNotEquals("单含 NUL 串与两独立串明文不得相同", t1, t2)
        assertNotEquals("单含 NUL 串与两独立串哈希不得相同", MethodPrint.of(mSingle), MethodPrint.of(mSplit))
    }

    @Test
    fun `hash 固定采用 UTF-8 编码，非 ASCII 字符跨平台完全一致`() {
        val sample = "v2|中文字符🚀|测试"
        val digest = MessageDigest.getInstance("SHA-256").digest(sample.toByteArray(Charsets.UTF_8))
        var expected = 0L
        for (i in 0 until 8) expected = (expected shl 8) or (digest[i].toLong() and 0xff)
        assertEquals(expected, MethodPrint.hash(sample))
    }

    @Test
    fun `遮蔽非平台类型并过滤编译器噪声调用及无特征方法`() {
        assertEquals("java.lang.String[]", MethodPrint.mask("java.lang.String[]"))
        assertEquals("int[][]", MethodPrint.mask("int[][]"))
        assertEquals("?[]", MethodPrint.mask("com.obf.Foo[]"))

        val featureless = method(
            calls = setOf(
                "java.lang.StringBuilder#append(java.lang.String)java.lang.StringBuilder",
                "java.lang.Object#<init>()void",
                "java.util.List#size()int",
                "java.util.List#isEmpty()boolean",
            ),
        )
        assertNull("无字符串且有效平台调用少于 MIN_CALLS 时应返回 null", MethodPrint.text(featureless))

        val rich = method(
            params = listOf("com.obf.Req", "java.lang.String"),
            returns = "com.obf.Resp[]",
            calls = setOf(
                "java.util.List#size()int",
                "java.util.List#get(int)java.lang.Object",
                "android.util.Log#d(java.lang.String,java.lang.String)int",
                "com.obf.Internal#secret()void",
            ),
        )
        val txt = MethodPrint.text(rich)
        assertNotNull(txt)
        assertTrue(checkNotNull(txt).contains("1:?;"))
        assertTrue(txt.contains("3:?[];"))
        assertTrue(txt.contains("android.util.Log#d"))
    }
}
