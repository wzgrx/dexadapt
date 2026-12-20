package io.github.wzgrx.dexadapt.dexkit

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Test
import org.luckypray.dexkit.result.ClassData
import org.luckypray.dexkit.result.ClassDataList
import org.luckypray.dexkit.result.FieldData
import org.luckypray.dexkit.result.FieldDataList
import org.luckypray.dexkit.result.MethodData
import org.luckypray.dexkit.result.MethodDataList

class DexKitMatchesTest {
    // 仅访问对象身份和 modifiers，避开需要桌面原生库的 DexKitBridge。
    private fun <T> fixture(type: Class<T>): T {
        val unsafe = Class.forName("sun.misc.Unsafe")
        val instance = unsafe.getDeclaredField("theUnsafe").apply { isAccessible = true }.get(null)
        return type.cast(unsafe.getMethod("allocateInstance", Class::class.java).invoke(instance, type))
    }

    private fun method(flags: Int): MethodData = fixture(MethodData::class.java).also {
        MethodData::class.java.getDeclaredField("modifiers").apply { isAccessible = true }.setInt(it, flags)
    }

    @Test
    fun `三种列表均只接受单命中`() {
        val c = fixture(ClassData::class.java)
        val f = fixture(FieldData::class.java)
        val m = method(0)
        assertNull(ClassDataList().uniqueOrNull())
        assertNull(FieldDataList().uniqueOrNull())
        assertNull(MethodDataList().uniqueOrNull())
        assertSame(c, ClassDataList(listOf(c)).uniqueOrNull())
        assertSame(f, FieldDataList(listOf(f)).uniqueOrNull())
        assertSame(m, MethodDataList(listOf(m)).uniqueOrNull())
        assertNull(ClassDataList(listOf(c, c)).uniqueOrNull())
        assertNull(FieldDataList(listOf(f, f)).uniqueOrNull())
        assertNull(MethodDataList(listOf(m, m)).uniqueOrNull())
    }

    @Test
    fun `单个合成方法保留且多候选仅排除合成和桥接标记`() {
        val real = method(0x0009)
        val synthetic = method(0x1001)
        val bridge = method(0x0041)
        assertSame(synthetic, MethodDataList(listOf(synthetic)).nonSyntheticUniqueOrNull())
        assertSame(real, MethodDataList(listOf(synthetic, real, bridge)).nonSyntheticUniqueOrNull())
        assertNull(MethodDataList().nonSyntheticUniqueOrNull())
        assertNull(MethodDataList(listOf(bridge, synthetic)).nonSyntheticUniqueOrNull())
        assertNull(MethodDataList(listOf(real, method(0), synthetic)).nonSyntheticUniqueOrNull())
    }

    @Test
    fun `排序选择只比较 n 减一次并按完整排序消除顺序影响`() {
        val values = listOf("cc", "b", "a", "ddd")
        val order = compareBy<String> { it.length }.thenBy { it }
        var comparisons = 0
        assertEquals("a", values.rankedFirstOrNull { x, y -> comparisons++; order.compare(x, y) })
        assertEquals(3, comparisons)
        assertEquals("a", values.reversed().rankedFirstOrNull(order))
        assertNull(emptyList<String>().rankedFirstOrNull(order))
        assertEquals("b", values.rankedFirstOrNull(compareBy { it.length }))
        val real = method(0)
        assertSame(real, MethodDataList(listOf(method(1), real)).rankedFirstOrNull(compareBy { it.modifiers }))
    }

    @Test
    fun `顺序列表只取一次迭代器且不按索引访问`() {
        var iterators = 0
        val items = object : java.util.LinkedList<String>() {
            override fun get(index: Int): String = error("禁止下标访问 $index")
            override fun iterator(): MutableIterator<String> {
                iterators++
                return super.iterator()
            }
        }
        val _ = items.addAll(listOf("abc", "z", "a", "xy"))
        var comparisons = 0
        val best = items.rankedFirstOrNull { a, b ->
            comparisons++
            a.length.compareTo(b.length)
        }
        assertEquals("z", best)
        assertEquals(1, iterators)
        assertEquals(items.size - 1, comparisons)
        assertEquals("only", listOf("only").rankedFirstOrNull { _, _ -> error("单元素无需比较") })
    }
}
