package io.github.wzgrx.dexadapt.diff

import io.github.wzgrx.dexadapt.dexlib.ClassInfo
import io.github.wzgrx.dexadapt.dexlib.DexIndex
import io.github.wzgrx.dexadapt.dexlib.FieldInfo
import io.github.wzgrx.dexadapt.dexlib.MethodInfo
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * `CodeDiff` 与 `Generated` 回归测试：覆盖默认包归类、业务字符串 `$数字` 保留、
 * 匿名类成员签名过滤及 R8 `Record`/`Condy`/`APIConversion` 归一化。
 */
class CodeDiffTest {
    @Test
    fun `countByPackage 正确将默认包类归入空串而非类名本身`() {
        val counts = CodeDiff.countByPackage(
            listOf(
                "RootOnly",
                "RootInner\$Helper",
                "com.example.FeedActivity",
                "com.example.FeedActivity\$Companion",
            ),
        )
        assertEquals(2, counts[""])
        assertEquals(2, counts["com.example"])
        assertFalse(counts.containsKey("RootOnly"))
        assertFalse(counts.containsKey("RootInner"))
    }

    @Test
    fun `DEX 业务字符串含美元数字不被误当作匿名类过滤且匿名类成员签名可正确识别`() {
        val oldCls = ClassInfo("com.demo.ShopService", "java.lang.Object", emptyList(), 1).apply {
            fields += FieldInfo("com.demo.ShopService", "tag", "java.lang.String", 2)
            methods += MethodInfo(
                owner = "com.demo.ShopService",
                name = "render",
                params = emptyList(),
                returns = "void",
                flags = 1,
                strings = setOf("old_coupon\$1", "https://api.demo.test/v1/old"),
                calls = emptySet(),
                fieldRefs = emptySet(),
                annotations = listOf("retrofit2.http.GET value=/v1/old"),
            )
        }
        val newCls = ClassInfo("com.demo.ShopService", "java.lang.Object", emptyList(), 1).apply {
            fields += FieldInfo("com.demo.ShopService", "tag", "java.lang.String", 2)
            fields += FieldInfo("com.demo.ShopService", "extra", "int", 2)
            methods += MethodInfo(
                owner = "com.demo.ShopService",
                name = "render",
                params = emptyList(),
                returns = "void",
                flags = 1,
                strings = setOf(
                    "new_coupon\$1",
                    "promo_tier\$2",
                    "https://api.demo.test/v1/new",
                    "com.demo.ShopService\$\$ExternalSyntheticLambda0",
                ),
                calls = emptySet(),
                fieldRefs = emptySet(),
                annotations = listOf("retrofit2.http.GET value=/v1/new"),
            )
        }
        val oldIdx = DexIndex.of(listOf(oldCls))
        val newIdx = DexIndex.of(listOf(newCls))
        val matched = ClassMatcher(oldIdx, newIdx).run()
        val diff = CodeDiff.of(oldIdx, newIdx, matched)

        assertTrue("业务字符串 new_coupon\$1 不应被误滤", "new_coupon\$1" in diff.strings.added)
        assertTrue("业务字符串 promo_tier\$2 不应被误滤", "promo_tier\$2" in diff.strings.added)
        assertTrue("旧版业务字符串 old_coupon\$1 应保留在删除列表", "old_coupon\$1" in diff.strings.removed)
        assertFalse("真正 R8 合成字符串应进入 generated 计数", "com.demo.ShopService\$\$ExternalSyntheticLambda0" in diff.strings.added)
        assertEquals(listOf("https://api.demo.test/v1/new"), diff.urls.added)
        assertEquals(listOf("https://api.demo.test/v1/old"), diff.urls.removed)
        assertEquals(listOf("GET /v1/new"), diff.endpoints.added)
        assertEquals(listOf("GET /v1/old"), diff.endpoints.removed)
        assertTrue("com.demo.ShopService#extra:int" in diff.stableMembers.added)
    }

    @Test
    fun `Generated 区分完整成员签名与纯字符串并归一化 R8 新增合成后缀`() {
        assertTrue(Generated.isGenerated("com.demo.Foo\$1#onClick()void"))
        assertFalse(Generated.isGenerated("com.demo.Foo#onClick()void"))
        assertFalse(Generated.isGeneratedString("promo\$1"))
        assertTrue(Generated.isGeneratedString("com.demo.Foo\$\$ExternalSyntheticRecord0"))

        assertEquals(
            "com.demo.Foo\$\$ExternalSyntheticRecord#",
            Generated.normalize("com.demo.Foo\$\$ExternalSyntheticRecord12"),
        )
        assertEquals(
            "com.demo.Foo\$\$ExternalSyntheticCondy#",
            Generated.normalize("com.demo.Foo\$\$ExternalSyntheticCondy3"),
        )
        assertEquals(
            "com.demo.Foo\$\$ExternalSyntheticAPIConversion#",
            Generated.normalize("com.demo.Foo\$\$ExternalSyntheticAPIConversion7"),
        )

        val (delta, stats) = Generated.split(
            added = listOf(
                "com.demo.Foo\$2#onClick()void",
                "com.demo.Bar\$\$ExternalSyntheticRecord5",
                "com.demo.RealClass",
            ),
            removed = listOf(
                "com.demo.Foo\$1#onClick()void",
                "com.demo.Bar\$\$ExternalSyntheticRecord1",
            ),
        )
        assertEquals(listOf("com.demo.RealClass"), delta.added)
        assertTrue(delta.removed.isEmpty())
        assertEquals(2, stats.renumbered)
        assertEquals(2, stats.r8)
    }
}
