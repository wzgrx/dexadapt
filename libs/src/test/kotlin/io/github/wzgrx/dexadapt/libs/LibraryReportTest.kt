package io.github.wzgrx.dexadapt.libs

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Locale

/**
 * `LibraryReport` 回归测试：覆盖百分号不崩溃、Markdown 防注入转义、Locale.US 固定格式、
 * 确定性 `proguard()` 排序及非连续并列版本展示。
 */
class LibraryReportTest {
    @Test
    fun `库名含百分号和恶意 Markdown 与 HTML 时不崩溃且完整转义`() {
        val detection = LibraryScanner.Detection(
            id = "com.demo:lib%s|evil`tick",
            name = "兼容率 100% <script>alert(1)</script> | col\n## Hijack",
            versions = listOf("1.0.0", "2.3.0"),
            recall = 0.75,
            hits = 9,
            total = 12,
            against = 1,
            classes = listOf(
                LibraryScanner.ClassMatch("com.demo.A", "a.a", votes = 5, strings = 6),
            ),
            namesKept = 0,
            packages = mapOf("com.demo|pkg" to "z`pkg\n# Forge"),
        )
        val prev = Locale.getDefault()
        try {
            Locale.setDefault(Locale.GERMANY)
            val md = LibraryReport.markdown("标题 100% <img src=x onerror=1>\n# Injected", listOf(detection))
            assertFalse("不得输出原始 <script>", md.contains("<script>"))
            assertFalse("不得输出原始 <img", md.contains("<img"))
            assertFalse("不得因换行注入新标题 # Injected", md.lines().any { it.startsWith("# Injected") })
            assertFalse("不得因换行注入新标题 ## Hijack", md.lines().any { it.startsWith("## Hijack") })
            assertFalse("不得因换行注入新标题 # Forge", md.lines().any { it.startsWith("# Forge") })
            assertTrue("百分号库名应安全输出且命中率正常格式化", md.contains("兼容率 100%") && md.contains("75%"))
            assertTrue("不连续并列版本应列出实际版本而非连续区间", md.contains("1.0.0, 2.3.0"))
            assertFalse("并列版本说明不得声称字符串完全相同", md.contains("这几个版本的字符串完全相同"))
            assertTrue("说明应明确为评分并列", md.contains("评分并列"))
        } finally {
            Locale.setDefault(prev)
        }
    }

    @Test
    fun `proguard 对多库竞争同一 APK 类按确定性规则择优，不受输入顺序影响`() {
        val d1 = LibraryScanner.Detection(
            id = "g:lib1",
            name = "Lib1",
            versions = listOf("1.0"),
            recall = 0.8,
            hits = 8,
            total = 10,
            against = 0,
            classes = listOf(LibraryScanner.ClassMatch("org.zeta.Cls", "a.x", votes = 4, strings = 5)),
            namesKept = 0,
            packages = emptyMap(),
        )
        val d2 = LibraryScanner.Detection(
            id = "g:lib2",
            name = "Lib2",
            versions = listOf("1.0"),
            recall = 0.8,
            hits = 8,
            total = 10,
            against = 0,
            classes = listOf(LibraryScanner.ClassMatch("org.alpha.Cls", "a.x", votes = 4, strings = 5)),
            namesKept = 0,
            packages = emptyMap(),
        )
        val m1 = LibraryReport.proguard(listOf(d1, d2))
        val m2 = LibraryReport.proguard(listOf(d2, d1))
        assertEquals(m1, m2)
        assertEquals("org.alpha.Cls -> a.x:\n", m1)
    }
}
