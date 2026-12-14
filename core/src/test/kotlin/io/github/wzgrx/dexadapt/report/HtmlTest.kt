package io.github.wzgrx.dexadapt.report

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class HtmlTest {
    @Test
    fun `escapes class attribute and text content against XSS and emits accessible sort controls`() {
        val body = Html.cards(listOf("1" to "计数 <tag>")) + Html.table(
            headers = listOf("符号", "数量"),
            rows = listOf(
                Html.Row(
                    cells = listOf(
                        Html.td("sym<1>", cls = "ok\" onmouseover=\"alert(1)"),
                        Html.td("12", sort = "12"),
                    ),
                    kinds = listOf("ok"),
                ),
                Html.Row(
                    cells = listOf(
                        Html.td("sym&2", cls = "bad"),
                        Html.td("2", sort = "2"),
                    ),
                    kinds = listOf("bad"),
                ),
            ),
            chips = listOf("all" to "全部", "bad\" onclick=\"evil()" to "异常 <tag>"),
            placeholder = "筛选表格内容",
        )
        val doc = Html.page("报告 <script>alert(1)</script>", "副标题 <img src=x>", body)

        assertFalse("未转义 script 标签不得进入 HTML", "<script>alert(1)</script>" in doc)
        assertFalse("class 属性未转义双引号可触发 XSS", "class=\"ok\" onmouseover=\"alert(1)\"" in doc)
        assertTrue("class 属性双引号必须实体转义", "class=\"ok&quot; onmouseover=&quot;alert(1)\"" in doc)
        assertTrue("按钮 chip 的 data-chip 属性必须转义", "data-chip=\"bad&quot; onclick=&quot;evil()\"" in doc)
        assertTrue("表头必须提供原生可聚焦排序按钮", "<button type=\"button\" class=\"sort-btn\">" in doc)
        assertTrue("表头必须声明 aria-sort", "aria-sort=\"none\"" in doc)
        assertTrue("筛选按钮必须声明 aria-pressed", "aria-pressed=\"false\"" in doc)
        assertTrue("搜索框必须具备 aria-label", "aria-label=\"筛选表格内容\"" in doc)
        assertTrue("文本对齐使用逻辑属性 start", "text-align:start" in doc)
        assertTrue("JS 排序使用严格数值正则校验而非裸 parseFloat", "/^-?\\d+(\\.\\d+)?$/" in doc)
    }
}
