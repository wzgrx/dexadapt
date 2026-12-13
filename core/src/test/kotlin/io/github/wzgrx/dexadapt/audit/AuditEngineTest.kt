package io.github.wzgrx.dexadapt.audit

import io.github.wzgrx.dexadapt.Catalog
import io.github.wzgrx.dexadapt.ClassQuery
import io.github.wzgrx.dexadapt.ClassSymbol
import io.github.wzgrx.dexadapt.SymbolTable
import org.junit.Assert.assertTrue
import org.junit.Test

class AuditEngineTest {
    @Test
    fun `多行诊断和构建信息各占一行且转义竖线`() {
        val catalog = Catalog(listOf(ClassSymbol("demo", ClassQuery(name = "Demo"))))
        val table = SymbolTable(1, "dex", emptyMap(), mapOf("demo" to "第一行\r\n第二行|候选\r第三行\n第四行"))
        val build = AuditEngine.evaluateBuild(catalog, table, "测试\n包", "v|1", "渠道\r一")
        val lines = AuditEngine.summarize(catalog, listOf(build)).toMarkdown().lines()
        assertTrue(lines.any { it.startsWith("| `v\\|1` (测试 包) | 渠道 一 |") })
        assertTrue("| `demo` | `no_match` | 第一行 第二行\\|候选 第三行 第四行 |" in lines)
    }
}
