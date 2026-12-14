package io.github.wzgrx.dexadapt.diff

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Locale

/**
 * `DiffReport` 回归测试：覆盖 Markdown 防注入转义、Locale.US 固定格式、签名未知状态、
 * 拆包字段及 v0.17 `SymbolDiff.Row` 语义证据/风险分类/反优化候选渲染。
 */
class DiffReportTest {
    private fun sampleReport(): DiffReport {
        val pkg = PackageDiff(
            old = "com.demo 1.0\n# FakeHeading <script>alert(1)</script>",
            new = "com.demo 2.0 | col2",
            fields = mapOf("versionName" to "1.0|<img src=x onerror=alert(1)> → 2.0\n| injected | row |"),
            sameSigner = false,
            signatureFiles = Delta(added = listOf("META-INF/FOO`bar|baz.SF")),
            files = Delta(),
            dexCount = 1 to 2,
            dexBytes = (2L * 1048576L + 524288L) to (3L * 1048576L + 262144L),
            extraDex = Delta(),
            nativeLibs = Delta(changed = listOf("arm64-v8a/libdemo.so <script>bad()</script>\n## forged")),
            usesPermissions = Delta(),
            permissions = Delta(),
            components = Delta(),
            deepLinks = Delta(),
            metaData = Delta(),
            signerStatus = SignerStatus.UNKNOWN,
            verifiedOld = false,
            verifiedNew = false,
            splitDexOld = 1,
            splitDexNew = 3,
            splitSignatureIssues = listOf("新版：split_a.apk: 签名不一致 | 详情"),
        )
        val code = CodeDiff(
            classes = 10 to 12,
            methods = 50 to 60,
            fields = 20 to 25,
            packages = mapOf("com.demo|pkg" to "1 → 2"),
            stableClasses = Delta(),
            stableMembers = Delta(),
            endpoints = Delta(),
            urls = Delta(),
            strings = Delta(added = listOf("tick ``<script>alert(2)</script>\n## Hijack")),
            mapping = CodeDiff.MappingStats(10, 12, 8, 1, 0, 0, 0, 20),
        )
        val symbols = SymbolDiff(
            rows = listOf(
                SymbolDiff.Row(
                    id = "feed.load",
                    status = SymbolDiff.Status.MOVED,
                    old = "a.b#c()void",
                    new = "x.y#z()void",
                    bodySimilarity = 0.42,
                    hookRisk = "方法体只有 4 条指令，可能被 ART 内联",
                    semanticEvidence = listOf(
                        "字符串加载顺序变化，需核对extra键/比较值的角色",
                        "操作码相似度不证明参数含义或分支语义等价",
                    ),
                    beforeStringLoads = listOf("key_a", "val_b"),
                    afterStringLoads = listOf("val_b", "key_a"),
                    riskKinds = listOf(HookRisk.Kind.INLINE_RISK, HookRisk.Kind.R8_MERGED_CLASS),
                    deoptimizeCandidates = listOf("x.Caller#entry()void"),
                ),
                SymbolDiff.Row(
                    id = "feed.lost",
                    status = SymbolDiff.Status.LOST,
                    old = "a.b#old()void",
                    new = null,
                    reason = "line1\n| forged | <script>x</script>",
                    guess = "x.y#cand`1|2()void",
                ),
            ),
        )
        return DiffReport(pkg = pkg, code = code, symbols = symbols)
    }

    @Test
    fun `Markdown 严格转义标题表格列表与动态反引号并阻止原始 HTML 与结构注入`() {
        val report = sampleReport()
        val md = report.markdown()

        // 标题、列表、表格等非代码跨度位置禁止出现未转义的原始 HTML 标签或由换行伪造的新结构
        assertFalse("标题中不得输出原始 <script>alert(1) 标签", md.contains("<script>alert(1)"))
        assertFalse("列表中不得输出原始 <script>bad() 标签", md.contains("<script>bad()"))
        assertFalse("表格中不得输出原始 <script>x</script> 标签", md.contains("<script>x</script>"))
        assertTrue("标题中的 HTML 尖括号必须被转义", md.contains("&lt;script&gt;alert(1)&lt;/script&gt;"))
        assertTrue("列表中的 HTML 尖括号必须被转义", md.contains("&lt;script&gt;bad()&lt;/script&gt;"))
        assertTrue("表格中的 HTML 尖括号必须被转义", md.contains("&lt;script&gt;x&lt;/script&gt;"))
        assertFalse("不得输出原始 <img 标签", md.contains("<img "))
        assertFalse("不得因换行注入新标题 # FakeHeading", md.lines().any { it.startsWith("# FakeHeading") })
        assertFalse("不得因换行注入新标题 ## forged", md.lines().any { it.startsWith("## forged") })
        assertFalse("不得因换行注入新标题 ## Hijack", md.lines().any { it.startsWith("## Hijack") })
        assertFalse("不得因换行注入伪造表格行", md.lines().any { it.startsWith("| injected |") })

        // 反引号字符串必须使用更长的反引号围栏包裹（代码跨度内按字面展示而非原始 HTML）
        assertTrue("含双反引号的字符串应升级为三反引号代码跨度", md.contains("```tick ``<script>alert(2)</script> ## Hijack```"))
        // 签名未知状态与拆包状态清晰呈现
        assertTrue("双空签名应显示未知而非相同", md.contains("未知"))
        assertTrue("应显示各侧签名校验状态", md.contains("旧版：未通过 / 新版：未通过"))
        assertTrue("应显示拆分包 dex 数量", md.contains("拆分包 dex") && md.contains("1 → 3 个"))
        assertTrue("应显示拆分包签名问题", md.contains("拆分包签名问题"))

        // v0.17 语义证据、字符串加载顺序、风险分类与反优化候选均已渲染
        assertTrue(md.contains("字符串加载顺序变化"))
        assertTrue(md.contains("key_a") && md.contains("val_b"))
        assertTrue(md.contains("INLINE\\_RISK, R8\\_MERGED\\_CLASS"))
        assertTrue(md.contains("x.Caller#entry()void"))
    }

    @Test
    fun `数值格式固定 Locale_US 且 HTML 完整渲染签名未知与 v0_17 语义字段`() {
        val prevLocale = Locale.getDefault()
        try {
            Locale.setDefault(Locale.GERMANY)
            val report = sampleReport()
            val md = report.markdown()
            assertTrue("MB 格式必须使用小数点而非德语逗号", md.contains("2.5 MB → 3.3 MB"))
            assertTrue("相似度百分比必须正常输出", md.contains("42%"))

            val html = report.html()
            assertTrue(html.contains("未知"))
            assertTrue(html.contains("INLINE_RISK, R8_MERGED_CLASS"))
            assertTrue(html.contains("x.Caller#entry()void"))
            assertTrue(html.contains("字符串加载顺序变化"))
            assertTrue(html.contains("拆分包 dex"))
            assertTrue(html.contains("2.5 MB → 3.3 MB"))
        } finally {
            Locale.setDefault(prevLocale)
        }
    }
}
