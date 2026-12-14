package io.github.wzgrx.dexadapt

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * DA-01 方法级跳过测试账本双向守卫：
 * - 扫描全仓 `src/test` 下全部 `.kt` 与 `.java` 测试源码；
 * - 精确匹配 `(?<!\w)@Ignore\b`、`assumeTrue`/`assumeFalse`/`assumeNotNull`、`Assume.*` 及可疑静默提前返回；
 * - 直接解析 `docs/TEST_SKIP_LEDGER.md` 账本表格作为唯一真相源，按 `模块 + 类名#方法名` 执行双向精确校验：
 *   新增未登记跳过报错，多余或过期的账本条目同样报错。
 */
class TestSkipLedgerTest {
    private val ignorePattern = Regex("""(?<!\w)@Ignore\b""")
    private val assumePattern = Regex("""(?<!\w)(?:assumeTrue|assumeFalse|assumeNotNull|Assume\.\w+)\b""")
    private val silentReturnPattern = Regex("""(?<!\w)return(?:\s+Unit)?(?:\s*;|\s*(?:\}|$)|\s+else\b)""")
    private val testAnnotationPattern = Regex("""(?<!\w)@Test\b""")
    private val topLevelClassDeclPattern =
        Regex("""^(?:(?:public|protected|private|internal|open|abstract|final|sealed|data|static)\s+)*(?:class|object)\s+([A-Za-z_][A-Za-z0-9_]*)""")
    private val ktFunPattern = Regex("""\bfun\s+(?:`([^`]+)`|([A-Za-z_][A-Za-z0-9_]*))\s*\(""")
    private val javaMethodPattern = Regex("""\b(?:public|protected|private)?\s*(?:static\s+)?void\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(""")
    private val ledgerRowPattern = Regex("""^\|\s*\d+\s*\|\s*`([^`]+)`\s*\|\s*`([^`]+#[^`]+)`\s*\|""")

    internal data class LedgerEntry(
        val module: String,
        val target: String,
    ) : Comparable<LedgerEntry> {
        override fun compareTo(other: LedgerEntry): Int {
            val m = module.compareTo(other.module)
            return if (m != 0) m else target.compareTo(other.target)
        }

        override fun toString(): String = "$module :: $target"
    }

    internal data class ScanOutcome(
        val skips: Set<LedgerEntry>,
        val silentReturns: List<String>,
    )

    internal fun stripCommentsAndStrings(source: String, isJava: Boolean): List<String> {
        val out = StringBuilder(source.length)
        var i = 0
        var inBlock = false
        var inLine = false
        var inRawString = false
        var inString = false
        var inChar = false
        while (i < source.length) {
            val c = source[i]
            val next = if (i + 1 < source.length) source[i + 1] else '\u0000'
            val next2 = if (i + 2 < source.length) source[i + 2] else '\u0000'
            when {
                inBlock -> {
                    if (c == '*' && next == '/') {
                        inBlock = false
                        out.append("  ")
                        i += 2
                    } else {
                        out.append(if (c == '\n') '\n' else ' ')
                        i++
                    }
                }
                inLine -> {
                    if (c == '\n') {
                        inLine = false
                        out.append('\n')
                    } else {
                        out.append(' ')
                    }
                    i++
                }
                inRawString -> {
                    if (c == '"' && next == '"' && next2 == '"') {
                        inRawString = false
                        out.append('"')
                        i += 3
                    } else {
                        out.append(if (c == '\n') '\n' else ' ')
                        i++
                    }
                }
                inString -> {
                    if (c == '\\' && i + 1 < source.length) {
                        out.append("  ")
                        i += 2
                    } else if (c == '"') {
                        inString = false
                        out.append('"')
                        i++
                    } else {
                        out.append(if (c == '\n') '\n' else ' ')
                        i++
                    }
                }
                inChar -> {
                    if (c == '\\' && i + 1 < source.length) {
                        out.append("  ")
                        i += 2
                    } else if (c == '\'') {
                        inChar = false
                        out.append('\'')
                        i++
                    } else {
                        out.append(if (c == '\n') '\n' else ' ')
                        i++
                    }
                }
                c == '/' && next == '*' -> {
                    inBlock = true
                    out.append("  ")
                    i += 2
                }
                c == '/' && next == '/' -> {
                    inLine = true
                    out.append("  ")
                    i += 2
                }
                !isJava && c == '"' && next == '"' && next2 == '"' -> {
                    inRawString = true
                    out.append('"')
                    i += 3
                }
                c == '"' -> {
                    inString = true
                    out.append('"')
                    i++
                }
                c == '\'' -> {
                    inChar = true
                    out.append('\'')
                    i++
                }
                else -> {
                    out.append(c)
                    i++
                }
            }
        }
        return out.toString().lines()
    }

    internal fun scanSource(module: String, defaultClassName: String, isJava: Boolean, source: String): ScanOutcome {
        val lines = stripCommentsAndStrings(source, isJava)
        val skips = LinkedHashSet<LedgerEntry>()
        val silentReturns = ArrayList<String>()

        var currentClass = defaultClassName
        var pendingTest = false
        var pendingIgnore = false
        var currentTestMethod: String? = null
        var fileBraceDepth = 0
        var methodBraceDepth = 0
        var insideTestBody = false

        for ((idx, rawLine) in lines.withIndex()) {
            val trimmed = rawLine.trim()
            if (trimmed.isEmpty() || trimmed.startsWith("import ") || trimmed.startsWith("package ")) continue

            val opens = trimmed.count { it == '{' }
            val closes = trimmed.count { it == '}' }

            // 仅在文件顶层（fileBraceDepth == 0）更新当前测试类名，避免被嵌套 data class 或反引号方法名中的 "class" 干扰
            if (!insideTestBody && fileBraceDepth == 0) {
                topLevelClassDeclPattern.find(trimmed)?.let { m ->
                    currentClass = m.groupValues[1]
                    if (pendingIgnore) {
                        skips += LedgerEntry(module, "$currentClass#<class>")
                        pendingIgnore = false
                    }
                }
            }

            if (ignorePattern.containsMatchIn(trimmed)) {
                pendingIgnore = true
            }
            if (testAnnotationPattern.containsMatchIn(trimmed)) {
                pendingTest = true
            }

            // 匹配测试方法签名
            val methodName = if (!insideTestBody && (pendingTest || pendingIgnore)) {
                if (isJava) {
                    javaMethodPattern.find(trimmed)?.groupValues?.get(1)
                } else {
                    ktFunPattern.find(trimmed)?.let { m ->
                        m.groupValues[1].ifEmpty { m.groupValues[2] }
                    }
                }
            } else {
                null
            }

            if (methodName != null) {
                currentTestMethod = methodName
                if (pendingIgnore) {
                    skips += LedgerEntry(module, "$currentClass#$methodName")
                    pendingIgnore = false
                }
                pendingTest = false
                methodBraceDepth = opens - closes
                insideTestBody = methodBraceDepth > 0 || opens == 0
                val bodyOnDeclLine = if ('{' in trimmed) {
                    trimmed.substringAfter('{')
                } else if ('=' in trimmed) {
                    trimmed.substringAfter('=')
                } else {
                    ""
                }
                if (bodyOnDeclLine.isNotEmpty()) {
                    if (assumePattern.containsMatchIn(bodyOnDeclLine)) {
                        skips += LedgerEntry(module, "$currentClass#$methodName")
                    }
                    if (silentReturnPattern.containsMatchIn(bodyOnDeclLine)) {
                        silentReturns += "$module::$currentClass#$methodName (line ${idx + 1}): $trimmed"
                    }
                }
                if (opens > 0 && methodBraceDepth <= 0) {
                    insideTestBody = false
                    currentTestMethod = null
                }
                fileBraceDepth = (fileBraceDepth + opens - closes).coerceAtLeast(0)
                continue
            }

            if (insideTestBody && currentTestMethod != null) {
                if (assumePattern.containsMatchIn(trimmed)) {
                    skips += LedgerEntry(module, "$currentClass#$currentTestMethod")
                }
                if (silentReturnPattern.containsMatchIn(trimmed)) {
                    silentReturns += "$module::$currentClass#$currentTestMethod (line ${idx + 1}): $trimmed"
                }
                if (methodBraceDepth == 0 && opens > 0) {
                    methodBraceDepth = opens - closes
                } else if (methodBraceDepth > 0) {
                    methodBraceDepth += opens - closes
                }
                if (methodBraceDepth <= 0 && (opens > 0 || closes > 0)) {
                    insideTestBody = false
                    currentTestMethod = null
                    methodBraceDepth = 0
                }
            } else if (assumePattern.containsMatchIn(trimmed)) {
                // 在 @Before / 辅助方法中调用 Assume 时归属到类级
                skips += LedgerEntry(module, "$currentClass#<setup>")
            }
            fileBraceDepth = (fileBraceDepth + opens - closes).coerceAtLeast(0)
        }
        return ScanOutcome(skips = skips, silentReturns = silentReturns)
    }

    internal fun parseLedger(markdown: String): Set<LedgerEntry> {
        val entries = LinkedHashSet<LedgerEntry>()
        for (line in markdown.lineSequence()) {
            val m = ledgerRowPattern.find(line.trim()) ?: continue
            val module = m.groupValues[1].trim()
            val target = m.groupValues[2].trim()
            val added = entries.add(LedgerEntry(module, target))
            assertTrue("docs/TEST_SKIP_LEDGER.md 存在重复账本条目：$module :: $target", added)
        }
        return entries
    }

    @Test
    fun `扫描器正确捕获行首与缩进 @Ignore、Assume 及 Java 测试跳过`() {
        val ktSample = """
            package demo
            import org.junit.Ignore
            import org.junit.Test
            import org.junit.Assume
            class SampleKtTest {
                @Ignore("broken")
                @Test
                fun `ignored backtick case`() {
                }

                @Test fun assumeQualified() {
                    Assume.assumeTrue(false)
                }

                @Test
                fun silentGate() {
                    val x = System.getenv("FOO") ?: return
                }

                @Test
                fun silentConditionalReturn() {
                    val available = false
                    if (!available) return
                }

                @Test fun singleLineSilentReturn() { val x = System.getenv("BAR") ?: return }

                @Test
                fun stringLiteralMustNotTriggerFalsePositive() {
                    val snippet = "if (!available) return; Assume.assumeTrue(false)"
                    val rawSnippet = ${"\"\"\""}
                        if (!available) return
                        val x = findTool() ?: return
                    ${"\"\"\""}
                    val helper = object {
                        fun value(): Boolean {
                            if (snippet.isEmpty()) return false
                            return rawSnippet.isNotEmpty()
                        }
                    }
                    helper.value()
                }
            }
        """.trimIndent()
        val ktRes = scanSource("demo-mod", "SampleKtTest", isJava = false, source = ktSample)
        assertEquals(
            setOf(
                LedgerEntry("demo-mod", "SampleKtTest#ignored backtick case"),
                LedgerEntry("demo-mod", "SampleKtTest#assumeQualified"),
            ),
            ktRes.skips,
        )
        assertEquals("应精确捕获 3 处 Kotlin 静默早退且排除字符串与值返回：${ktRes.silentReturns}", 3, ktRes.silentReturns.size)
        assertTrue(ktRes.silentReturns.any { "SampleKtTest#silentGate" in it })
        assertTrue(ktRes.silentReturns.any { "SampleKtTest#silentConditionalReturn" in it })
        assertTrue(ktRes.silentReturns.any { "SampleKtTest#singleLineSilentReturn" in it })

        val javaSample = """
            package demo;
            import org.junit.Ignore;
            import org.junit.Test;
            import org.junit.Assume;
            public class SampleJavaTest {
                @Ignore
                @Test
                public void ignoredJavaMethod() {
                }

                @Test
                public void assumedJavaMethod() {
                    Assume.assumeTrue("env", false);
                }

                @Test
                public void silentJavaConditionalReturn() {
                    boolean available = false;
                    if (!available) return;
                }

                @Test public void singleLineJavaSilentReturn() { if (true) return; }

                @Test
                public void javaStringLiteralMustNotFalsePositive() {
                    String s = "if (!available) return;";
                    if (s == null) throw new AssertionError();
                }
            }
        """.trimIndent()
        val javaRes = scanSource("demo-mod", "SampleJavaTest", isJava = true, source = javaSample)
        assertEquals(
            setOf(
                LedgerEntry("demo-mod", "SampleJavaTest#ignoredJavaMethod"),
                LedgerEntry("demo-mod", "SampleJavaTest#assumedJavaMethod"),
            ),
            javaRes.skips,
        )
        assertEquals("应精确捕获 2 处 Java 静默早退且排除字符串字面量：${javaRes.silentReturns}", 2, javaRes.silentReturns.size)
        assertTrue(javaRes.silentReturns.any { "SampleJavaTest#silentJavaConditionalReturn" in it })
        assertTrue(javaRes.silentReturns.any { "SampleJavaTest#singleLineJavaSilentReturn" in it })
    }

    @Test
    fun `全仓测试跳过项与 docs_TEST_SKIP_LEDGER_md 按方法级双向精确一致且零静默返回`() {
        val rootDir = generateSequence(File(System.getProperty("user.dir"))) { it.parentFile }
            .firstOrNull { File(it, "settings.gradle.kts").isFile }
        assertNotNull("应定位到仓库根目录", rootDir)
        val root = checkNotNull(rootDir)

        val ledgerDoc = File(root, "docs/TEST_SKIP_LEDGER.md")
        assertTrue("缺少 docs/TEST_SKIP_LEDGER.md 账本文档", ledgerDoc.isFile)
        val documented = parseLedger(ledgerDoc.readText(Charsets.UTF_8))
        assertTrue("docs/TEST_SKIP_LEDGER.md 账本不应为空", documented.isNotEmpty())

        val actual = LinkedHashSet<LedgerEntry>()
        val silentReturns = ArrayList<String>()
        root.walkTopDown()
            .onEnter { dir -> dir.name != "build" && dir.name != ".gradle" && dir.name != ".git" }
            .filter { file ->
                file.isFile &&
                    (file.extension == "kt" || file.extension == "java") &&
                    file.path.replace('\\', '/').contains("/src/test/") &&
                    file.name != "TestSkipLedgerTest.kt"
            }
            .forEach { file ->
                val rel = file.relativeTo(root).path.replace('\\', '/')
                val module = rel.substringBefore('/')
                val outcome = scanSource(
                    module = module,
                    defaultClassName = file.nameWithoutExtension,
                    isJava = file.extension == "java",
                    source = file.readText(Charsets.UTF_8),
                )
                actual += outcome.skips
                silentReturns += outcome.silentReturns
            }

        assertTrue(
            "发现测试方法内的静默提前返回（请改用 org.junit.Assume.assumeTrue 并登记账本）：\n${silentReturns.joinToString("\n")}",
            silentReturns.isEmpty(),
        )

        val undocumented = (actual - documented).sorted()
        assertTrue(
            "发现未在 docs/TEST_SKIP_LEDGER.md 登记的方法级跳过项：\n${undocumented.joinToString("\n")}",
            undocumented.isEmpty(),
        )

        val stale = (documented - actual).sorted()
        assertTrue(
            "发现 docs/TEST_SKIP_LEDGER.md 中存在多余或已过期的跳过条目：\n${stale.joinToString("\n")}",
            stale.isEmpty(),
        )
    }
}
