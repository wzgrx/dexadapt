package io.github.wzgrx.dexadapt.runtime

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import kotlin.random.Random

class UserPathRedactionTest {
    @Test
    fun acceptanceSamples_matchExactExpectations() {
        val samples = listOf(
            """C:\Users\Alice  Smith\a.txt""" to """<user-dir>\a.txt""",
            """C:\Users\One Two Three Four Five\a""" to """<user-dir>\a""",
            """/Users/One Two Three Four Five/a""" to """<user-dir>/a""",
            """/home/张   三/a""" to """<user-dir>/a""",
            """/Users/A-B C_D/a""" to """<user-dir>/a""",
            """C:/Users/A B/C""" to """<user-dir>/C""",
            """"/Users/Alice  Smith/a"""" to """"<user-dir>/a"""",
        )
        for ((input, expected) in samples) {
            assertEquals("单行脱敏样本不匹配：$input", expected, DiagnosticSummary.redactText(input, 512))
            assertEquals("多行脱敏样本不匹配：$input", expected, DiagnosticSanitizer.redact(input, 512, preserveLineBreaks = true))
        }
    }

    @Test
    fun doesNotCrossLineBreak() {
        val raw = "path=/Users/Alice  Smith\nsecond line stays intact"
        val out = DiagnosticSanitizer.redact(raw, maxChars = 512, preserveLineBreaks = true)
        assertEquals("path=<user-dir>\nsecond line stays intact", out)
    }

    @Test
    fun multiplePathsOnSameLine_allRedactedWithoutSwallowingMiddleText() {
        val raw = """copy C:\Users\One Two Three Four Five\a.txt to /home/张   三/b.txt done"""
        val out = DiagnosticSummary.redactText(raw, 512)
        assertEquals("""copy <user-dir>\a.txt to <user-dir>/b.txt done""", out)
    }

    @Test
    fun tailPathsAndKeyValuePairs_doNotLeakUsername() {
        val raw = "a=/Users/Alice  Smith b=/home/Bob   Jr"
        val out = DiagnosticSummary.redactText(raw, 512)
        assertEquals("a=<user-dir> b=<user-dir>", out)
    }

    @Test
    fun propertyTest_1To32WordsAnd1To16Spaces_zeroLeak() {
        val rng = Random(20260200L)
        val tokens = listOf("Alpha", "Beta", "Gamma", "张", "李四", "A-B", "C_D", "User99", "王五")
        repeat(400) { iter ->
            val wordCount = rng.nextInt(1, 33)
            val words = List(wordCount) { "u${iter}_${it}_${tokens[rng.nextInt(tokens.size)]}" }
            val userSegment = buildString {
                words.forEachIndexed { idx, w ->
                    if (idx > 0) {
                        repeat(rng.nextInt(1, 17)) { append(' ') }
                    }
                    append(w)
                }
            }
            val (prefix, sep) = when (iter % 4) {
                0 -> "C:\\Users\\" to "\\"
                1 -> "D:/Users/" to "/"
                2 -> "/Users/" to "/"
                else -> "/home/" to "/"
            }
            val line1 = "err at $prefix$userSegment${sep}work${sep}file.dex"
            val line2 = "nextLineMarker_$iter"
            val raw = "$line1\n$line2"
            val out = DiagnosticSanitizer.redact(raw, maxChars = 2048, preserveLineBreaks = true)
            assertTrue("必须保留后续行：$out", out.contains(line2))
            assertTrue("必须输出占位符：$out", out.contains("<user-dir>${sep}work${sep}file.dex"))
            for (w in words) {
                assertFalse("用户名词不得残留 ($w)：$out", out.contains(w))
            }
            // 幂等性验证
            assertEquals(out, DiagnosticSanitizer.redact(out, maxChars = 2048, preserveLineBreaks = true))
        }
    }

    @Test
    fun usernamesWithApostropheAndComma_doNotLeak() {
        val winOConnor = """C:\Users\O'Connor\Documents"""
        val winOut = DiagnosticSanitizer.redact(winOConnor, maxChars = 512, preserveLineBreaks = true)
        assertEquals("""<user-dir>\Documents""", winOut)
        assertFalse(winOut.contains("Connor"))

        val unixComma = """/home/Smith, Jane/project"""
        val unixOut = DiagnosticSanitizer.redact(unixComma, maxChars = 512, preserveLineBreaks = true)
        assertEquals("""<user-dir>/project""", unixOut)
        assertFalse(unixOut.contains("Smith"))
        assertFalse(unixOut.contains("Jane"))

        // 末尾无分隔符且逗号用于日志字段分隔时，不得误吞后续字段
        val logFields = "a=/Users/Alice, b=/home/Bob"
        assertEquals("a=<user-dir>, b=<user-dir>", DiagnosticSanitizer.redact(logFields, maxChars = 512, preserveLineBreaks = false))

        // 单引号包裹的路径列表不得越界
        val quotedList = "['/home/Alice', '/home/Bob/x']"
        assertEquals("['<user-dir>', '<user-dir>/x']", DiagnosticSanitizer.redact(quotedList, maxChars = 512, preserveLineBreaks = false))
    }

    @Test
    fun windowsUserDirectory_parenthesizedName_redactsEntireSegment() {
        val raw = """C:\Users\Example (QA) Smith\cache\file.log"""
        val expected = """<user-dir>\cache\file.log"""
        assertEquals(expected, DiagnosticSanitizer.redact(raw, maxChars = 512, preserveLineBreaks = true))
        assertEquals(expected, DiagnosticSummary.redactText(raw, maxLen = 512))
        assertFalse(DiagnosticSanitizer.redact(raw, maxChars = 512, preserveLineBreaks = true).contains("Smith"))
        assertFalse(DiagnosticSanitizer.redact(raw, maxChars = 512, preserveLineBreaks = true).contains("QA"))

        // 外围日志括号包裹路径仍须在闭合括号处收口，不得吞掉后续日志文本
        val wrapped = """(path C:\Users\Example (QA) Smith\cache\file.log) ok"""
        assertEquals("""(path <user-dir>\cache\file.log) ok""", DiagnosticSanitizer.redact(wrapped, maxChars = 512, preserveLineBreaks = false))

        val wrappedTail = """(path C:\Users\Example (QA) Smith) ok"""
        assertEquals("""(path <user-dir>) ok""", DiagnosticSanitizer.redact(wrappedTail, maxChars = 512, preserveLineBreaks = false))
    }

    @Test
    fun windowsUserDirectory_semicolonName_redactsEntireSegment() {
        val raw = """C:\Users\Alpha;Beta\cache\file.log"""
        val expected = """<user-dir>\cache\file.log"""
        assertEquals(expected, DiagnosticSanitizer.redact(raw, maxChars = 512, preserveLineBreaks = true))
        assertEquals(expected, DiagnosticSummary.redactText(raw, maxLen = 512))

        // 日志分号分隔的独立键值或另一路径不得被误吞
        val logSemi = """dir=C:\Users\Alice; next=C:\Other\bin"""
        assertEquals("""dir=<user-dir>; next=C:\Other\bin""", DiagnosticSanitizer.redact(logSemi, maxChars = 512, preserveLineBreaks = false))
    }

    @Test
    fun unixUserDirectory_parenthesizedName_redactsEntireSegment() {
        val rawHome = "/home/Example (QA) Smith/cache/file.log"
        val rawUsers = "/Users/Example (QA) Smith/cache/file.log"
        assertEquals("<user-dir>/cache/file.log", DiagnosticSanitizer.redact(rawHome, maxChars = 512, preserveLineBreaks = true))
        assertEquals("<user-dir>/cache/file.log", DiagnosticSanitizer.redact(rawUsers, maxChars = 512, preserveLineBreaks = false))
        assertEquals("(/home=<user-dir>) see /etc/hosts", DiagnosticSanitizer.redact("(/home=/home/Alice) see /etc/hosts", maxChars = 512, preserveLineBreaks = false))
    }
}
