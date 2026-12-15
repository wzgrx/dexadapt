package io.github.wzgrx.dexadapt.runtime

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class DiagnosticSanitizerTest {
    @Test
    fun sameInput_coversUnionOfAllSensitivePatterns() {
        val raw = buildString {
            append("\u001B[31m\u0007")
            append("Authorization: Digest username=\"alice\", response=\"digestSecret\" ")
            append("Proxy-Authorization: Bearer bearerSecret999 ")
            append("Cookie: sid=ck1; auth=\"ck2\" ")
            append("jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyIn0.sigSecret999 ")
            append("sid=mySidVal123 ")
            append("mail=ops.user@example.com ")
            append("phone=13812345678 ")
            append("win=C:\\Users\\Alice  Smith\\app.apk ")
            append("unix=/home/One Two Three Four Five/a.dex ")
            append("android=/data/user/0/com.example/cache")
        }
        val singleLine = DiagnosticSummary.redactText(raw, maxLen = 1024)
        val multiLine = DiagnosticSanitizer.redact(raw, maxChars = 1024, preserveLineBreaks = true)
        for (out in listOf(singleLine, multiLine)) {
            for (secret in listOf(
                "digestSecret",
                "bearerSecret999",
                "ck1",
                "ck2",
                "sigSecret999",
                "mySidVal123",
                "ops.user@example.com",
                "13812345678",
                "Alice",
                "Smith",
                "One Two Three Four Five",
                "/data/user/0/",
                "\u001B",
                "\u0007",
            )) {
                assertFalse("脱敏结果不得残留敏感信息 $secret：$out", out.contains(secret))
            }
            assertTrue(out.contains("<redacted>"))
            assertTrue(out.contains("<email>"))
            assertTrue(out.contains("<phone>"))
            assertTrue(out.contains("<user-dir>"))
            assertTrue(out.contains("/data/user/<uId>/"))
        }
        assertEquals(singleLine, multiLine)
    }

    @Test
    fun redaction_isIdempotent() {
        val inputs = listOf(
            "Authorization: Bearer abcdef1234567890 token=xyz999",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NSJ9.sgn123456789",
            "Cookie: a=1; b=\"2\" email=test@example.org phone=13900001111",
            "C:\\Users\\Alice  Smith\\docs\\a.txt /home/张   三/b.txt",
            "line1\nline2\ttab\r\nline3",
        )
        for (raw in inputs) {
            val onceSingle = DiagnosticSanitizer.redact(raw, maxChars = 512, preserveLineBreaks = false)
            val twiceSingle = DiagnosticSanitizer.redact(onceSingle, maxChars = 512, preserveLineBreaks = false)
            assertEquals("单行脱敏必须幂等：$raw", onceSingle, twiceSingle)

            val onceMulti = DiagnosticSanitizer.redact(raw, maxChars = 512, preserveLineBreaks = true)
            val twiceMulti = DiagnosticSanitizer.redact(onceMulti, maxChars = 512, preserveLineBreaks = true)
            assertEquals("多行脱敏必须幂等：$raw", onceMulti, twiceMulti)
        }
    }

    @Test
    fun multilineStackTrace_preservesLineBreaks() {
        val raw = "java.lang.IllegalStateException: token=secret123\r\n\tat com.example.A.b(A.kt:10)\n\tat com.example.C.d(C.kt:20)"
        val out = DiagnosticSanitizer.redact(raw, maxChars = 1024, preserveLineBreaks = true)
        assertTrue(out.contains('\n'))
        assertFalse(out.contains('\r'))
        assertFalse(out.contains("secret123"))
        assertTrue(out.contains("\tat com.example.A.b"))
    }

    @Test
    fun singleLineSummary_removesControlCharacters() {
        val raw = "err\u0000\u0007\u001B[31m\nnext\tcol\r\nend\u007F"
        val out = DiagnosticSummary.redactText(raw, maxLen = 256)
        assertFalse(out.contains('\n'))
        assertFalse(out.contains('\r'))
        assertFalse(out.contains('\t'))
        assertTrue(out.none { it.isISOControl() })
    }

    @Test
    fun deepCauseChain_isBounded() {
        // 1. 真实 JVM 深堆栈：验证字符总预算严格封顶且不泄漏根因凭据
        var rootFull: Throwable = IllegalStateException("root-token=secretRoot")
        for (i in 1..40) {
            rootFull = RuntimeException("level-$i", rootFull)
        }
        val formattedFull = DiagnosticSanitizer.formatThrowable(rootFull, maxChars = 16_384)
        assertTrue(formattedFull.length <= 16_384)
        assertTrue(formattedFull.contains("cause depth limit reached") || formattedFull.contains("...<truncated>"))
        assertFalse(formattedFull.contains("secretRoot"))

        // 2. 紧凑帧异常链：精确命中 cause 深度上限标记
        val tinyFrame = arrayOf(StackTraceElement("com.demo.A", "m", "A.kt", 1))
        var rootCompact: Throwable = IllegalStateException("root-token=secretRoot").apply { stackTrace = tinyFrame }
        for (i in 1..40) {
            rootCompact = RuntimeException("level-$i", rootCompact).apply { stackTrace = tinyFrame }
        }
        val formattedCompact = DiagnosticSanitizer.formatThrowable(rootCompact, maxChars = 16_384)
        assertTrue(formattedCompact.length <= 16_384)
        assertTrue(formattedCompact.contains("cause depth limit reached"))
        assertFalse(formattedCompact.contains("secretRoot"))
    }

    @Test
    fun cyclicThrowable_isBounded() {
        val a = RuntimeException("cycle-a token=secA")
        val b = RuntimeException("cycle-b", a)
        a.initCause(b)
        val formatted = DiagnosticSanitizer.formatThrowable(a, maxChars = 8_192)
        assertTrue(formatted.length <= 8_192)
        assertTrue(formatted.contains("CIRCULAR REFERENCE"))
        assertFalse(formatted.contains("secA"))
    }

    @Test
    fun oversizedMessage_isBounded() {
        val huge = "prefix " + "x".repeat(20_000) + " Authorization: Bearer superSecretToken"
        val t = IllegalArgumentException(huge)
        val formatted = DiagnosticSanitizer.formatThrowable(t, maxChars = 4_096)
        assertTrue(formatted.length <= 4_096)
        assertFalse(formatted.contains("superSecretToken"))
    }

    @Test
    fun suppressedExplosion_isBounded() {
        // 1. 真实 JVM 堆栈：验证受限总预算不超限且凭据全部脱敏
        val rootFull = RuntimeException("main-fail")
        for (i in 1..50) {
            rootFull.addSuppressed(IllegalStateException("sup-$i phone=13911112222"))
        }
        val formattedFull = DiagnosticSanitizer.formatThrowable(rootFull, maxChars = 16_384)
        assertTrue(formattedFull.length <= 16_384)
        assertTrue(formattedFull.contains("more suppressed omitted") || formattedFull.contains("...<truncated>"))
        assertFalse(formattedFull.contains("13911112222"))

        // 2. 紧凑帧异常：精确命中 suppressed 总数上限标记
        val tinyFrame = arrayOf(StackTraceElement("com.demo.A", "m", "A.kt", 1))
        val rootCompact = RuntimeException("main-fail").apply { stackTrace = tinyFrame }
        for (i in 1..50) {
            rootCompact.addSuppressed(IllegalStateException("sup-$i phone=13911112222").apply { stackTrace = tinyFrame })
        }
        val formattedCompact = DiagnosticSanitizer.formatThrowable(rootCompact, maxChars = 16_384)
        assertTrue(formattedCompact.length <= 16_384)
        assertTrue(formattedCompact.contains("more suppressed omitted"))
        assertFalse(formattedCompact.contains("13911112222"))
    }

    @Test
    fun throwingMessageGetter_doesNotAbortFormatting() {
        val bad = object : RuntimeException() {
            override val message: String
                get() = throw IllegalStateException("broken getter")
        }
        val formatted = DiagnosticSanitizer.formatThrowable(bad, maxChars = 4_096)
        assertTrue(formatted.contains("<message-unavailable>"))
    }

    @Test
    fun redactionFailure_doesNotExposeOriginalText() {
        val secret = "Authorization: Bearer superSensitiveNeverExpose"
        DiagnosticSanitizer.testRedactionHook = { throw IllegalStateException("simulated sanitizer bug") }
        try {
            val out = DiagnosticSanitizer.redact(secret, maxChars = 256, preserveLineBreaks = false)
            assertFalse("脱敏失败绝不得回吐原文：$out", out.contains("superSensitiveNeverExpose"))
            assertEquals("<redaction-failed>", out)
        } finally {
            DiagnosticSanitizer.testRedactionHook = null
        }
    }

    @Test
    fun preTruncatedUnclosedQuotedCredential_isRedacted() {
        val raw = "password=\"alpha beta " + "x".repeat(1000) + "\""
        val out = DiagnosticSanitizer.redact(raw, maxChars = 64, preserveLineBreaks = false)
        assertFalse("预截断产生的未闭合引号凭据绝不可回吐敏感内容：$out", out.contains("alpha"))
        assertFalse("预截断产生的未闭合引号凭据绝不可回吐敏感内容：$out", out.contains("beta"))
        assertTrue("应输出脱敏占位符：$out", out.contains("<redacted>"))
        assertTrue(out.length <= 64)
    }

    @Test
    fun basicSchemeWithColonSecret_redactsCompletelyWithoutLeavingSecret() {
        val raw = "Basic abcdefgh:secret"
        val out = DiagnosticSanitizer.redact(raw, maxChars = 128, preserveLineBreaks = false)
        assertEquals("Basic <redacted>", out)
        assertFalse(out.contains("secret"))
        assertFalse(out.contains("abcdefgh"))

        val base64Raw = "Basic dXNlcjpwYXNz=="
        assertEquals("Basic <redacted>", DiagnosticSanitizer.redact(base64Raw, maxChars = 128, preserveLineBreaks = false))
    }

    @Test
    fun longInputWithoutAtSign_emailRedactionRunsInLinearTime() {
        val longInput = "a".repeat(200_000)
        val startedNanos = System.nanoTime()
        val out = DiagnosticSanitizer.redact(longInput, maxChars = 200_000, preserveLineBreaks = false)
        val elapsedMs = (System.nanoTime() - startedNanos) / 1_000_000L
        assertEquals(200_000, out.length)
        assertTrue("无 @ 超长输入必须保持线性复杂度，实际耗时 ${elapsedMs}ms", elapsedMs < 2_000L)
    }
}
