package io.github.wzgrx.dexadapt.runtime

import io.github.wzgrx.dexadapt.common.catchingNonFatal

/**
 * 统一诊断文本脱敏与有界异常堆栈格式化引擎（DA20-16 / DA20-17）：
 * - 合并 `:runtime` 与 `:hooks` 全部脱敏规则并集（ANSI CSI、ISO 控制字符、复合 Authorization/Proxy-Authorization、
 *   Bearer/Basic/Digest 等凭据、多 Cookie/Set-Cookie、JWT、密钥键值、邮箱、中国大陆手机号、
 *   Android 用户目录、Windows/Unix 任意词数及连续空格用户目录）；
 * - 采用受限路径段扫描器处理 Windows/Unix 用户目录，消除复杂正则回溯与 4 词/单空格上限；
 * - 脱敏满足幂等性（`redact(redact(x)) == redact(x)`），脱敏失败时绝不回吐原文。
 */
object DiagnosticSanitizer {
    private const val QUOTED_OR_UNCLOSED = """(?:"(?:\\.|[^"\\\r\n])*(?:"|(?=\r|\n|$))|'(?:\\.|[^'\\\r\n])*(?:'|(?=\r|\n|$)))"""
    private const val AUTH_PARAM = """[A-Za-z0-9._-]+\s*=\s*(?:$QUOTED_OR_UNCLOSED|[^\s,]+)"""
    private const val COOKIE_ITEM = """(?:[A-Za-z0-9._-]+\s*=\s*(?:$QUOTED_OR_UNCLOSED|[^\s;]*)|$QUOTED_OR_UNCLOSED|[^\s;]+)"""
    private const val TRUNCATION_SUFFIX = "...<truncated>"
    private const val MAX_USER_SEGMENT_SCAN = 2048

    private val ANSI_CSI_REGEX = Regex("\u001B\\[[0-9;?]*[ -/]*[@-~]")
    private val JWT_REGEX = Regex("""eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}""")
    private val AUTH_HEADER_REGEX = Regex(
        """(?i)\b((?:proxy-)?authorization\s*[=:]\s*(?:(?:bearer|basic|digest|token|ntlm|negotiate|oauth|aws4-hmac-sha256|hoba|mutual|vapid|scram-sha-256|scram-sha-1)\s+)?)(?:$AUTH_PARAM(?:\s*[,;]\s*$AUTH_PARAM)*|$QUOTED_OR_UNCLOSED|[^\s,;'"&]+)""",
    )
    private val BEARER_SCHEME_REGEX = Regex("""(?i)\b(bearer\s+)(?:$QUOTED_OR_UNCLOSED|[^\s,;'"&]+)""")
    private val BASIC_SCHEME_REGEX = Regex(
        """(?i)\b(basic\s+)(?:$QUOTED_OR_UNCLOSED|[^\s,;'"&]*:[^\s,;'"&]+|[A-Za-z0-9+/=_-]{8,}(?=[\s,;'"&]|$))""",
    )
    private val COOKIE_HEADER_REGEX = Regex("""(?i)\b((?:set-)?cookie\s*[=:]\s*)($COOKIE_ITEM(?:\s*;\s*$COOKIE_ITEM)*)""")
    private val SECRET_KV_REGEX = Regex(
        """(?i)\b((?:access[_-]?|refresh[_-]?|auth[_-]?|id[_-]?)?token|access[_-]?key|api[_-]?key|secret(?:[_-]?key)?|password|passwd|session(?:[_-]?id)?|sessionid|sid|auth)(\s*[=:]\s*)(?:$QUOTED_OR_UNCLOSED|[^\s,;'"&}\]]+)""",
    )
    private val CN_PHONE_REGEX = Regex("""(?<!\d)1[3-9]\d{9}(?!\d)""")
    private val ANDROID_USER_PATH_REGEX = Regex("""/data/(?:user|data)/\d+/""")

    /** 内部测试故障注入开关（默认 null，生产零开销）。 */
    @Volatile
    internal var testRedactionHook: ((String) -> String)? = null

    /**
     * 对 [text] 执行统一脱敏与长度约束：
     * - [preserveLineBreaks] 为 `true` 时保留 `\n`（将 `\r\n`/`\r` 归一化为 `\n`）与 `\t`，适用于多行堆栈；
     * - [preserveLineBreaks] 为 `false` 时将 `\r`/`\n`/`\t` 折叠为空格，适用于单行摘要字段；
     * - 若输入超出 [maxChars]，在安全边界截断并避免残留半截敏感字段。
     */
    fun redact(
        text: String,
        maxChars: Int,
        preserveLineBreaks: Boolean,
    ): String {
        if (text.isEmpty() || maxChars <= 0) return ""
        val result = catchingNonFatal {
            val hook = testRedactionHook
            val source = if (hook != null) hook(text) else text
            redactInternal(source, maxChars, preserveLineBreaks)
        }
        return result.getOrElse { "<redaction-failed>".take(maxChars) }
    }

    /** 直接有界格式化异常堆栈并逐段脱敏（绝不先调用全量 `printStackTrace` 再截断）。 */
    fun formatThrowable(
        throwable: Throwable,
        maxChars: Int = 16_384,
    ): String = BoundedThrowableFormatter.format(throwable, maxChars)

    private fun redactInternal(
        raw: String,
        maxChars: Int,
        preserveLineBreaks: Boolean,
    ): String {
        // 对超大输入预留额外窗口，避免截断恰好落在敏感凭据中间导致规则漏配
        val rawBudget = if (maxChars >= Int.MAX_VALUE / 2) {
            raw.length
        } else {
            minOf(raw.length, maxOf(maxChars + 512, maxChars * 2))
        }
        val preTruncated = raw.length > rawBudget
        val slice = if (preTruncated) trimToSafeRawPrefix(raw, rawBudget) else raw
        var s = sanitizeControlChars(slice, preserveLineBreaks)
        s = AUTH_HEADER_REGEX.replace(s) { m -> "${m.groupValues[1]}<redacted>" }
        s = BEARER_SCHEME_REGEX.replace(s) { m -> "${m.groupValues[1]}<redacted>" }
        s = BASIC_SCHEME_REGEX.replace(s) { m -> "${m.groupValues[1]}<redacted>" }
        s = COOKIE_HEADER_REGEX.replace(s) { m -> "${m.groupValues[1]}<redacted>" }
        s = JWT_REGEX.replace(s, "<redacted:jwt>")
        s = SECRET_KV_REGEX.replace(s) { m -> "${m.groupValues[1]}${m.groupValues[2]}<redacted>" }
        s = redactEmails(s)
        s = CN_PHONE_REGEX.replace(s, "<phone>")
        s = redactUserPaths(s)
        s = ANDROID_USER_PATH_REGEX.replace(s, "/data/user/<uId>/")
        if (!preTruncated && s.length <= maxChars) return s
        return truncateSafely(s, maxChars)
    }

    /** 截断超大原始输入时优先丢弃末尾未闭合的敏感字段或引号，避免产生残缺凭据。 */
    private fun trimToSafeRawPrefix(raw: String, limit: Int): String {
        if (raw.length <= limit) return raw
        var cut = limit
        // 若截断点在词或路径中间，回退到最近的空白或换行边界
        while (cut > 0 && !raw[cut - 1].isWhitespace()) {
            cut--
        }
        return if (cut > 0) raw.substring(0, cut).trimEnd() else ""
    }

    /** 对脱敏后仍超长的文本在安全边界截断，避免把 `<redacted>` 或后续字段腰斩。 */
    private fun truncateSafely(text: String, maxChars: Int): String {
        if (text.length <= maxChars) return text
        if (maxChars <= TRUNCATION_SUFFIX.length) {
            return text.take(maxChars)
        }
        val target = maxChars - TRUNCATION_SUFFIX.length
        var cut = target
        // 避免把 <redacted> / <user-dir> 等占位符从中间切开
        val openAngle = text.lastIndexOf('<', startIndex = (cut - 1).coerceAtLeast(0))
        if (openAngle >= 0) {
            val closeAngle = text.indexOf('>', startIndex = openAngle)
            if (closeAngle >= cut || closeAngle < 0) {
                cut = openAngle
            }
        }
        return text.substring(0, cut.coerceAtLeast(0)) + TRUNCATION_SUFFIX
    }

    private fun sanitizeControlChars(raw: String, preserveLineBreaks: Boolean): String {
        val noAnsi = ANSI_CSI_REGEX.replace(raw, "")
        val sb = StringBuilder(noAnsi.length)
        var i = 0
        while (i < noAnsi.length) {
            val ch = noAnsi[i]
            if (preserveLineBreaks) {
                when {
                    ch == '\r' -> {
                        if (i + 1 < noAnsi.length && noAnsi[i + 1] == '\n') {
                            i++
                        }
                        sb.append('\n')
                    }
                    ch == '\n' || ch == '\t' -> sb.append(ch)
                    ch.isISOControl() -> Unit
                    else -> sb.append(ch)
                }
            } else {
                when {
                    ch == '\r' || ch == '\n' || ch == '\t' -> sb.append(' ')
                    ch.isISOControl() -> Unit
                    else -> sb.append(ch)
                }
            }
            i++
        }
        return sb.toString()
    }

    /**
     * 受限路径段扫描器（DA20-17）：
     * - 支持 Windows（`C:\Users\...` / `C:/Users/...`）与 Unix（`/Users/...` / `/home/...`）；
     * - 支持任意词数、连续空格、Unicode 及连字符/下划线用户名；
     * - 有后续路径分隔符时精确保留子路径；无明确路径分隔符时保守脱敏至当前行或边界，绝不跨行误吞。
     */
    internal fun redactUserPaths(input: String): String {
        if (input.length < 7) return input
        val sb = StringBuilder(input.length)
        var i = 0
        while (i < input.length) {
            val prefix = matchUserPathPrefix(input, i)
            if (prefix == null) {
                sb.append(input[i])
                i++
                continue
            }
            val (prefixEnd, isWindows) = prefix
            val enclosingQuote = if (i > 0 && (input[i - 1] == '"' || input[i - 1] == '\'')) input[i - 1] else null
            val segEnd = findUserSegmentEnd(input, prefixEnd, isWindows, enclosingQuote)
            if (segEnd <= prefixEnd) {
                sb.append(input[i])
                i++
                continue
            }
            sb.append("<user-dir>")
            i = segEnd
        }
        return sb.toString()
    }

    private fun matchUserPathPrefix(s: String, index: Int): Pair<Int, Boolean>? {
        val ch = s[index]
        // Windows: [A-Za-z]:[/\\]Users[/\\]
        if (ch in 'A'..'Z' || ch in 'a'..'z') {
            if (index > 0 && isIdentifierChar(s[index - 1])) return null
            if (index + 9 <= s.length &&
                s[index + 1] == ':' &&
                (s[index + 2] == '\\' || s[index + 2] == '/') &&
                s.regionMatches(index + 3, "Users", 0, 5, ignoreCase = true) &&
                (s[index + 8] == '\\' || s[index + 8] == '/')
            ) {
                return (index + 9) to true
            }
            return null
        }
        // Unix: /Users/ or /home/
        if (ch == '/') {
            if (index > 0 && isIdentifierChar(s[index - 1])) return null
            if (index + 7 <= s.length && s.regionMatches(index, "/Users/", 0, 7, ignoreCase = false)) {
                return (index + 7) to false
            }
            if (index + 6 <= s.length && s.regionMatches(index, "/home/", 0, 6, ignoreCase = false)) {
                return (index + 6) to false
            }
        }
        return null
    }

    /**
     * 线性复杂度（O(N)）邮箱地址扫描脱敏器：
     * 以 `@` 为锚点双向有界扩张，彻底消除 NFA 正则对超长无 `@` 连续字符的平方级扫描风险。
     */
    private fun redactEmails(input: String): String {
        val firstAt = input.indexOf('@')
        if (firstAt < 0) return input
        val sb = StringBuilder(input.length)
        var lastCopied = 0
        var searchFrom = firstAt
        while (searchFrom < input.length) {
            val at = input.indexOf('@', searchFrom)
            if (at < 0) break
            var localStart = at
            while (localStart > lastCopied && isEmailLocalChar(input[localStart - 1])) {
                localStart--
            }
            if (localStart == at) {
                searchFrom = at + 1
                continue
            }
            var domainLimit = at + 1
            while (domainLimit < input.length && isEmailDomainChar(input[domainLimit])) {
                domainLimit++
            }
            val matchEnd = findValidEmailDomainEnd(input, at + 1, domainLimit)
            if (matchEnd > at + 1) {
                sb.append(input, lastCopied, localStart)
                sb.append("<email>")
                lastCopied = matchEnd
                searchFrom = matchEnd
            } else {
                searchFrom = maxOf(at + 1, domainLimit)
            }
        }
        if (lastCopied == 0) return input
        sb.append(input, lastCopied, input.length)
        return sb.toString()
    }

    /** 在 `[domainStart, domainLimit)` 中定位满足 `[A-Za-z0-9.-]+\.[A-Za-z]{2,}` 的最长合法域名右边界。 */
    private fun findValidEmailDomainEnd(s: String, domainStart: Int, domainLimit: Int): Int {
        if (domainLimit - domainStart < 4) return -1
        var dot = domainLimit - 1
        while (dot > domainStart) {
            if (s[dot] == '.') {
                var tldEnd = dot + 1
                while (tldEnd < domainLimit && isAsciiLetter(s[tldEnd])) {
                    tldEnd++
                }
                if (tldEnd - (dot + 1) >= 2) {
                    return tldEnd
                }
            }
            dot--
        }
        return -1
    }

    private fun isAsciiLetter(c: Char): Boolean = (c in 'A'..'Z') || (c in 'a'..'z')

    private fun isEmailLocalChar(c: Char): Boolean =
        isAsciiLetter(c) || (c in '0'..'9') || c == '.' || c == '_' || c == '%' || c == '+' || c == '-'

    private fun isEmailDomainChar(c: Char): Boolean =
        isAsciiLetter(c) || (c in '0'..'9') || c == '.' || c == '-'

    private fun findUserSegmentEnd(
        s: String,
        segStart: Int,
        isWindows: Boolean,
        enclosingQuote: Char?,
    ): Int {
        if (segStart >= s.length) return segStart
        val first = s[segStart]
        if (first == '\n' || first == '\r' || first == '\t' || first == '/' || (isWindows && first == '\\') ||
            isStrictPathBoundary(first) || first == ',' || first == '\''
        ) {
            return segStart
        }
        val limit = minOf(s.length, segStart + MAX_USER_SEGMENT_SCAN)

        // 阶段一：存在明确后续路径分隔符时优先完整识别用户目录段
        // 兼容 O'Connor、Smith, Jane、Example (QA) Smith、Alpha;Beta 等合法目录标点，
        // 仅在真正非法路径字符、配对外的闭合外围括号、空白后的独立路径前缀或键等号处终止。
        var k = segStart
        var phase1ParenDepth = 0
        var phase1BracketDepth = 0
        var phase1BraceDepth = 0
        while (k < limit) {
            val c = s[k]
            if (c == '\n' || c == '\r' || c == '\t') break
            if (enclosingQuote != null && c == enclosingQuote) break
            if (isPhase1HardBoundary(c)) break
            when (c) {
                '(' -> phase1ParenDepth++
                ')' -> if (phase1ParenDepth > 0) phase1ParenDepth-- else break
                '[' -> phase1BracketDepth++
                ']' -> if (phase1BracketDepth > 0) phase1BracketDepth-- else break
                '{' -> phase1BraceDepth++
                '}' -> if (phase1BraceDepth > 0) phase1BraceDepth-- else break
            }
            // 空白紧接路径分隔符通常表示另一条独立路径参数（例如 `see /etc/hosts`），不得并入当前用户名
            if (k > segStart && s[k - 1] == ' ' && (c == '/' || (isWindows && c == '\\'))) break
            if (k > segStart && s[k - 1] == ' ' && matchUserPathPrefix(s, k) != null) break
            if (c == '/' || (isWindows && c == '\\')) {
                return k
            }
            k++
        }

        // 阶段二：无明确后续路径分隔符（末尾路径或带引号路径），结合外围引号与日志字段边界保守收口
        var j = segStart
        var stoppedByEquals = false
        var phase2ParenDepth = 0
        var phase2BracketDepth = 0
        var phase2BraceDepth = 0
        while (j < limit) {
            val c = s[j]
            if (c == '\n' || c == '\r' || c == '\t') {
                break
            }
            if (enclosingQuote != null && c == enclosingQuote) {
                break
            }
            if (c == '=') {
                stoppedByEquals = true
                break
            }
            when (c) {
                '(' -> {
                    phase2ParenDepth++
                    j++
                    continue
                }
                ')' -> {
                    if (phase2ParenDepth > 0) {
                        phase2ParenDepth--
                        j++
                        continue
                    }
                    break
                }
                '[' -> {
                    phase2BracketDepth++
                    j++
                    continue
                }
                ']' -> {
                    if (phase2BracketDepth > 0) {
                        phase2BracketDepth--
                        j++
                        continue
                    }
                    break
                }
                '{' -> {
                    phase2BraceDepth++
                    j++
                    continue
                }
                '}' -> {
                    if (phase2BraceDepth > 0) {
                        phase2BraceDepth--
                        j++
                        continue
                    }
                    break
                }
            }
            if (isStrictPathBoundary(c)) {
                break
            }
            if (enclosingQuote == null) {
                if (c == ',') {
                    break
                }
                if (c == '\'' && (j + 1 >= limit || !isApostropheFollower(s[j + 1]))) {
                    break
                }
            }
            // 同行遇到另一条独立用户目录路径前缀时提前收口，不吞并后续路径
            if (j > segStart && s[j - 1] == ' ' && matchUserPathPrefix(s, j) != null) {
                break
            }
            j++
        }
        var end = j
        // 若无路径分隔符且遇到 key=value（例如 `a=/Users/Alice  Smith b=/home/Bob`），回退掉紧贴 `=` 的下一个键名
        if (stoppedByEquals) {
            var keyStart = end
            while (keyStart > segStart && !s[keyStart - 1].isWhitespace()) {
                keyStart--
            }
            if (keyStart > segStart && s[keyStart - 1] == ' ') {
                end = keyStart
            }
        }
        while (end > segStart && s[end - 1] == ' ') {
            end--
        }
        return end
    }

    private fun isIdentifierChar(c: Char): Boolean =
        c in 'A'..'Z' || c in 'a'..'z' || c in '0'..'9' || c == '_' || c == '-'

    private fun isApostropheFollower(c: Char): Boolean =
        c.isLetterOrDigit() || c == '_' || c == '-'

    private fun isPhase1HardBoundary(c: Char): Boolean = when (c) {
        '"', '|', '<', '>', '*', '?', ':', '=' -> true
        else -> false
    }

    private fun isStrictPathBoundary(c: Char): Boolean = when (c) {
        '"', ';', '|', ')', ']', '}', '<', '>', '*', '?', ':', '=' -> true
        else -> false
    }
}
