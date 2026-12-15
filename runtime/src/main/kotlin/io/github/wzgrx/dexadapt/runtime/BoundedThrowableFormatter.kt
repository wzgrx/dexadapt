package io.github.wzgrx.dexadapt.runtime

import io.github.wzgrx.dexadapt.common.catchingNonFatal
import java.util.Collections
import java.util.IdentityHashMap

/**
 * 有界异常堆栈格式化器（DA20-16）：
 * - 直接按预算构造脱敏后的受限输出，绝不先执行全量 `printStackTrace()` 再截断；
 * - 严格约束 cause 深度、单异常堆栈帧数、suppressed 总数、单条异常消息预算与最终输出字符数；
 * - 自动检测循环 cause / suppressed 引用，并容忍 `Throwable.message` 或 `stackTrace` 获取异常。
 */
internal object BoundedThrowableFormatter {
    const val DEFAULT_MAX_CHARS: Int = 16_384
    const val MAX_CAUSE_DEPTH: Int = 8
    const val MAX_FRAMES_PER_THROWABLE: Int = 64
    const val MAX_SUPPRESSED_TOTAL: Int = 8
    const val MAX_MESSAGE_BUDGET: Int = 2_048

    private const val TRUNCATED_MARKER = "\n...<truncated>"

    fun format(throwable: Throwable, maxChars: Int = DEFAULT_MAX_CHARS): String {
        if (maxChars <= 0) return ""
        val sb = StringBuilder(minOf(maxChars, 2048))
        val visited = Collections.newSetFromMap(IdentityHashMap<Throwable, Boolean>())
        val budget = FormatBudget(maxChars = maxChars)
        appendThrowable(
            sb = sb,
            t = throwable,
            prefix = "",
            indent = "",
            depth = 0,
            visited = visited,
            budget = budget,
        )
        return sb.toString()
    }

    private class FormatBudget(val maxChars: Int) {
        var suppressedEmitted: Int = 0
        var truncated: Boolean = false
    }

    private fun appendThrowable(
        sb: StringBuilder,
        t: Throwable,
        prefix: String,
        indent: String,
        depth: Int,
        visited: MutableSet<Throwable>,
        budget: FormatBudget,
    ) {
        if (budget.truncated) return
        val className = catchingNonFatal { t.javaClass.name }.getOrElse { "<unknown-throwable>" }
        if (!visited.add(t)) {
            appendLineBounded(sb, "$indent${prefix}[CIRCULAR REFERENCE: $className]", budget)
            return
        }
        val rawMessage = catchingNonFatal { t.message }.getOrElse { "<message-unavailable>" }
        val header = if (rawMessage.isNullOrEmpty()) {
            "$indent$prefix$className"
        } else {
            val safeMsg = DiagnosticSanitizer.redact(
                text = rawMessage,
                maxChars = MAX_MESSAGE_BUDGET,
                preserveLineBreaks = false,
            )
            "$indent$prefix$className: $safeMsg"
        }
        if (!appendLineBounded(sb, header, budget)) return

        val frames = catchingNonFatal { t.stackTrace }.getOrElse { emptyArray() }
        val limit = minOf(frames.size, MAX_FRAMES_PER_THROWABLE)
        for (idx in 0 until limit) {
            val frameText = catchingNonFatal { frames[idx].toString() }.getOrElse { "<frame-unavailable>" }
            val safeFrame = DiagnosticSanitizer.redact(
                text = frameText,
                maxChars = 512,
                preserveLineBreaks = false,
            )
            if (!appendLineBounded(sb, "$indent\tat $safeFrame", budget)) return
        }
        if (frames.size > limit) {
            if (!appendLineBounded(sb, "$indent\t... ${frames.size - limit} more frames omitted", budget)) return
        }

        val suppressed = catchingNonFatal { t.suppressed }.getOrElse { emptyArray() }
        if (suppressed.isNotEmpty()) {
            var omittedSuppressed = 0
            for (sup in suppressed) {
                if (budget.truncated) return
                if (budget.suppressedEmitted >= MAX_SUPPRESSED_TOTAL) {
                    omittedSuppressed++
                    continue
                }
                budget.suppressedEmitted++
                appendThrowable(
                    sb = sb,
                    t = sup,
                    prefix = "Suppressed: ",
                    indent = "$indent\t",
                    depth = depth + 1,
                    visited = visited,
                    budget = budget,
                )
            }
            if (omittedSuppressed > 0 && !budget.truncated) {
                if (!appendLineBounded(sb, "$indent\t... $omittedSuppressed more suppressed omitted", budget)) return
            }
        }

        val cause = catchingNonFatal { t.cause }.getOrNull()
        if (cause != null && !budget.truncated) {
            if (depth >= MAX_CAUSE_DEPTH) {
                val causeName = catchingNonFatal { cause.javaClass.name }.getOrElse { "<unknown-cause>" }
                val _ = appendLineBounded(sb, "${indent}Caused by: $causeName (... cause depth limit reached)", budget)
            } else {
                appendThrowable(
                    sb = sb,
                    t = cause,
                    prefix = "Caused by: ",
                    indent = indent,
                    depth = depth + 1,
                    visited = visited,
                    budget = budget,
                )
            }
        }
    }

    private fun appendLineBounded(sb: StringBuilder, line: String, budget: FormatBudget): Boolean {
        if (budget.truncated) return false
        val needNewline = sb.isNotEmpty()
        val addLen = line.length + if (needNewline) 1 else 0
        if (sb.length + addLen <= budget.maxChars) {
            if (needNewline) sb.append('\n')
            sb.append(line)
            return true
        }
        // 预算耗尽：写入有界截断标记并停止后续遍历
        budget.truncated = true
        val reserve = TRUNCATED_MARKER.length
        if (budget.maxChars <= reserve) {
            val remaining = budget.maxChars - sb.length
            if (remaining > 0) {
                val chunk = if (needNewline) "\n$line" else line
                sb.append(chunk.take(remaining))
            }
            return false
        }
        val availableForLine = budget.maxChars - reserve - sb.length - if (needNewline) 1 else 0
        if (availableForLine > 0) {
            if (needNewline) sb.append('\n')
            sb.append(line.take(availableForLine))
        }
        sb.append(TRUNCATED_MARKER)
        return false
    }
}
