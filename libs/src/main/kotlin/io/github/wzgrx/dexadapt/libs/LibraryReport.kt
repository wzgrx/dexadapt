package io.github.wzgrx.dexadapt.libs

import java.util.Locale

/** 开源库识别结果写成报告和 jadx 能加载的映射。 */
object LibraryReport {
    fun markdown(title: String, found: List<LibraryScanner.Detection>, limit: Int = 40): String = buildString {
        appendLine("# 开源库：${mdInline(title)}")
        appendLine()
        if (found.isEmpty()) {
            appendLine("指纹库里的库一个都没认出来。")
            return@buildString
        }
        appendLine("| 库 | 版本 | 可信度 | 特征字符串 | 配上的类 | 包名 |")
        appendLine("|---|---|---|---|---|---|")
        for (d in found) {
            val names = when {
                d.classes.isEmpty() -> "—"
                d.namesKept == d.classes.size -> "没混淆"
                d.namesKept == 0 -> "全部改名"
                else -> "部分改名（${d.classes.size - d.namesKept} / ${d.classes.size}）"
            }
            val pct = String.format(Locale.US, "%.0f%%", d.recall * 100.0)
            val againstText = if (d.against > 0) "，${d.against} 个只在别的版本有" else ""
            // 仅对固定数值模板调用 String.format，绝不把库名/ID/版本拼入格式串以免 `%` 触发 IllegalFormatException
            appendLine(
                "| ${mdCell(d.name)}（${mdCodeSpan(d.id, inTable = true)}） | ${mdCell(d.versionText)} | ${mdCell(d.confidence)} | ${d.hits} / ${d.total}（$pct）$againstText | ${d.classes.size} | $names |",
            )
        }
        appendLine()
        appendLine("版本按特征字符串得分判断：多个版本评分并列时列出并列版本（仅表示当前命中得分相同，不代表各版本字符串完全一致）。可信度看特征字符串的命中比例，")
        appendLine("R8 删掉没用到的代码后比例会下降，“低”也可能是真的，只是 App 只用了库的一小部分。")
        for (d in found.filter { it.packages.isNotEmpty() }) {
            appendLine()
            appendLine("## ${mdInline(d.name)}：包被改到了哪里")
            appendLine()
            d.packages.entries.take(limit).forEach { (k, v) ->
                appendLine("- ${mdCodeSpan(k)} → ${mdCodeSpan(v.ifEmpty { "（默认包）" })}")
            }
            if (d.packages.size > limit) appendLine("- …共 ${d.packages.size} 个")
        }
    }

    /**
     * ProGuard 格式：库里的类名 → APK 里的类名。jadx 打开 APK 时加载（“加载映射”），混淆的库类显示回原名。
     * 名字没变的不写；同一个 APK 类被几个库类配上（R8 合并了类）时按票数、命中率与字典序确定性择优。
     */
    fun proguard(found: List<LibraryScanner.Detection>): String = buildString {
        val tieBreakOrder = compareByDescending<LibraryScanner.ClassMatch> { it.votes }
            .thenByDescending { if (it.strings > 0) it.votes.toDouble() / it.strings.toDouble() else 0.0 }
            .thenByDescending { it.strings }
            .thenBy { it.library }
        val byApk = found.flatMap { it.classes }
            .filter { it.library != it.apk }
            .groupBy { it.apk }
            .mapValues { (_, ms) -> ms.minWith(tieBreakOrder) }
        for (m in byApk.values.sortedBy { it.library }) {
            appendLine("${m.library} -> ${m.apk}:")
        }
    }

    private fun singleLine(text: String): String = buildString(text.length) {
        var i = 0
        while (i < text.length) {
            val c = text[i]
            when {
                c == '\r' -> {
                    if (i + 1 < text.length && text[i + 1] == '\n') i++
                    append(' ')
                }
                c == '\n' || c == '\t' || c < ' ' -> append(' ')
                else -> append(c)
            }
            i++
        }
    }

    private fun mdInline(text: String): String = escapeMarkdownText(text, escapePipe = false)

    private fun mdCell(text: String): String = escapeMarkdownText(text, escapePipe = true)

    private fun escapeMarkdownText(text: String, escapePipe: Boolean): String {
        val clean = singleLine(text)
        return buildString(clean.length + 16) {
            for (c in clean) {
                when (c) {
                    '\\' -> append("\\\\")
                    '<' -> append("&lt;")
                    '>' -> append("&gt;")
                    '`' -> append("\\`")
                    '[' -> append("\\[")
                    ']' -> append("\\]")
                    '*' -> append("\\*")
                    '_' -> append("\\_")
                    '~' -> append("\\~")
                    '|' -> if (escapePipe) append("\\|") else append('|')
                    else -> append(c)
                }
            }
        }
    }

    private fun mdCodeSpan(text: String, inTable: Boolean = false): String {
        val normalized = singleLine(text).let { if (inTable) it.replace("|", "\\|") else it }
        var maxRun = 0
        var run = 0
        for (c in normalized) {
            if (c == '`') {
                run++
                if (run > maxRun) maxRun = run
            } else {
                run = 0
            }
        }
        val fence = "`".repeat(maxRun + 1)
        val needsPad = normalized.isNotEmpty() && (
            normalized.startsWith('`') ||
                normalized.endsWith('`') ||
                (normalized.startsWith(' ') && normalized.endsWith(' ') && normalized.any { it != ' ' })
            )
        return if (needsPad) "$fence $normalized $fence" else "$fence$normalized$fence"
    }
}
