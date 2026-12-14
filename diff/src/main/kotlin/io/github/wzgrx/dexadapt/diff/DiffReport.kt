package io.github.wzgrx.dexadapt.diff

import kotlinx.serialization.Serializable
import java.util.Locale

/** 方法体相似度低于这个就提醒复核。 */
private const val BODY_WARN = 0.6

/** 一次升级分析的全部结果（可以序列化成 JSON，也能出 Markdown）。 */
@Serializable
data class DiffReport(
    val pkg: PackageDiff,
    val code: CodeDiff,
    val symbols: SymbolDiff?,
    /** 打包的开源库（新增、去掉、版本变化），由调用方用开源库识别算好填进来。 */
    val libraries: Delta = Delta(),
    /** 原生库的导出符号和依赖变化（[NativeDiff]），每行一个库。 */
    val nativeSymbols: Delta = Delta(),
) {
    fun markdown(limit: Int = 60): String = buildString {
        appendLine("# 升级分析：${mdInline(pkg.old)} → ${mdInline(pkg.new)}")
        appendLine()
        appendLine("## 概要")
        appendLine()
        appendLine("| 项 | 旧 → 新 |")
        appendLine("|---|---|")
        pkg.fields.forEach { (k, v) -> appendLine("| ${mdCell(k)} | ${mdCell(v)} |") }
        appendLine("| 签名证书 | ${signerSummaryMarkdown()} |")
        if (pkg.verifiedOld != null && pkg.verifiedNew != null) {
            appendLine("| 签名校验（各侧） | 旧版：${verifyLabel(pkg.verifiedOld)} / 新版：${verifyLabel(pkg.verifiedNew)} |")
        }
        if (!pkg.signatureFiles.empty) appendLine("| 签名文件 | ${delta(pkg.signatureFiles, 6)} |")
        appendLine("| dex | ${pkg.dexCount.first} → ${pkg.dexCount.second} 个，${mb(pkg.dexBytes.first)} → ${mb(pkg.dexBytes.second)} |")
        if (pkg.splitDexOld > 0 || pkg.splitDexNew > 0) {
            appendLine("| 拆分包 dex | ${pkg.splitDexOld} → ${pkg.splitDexNew} 个 |")
        }
        if (pkg.splitSignatureIssues.isNotEmpty()) {
            appendLine("| 拆分包签名问题 | ${mdCell(pkg.splitSignatureIssues.joinToString("；"))} |")
        }
        appendLine("| 类 / 方法 / 字段 | ${code.classes.first} → ${code.classes.second} / ${code.methods.first} → ${code.methods.second} / ${code.fields.first} → ${code.fields.second} |")
        val m = code.mapping
        appendLine("| 混淆映射 | 旧版 ${m.oldClasses} 个类里配上 ${m.matched} 个（同名 ${m.sameName}、稀有字符串 ${m.rareString}、传播 ${m.propagated}、亲属 ${m.relative}、结构 ${m.structure}），方法 ${m.methods} 对 |")
        if (!code.generated.empty) {
            val g = code.generated
            appendLine("| 编译器 / R8 生成的名字 | 新增 ${g.added}、删除 ${g.removed}，其中 ${g.renumbered} 对只是重新编号（R8 生成的 ${g.r8} 个）；不算功能改动，下面的列表里已去掉 |")
        }
        symbols?.counts?.let { c ->
            appendLine("| 模块的符号 | 位置不变 ${c[SymbolDiff.Status.SAME] ?: 0}，改名但跟上了 ${c[SymbolDiff.Status.MOVED] ?: 0}，**新版找不到 ${c[SymbolDiff.Status.LOST] ?: 0}**，新增 ${c[SymbolDiff.Status.GAINED] ?: 0} |")
        }
        appendLine()

        symbols?.let { s ->
            val lost = s.rows.filter { it.status == SymbolDiff.Status.LOST }
            if (lost.isNotEmpty()) {
                appendLine("## 模块：新版找不到的符号")
                appendLine()
                appendLine("| 符号 | 旧版位置 | 失败原因 | 按映射推测的新位置 |")
                appendLine("|---|---|---|---|")
                lost.forEach { r ->
                    appendLine(
                        "| ${mdCodeSpan(r.id, inTable = true)} | ${r.old?.let { mdCodeSpan(it, inTable = true) } ?: "—"} | ${cell(r.reason)} | ${r.guess?.let { mdCodeSpan(it, inTable = true) } ?: "—"} |",
                    )
                }
                appendLine()
            }
        }

        symbols?.let { s ->
            val changed = s.rows.filter { (it.bodySimilarity ?: 1.0) < BODY_WARN }.sortedBy { it.bodySimilarity }
            if (changed.isNotEmpty()) {
                appendLine("## 模块：找到了，但方法体变化大（复核 Hook 的写法）")
                appendLine()
                appendLine("| 符号 | 新版位置 | 方法体相似度 | 语义证据 |")
                appendLine("|---|---|---|---|")
                changed.forEach { r ->
                    val pct = String.format(Locale.US, "%.0f%%", (r.bodySimilarity ?: 0.0) * 100)
                    val ev = r.semanticEvidence.takeIf { it.isNotEmpty() }?.joinToString("；")
                    appendLine(
                        "| ${mdCodeSpan(r.id, inTable = true)} | ${r.new?.let { mdCodeSpan(it, inTable = true) } ?: "—"} | $pct | ${cell(ev)} |",
                    )
                }
                appendLine()
            }
            val semanticChanged = s.rows.filter { r ->
                r.beforeStringLoads.isNotEmpty() || r.afterStringLoads.isNotEmpty() || r.semanticEvidence.size > 1
            }
            if (semanticChanged.isNotEmpty()) {
                appendLine("## 模块：语义证据与字符串加载顺序变化")
                appendLine()
                appendLine("| 符号 | 新版位置 | 语义证据 | 旧版字符串加载序 | 新版字符串加载序 |")
                appendLine("|---|---|---|---|---|")
                semanticChanged.forEach { r ->
                    val ev = cell(r.semanticEvidence.joinToString("；"))
                    val before = r.beforeStringLoads.takeIf { it.isNotEmpty() }?.let { formatCodeList(it, inTable = true) } ?: "—"
                    val after = r.afterStringLoads.takeIf { it.isNotEmpty() }?.let { formatCodeList(it, inTable = true) } ?: "—"
                    appendLine(
                        "| ${mdCodeSpan(r.id, inTable = true)} | ${r.new?.let { mdCodeSpan(it, inTable = true) } ?: "—"} | $ev | $before | $after |",
                    )
                }
                appendLine()
            }
            val risky = s.rows.filter { it.hookRisk != null || it.riskKinds.isNotEmpty() || it.deoptimizeCandidates.isNotEmpty() }
            if (risky.isNotEmpty()) {
                appendLine("## 模块：Hook 可能不生效的点")
                appendLine()
                appendLine("| 符号 | 新版位置 | 风险分类 | 风险 | 建议反优化调用者 |")
                appendLine("|---|---|---|---|---|")
                risky.forEach { r ->
                    val kinds = r.riskKinds.takeIf { it.isNotEmpty() }?.joinToString(", ") { it.name } ?: "—"
                    val deopt = r.deoptimizeCandidates.takeIf { it.isNotEmpty() }?.let { formatCodeList(it, inTable = true) } ?: "—"
                    appendLine(
                        "| ${mdCodeSpan(r.id, inTable = true)} | ${r.new?.let { mdCodeSpan(it, inTable = true) } ?: "—"} | ${mdCell(kinds)} | ${cell(r.hookRisk)} | $deopt |",
                    )
                }
                appendLine()
            }
        }

        section("清单：申请的权限", pkg.usesPermissions, limit)
        section("清单：自定义权限", pkg.permissions, limit)
        section("清单：组件（Activity / Service / Receiver / Provider）", pkg.components, limit)
        section("清单：外部唤起的链接", pkg.deepLinks, limit)
        section("清单：meta-data", pkg.metaData, limit)
        section("原生库", pkg.nativeLibs, limit)
        section("另外加载的 dex（插件、热修复、加固）", pkg.extraDex, limit)
        section("开源库", libraries, limit)
        section("原生库的导出符号和依赖", nativeSymbols, limit)
        section("网络接口（Retrofit）", code.endpoints, limit)
        section("网址与接口路径字符串", code.urls, limit)
        section("没混淆的类", code.stableClasses, limit)
        section("没混淆的类的成员", code.stableMembers, limit)
        if (code.packages.isNotEmpty()) {
            appendLine("## 没混淆的包（类数变化）")
            appendLine()
            appendLine("| 包 | 旧 → 新 |")
            appendLine("|---|---|")
            code.packages.entries.take(limit).forEach { (k, v) -> appendLine("| ${mdCodeSpan(k, inTable = true)} | ${mdCell(v)} |") }
            if (code.packages.size > limit) appendLine("| … | 共 ${code.packages.size} 个包 |")
            appendLine()
        }
        section("其它新增 / 删除的字符串（日志、埋点、配置键）", code.strings, limit)
    }

    /** 同样的内容写成可交互的 HTML（自包含）：模块符号表可以搜索、按状态筛选、排序，各项差异折叠成列表。 */
    fun html(): String {
        val h = io.github.wzgrx.dexadapt.report.Html
        val m = code.mapping
        val body = buildString {
            val cards = mutableListOf(
                "${m.matched} / ${m.oldClasses}" to "旧版的类配上新版",
                "${m.methods}" to "方法配对",
                "${code.classes.first} → ${code.classes.second}" to "类",
                signerCardLabel() to "签名证书",
            )
            symbols?.counts?.let { c ->
                cards += "${c[SymbolDiff.Status.SAME] ?: 0}" to "模块符号：位置不变"
                cards += "${c[SymbolDiff.Status.MOVED] ?: 0}" to "改名但跟上了"
                cards += "${c[SymbolDiff.Status.LOST] ?: 0}" to "新版找不到"
            }
            append(h.cards(cards))
            append("<h2>概要</h2>")
            append(
                h.table(
                    listOf("项", "旧 → 新"),
                    (pkg.fields.entries.map { (k, v) -> k to v } + listOfNotNull(
                        "签名证书" to signerSummaryPlain(),
                        if (pkg.verifiedOld != null && pkg.verifiedNew != null) {
                            "签名校验（各侧）" to "旧版：${verifyLabel(pkg.verifiedOld)} / 新版：${verifyLabel(pkg.verifiedNew)}"
                        } else {
                            null
                        },
                        "dex" to "${pkg.dexCount.first} → ${pkg.dexCount.second} 个，${mb(pkg.dexBytes.first)} → ${mb(pkg.dexBytes.second)}",
                        if (pkg.splitDexOld > 0 || pkg.splitDexNew > 0) {
                            "拆分包 dex" to "${pkg.splitDexOld} → ${pkg.splitDexNew} 个"
                        } else {
                            null
                        },
                        if (pkg.splitSignatureIssues.isNotEmpty()) {
                            "拆分包签名问题" to pkg.splitSignatureIssues.joinToString("；")
                        } else {
                            null
                        },
                        "类 / 方法 / 字段" to "${code.classes.first} → ${code.classes.second} / ${code.methods.first} → ${code.methods.second} / ${code.fields.first} → ${code.fields.second}",
                        "混淆映射" to "同名 ${m.sameName}、稀有字符串 ${m.rareString}、传播 ${m.propagated}、亲属 ${m.relative}、结构 ${m.structure}",
                        code.generated.takeIf { !it.empty }?.let { g ->
                            "编译器 / R8 生成的名字" to "新增 ${g.added}、删除 ${g.removed}，其中 ${g.renumbered} 对只是重新编号（R8 ${g.r8} 个）；不算功能改动，下面已去掉"
                        },
                    )).map { (k, v) -> io.github.wzgrx.dexadapt.report.Html.Row(listOf(h.td(k), h.td(v))) },
                ),
            )
            symbols?.let { sd ->
                append("<h2>模块的符号</h2>")
                append("<p class=\"muted\">黄色：方法体相似度低于 ${(BODY_WARN * 100).toInt()}%（找到了，但逻辑可能变了，复核 Hook 的写法）；红色：新版找不到，推测列按混淆映射给出候选。</p>")
                val label = mapOf(
                    SymbolDiff.Status.SAME to "不变", SymbolDiff.Status.MOVED to "改名跟上", SymbolDiff.Status.LOST to "找不到",
                    SymbolDiff.Status.GAINED to "新增", SymbolDiff.Status.ABSENT to "都没有",
                )
                val rows = sd.rows.map { r ->
                    val sim = r.bodySimilarity
                    val hasRisk = r.hookRisk != null || r.riskKinds.isNotEmpty()
                    val kinds = listOfNotNull(
                        r.status.name.lowercase(Locale.ROOT),
                        "risk".takeIf { hasRisk },
                        "body".takeIf { sim != null && sim < BODY_WARN },
                    )
                    val statusCls = when (r.status) {
                        SymbolDiff.Status.LOST -> "bad"; SymbolDiff.Status.MOVED -> "warn"; SymbolDiff.Status.SAME -> "ok"; else -> "na"
                    }
                    val riskText = buildString {
                        if (r.riskKinds.isNotEmpty()) {
                            append(r.riskKinds.joinToString(", ") { it.name })
                        }
                        if (!r.hookRisk.isNullOrBlank()) {
                            if (isNotEmpty()) append("：")
                            append(r.hookRisk)
                        }
                    }
                    val semanticText = buildString {
                        if (r.semanticEvidence.isNotEmpty()) {
                            append(r.semanticEvidence.joinToString("；"))
                        }
                        if (r.beforeStringLoads.isNotEmpty() || r.afterStringLoads.isNotEmpty()) {
                            if (isNotEmpty()) append(" | ")
                            append("旧序：").append(r.beforeStringLoads.joinToString(", "))
                            append(" → 新序：").append(r.afterStringLoads.joinToString(", "))
                        }
                    }
                    val deoptHtml = if (r.deoptimizeCandidates.isEmpty()) {
                        ""
                    } else {
                        r.deoptimizeCandidates.joinToString("<br>") { h.code(it) }
                    }
                    io.github.wzgrx.dexadapt.report.Html.Row(
                        listOf(
                            h.td(h.code(r.id), "id", raw = true, sort = r.id),
                            h.td(label.getValue(r.status), "cell $statusCls"),
                            h.td(r.old?.let(h::code) ?: "—", raw = true),
                            h.td(r.new?.let(h::code) ?: (r.reason ?: "—"), raw = r.new != null),
                            h.td(sim?.let { String.format(Locale.US, "%.0f%%", it * 100) } ?: "—", if (sim != null && sim < BODY_WARN) "cell warn" else "cell", sort = sim?.toString() ?: "2"),
                            h.td(semanticText),
                            h.td(riskText),
                            h.td(deoptHtml, raw = true),
                            h.td(r.guess?.let(h::code) ?: "", raw = true),
                        ),
                        kinds,
                    )
                }
                append(
                    h.table(
                        listOf("符号", "状态", "旧位置", "新位置 / 原因", "方法体相似度", "语义证据", "Hook 风险", "建议反优化调用者", "推测的新位置"),
                        rows,
                        chips = listOf("lost" to "找不到", "moved" to "改名跟上", "body" to "方法体变化大", "risk" to "Hook 风险", "same" to "不变"),
                        placeholder = "搜索符号、类名",
                    ),
                )
            }
            val sections = listOf(
                "开源库" to libraries, "原生库" to pkg.nativeLibs, "原生库的导出符号和依赖" to nativeSymbols, "清单：申请的权限" to pkg.usesPermissions, "清单：自定义权限" to pkg.permissions,
                "清单：组件" to pkg.components, "清单：外部唤起的链接" to pkg.deepLinks, "清单：meta-data" to pkg.metaData,
                "另外加载的 dex" to pkg.extraDex, "网络接口（Retrofit）" to code.endpoints, "网址与接口路径字符串" to code.urls,
                "没混淆的类" to code.stableClasses, "没混淆的类的成员" to code.stableMembers, "其它新增 / 删除的字符串" to code.strings,
            ).filter { !it.second.empty }
            if (sections.isNotEmpty()) append("<h2>其它变化</h2>")
            for ((title, d) in sections) {
                append("<details><summary>").append(h.esc(title)).append("（新增 ${d.added.size}、删除 ${d.removed.size}、变化 ${d.changed.size}）</summary>")
                fun list(name: String, items: List<String>) {
                    if (items.isEmpty()) return
                    append("<p class=\"muted\">").append(name).append(" ${items.size}</p><ul>")
                    items.take(500).forEach { append("<li>").append(h.code(it)).append("</li>") }
                    if (items.size > 500) append("<li class=\"muted\">…还有 ${items.size - 500} 个（完整列表见 report.json）</li>")
                    append("</ul>")
                }
                list("新增", d.added); list("删除", d.removed); list("变化", d.changed)
                append("</details>")
            }
            if (code.packages.isNotEmpty()) {
                append("<h2>没混淆的包（类数变化）</h2>")
                append(h.table(listOf("包", "旧 → 新"), code.packages.entries.map { (k, v) -> io.github.wzgrx.dexadapt.report.Html.Row(listOf(h.td(h.code(k), raw = true), h.td(v))) }, placeholder = "搜索包名"))
            }
        }
        return h.page("升级分析：${pkg.old} → ${pkg.new}", "DexAdapt diff 生成", body)
    }

    private fun signerCardLabel(): String = when (pkg.signerStatus) {
        SignerStatus.SAME -> "相同"
        SignerStatus.DIFFERENT -> "不同"
        SignerStatus.UNKNOWN -> "未知"
    }

    private fun signerSummaryPlain(): String = when (pkg.signerStatus) {
        SignerStatus.SAME -> "相同"
        SignerStatus.DIFFERENT -> "不同（换了签名，或其中一个被重签过）"
        SignerStatus.UNKNOWN -> "未知（至少一侧缺少签名证书证据）"
    }

    private fun signerSummaryMarkdown(): String = when (pkg.signerStatus) {
        SignerStatus.SAME -> "相同"
        SignerStatus.DIFFERENT -> "**不同**（换了签名，或其中一个被重签过）"
        SignerStatus.UNKNOWN -> "**未知**（至少一侧缺少签名证书证据）"
    }

    private fun verifyLabel(verified: Boolean): String = if (verified) "通过" else "未通过"

    private fun StringBuilder.section(title: String, d: Delta, limit: Int) {
        if (d.empty) return
        appendLine("## ${mdInline(title)}")
        appendLine()
        if (d.added.isNotEmpty()) {
            appendLine("新增 ${d.added.size}：")
            d.added.take(limit).forEach { appendLine("- ${mdCodeSpan(it)}") }
            more(d.added.size, limit)
        }
        if (d.removed.isNotEmpty()) {
            appendLine("删除 ${d.removed.size}：")
            d.removed.take(limit).forEach { appendLine("- ${mdCodeSpan(it)}") }
            more(d.removed.size, limit)
        }
        if (d.changed.isNotEmpty()) {
            appendLine("变化 ${d.changed.size}：")
            d.changed.take(limit).forEach { appendLine("- ${mdInline(it)}") }
            more(d.changed.size, limit)
        }
        appendLine()
    }

    private fun StringBuilder.more(n: Int, limit: Int) {
        if (n > limit) appendLine("- …还有 ${n - limit} 个（完整列表见 JSON）")
    }

    private fun delta(d: Delta, n: Int): String =
        (d.added.take(n).map { "+$it" } + d.removed.take(n).map { "−$it" })
            .joinToString("，") { mdCodeSpan(it, inTable = true) }

    private fun mb(bytes: Long): String = String.format(Locale.US, "%.1f MB", bytes / 1048576.0)

    private fun cell(s: String?): String = if (s.isNullOrEmpty()) "—" else mdCell(s.take(160))

    private fun formatCodeList(items: List<String>, inTable: Boolean): String =
        items.take(8).joinToString("，") { mdCodeSpan(it, inTable = inTable) } +
            if (items.size > 8) "（共 ${items.size} 项）" else ""

    companion object {
        /** 折叠换行为单行，避免动态内容折断标题、表格或列表结构。 */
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

        /** 转义 Markdown 正文/标题/列表文本，阻止原始 HTML 注入与结构劫持。 */
        internal fun mdInline(text: String): String = escapeMarkdownText(text, escapePipe = false)

        /** 转义 Markdown 表格单元格文本（同时转义 `|` 与换行、HTML 尖括号）。 */
        internal fun mdCell(text: String): String = escapeMarkdownText(text, escapePipe = true)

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

        /**
         * 动态围栏编码 Markdown 行内代码跨度：
         * - 围栏反引号长度严格大于内容中最长连续反引号；
         * - 先规范化换行，处于表格单元格时同步转义 `|` 避免 GFM 提前拆列。
         */
        internal fun mdCodeSpan(text: String, inTable: Boolean = false): String {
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
}
