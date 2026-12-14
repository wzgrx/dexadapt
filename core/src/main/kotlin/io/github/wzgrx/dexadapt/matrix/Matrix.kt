package io.github.wzgrx.dexadapt.matrix

import io.github.wzgrx.dexadapt.Resolved
import io.github.wzgrx.dexadapt.SymbolTable
import io.github.wzgrx.dexadapt.report.Html
import io.github.wzgrx.dexadapt.resolve.SymbolMargin

/** 矩阵里的一个构建：同 `(packageName, channel)` 按 [versionCode] 从旧到新比较漂移（例如“国内版”“Play 版”）。 */
data class Build(val id: String, val channel: String, val versionCode: Long, val versionName: String, val packageName: String = "", val codeIdentity: String = "") {
    val label: String get() = "$versionName $channel" + if (packageName.isEmpty()) "" else " ($packageName ${codeIdentity.take(8)})"
}

/**
 * 版本矩阵报告：每个符号在各构建里解析到哪里，同一应用同渠道前后两版之间哪些被混淆改了名（“漂移”，查询仍然跟上了），
 * 哪些查询的唯一性只靠一个条件（下个版本最容易失效）。纯函数，输出稳定（可以提交进仓库、比较是否过期）。
 * [channelOrder] 决定渠道的先后（没列的排在后面）。
 */
object Matrix {
    /** 兼容单渠道或版本码互不冲突的既有调用方。完整多渠道输入使用 [renderByBuild]。 */
    fun render(tables: Map<Build, SymbolTable>, margins: Map<Long, List<SymbolMargin>>, channelOrder: List<String> = emptyList(), regenerate: String = ""): String =
        renderByBuild(tables, tables.keys.associateWith { margins[it.versionCode].orEmpty() }, channelOrder, regenerate)

    /** 统一排序构建列表并按 `(packageName, channel)` 分组计算相邻前驱（确保 Markdown 与 HTML 漂移语义完全一致）。 */
    private fun orderedBuildsAndPairs(
        buildsInput: Collection<Build>,
        channelOrder: List<String>,
    ): Pair<List<Build>, List<Pair<Build, Build>>> {
        fun rank(c: String) = channelOrder.indexOf(c).let { if (it < 0) Int.MAX_VALUE else it }
        val builds = buildsInput.sortedWith(
            compareBy<Build>({ rank(it.channel) }, { it.channel }, { it.packageName }, { it.versionCode }, { it.codeIdentity }, { it.id }),
        )
        val pairs = builds.groupBy { it.packageName to it.channel }.values.flatMap { group -> group.zipWithNext() }
        return builds to pairs
    }

    /** 收集所有状态（单目标、多目标、缺失、缺席、不适用）的全部符号 ID，与审计统计保持一致。 */
    private fun collectAllIds(tables: Collection<SymbolTable>): Set<String> =
        tables.flatMapTo(sortedSetOf()) { t ->
            t.entries.keys + t.multiEntries.keys + t.missing.keys + t.absent + t.notApplicable
        }

    fun renderByBuild(
        tables: Map<Build, SymbolTable>,
        margins: Map<Build, List<SymbolMargin>>,
        channelOrder: List<String> = emptyList(),
        regenerate: String = "",
    ): String = buildString {
        val (builds, pairs) = orderedBuildsAndPairs(tables.keys, channelOrder)
        val ids = collectAllIds(tables.values)
        appendLine("# 版本矩阵")
        appendLine()
        if (regenerate.isNotEmpty()) {
            appendLine(regenerate)
            appendLine()
        }
        appendLine("## 概览")
        appendLine()
        appendLine("| 版本 | versionCode | 解析到 | 缺失 | 单点依赖 | 其中仅靠形状 |")
        appendLine("|---|---|---|---|---|---|")
        for (b in builds) {
            val t = tables.getValue(b)
            val m = margins[b].orEmpty().filter { it.singlePoint }
            val resolvedTotal = t.entries.size + t.multiEntries.size
            appendLine("| ${mdCell(b.label)} | ${b.versionCode} | $resolvedTotal | ${t.missing.size} | ${m.size} | ${m.count { it.shapeOnly }} |")
        }
        appendLine()

        appendLine("## 漂移（同应用同渠道相邻两版）")
        appendLine()
        appendLine("混淆后的类名、方法名每版都可能变；查询按字符串、调用关系、方法形状等稳定特征描述，所以名字变了也能跟上。")
        appendLine("“变了”的越多，说明靠名字写死的方案越容易失效。")
        appendLine()
        appendLine("| 渠道 | 从 → 到 | 位置不变 | 变了 | 只有一边有 |")
        appendLine("|---|---|---|---|---|")
        val drifted = LinkedHashMap<Pair<Build, Build>, List<String>>()
        for ((a, b) in pairs) {
            val ta = tables.getValue(a)
            val tb = tables.getValue(b)
            val keysA = ta.entries.keys + ta.multiEntries.keys
            val keysB = tb.entries.keys + tb.multiEntries.keys
            val both = keysA.intersect(keysB)
            val changed = both.filter { id ->
                ta.entries[id] != tb.entries[id] || ta.multiEntries[id] != tb.multiEntries[id]
            }.sorted()
            drifted[a to b] = changed
            val chLabel = if (a.packageName.isEmpty()) a.channel else "${a.channel} (${a.packageName})"
            appendLine("| ${mdCell(chLabel)} | ${mdCell(a.versionName)} → ${mdCell(b.versionName)} | ${both.size - changed.size} | ${changed.size} | ${(keysA + keysB).size - both.size} |")
        }
        appendLine()
        for ((pair, changed) in drifted) {
            if (changed.isEmpty()) continue
            val (a, b) = pair
            val summaryText = Html.esc("${a.channel} ${a.versionName} → ${b.versionName}：${changed.size} 个符号位置变了")
            appendLine("<details><summary>$summaryText</summary>")
            appendLine()
            appendLine("| 符号 | ${mdCell(a.versionName)} | ${mdCell(b.versionName)} |")
            appendLine("|---|---|---|")
            val ta = tables.getValue(a)
            val tb = tables.getValue(b)
            changed.forEach { id ->
                val from = resolvedCell(ta, id)
                val to = resolvedCell(tb, id)
                // 名字和参数个数都没变时，变的是参数或返回值的类型（类型本身被混淆改了名）。
                appendLine("| ${mdCode(id)} | $from | ${if (from == to) "$to（参数或返回类型改名）" else to} |")
            }
            appendLine()
            appendLine("</details>")
            appendLine()
        }

        appendLine("## 单点依赖（下个版本最容易失效的查询）")
        appendLine()
        appendLine("逐个去掉查询里的一个条件，候选不再唯一的，说明唯一性只靠这一个条件撑着。标 ⚠ 的靠的是纯形状条件")
        appendLine("（参数、返回值、父类等），最容易被新加的同形状成员打破，优先给它们加字符串、调用关系这类“锚”。")
        appendLine()
        val marginByBuild: Map<Build, Map<String, SymbolMargin>> = builds.associateWith { b ->
            margins[b].orEmpty().filter { it.singlePoint }.associateBy { it.id }
        }
        val single = LinkedHashMap<String, MutableList<Build>>()
        for (b in builds) {
            for (id in marginByBuild.getValue(b).keys) {
                single.getOrPut(id) { ArrayList() } += b
            }
        }
        if (single.isEmpty()) {
            appendLine("没有。")
        } else {
            appendLine("| 符号 | 出现在 | 关键条件 |")
            appendLine("|---|---|---|")
            for ((id, where) in single.toSortedMap()) {
                // 聚合所有构建间的最坏脆弱度：任一构建仅靠纯形状即标警 ⚠，优先展示最脆弱构建的关键条件
                val allMargins = where.mapNotNull { b -> marginByBuild[b]?.get(id) }
                val worst = allMargins.firstOrNull { it.shapeOnly } ?: allMargins.first()
                val mark = if (worst.shapeOnly) "⚠ " else ""
                appendLine(
                    "| $mark${mdCode(id)} | ${where.joinToString(" / ") { mdCell(it.versionName) }} | " +
                        "${worst.critical.joinToString(", ") { mdCell(it.toString()) }} |",
                )
            }
        }
        appendLine()

        val missing = builds.flatMap { b -> tables.getValue(b).missing.map { (id, why) -> Triple(id, b, why) } }
        if (missing.isNotEmpty()) {
            appendLine("## 缺失")
            appendLine()
            appendLine("| 符号 | 版本 | 原因 |")
            appendLine("|---|---|---|")
            missing.sortedBy { it.first }.forEach { (id, b, why) ->
                appendLine("| ${mdCode(id)} | ${mdCell(b.label)} | ${mdCell(why)} |")
            }
            appendLine()
        }
        appendLine("共 ${ids.size} 个符号。")
    }

    /**
     * 同样的数据画成热力图（HTML，自包含）：行是符号、列是构建；绿色和同应用同渠道上一版位置相同，黄色是改了名（查询跟上了），
     * 红色是解析不到，灰色是这个构建没有/不适用；⚠ 是单点依赖。可以搜索、按“漂移 / 缺失 / 单点”筛选、点表头排序。
     */
    fun html(tables: Map<Build, SymbolTable>, margins: Map<Long, List<SymbolMargin>>, channelOrder: List<String> = emptyList(), title: String = "版本矩阵"): String =
        htmlByBuild(tables, tables.keys.associateWith { margins[it.versionCode].orEmpty() }, channelOrder, title)

    fun htmlByBuild(
        tables: Map<Build, SymbolTable>,
        margins: Map<Build, List<SymbolMargin>>,
        channelOrder: List<String> = emptyList(),
        title: String = "版本矩阵",
    ): String {
        val (builds, pairs) = orderedBuildsAndPairs(tables.keys, channelOrder)
        val ids = collectAllIds(tables.values)
        val prev = HashMap<Build, Build>(pairs.size).apply {
            for ((a, b) in pairs) this[b] = a
        }
        val single = builds.associateWith { b -> margins[b].orEmpty().filter { it.singlePoint }.associateBy { it.id } }
        var drifted = 0
        val rows = ids.map { id ->
            val kinds = LinkedHashSet<String>()
            val cells = builds.map { b ->
                val t = tables.getValue(b)
                val r = t.entries[id]
                val multi = t.multiEntries[id]
                val sp = single[b]?.get(id)
                val mark = if (sp != null) (if (sp.shapeOnly) " ⚠" else " ·") else ""
                if (sp != null) kinds += "single"
                when {
                    id in t.missing -> {
                        kinds += "missing"
                        Html.td("缺$mark", "cell bad", t.missing[id])
                    }
                    r != null -> {
                        val before = prev[b]?.let { tables.getValue(it).entries[id] }
                        val changed = before != null && before != r
                        if (changed) kinds += "drift"
                        val text = describe(r) +
                            (if (changed) "\n上一版：" + describe(before) else "") +
                            (sp?.let { "\n单点依赖：" + it.critical.joinToString() } ?: "")
                        Html.td((if (changed) "变" else "✓") + mark, if (changed) "cell warn" else "cell ok", text)
                    }
                    multi != null -> {
                        val before = prev[b]?.let { tables.getValue(it).multiEntries[id] }
                        val changed = before != null && before != multi
                        if (changed) kinds += "drift"
                        val text = multi.joinToString("\n", transform = ::describe) +
                            (if (changed) "\n上一版：\n" + before.joinToString("\n", transform = ::describe) else "")
                        Html.td((if (changed) "变(${multi.size})" else "✓(${multi.size})") + mark, if (changed) "cell warn" else "cell ok", text)
                    }
                    id in t.notApplicable -> Html.td("—", "cell na", "这个构建不适用")
                    else -> Html.td("—", "cell na", "这个构建没有")
                }
            }
            if ("drift" in kinds) drifted++
            Html.Row(
                listOf(Html.td(Html.code(id), "id", raw = true, sort = id)) + cells,
                kinds.toList(),
            )
        }
        val missingTotal = builds.sumOf { tables.getValue(it).missing.size }
        val singleIds = single.values.flatMap { it.keys }.toSet()
        val body = buildString {
            append(
                Html.cards(
                    listOf(
                        "${ids.size}" to "符号",
                        "${builds.size}" to "构建",
                        "$drifted" to "有改名的符号（查询跟上了）",
                        "$missingTotal" to "解析不到（各构建合计）",
                        "${singleIds.size}" to "单点依赖的符号",
                    ),
                ),
            )
            append("<h2>热力图</h2>")
            append("<div class=\"legend\"><span><i class=\"ok\"></i>和上一版位置相同</span><span><i class=\"warn\"></i>改了名，查询跟上了</span>")
            append("<span><i class=\"bad\"></i>解析不到</span><span><i class=\"na\"></i>这个构建没有</span><span>⚠ 单点依赖且只靠形状　· 单点依赖</span><span>鼠标停在格子上看位置</span></div>")
            append(
                Html.table(
                    listOf("符号") + builds.map { it.label }, rows,
                    chips = listOf("drift" to "有改名", "missing" to "有缺失", "single" to "单点依赖"),
                    placeholder = "搜索符号 id",
                ),
            )
        }
        return Html.page(title, builds.joinToString("、") { "${it.label}（${it.versionCode}）" }, body)
    }

    private fun describe(r: Resolved): String = when (r) {
        is Resolved.Class -> r.name
        is Resolved.Method -> "${r.owner}#${r.name}(${r.params.joinToString(",")})${r.returns}"
        is Resolved.Field -> "${r.owner}#${r.name}:${r.type}"
    }

    private fun resolvedCell(table: SymbolTable, id: String): String {
        val single = table.entries[id]
        if (single != null) return cell(single)
        val multi = table.multiEntries[id] ?: return "—"
        return "${multi.size} 项: " + multi.joinToString(", ") { cell(it) }
    }

    private fun cell(r: Resolved?): String = when (r) {
        null -> "—"
        is Resolved.Class -> mdCode(r.name)
        is Resolved.Method -> mdCode("${r.owner}#${r.name}(${r.params.size})")
        is Resolved.Field -> mdCode("${r.owner}.${r.name}")
    }

    private fun mdCell(text: String): String =
        text.replace("\r\n", " ")
            .replace('\r', ' ')
            .replace('\n', ' ')
            .replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace("|", "\\|")

    private fun mdCode(text: String): String {
        val clean = text.replace("\r\n", " ").replace('\r', ' ').replace('\n', ' ').replace("|", "\\|")
        var maxRun = 0
        var run = 0
        for (c in clean) {
            if (c == '`') {
                run++
                if (run > maxRun) maxRun = run
            } else {
                run = 0
            }
        }
        val fence = "`".repeat(maxRun + 1)
        val pad = if (clean.startsWith('`') || clean.endsWith('`')) " " else ""
        return "$fence$pad$clean$pad$fence"
    }
}
