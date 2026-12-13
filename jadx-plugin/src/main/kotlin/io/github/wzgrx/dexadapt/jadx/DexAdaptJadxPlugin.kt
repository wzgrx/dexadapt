package io.github.wzgrx.dexadapt.jadx

import io.github.wzgrx.dexadapt.AliasSymbol
import io.github.wzgrx.dexadapt.Catalog
import io.github.wzgrx.dexadapt.ClassQuery
import io.github.wzgrx.dexadapt.ClassSymbol
import io.github.wzgrx.dexadapt.FieldQuery
import io.github.wzgrx.dexadapt.FieldSymbol
import io.github.wzgrx.dexadapt.MethodQuery
import io.github.wzgrx.dexadapt.MethodShape
import io.github.wzgrx.dexadapt.MethodSymbol
import io.github.wzgrx.dexadapt.Resolved
import io.github.wzgrx.dexadapt.Symbol
import io.github.wzgrx.dexadapt.TypeRef
import io.github.wzgrx.dexadapt.dexlib.DexIndex
import io.github.wzgrx.dexadapt.resolve.DexDigest
import io.github.wzgrx.dexadapt.resolve.MultiSource
import io.github.wzgrx.dexadapt.resolve.SymbolSource
import io.github.wzgrx.dexadapt.spec.Fingerprints
import io.github.wzgrx.dexadapt.spec.Spec
import io.github.wzgrx.dexadapt.synth.Suggester
import jadx.api.JavaClass
import jadx.api.JavaField
import jadx.api.JavaMethod
import jadx.api.metadata.ICodeAnnotation
import jadx.api.plugins.JadxPlugin
import jadx.api.plugins.JadxPluginContext
import jadx.api.plugins.JadxPluginInfo
import jadx.api.plugins.gui.JadxGuiContext
import java.awt.BorderLayout
import java.awt.Dimension
import java.awt.FlowLayout
import java.awt.Font
import java.io.File
import java.util.concurrent.CancellationException
import java.util.zip.ZipFile
import javax.swing.JButton
import javax.swing.JComboBox
import javax.swing.JLabel
import javax.swing.JOptionPane
import javax.swing.JPanel
import javax.swing.JScrollPane
import javax.swing.JTextArea

/**
 * jadx 插件（设计 10.9）：
 * - 在代码里右键一个类、方法或字段 →“DexAdapt：生成查询（YAML / Kotlin DSL）”，对当前打开的 APK（或多 Split-APK）跑 `suggest`，
 *   支持在弹窗中实时切换 **YAML** 与 **Kotlin DSL** 输出并一键复制剪贴板；
 * - 自动检测 Split-APK / `.apks` / `.xapk` 场景：同时打开多个拆包时自动合并全部带代码拆包加载；
 *   仅单独打开一个无清单拆分包（如 `split_*.apk`）时给出清晰的 Split-APK 友好提示，避免跨拆包引用缺失造成困惑。
 */
class DexAdaptJadxPlugin : JadxPlugin {
    /** 导出格式：YAML Spec 或 Kotlin DSL 代码片段。 */
    enum class ExportFormat(val displayName: String) {
        YAML("YAML"),
        KOTLIN_DSL("Kotlin DSL"),
    }

    /** jadx 打开输入文件的分析摘要（用于 Split-APK 合并加载与友好提示）。 */
    data class InputSummary(
        val codeInputs: List<File>,
        val isSplitSetup: Boolean,
        val hint: String?,
    )

    /** 一次查询建议的双格式渲染结果。 */
    data class GeneratedQuery(
        val ok: Boolean,
        val why: String,
        val yaml: String,
        val kotlinDsl: String,
        val splitHint: String? = null,
    ) {
        fun render(format: ExportFormat): String {
            val body = when (format) {
                ExportFormat.YAML -> yaml
                ExportFormat.KOTLIN_DSL -> kotlinDsl
            }
            if (splitHint.isNullOrBlank()) return body
            val commentPrefix = if (format == ExportFormat.YAML) "# " else "// "
            return "$commentPrefix$splitHint\n$body"
        }
    }

    @Volatile
    private var cachedSource: Pair<List<File>, SymbolSource>? = null

    override fun getPluginInfo() = JadxPluginInfo(
        "dexadapt",
        "DexAdapt",
        "右键类 / 方法 / 字段，生成跨版本稳定的 DexAdapt 查询（支持 YAML / Kotlin DSL 切换与 Split-APK 提示）",
    ).apply { homepage = "https://github.com/wzgrx/dexadapt" }

    override fun init(context: JadxPluginContext) {
        val gui = context.guiContext ?: return // 命令行模式没有界面
        val types = setOf(ICodeAnnotation.AnnType.CLASS, ICodeAnnotation.AnnType.METHOD, ICodeAnnotation.AnnType.FIELD)
        gui.addPopupMenuAction("DexAdapt：生成查询（YAML / Kotlin DSL）", { ref -> ref?.annType in types }, null) { ref ->
            launchSuggest(context, gui, ref, ExportFormat.YAML)
        }
        gui.addPopupMenuAction("DexAdapt：生成 Kotlin DSL 查询", { ref -> ref?.annType in types }, null) { ref ->
            launchSuggest(context, gui, ref, ExportFormat.KOTLIN_DSL)
        }
    }

    private fun launchSuggest(
        context: JadxPluginContext,
        gui: JadxGuiContext,
        ref: jadx.api.metadata.ICodeNodeRef?,
        initialFormat: ExportFormat,
    ) {
        val node = ref?.let { context.decompiler.getJavaNodeByRef(it) } ?: return
        val summary = inspectInputFiles(context.args.inputFiles)
        if (summary.codeInputs.isEmpty()) {
            showSimple(gui, "DexAdapt", summary.hint ?: "没找到打开的 APK / DEX 文件")
            return
        }
        Thread({
            val generated = try {
                val target = target(node)
                if (target == null) {
                    GeneratedQuery(false, "这里不支持：${node.javaClass.simpleName}", "# 这里不支持：${node.javaClass.simpleName}", "// 这里不支持：${node.javaClass.simpleName}", summary.hint)
                } else {
                    suggest(summary, target)
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: VirtualMachineError) {
                throw e
            } catch (e: Exception) {
                val msg = e.message ?: e.toString()
                GeneratedQuery(false, "出错：$msg", "# 出错：$msg", "// 出错：$msg", summary.hint)
            }
            gui.uiRun {
                val initialText = generated.render(initialFormat)
                if (generated.ok) gui.copyToClipboard(initialText)
                showInteractive(gui, generated, initialFormat)
            }
        }, "dexadapt-suggest").apply { isDaemon = true }.start()
    }

    private fun suggest(summary: InputSummary, target: Resolved): GeneratedQuery {
        val source = loadSource(summary.codeInputs)
        val id = "jadx." + when (target) {
            is Resolved.Class -> target.name.substringAfterLast('.').substringAfterLast('$')
            is Resolved.Method -> target.name.removePrefix("<").removeSuffix(">")
            is Resolved.Field -> target.name
        }
        val s = Suggester(source).suggest(target, id)
        val q = s.query ?: return GeneratedQuery(
            ok = false,
            why = s.why,
            yaml = "# ${s.why}",
            kotlinDsl = "// ${s.why}",
            splitHint = summary.hint,
        )
        val all = s.extra + q
        return GeneratedQuery(
            ok = true,
            why = s.why,
            yaml = "# ${s.why}\n" + renderYaml(all),
            kotlinDsl = "// ${s.why}\n" + renderKotlinDsl(all),
            splitHint = summary.hint,
        )
    }

    private fun loadSource(inputs: List<File>): SymbolSource {
        cachedSource?.takeIf { it.first == inputs }?.let { return it.second }
        val loaded = if (inputs.size == 1) {
            DexIndex.load(inputs.single())
        } else {
            val codeFiles = inputs.filter { f ->
                f.isFile && (f.name.endsWith(".dex") || isZipWithDex(f))
            }.ifEmpty { inputs }
            val indices = codeFiles.map { DexIndex.load(it) }
            if (indices.size == 1) indices.single() else MultiSource(indices)
        }
        cachedSource = inputs to loaded
        return loaded
    }

    private fun showSimple(gui: JadxGuiContext, title: String, text: String) {
        val area = JTextArea(text).apply { isEditable = false; font = Font(Font.MONOSPACED, Font.PLAIN, 12) }
        JOptionPane.showMessageDialog(
            gui.mainFrame,
            JScrollPane(area).apply { preferredSize = Dimension(720, 420) },
            title,
            JOptionPane.PLAIN_MESSAGE,
        )
    }

    private fun showInteractive(gui: JadxGuiContext, generated: GeneratedQuery, initialFormat: ExportFormat) {
        val area = JTextArea(generated.render(initialFormat)).apply {
            isEditable = false
            font = Font(Font.MONOSPACED, Font.PLAIN, 12)
        }
        val selector = JComboBox(ExportFormat.entries.toTypedArray()).apply {
            selectedItem = initialFormat
        }
        val copyButton = JButton("复制当前格式")
        val statusLabel = JLabel(if (generated.ok) "已自动复制到剪贴板" else "未生成唯一查询")

        selector.addActionListener {
            val fmt = selector.selectedItem as? ExportFormat ?: ExportFormat.YAML
            area.text = generated.render(fmt)
            area.caretPosition = 0
        }
        copyButton.addActionListener {
            gui.copyToClipboard(area.text)
            val fmt = selector.selectedItem as? ExportFormat ?: ExportFormat.YAML
            statusLabel.text = "已复制 ${fmt.displayName}"
        }

        val topBar = JPanel(FlowLayout(FlowLayout.LEFT)).apply {
            add(JLabel("导出格式："))
            add(selector)
            add(copyButton)
            add(statusLabel)
        }
        val panel = JPanel(BorderLayout(0, 6)).apply {
            add(topBar, BorderLayout.NORTH)
            add(JScrollPane(area).apply { preferredSize = Dimension(760, 440) }, BorderLayout.CENTER)
        }
        JOptionPane.showMessageDialog(
            gui.mainFrame,
            panel,
            "DexAdapt 查询（${initialFormat.displayName}）",
            JOptionPane.PLAIN_MESSAGE,
        )
    }

    companion object {
        private val SPLIT_NAME_HINT = Regex("(?i)(^|.*[/\\\\])(split_|config\\.).*\\.apk$")

        /** 分析 jadx 当前打开的输入文件集合，自动识别多 Split-APK 与单拆包误开并生成友好提示。 */
        fun inspectInputFiles(inputFiles: List<File>): InputSummary {
            val candidates = inputFiles.filter { f ->
                val lower = f.name.lowercase()
                f.isDirectory || lower.endsWith(".apk") || lower.endsWith(".dex") ||
                    lower.endsWith(".apks") || lower.endsWith(".xapk") || lower.endsWith(".apkm")
            }
            if (candidates.isEmpty()) {
                return InputSummary(emptyList(), false, "没找到打开的 APK / DEX 文件")
            }
            val bundleArchive = candidates.firstOrNull { f ->
                val lower = f.name.lowercase()
                f.isFile && (lower.endsWith(".apks") || lower.endsWith(".xapk") || lower.endsWith(".apkm"))
            }
            if (bundleArchive != null) {
                return InputSummary(
                    codeInputs = emptyList(),
                    isSplitSetup = true,
                    hint = "提示：检测到打包格式 ${bundleArchive.name}（Split-APK 归档），建议先解压或使用 `dexadapt suggest --apk ${bundleArchive.name}` 生成跨拆包查询。",
                )
            }
            val apks = candidates.filter { it.isFile && it.name.lowercase().endsWith(".apk") }
            val dirs = candidates.filter { it.isDirectory }
            if (dirs.isNotEmpty()) {
                val expanded = dirs.flatMap { d -> d.listFiles { f -> f.isFile && f.name.lowercase().endsWith(".apk") }.orEmpty().toList() }
                val ordered = orderCodeApks(expanded)
                return InputSummary(
                    codeInputs = ordered,
                    isSplitSetup = ordered.size > 1,
                    hint = if (ordered.size > 1) "提示：检测到 Split-APK 目录（共 ${ordered.size} 个带代码拆包），已自动合并索引。" else null,
                )
            }
            if (apks.size > 1) {
                val ordered = orderCodeApks(apks)
                return InputSummary(
                    codeInputs = ordered,
                    isSplitSetup = true,
                    hint = "提示：检测到 Split-APK 多包模式（共 ${apks.size} 个 APK，含代码 ${ordered.size} 个），已自动合并索引。",
                )
            }
            if (apks.size == 1) {
                val single = apks.single()
                val looksSplit = SPLIT_NAME_HINT.matches(single.name) ||
                    (single.isFile && !hasManifest(single) && isZipWithDex(single))
                val hint = if (looksSplit) {
                    "提示：当前仅打开了单个拆分包 ${single.name}，跨拆包引用可能缺失；建议在 jadx 中同时添加 base.apk 及所有带代码 split_*.apk。"
                } else {
                    null
                }
                return InputSummary(listOf(single), isSplitSetup = looksSplit, hint = hint)
            }
            return InputSummary(candidates, isSplitSetup = false, hint = null)
        }

        private fun orderCodeApks(apks: List<File>): List<File> {
            val withDex = apks.filter(::isZipWithDex).ifEmpty { apks }
            val base = withDex.firstOrNull { it.name.equals("base.apk", ignoreCase = true) }
                ?: withDex.firstOrNull(::hasManifest)
                ?: withDex.firstOrNull()
                ?: return emptyList()
            return listOf(base) + withDex.filter { it !== base }.sortedBy { it.name }
        }

        private fun hasManifest(apk: File): Boolean = try {
            ZipFile(apk).use { it.getEntry("AndroidManifest.xml") != null }
        } catch (_: Exception) {
            false
        }

        private fun isZipWithDex(apk: File): Boolean = try {
            DexDigest.hasCode(apk)
        } catch (_: Exception) {
            false
        }

        /** 将一组符号渲染为标准 YAML Spec 文本。 */
        fun renderYaml(symbols: List<Symbol>): String = Spec(null, Catalog(symbols)).toYaml()

        /** 将一组符号渲染为可直接粘贴进 `SymbolGroup` 的 Kotlin DSL 代码片段。 */
        fun renderKotlinDsl(symbols: List<Symbol>, groupObjectName: String = "JadxGeneratedSymbols"): String = buildString {
            val groupName = symbols.lastOrNull()?.id?.substringBefore('.', "jadx") ?: "jadx"
            val propNames = LinkedHashMap<String, String>()
            for (sym in symbols) {
                val short = sym.id.substringAfterLast('.')
                propNames[sym.id] = sanitizeKotlinIdentifier(short, propNames.values)
            }
            appendLine("object $groupObjectName : SymbolGroup(${quote(groupName)}) {")
            for (sym in symbols) {
                val prop = propNames.getValue(sym.id)
                val shortName = sym.id.substringAfter('.', sym.id)
                when (sym) {
                    is ClassSymbol -> appendLine("    val $prop = cls(${quote(shortName)}, ${renderClassQuery(sym.query, propNames)})")
                    is MethodSymbol -> appendLine("    val $prop = method(${quote(shortName)}, ${renderMethodQuery(sym.query, propNames)})")
                    is FieldSymbol -> appendLine("    val $prop = field(${quote(shortName)}, ${renderFieldQuery(sym.query, propNames)})")
                    is AliasSymbol -> {
                        val ref = propNames[sym.target.id] ?: sym.target.id
                        appendLine("    val $prop = alias(${quote(shortName)}, $ref)")
                    }
                }
            }
            appendLine("}")
        }

        private fun renderClassQuery(q: ClassQuery, props: Map<String, String>): String {
            val args = ArrayList<String>()
            q.name?.let { args += "name = ${quote(it)}" }
            q.packagePrefix?.let { args += "packagePrefix = ${quote(it)}" }
            q.superclass?.let { args += "superclass = ${renderTypeRef(it, props)}" }
            q.hasAncestor?.let { args += "hasAncestor = ${renderTypeRef(it, props)}" }
            if (q.interfaces.isNotEmpty()) args += "interfaces = listOf(${q.interfaces.joinToString { renderTypeRef(it, props) }})"
            if (q.strings.isNotEmpty()) args += "strings = listOf(${q.strings.joinToString(transform = ::quote)})"
            if (q.anyStrings.isNotEmpty()) args += "anyStrings = listOf(${q.anyStrings.joinToString(transform = ::quote)})"
            if (q.excludeStrings.isNotEmpty()) args += "excludeStrings = listOf(${q.excludeStrings.joinToString(transform = ::quote)})"
            if (q.excludeSuperclasses.isNotEmpty()) args += "excludeSuperclasses = listOf(${q.excludeSuperclasses.joinToString { renderTypeRef(it, props) }})"
            if (q.fieldNames.isNotEmpty()) args += "fieldNames = listOf(${q.fieldNames.joinToString(transform = ::quote)})"
            if (q.methods.isNotEmpty()) args += "methods = listOf(${q.methods.joinToString { renderMethodShape(it, props) }})"
            q.sourceFile?.let { args += "sourceFile = ${quote(it)}" }
            if (q.annotations.isNotEmpty()) args += "annotations = listOf(${q.annotations.joinToString(transform = ::quote)})"
            return "ClassQuery(${args.joinToString(", ")})"
        }

        private fun renderMethodQuery(q: MethodQuery, props: Map<String, String>): String {
            val args = ArrayList<String>()
            q.owner?.let { args += "owner = ${renderTypeRef(it, props)}" }
            q.packagePrefix?.let { args += "packagePrefix = ${quote(it)}" }
            if (q.shape != MethodShape()) args += "shape = ${renderMethodShape(q.shape, props)}"
            if (q.calls.isNotEmpty()) args += "calls = listOf(${q.calls.joinToString { props[it.id] ?: it.id }})"
            if (q.callsExact.isNotEmpty()) args += "callsExact = listOf(${q.callsExact.joinToString(transform = ::quote)})"
            if (q.excludeCallsExact.isNotEmpty()) args += "excludeCallsExact = listOf(${q.excludeCallsExact.joinToString(transform = ::quote)})"
            if (q.calledBy.isNotEmpty()) args += "calledBy = listOf(${q.calledBy.joinToString { props[it.id] ?: it.id }})"
            if (q.readsFields.isNotEmpty()) args += "readsFields = listOf(${q.readsFields.joinToString { props[it.id] ?: it.id }})"
            if (q.writesFields.isNotEmpty()) args += "writesFields = listOf(${q.writesFields.joinToString { props[it.id] ?: it.id }})"
            if (q.searchHierarchy) args += "searchHierarchy = true"
            return "MethodQuery(${args.joinToString(", ")})"
        }

        private fun renderMethodShape(s: MethodShape, props: Map<String, String>): String {
            val args = ArrayList<String>()
            s.name?.let { args += "name = ${quote(it)}" }
            s.params?.let { ps -> args += "params = listOf(${ps.joinToString { renderTypeRef(it, props) }})" }
            s.paramCount?.let { args += "paramCount = $it" }
            s.minParamCount?.let { args += "minParamCount = $it" }
            if (s.paramsAt.isNotEmpty()) {
                args += "paramsAt = mapOf(${s.paramsAt.entries.sortedBy { it.key }.joinToString { "${it.key} to ${renderTypeRef(it.value, props)}" }})"
            }
            s.returns?.let { args += "returns = ${renderTypeRef(it, props)}" }
            s.isStatic?.let { args += "isStatic = $it" }
            if (s.strings.isNotEmpty()) args += "strings = listOf(${s.strings.joinToString(transform = ::quote)})"
            if (s.anyStrings.isNotEmpty()) args += "anyStrings = listOf(${s.anyStrings.joinToString(transform = ::quote)})"
            if (s.excludeStrings.isNotEmpty()) args += "excludeStrings = listOf(${s.excludeStrings.joinToString(transform = ::quote)})"
            if (s.numbers.isNotEmpty()) args += "numbers = listOf(${s.numbers.joinToString { "${it}L" }})"
            if (s.annotations.isNotEmpty()) args += "annotations = listOf(${s.annotations.joinToString(transform = ::quote)})"
            if (s.usesResources.isNotEmpty()) args += "usesResources = listOf(${s.usesResources.joinToString(transform = ::quote)})"
            return "MethodShape(${args.joinToString(", ")})"
        }

        private fun renderFieldQuery(q: FieldQuery, props: Map<String, String>): String {
            val args = ArrayList<String>()
            args += "owner = ${renderTypeRef(q.owner, props)}"
            q.name?.let { args += "name = ${quote(it)}" }
            q.type?.let { args += "type = ${renderTypeRef(it, props)}" }
            q.isStatic?.let { args += "isStatic = $it" }
            if (q.accessedIn.isNotEmpty()) args += "accessedIn = listOf(${q.accessedIn.joinToString { props[it.id] ?: it.id }})"
            if (q.readIn.isNotEmpty()) args += "readIn = listOf(${q.readIn.joinToString { props[it.id] ?: it.id }})"
            if (q.writeIn.isNotEmpty()) args += "writeIn = listOf(${q.writeIn.joinToString { props[it.id] ?: it.id }})"
            if (q.annotations.isNotEmpty()) args += "annotations = listOf(${q.annotations.joinToString(transform = ::quote)})"
            q.constantValue?.let { args += "constantValue = ${quote(it)}" }
            return "FieldQuery(${args.joinToString(", ")})"
        }

        private fun renderTypeRef(ref: TypeRef, props: Map<String, String>): String = when (ref) {
            TypeRef.Any -> "TypeRef.Any"
            is TypeRef.Exact -> "type(${quote(ref.name)})"
            is TypeRef.Of -> "TypeRef.Of(${props[ref.symbol.id] ?: ref.symbol.id})"
            is TypeRef.SuperOf -> "TypeRef.SuperOf(${props[ref.symbol.id] ?: ref.symbol.id})"
            is TypeRef.ReturnOf -> "TypeRef.ReturnOf(${props[ref.symbol.id] ?: ref.symbol.id})"
            is TypeRef.ParamOf -> "TypeRef.ParamOf(${props[ref.symbol.id] ?: ref.symbol.id}, ${ref.index})"
            is TypeRef.OwnerOf -> "TypeRef.OwnerOf(${props[ref.symbol.id] ?: ref.symbol.id})"
            is TypeRef.FieldTypeOf -> "TypeRef.FieldTypeOf(${props[ref.symbol.id] ?: ref.symbol.id})"
            is TypeRef.OneOf -> "TypeRef.OneOf(listOf(${ref.options.joinToString { renderTypeRef(it, props) }}))"
            is TypeRef.SubtypeOf -> "TypeRef.SubtypeOf(${renderTypeRef(ref.base, props)})"
            is TypeRef.OuterOf -> "TypeRef.OuterOf(${props[ref.symbol.id] ?: ref.symbol.id})"
            is TypeRef.HierarchyOf -> "TypeRef.HierarchyOf(${props[ref.symbol.id] ?: ref.symbol.id})"
        }

        private fun sanitizeKotlinIdentifier(raw: String, used: Collection<String>): String {
            val base = buildString {
                for ((i, ch) in raw.withIndex()) {
                    if (ch.isLetterOrDigit() || ch == '_') {
                        if (i == 0 && ch.isDigit()) append('_')
                        append(ch)
                    } else {
                        append('_')
                    }
                }
            }.ifEmpty { "sym" }
            var candidate = base
            var idx = 2
            while (candidate in used) {
                candidate = "${base}_$idx"
                idx++
            }
            return candidate
        }

        private fun quote(s: String): String = buildString {
            append('"')
            for (ch in s) {
                when (ch) {
                    '\\' -> append("\\\\")
                    '"' -> append("\\\"")
                    '$' -> append("\\$")
                    '\n' -> append("\\n")
                    '\r' -> append("\\r")
                    '\t' -> append("\\t")
                    else -> append(ch)
                }
            }
            append('"')
        }

        /** jadx 的节点 → DexAdapt 的位置（用原始名字，不受 jadx 里的重命名影响）。 */
        internal fun target(node: Any): Resolved? = when (node) {
            is JavaClass -> Resolved.Class(node.rawName)
            is JavaMethod -> method(node.methodNode.methodInfo.rawFullId)
            is JavaField -> node.fieldNode.fieldInfo.let { f ->
                Resolved.Field(f.declClass.rawName, f.name, Fingerprints.jvm(f.type.toString().let(::descriptorOf)))
            }
            else -> null
        }

        /** `a.b.C.name(Ljava/lang/String;I)V` → 方法位置。 */
        internal fun method(rawFullId: String): Resolved.Method {
            val paren = rawFullId.indexOf('(')
            val head = rawFullId.substring(0, paren)
            val owner = head.substringBeforeLast('.')
            val name = head.substringAfterLast('.')
            val desc = rawFullId.substring(paren)
            val params = ArrayList<String>()
            var i = 1
            while (desc[i] != ')') {
                val start = i
                while (desc[i] == '[') i++
                if (desc[i] == 'L') i = desc.indexOf(';', i)
                i++
                params += Fingerprints.jvm(desc.substring(start, i))
            }
            return Resolved.Method(owner, name, params, Fingerprints.jvm(desc.substring(i + 1)))
        }

        /** jadx 的类型文字（`int`、`java.lang.String`、`int[]`）→ 描述符。 */
        private fun descriptorOf(t: String): String {
            var dims = 0
            var base = t
            while (base.endsWith("[]")) {
                dims++
                base = base.removeSuffix("[]")
            }
            val d = when (base) {
                "void" -> "V"; "boolean" -> "Z"; "byte" -> "B"; "short" -> "S"; "char" -> "C"
                "int" -> "I"; "long" -> "J"; "float" -> "F"; "double" -> "D"
                else -> "L" + base.replace('.', '/') + ";"
            }
            return "[".repeat(dims) + d
        }
    }
}
