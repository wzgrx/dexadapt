package io.github.wzgrx.dexadapt.jadx

import io.github.wzgrx.dexadapt.AliasSymbol
import io.github.wzgrx.dexadapt.Catalog
import io.github.wzgrx.dexadapt.ClassQuery
import io.github.wzgrx.dexadapt.ClassSymbol
import io.github.wzgrx.dexadapt.FieldQuery
import io.github.wzgrx.dexadapt.FieldSymbol
import io.github.wzgrx.dexadapt.InstructionStep
import io.github.wzgrx.dexadapt.MethodQuery
import io.github.wzgrx.dexadapt.MethodShape
import io.github.wzgrx.dexadapt.MethodSymbol
import io.github.wzgrx.dexadapt.MethodVariant
import io.github.wzgrx.dexadapt.Resolved
import io.github.wzgrx.dexadapt.Symbol
import io.github.wzgrx.dexadapt.TypeRef
import io.github.wzgrx.dexadapt.apk.ApkLiteInspector
import io.github.wzgrx.dexadapt.apk.ApkSet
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
import java.util.Locale
import java.util.concurrent.CancellationException
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ExecutionException
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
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
 * - 在代码里右键一个类、方法或字段 →“DexAdapt：生成查询（YAML / Kotlin DSL）”，对当前打开的 APK（或多 Split-APK / 独立 DEX）跑 `suggest`，
 *   支持在弹窗中实时切换 **YAML** 与 **Kotlin DSL** 输出并一键复制剪贴板；
 * - 自动检测 Split-APK / `.apks` / `.xapk` 与混合输入场景：同时打开多个拆包或独立 DEX 时合并全部代码输入加载；
 *   仅单独打开一个无清单拆分包（如 `split_*.apk`）时给出清晰的 Split-APK 友好提示，避免跨拆包引用缺失造成困惑。
 */
class DexAdaptJadxPlugin : JadxPlugin {
    /** 导出格式：YAML Spec 或 Kotlin DSL 代码片段。 */
    enum class ExportFormat(val displayName: String) {
        YAML("YAML"),
        KOTLIN_DSL("Kotlin DSL"),
    }

    /** jadx 打开输入文件的分析摘要（用于 Split-APK 与混合 DEX 合并加载与友好提示）。 */
    data class InputSummary(
        val codeInputs: List<File>,
        val isSplitSetup: Boolean,
        val hint: String?,
    )

    /** 输入文件内容指纹（用于缓存键失效与去重）。 */
    internal data class FileStamp(
        val path: String,
        val length: Long,
        val lastModified: Long,
    )

    /** 索引缓存键：绑定会话标识与每个输入文件的规范路径、长度及修改时间。 */
    internal data class CacheKey(
        val sessionId: Int,
        val files: List<FileStamp>,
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
            return "${renderComment(splitHint, commentPrefix)}\n$body"
        }
    }

    private val cacheLock = Any()
    private var cachedKey: CacheKey? = null
    private var cachedSource: SymbolSource? = null
    private val inFlight = HashMap<CacheKey, CompletableFuture<SymbolSource>>()
    private val requestSeq = AtomicLong(0L)
    private val threadSeq = AtomicInteger(0)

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
        // 菜单回调运行在 Swing EDT：仅快照节点、输入列表、会话标识与请求序号，所有磁盘/ZIP I/O 移至后台线程
        val node = ref?.let { context.decompiler.getJavaNodeByRef(it) } ?: return
        val inputSnapshot = context.args.inputFiles.toList()
        val sessionId = System.identityHashCode(context.decompiler)
        val seq = requestSeq.incrementAndGet()
        val workerName = "da-jadx-${threadSeq.incrementAndGet()}"
        Thread({
            var summary: InputSummary? = null
            val generated = try {
                val inspected = inspectInputFiles(inputSnapshot)
                summary = inspected
                if (inspected.codeInputs.isEmpty()) {
                    val emptyMsg = inspected.hint ?: "没找到打开的 APK / DEX 文件"
                    gui.uiRun {
                        if (isLatestRequest(seq)) showSimple(gui, "DexAdapt", emptyMsg)
                    }
                    return@Thread
                }
                val target = target(node)
                if (target == null) {
                    val unsupported = "这里不支持：${node.javaClass.simpleName}"
                    GeneratedQuery(
                        ok = false,
                        why = unsupported,
                        yaml = renderComment(unsupported, "# "),
                        kotlinDsl = renderComment(unsupported, "// "),
                        splitHint = inspected.hint,
                    )
                } else {
                    suggest(inspected, target, sessionId)
                }
            } catch (e: InterruptedException) {
                Thread.currentThread().interrupt()
                return@Thread
            } catch (e: CancellationException) {
                throw e
            } catch (e: VirtualMachineError) {
                throw e
            } catch (e: Exception) {
                val msg = "出错：${e.message ?: e.toString()}"
                GeneratedQuery(
                    ok = false,
                    why = msg,
                    yaml = renderComment(msg, "# "),
                    kotlinDsl = renderComment(msg, "// "),
                    splitHint = summary?.hint,
                )
            }
            gui.uiRun {
                // 核对请求序号，过期迟到结果直接丢弃，防止覆盖新请求已复制到剪贴板的内容
                if (!isLatestRequest(seq)) return@uiRun
                val initialText = generated.render(initialFormat)
                if (generated.ok) gui.copyToClipboard(initialText)
                showInteractive(gui, generated, initialFormat)
            }
        }, workerName).apply { isDaemon = true }.start()
    }

    internal fun isLatestRequest(seq: Long): Boolean = requestSeq.get() == seq

    internal fun nextRequestSeq(): Long = requestSeq.incrementAndGet()

    private fun suggest(summary: InputSummary, target: Resolved, sessionId: Int): GeneratedQuery {
        val source = loadSource(summary.codeInputs, sessionId)
        val id = "jadx." + when (target) {
            is Resolved.Class -> target.name.substringAfterLast('.').substringAfterLast('$')
            is Resolved.Method -> target.name.removePrefix("<").removeSuffix(">")
            is Resolved.Field -> target.name
        }
        val s = Suggester(source).suggest(target, id)
        val q = s.query ?: return GeneratedQuery(
            ok = false,
            why = s.why,
            yaml = renderComment(s.why, "# "),
            kotlinDsl = renderComment(s.why, "// "),
            splitHint = summary.hint,
        )
        val all = s.extra + q
        return GeneratedQuery(
            ok = true,
            why = s.why,
            yaml = "${renderComment(s.why, "# ")}\n" + renderYaml(all),
            kotlinDsl = "${renderComment(s.why, "// ")}\n" + renderKotlinDsl(all),
            splitHint = summary.hint,
        )
    }

    /**
     * 线程安全且合并在途任务的索引加载：
     * - 缓存键绑定会话与各文件规范路径、`length` 及 `lastModified`，原路径替换新文件后自动失效；
     * - 同一键的并发请求共享同一在途加载任务，避免重复解析大型 APK。
     */
    internal fun loadSource(
        inputs: List<File>,
        sessionId: Int = 0,
        loader: (List<File>) -> SymbolSource = ::defaultLoadSource,
    ): SymbolSource {
        val key = buildCacheKey(inputs, sessionId)
        var leaderFuture: CompletableFuture<SymbolSource>? = null
        val future: CompletableFuture<SymbolSource> = synchronized(cacheLock) {
            if (cachedKey == key) {
                cachedSource?.let { return it }
            }
            inFlight[key] ?: CompletableFuture<SymbolSource>().also { f ->
                inFlight[key] = f
                leaderFuture = f
            }
        }
        val owned = leaderFuture
        if (owned == null) {
            return try {
                future.get()
            } catch (e: InterruptedException) {
                Thread.currentThread().interrupt()
                throw e
            } catch (e: ExecutionException) {
                throw e.cause ?: e
            }
        }
        return try {
            val loaded = loader(inputs)
            synchronized(cacheLock) {
                cachedKey = key
                cachedSource = loaded
                val _ = inFlight.remove(key, owned)
            }
            val _ = owned.complete(loaded)
            loaded
        } catch (t: Throwable) {
            synchronized(cacheLock) {
                val _ = inFlight.remove(key, owned)
            }
            val _ = owned.completeExceptionally(t)
            throw t
        }
    }

    private fun defaultLoadSource(inputs: List<File>): SymbolSource {
        if (inputs.size == 1) return DexIndex.load(inputs.single())
        val codeFiles = inputs.filter { f ->
            f.isFile && (f.name.lowercase(Locale.ROOT).endsWith(".dex") || isZipWithDex(f))
        }.ifEmpty { inputs }
        val indices = codeFiles.map { DexIndex.load(it) }
        return if (indices.size == 1) indices.single() else MultiSource(indices)
    }

    private fun buildCacheKey(inputs: List<File>, sessionId: Int): CacheKey = CacheKey(
        sessionId = sessionId,
        files = inputs.map { f ->
            FileStamp(
                path = canonicalOrAbsolute(f),
                length = if (f.isFile) f.length() else -1L,
                lastModified = if (f.exists()) f.lastModified() else -1L,
            )
        },
    )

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
        private val KOTLIN_KEYWORDS = setOf(
            "as", "break", "class", "continue", "do", "else", "false", "for", "fun",
            "if", "in", "interface", "is", "null", "object", "package", "return",
            "super", "this", "throw", "true", "try", "typealias", "typeof", "val",
            "var", "when", "while",
        )

        /** 逐行添加注释前缀，彻底阻止动态文本中的换行逃逸进 Kotlin 或 YAML 正文。 */
        internal fun renderComment(text: String, prefix: String): String =
            text.replace("\r\n", "\n").replace('\r', '\n')
                .split('\n')
                .joinToString("\n") { line -> "$prefix$line" }

        /** 安全格式化 Long 字面量：`Long.MIN_VALUE` 显式输出符号常量避免 Kotlin 字面量越界。 */
        internal fun formatLongLiteral(value: Long): String =
            if (value == Long.MIN_VALUE) "Long.MIN_VALUE" else "${value}L"

        private fun canonicalOrAbsolute(file: File): String = try {
            file.canonicalPath
        } catch (e: CancellationException) {
            throw e
        } catch (e: VirtualMachineError) {
            throw e
        } catch (_: Exception) {
            file.absolutePath
        }

        /** 分析 jadx 当前打开的输入文件集合，统一保留目录展开结果、显式 APK 与显式独立 DEX，保留 base APK 优先顺序。 */
        fun inspectInputFiles(inputFiles: List<File>): InputSummary {
            val candidates = inputFiles.filter { f ->
                val lower = f.name.lowercase(Locale.ROOT)
                f.isDirectory || lower.endsWith(".apk") || lower.endsWith(".dex") ||
                    lower.endsWith(".apks") || lower.endsWith(".xapk") || lower.endsWith(".apkm")
            }
            if (candidates.isEmpty()) {
                return InputSummary(emptyList(), false, "没找到打开的 APK / DEX 文件")
            }
            val bundleArchive = candidates.firstOrNull { f ->
                val lower = f.name.lowercase(Locale.ROOT)
                f.isFile && (lower.endsWith(".apks") || lower.endsWith(".xapk") || lower.endsWith(".apkm"))
            }

            val collectedApks = LinkedHashMap<String, File>()
            val collectedDexes = LinkedHashMap<String, File>()
            fun addCodeFile(file: File) {
                if (!file.isFile) return
                val lower = file.name.lowercase(Locale.ROOT)
                val key = canonicalOrAbsolute(file)
                when {
                    lower.endsWith(".apk") -> { val _ = collectedApks.putIfAbsent(key, file) }
                    lower.endsWith(".dex") -> { val _ = collectedDexes.putIfAbsent(key, file) }
                }
            }

            for (f in candidates) {
                if (f.isDirectory) {
                    val children = f.listFiles { child ->
                        val lower = child.name.lowercase(Locale.ROOT)
                        child.isFile && (lower.endsWith(".apk") || lower.endsWith(".dex"))
                    }.orEmpty().sortedBy { it.name }
                    children.forEach(::addCodeFile)
                } else {
                    addCodeFile(f)
                }
            }

            if (collectedApks.isEmpty() && collectedDexes.isEmpty()) {
                if (bundleArchive != null) {
                    val extractedCodeApks = try {
                        ApkSet.open(bundleArchive).files.filter(::isZipWithDex)
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: VirtualMachineError) {
                        throw e
                    } catch (_: Exception) {
                        emptyList()
                    }
                    if (extractedCodeApks.isNotEmpty()) {
                        val orderedFromBundle = orderCodeApks(extractedCodeApks)
                        return InputSummary(
                            codeInputs = orderedFromBundle,
                            isSplitSetup = true,
                            hint = "提示：已自动解包并合并 ${bundleArchive.name}（共 ${orderedFromBundle.size} 个带代码拆分包）。",
                        )
                    }
                    return InputSummary(
                        codeInputs = emptyList(),
                        isSplitSetup = true,
                        hint = "提示：检测到打包格式 ${bundleArchive.name}（Split-APK 归档），建议先解压或使用 `dexadapt suggest --apk ${bundleArchive.name}` 生成跨拆包查询。",
                    )
                }
                return InputSummary(emptyList(), false, "没找到打开的 APK / DEX 文件")
            }

            val orderedApks = orderCodeApks(collectedApks.values.toList())
            val orderedDexes = collectedDexes.values.sortedBy { it.name }
            val merged = orderedApks + orderedDexes

            if (orderedApks.isNotEmpty() && orderedDexes.isNotEmpty()) {
                return InputSummary(
                    codeInputs = merged,
                    isSplitSetup = true,
                    hint = "提示：检测到 Split-APK / 混合输入（共 ${orderedApks.size} 个带代码 APK + ${orderedDexes.size} 个独立 DEX），已自动合并索引。",
                )
            }
            if (orderedApks.size > 1) {
                return InputSummary(
                    codeInputs = orderedApks,
                    isSplitSetup = true,
                    hint = "提示：检测到 Split-APK 多包模式（共 ${collectedApks.size} 个 APK，含代码 ${orderedApks.size} 个），已自动合并索引。",
                )
            }
            if (orderedApks.size == 1) {
                val single = orderedApks.single()
                val looksSplit = SPLIT_NAME_HINT.matches(single.name) ||
                    (single.isFile && (ApkLiteInspector.readSplitName(single) != null || (!hasManifest(single) && isZipWithDex(single))))
                val hint = if (looksSplit) {
                    "提示：当前仅打开了单个拆分包 ${single.name}，跨拆包引用可能缺失；建议在 jadx 中同时添加 base.apk 及所有带代码 split_*.apk。"
                } else {
                    null
                }
                return InputSummary(listOf(single), isSplitSetup = looksSplit, hint = hint)
            }
            return InputSummary(orderedDexes, isSplitSetup = orderedDexes.size > 1, hint = null)
        }

        private fun orderCodeApks(apks: List<File>): List<File> {
            val withDex = apks.filter(::isZipWithDex).ifEmpty { apks }
            val base = withDex.firstOrNull { it.name.equals("base.apk", ignoreCase = true) }
                ?: withDex.firstOrNull { it.name.equals("base-master.apk", ignoreCase = true) }
                ?: withDex.firstOrNull(ApkLiteInspector::isBaseApk)
                ?: withDex.firstOrNull(::hasManifest)
                ?: withDex.firstOrNull()
                ?: return emptyList()
            return listOf(base) + withDex.filter { it !== base }.sortedBy { it.name }
        }

        private fun hasManifest(apk: File): Boolean = try {
            ZipFile(apk).use { it.getEntry("AndroidManifest.xml") != null }
        } catch (e: CancellationException) {
            throw e
        } catch (e: VirtualMachineError) {
            throw e
        } catch (_: Exception) {
            false
        }

        private fun isZipWithDex(apk: File): Boolean = try {
            DexDigest.hasCode(apk)
        } catch (e: CancellationException) {
            throw e
        } catch (e: VirtualMachineError) {
            throw e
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
            if (q.stringPrefixes.isNotEmpty()) args += "stringPrefixes = listOf(${q.stringPrefixes.joinToString(transform = ::quote)})"
            if (q.stringContains.isNotEmpty()) args += "stringContains = listOf(${q.stringContains.joinToString(transform = ::quote)})"
            if (q.stringEndsWith.isNotEmpty()) args += "stringEndsWith = listOf(${q.stringEndsWith.joinToString(transform = ::quote)})"
            if (q.excludeStrings.isNotEmpty()) args += "excludeStrings = listOf(${q.excludeStrings.joinToString(transform = ::quote)})"
            if (q.excludeStringContains.isNotEmpty()) args += "excludeStringContains = listOf(${q.excludeStringContains.joinToString(transform = ::quote)})"
            if (q.excludeSuperclasses.isNotEmpty()) args += "excludeSuperclasses = listOf(${q.excludeSuperclasses.joinToString { renderTypeRef(it, props) }})"
            if (q.excludePackagePrefixes.isNotEmpty()) args += "excludePackagePrefixes = listOf(${q.excludePackagePrefixes.joinToString(transform = ::quote)})"
            if (q.fieldTypes.isNotEmpty()) args += "fieldTypes = listOf(${q.fieldTypes.joinToString { renderTypeRef(it, props) }})"
            if (q.fieldNames.isNotEmpty()) args += "fieldNames = listOf(${q.fieldNames.joinToString(transform = ::quote)})"
            if (q.methods.isNotEmpty()) args += "methods = listOf(${q.methods.joinToString { renderMethodShape(it, props) }})"
            if (q.excludeMethods.isNotEmpty()) args += "excludeMethods = listOf(${q.excludeMethods.joinToString { renderMethodShape(it, props) }})"
            q.isInterface?.let { args += "isInterface = $it" }
            q.isAbstract?.let { args += "isAbstract = $it" }
            q.samePackageAs?.let { args += "samePackageAs = ${renderTypeRef(it, props)}" }
            q.fieldOf?.let { args += "fieldOf = ${renderTypeRef(it, props)}" }
            if (q.instantiatedIn.isNotEmpty()) args += "instantiatedIn = listOf(${q.instantiatedIn.joinToString { props[it.id] ?: it.id }})"
            if (q.declares.isNotEmpty()) args += "declares = listOf(${q.declares.joinToString { props[it.id] ?: it.id }})"
            q.sourceFile?.let { args += "sourceFile = ${quote(it)}" }
            if (q.annotations.isNotEmpty()) args += "annotations = listOf(${q.annotations.joinToString(transform = ::quote)})"
            if (q.requiredModifiers != 0) args += "requiredModifiers = ${q.requiredModifiers}"
            if (q.forbiddenModifiers != 0) args += "forbiddenModifiers = ${q.forbiddenModifiers}"
            q.minMethods?.let { args += "minMethods = $it" }
            q.maxMethods?.let { args += "maxMethods = $it" }
            q.minFields?.let { args += "minFields = $it" }
            q.maxFields?.let { args += "maxFields = $it" }
            if (q.mergedClassHint) args += "mergedClassHint = true"
            return "ClassQuery(${args.joinToString(", ")})"
        }

        private fun renderMethodQuery(q: MethodQuery, props: Map<String, String>): String {
            val args = ArrayList<String>()
            q.owner?.let { args += "owner = ${renderTypeRef(it, props)}" }
            q.packagePrefix?.let { args += "packagePrefix = ${quote(it)}" }
            if (q.shape != MethodShape()) args += "shape = ${renderMethodShape(q.shape, props)}"
            if (q.calls.isNotEmpty()) args += "calls = listOf(${q.calls.joinToString { props[it.id] ?: it.id }})"
            if (q.callsExact.isNotEmpty()) args += "callsExact = listOf(${q.callsExact.joinToString(transform = ::quote)})"
            if (q.usesFields.isNotEmpty()) args += "usesFields = listOf(${q.usesFields.joinToString { props[it.id] ?: it.id }})"
            if (q.onlyTheseFields) args += "onlyTheseFields = true"
            if (q.excludes.isNotEmpty()) args += "excludes = listOf(${q.excludes.joinToString { props[it.id] ?: it.id }})"
            if (q.excludeCalls.isNotEmpty()) args += "excludeCalls = listOf(${q.excludeCalls.joinToString { props[it.id] ?: it.id }})"
            if (q.excludeCallsExact.isNotEmpty()) args += "excludeCallsExact = listOf(${q.excludeCallsExact.joinToString(transform = ::quote)})"
            if (q.excludeOwnerPrefixes.isNotEmpty()) args += "excludeOwnerPrefixes = listOf(${q.excludeOwnerPrefixes.joinToString(transform = ::quote)})"
            if (q.calledBy.isNotEmpty()) args += "calledBy = listOf(${q.calledBy.joinToString { props[it.id] ?: it.id }})"
            if (q.variants.isNotEmpty()) args += "variants = listOf(${q.variants.joinToString { renderMethodVariant(it, props) }})"
            if (q.noFieldRefs) args += "noFieldRefs = true"
            if (q.readsFields.isNotEmpty()) args += "readsFields = listOf(${q.readsFields.joinToString { props[it.id] ?: it.id }})"
            if (q.writesFields.isNotEmpty()) args += "writesFields = listOf(${q.writesFields.joinToString { props[it.id] ?: it.id }})"
            if (q.searchHierarchy) args += "searchHierarchy = true"
            return "MethodQuery(${args.joinToString(", ")})"
        }

        private fun renderMethodVariant(v: MethodVariant, props: Map<String, String>): String {
            val args = ArrayList<String>()
            args += "shape = ${renderMethodShape(v.shape, props)}"
            if (v.builds.isNotEmpty()) args += "builds = setOf(${v.builds.sorted().joinToString(transform = ::quote)})"
            if (v.dexSha256.isNotEmpty()) args += "dexSha256 = setOf(${v.dexSha256.sorted().joinToString(transform = ::quote)})"
            return "MethodVariant(${args.joinToString(", ")})"
        }

        private fun renderInstructionStep(step: InstructionStep, props: Map<String, String>): String {
            val args = ArrayList<String>()
            step.opcode?.let { args += "opcode = ${quote(it)}" }
            step.string?.let { args += "string = ${quote(it)}" }
            step.stringContains?.let { args += "stringContains = ${quote(it)}" }
            step.number?.let { args += "number = ${formatLongLiteral(it)}" }
            step.callExact?.let { args += "callExact = ${quote(it)}" }
            step.callSymbol?.let { args += "callSymbol = ${props[it.id] ?: it.id}" }
            step.fieldSymbol?.let { args += "fieldSymbol = ${props[it.id] ?: it.id}" }
            step.fieldAccess?.let { args += "fieldAccess = FieldAccess.${it.name}" }
            step.maxGap?.let { args += "maxGap = $it" }
            return "InstructionStep(${args.joinToString(", ")})"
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
            if (s.stringPrefixes.isNotEmpty()) args += "stringPrefixes = listOf(${s.stringPrefixes.joinToString(transform = ::quote)})"
            if (s.stringContains.isNotEmpty()) args += "stringContains = listOf(${s.stringContains.joinToString(transform = ::quote)})"
            if (s.excludeStrings.isNotEmpty()) args += "excludeStrings = listOf(${s.excludeStrings.joinToString(transform = ::quote)})"
            if (s.excludeStringContains.isNotEmpty()) args += "excludeStringContains = listOf(${s.excludeStringContains.joinToString(transform = ::quote)})"
            if (s.numbers.isNotEmpty()) args += "numbers = listOf(${s.numbers.joinToString { formatLongLiteral(it) }})"
            if (s.annotations.isNotEmpty()) args += "annotations = listOf(${s.annotations.joinToString(transform = ::quote)})"
            if (s.opcodes.isNotEmpty()) args += "opcodes = listOf(${s.opcodes.joinToString(transform = ::quote)})"
            if (s.instructionSteps.isNotEmpty()) args += "instructionSteps = listOf(${s.instructionSteps.joinToString { renderInstructionStep(it, props) }})"
            if (s.requiredModifiers != 0) args += "requiredModifiers = ${s.requiredModifiers}"
            if (s.forbiddenModifiers != 0) args += "forbiddenModifiers = ${s.forbiddenModifiers}"
            s.exactModifiers?.let { args += "exactModifiers = $it" }
            s.minOpcodes?.let { args += "minOpcodes = $it" }
            s.maxOpcodes?.let { args += "maxOpcodes = $it" }
            s.includeSynthetic?.let { args += "includeSynthetic = $it" }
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
            if (q.searchHierarchy) args += "searchHierarchy = true"
            if (q.requiredModifiers != 0) args += "requiredModifiers = ${q.requiredModifiers}"
            if (q.forbiddenModifiers != 0) args += "forbiddenModifiers = ${q.forbiddenModifiers}"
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

        internal fun sanitizeKotlinIdentifier(raw: String, used: Collection<String>): String {
            val cleaned = buildString {
                for ((i, ch) in raw.withIndex()) {
                    if (ch.isLetterOrDigit() || ch == '_') {
                        if (i == 0 && ch.isDigit()) append('_')
                        append(ch)
                    } else {
                        append('_')
                    }
                }
            }
            val base = when {
                cleaned.isEmpty() || cleaned.all { it == '_' } -> "sym"
                cleaned in KOTLIN_KEYWORDS -> "${cleaned}_"
                else -> cleaned
            }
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

        /** `a.b.C.name(Ljava/lang/String;I)V` → 方法位置（严格校验结构防畸形描述符死循环）。 */
        internal fun method(rawFullId: String): Resolved.Method {
            val paren = rawFullId.indexOf('(')
            require(paren > 0) { "非法方法标识（缺少左括号）：$rawFullId" }
            val closeParen = rawFullId.indexOf(')', paren + 1)
            require(closeParen > paren) { "非法方法标识（缺少右括号）：$rawFullId" }
            val head = rawFullId.substring(0, paren)
            val dot = head.lastIndexOf('.')
            require(dot > 0 && dot < head.length - 1) { "非法方法标识（缺少类名或方法名）：$rawFullId" }
            val owner = head.substring(0, dot)
            val name = head.substring(dot + 1)
            val desc = rawFullId.substring(paren)
            val params = ArrayList<String>()
            var i = 1
            while (i < desc.length && desc[i] != ')') {
                val start = i
                while (i < desc.length && desc[i] == '[') i++
                require(i < desc.length && desc[i] != ')') { "非法方法参数描述符：$rawFullId" }
                if (desc[i] == 'L') {
                    val semi = desc.indexOf(';', i + 1)
                    require(semi > i + 1) { "非法对象描述符（缺少分号）：$rawFullId" }
                    i = semi
                }
                i++
                params += Fingerprints.jvm(desc.substring(start, i))
            }
            require(i < desc.length && desc[i] == ')') { "非法方法描述符（括号未闭合）：$rawFullId" }
            val returnDesc = desc.substring(i + 1)
            require(returnDesc.isNotEmpty()) { "非法方法描述符（缺少返回类型）：$rawFullId" }
            return Resolved.Method(owner, name, params, Fingerprints.jvm(returnDesc))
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
