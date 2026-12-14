package io.github.wzgrx.dexadapt.spec

import io.github.wzgrx.dexadapt.FieldAccess
import io.github.wzgrx.dexadapt.InstructionStep
import io.github.wzgrx.dexadapt.MethodQuery
import io.github.wzgrx.dexadapt.MethodShape
import io.github.wzgrx.dexadapt.MethodSymbol
import io.github.wzgrx.dexadapt.TypeRef
import io.github.wzgrx.dexadapt.codegen.Accessors
import java.util.Locale

/**
 * 别的生态的指纹 ⇄ DexAdapt 查询（设计 11.2 第 1 点）。读的是它们的 Kotlin 源码（按写法匹配，不编译）：
 *
 * - **ReVanced**：新写法 `val xFingerprint = fingerprint { returns(...); parameters(...); opcodes(...); strings(...); custom { ... } }`，
 *   旧写法 `object XFingerprint : MethodFingerprint(returnType = ..., parameters = listOf(...), ...)`；
 * - **Morphe**：`Fingerprint(returnType = ..., parameters = ..., filters = listOf(string(...), literal(...), opcode(...), methodCall(...), fieldAccess(...)))`，
 *   完整保留 `MatchAfterImmediately` / `MatchAfterWithin(n)` 顺序与指令间距并生成 [MethodShape.instructionSteps]；
 * - **QAuxiliary**：`object X : DexKitTarget.UsingStr() { traitString = arrayOf(...); declaringClass = "..." }`，
 *   多个特征字符串完整映射到 [MethodShape.anyStrings]（或语义，不再丢弃第 2..N 项）。
 *
 * 表达不了的条件写进 [Imported.notes]，生成的查询一定要用 `dexadapt resolve` 在真实 APK 上验证。
 */
object Fingerprints {
    data class Imported(val symbols: List<MethodSymbol>, val notes: List<String>)

    enum class Format { REVANCED, MORPHE, QAUXILIARY }

    fun import(source: String, format: Format, group: String): Imported = when (format) {
        Format.REVANCED, Format.MORPHE -> revanced(source, group)
        Format.QAUXILIARY -> qauxiliary(source, group)
    }

    // ---- ReVanced / Morphe ----

    private val NEW_DSL = Regex("""va[lr]\s+(\w+)\s*(?::\s*[\w.<>]+\s*)?(?:=|by)\s*(?:lazy\s*\{\s*)?fingerprint\s*(?:\([^)]*\))?\s*\{""")
    private val OLD_DSL = Regex("""object\s+(\w+)\s*:\s*(?:MethodFingerprint|Fingerprint)\s*\(""")
    private val VAL_CTOR = Regex("""va[lr]\s+(\w+)\s*(?::\s*[\w.<>]+\s*)?=\s*(?:MethodFingerprint|Fingerprint)\s*\(""")
    private val FILTER_CALL = Regex("""\b(string|literal|opcode|methodCall|fieldAccess|anyInstruction)\s*\(""")
    private val STRING_CALL = Regex("""\bstring\s*\(""")

    private fun revanced(source: String, group: String): Imported {
        val text = stripComments(source)
        val out = ArrayList<MethodSymbol>()
        val notes = ArrayList<String>()
        val usedIds = HashSet<String>()
        for (m in NEW_DSL.findAll(text)) {
            val body = block(text, m.range.last, '{', '}') ?: continue
            convert(m.groupValues[1], body, dsl = true, group, usedIds, out, notes)
        }
        for (m in OLD_DSL.findAll(text) + VAL_CTOR.findAll(text)) {
            val body = block(text, m.range.last, '(', ')') ?: continue
            convert(m.groupValues[1], body, dsl = false, group, usedIds, out, notes)
        }
        return Imported(out, notes)
    }

    private fun allocateUniqueId(baseId: String, rawName: String, usedIds: MutableSet<String>, notes: MutableList<String>): String {
        if (usedIds.add(baseId)) return baseId
        var idx = 2
        while (true) {
            val candidate = "${baseId}_$idx"
            if (usedIds.add(candidate)) {
                notes += "$baseId：存在重名指纹声明（$rawName），已自动去重为 $candidate"
                return candidate
            }
            idx++
        }
    }

    private fun convert(
        rawName: String,
        body: String,
        dsl: Boolean,
        group: String,
        usedIds: MutableSet<String>,
        out: MutableList<MethodSymbol>,
        notes: MutableList<String>,
    ) {
        val baseId = "$group.${symbolName(rawName)}"
        fun call(name: String): String? = Regex("""\b$name\s*\(""").find(body)?.let { block(body, it.range.last, '(', ')') }
        fun arg(name: String): String? = Regex("""\b$name\s*=\s*""").find(body)?.let { m ->
            val rest = body.substring(m.range.last + 1).trimStart()
            when {
                rest.startsWith("\"") -> strings(rest).firstOrNull()?.let { "\"$it\"" }
                Regex("""^(listOf|arrayOf|setOf)\s*\(""").containsMatchIn(rest) -> block(rest, rest.indexOf('('), '(', ')')
                else -> rest.substringBefore(',').substringBefore('\n')
            }
        }
        val returns = (if (dsl) call("returns") else arg("returnType"))?.let(::strings)?.firstOrNull()
        val params = (if (dsl) call("parameters") else arg("parameters"))?.let(::strings)

        // 区分精确字符串与 StringComparisonType.CONTAINS 子串条件，避免把子串错误提升为精确匹配
        val exactStrings = LinkedHashSet<String>()
        val containsStrings = LinkedHashSet<String>()
        (if (dsl) call("strings") else arg("strings"))?.let(::strings)?.let { exactStrings.addAll(it) }
        var sPos = 0
        while (sPos < body.length) {
            val m = STRING_CALL.find(body, sPos) ?: break
            val content = block(body, m.range.last, '(', ')') ?: break
            sPos = m.range.last + content.length + 2
            val s = strings(content).firstOrNull() ?: continue
            if ("StringComparisonType.CONTAINS" in content) {
                containsStrings += s
            } else {
                exactStrings += s
            }
        }

        val opcodesBlock = if (dsl) call("opcodes") else arg("opcodes")
        val opcodes = opcodesBlock?.let { o ->
            Regex("""Opcode\.([A-Z0-9_]+)""").findAll(o).map { normalizeOpcode(it.groupValues[1]) }.toList()
        }.orEmpty()
        val numbers = Regex("""\bliteral\s*\(\s*(?:\{\s*)?(-?(?:0[xX][0-9a-fA-F]+|\d+))L?""").findAll(body).mapNotNull { parseLong(it.groupValues[1]) }.toList()
        val flags = (if (dsl) call("accessFlags") else arg("accessFlags")).orEmpty()
        val isStatic = if ("STATIC" in flags) true else null
        val ctor = "CONSTRUCTOR" in flags
        val name = Regex("""(?:method|methodDef)\.name\s*==\s*"([^"]+)"""").find(body)?.groupValues?.get(1)
        val classExact = Regex("""classDef\.(?:type|toString\(\))\s*==\s*"(L[^"]+;)"""").find(body)?.groupValues?.get(1)
        val classSuffix = Regex("""classDef\.(?:type\.)?endsWith\(\s*"([^"]+)"""").find(body)?.groupValues?.get(1)
        val definingClass = Regex("""definingClass\s*\(?\s*=?\s*"(L[^"]+;)"""").find(body.substringBefore("methodCall"))?.groupValues?.get(1)
        val calls = Regex("""methodCall\s*\(([^)]*)\)""").findAll(body).mapNotNull { c ->
            val owner = Regex("""definingClass\s*=\s*"(L[^"]+;)"""").find(c.groupValues[1])?.groupValues?.get(1)
            val n = Regex("""name\s*=\s*"([^"]+)"""").find(c.groupValues[1])?.groupValues?.get(1)
            if (owner != null && n != null) "${jvm(owner)}#$n" else null
        }.toList()

        // 解析 Morphe / ReVanced 结构化 filters 顺序与位置距离约束（MatchAfterImmediately / MatchAfterWithin）
        val filtersBlock = arg("filters") ?: call("filters")
        val hasNullOpcodePlaceholder = filtersBlock == null && opcodesBlock != null && Regex("""\bnull\b""").containsMatchIn(opcodesBlock)
        val instructionSteps = parseInstructionSteps(filtersBlock, opcodesBlock)

        val owner = (classExact ?: definingClass)?.let { TypeRef.Exact(jvm(it)) }
        val shape = MethodShape(
            name = if (ctor) "<init>" else name,
            params = params?.map(::paramType),
            returns = returns?.takeIf { complete(it) }?.let { TypeRef.Exact(jvm(it)) },
            strings = exactStrings.toList(),
            stringContains = containsStrings.toList(),
            isStatic = isStatic,
            numbers = numbers,
            opcodes = opcodes,
            instructionSteps = instructionSteps,
        )
        if (shape == MethodShape() && owner == null && calls.isEmpty()) {
            notes += "$baseId：一个条件都没认出来，跳过"
            return
        }
        val id = allocateUniqueId(baseId, rawName, usedIds, notes)
        if (classSuffix != null && owner == null) notes += "$id：类名按后缀匹配（$classSuffix），DexAdapt 写不了，没带上"
        if (Regex("""\bcustom\s*\{|customFingerprint""").containsMatchIn(body) && name == null && classExact == null && classSuffix == null) {
            notes += "$id：custom 里的条件没认出来，没带上"
        }
        if (opcodes.isNotEmpty()) notes += "$id：opcodes 按“按顺序出现”匹配（ReVanced 是连续的一段），比原来宽"
        if (hasNullOpcodePlaceholder && instructionSteps.isNotEmpty()) {
            notes += "$id：opcodes 中的 null 精确单指令占位已转为 maxGap 上限窗口，允许更短间距"
        }
        out += MethodSymbol(id, MethodQuery(owner = owner, shape = shape, callsExact = calls))
    }

    /**
     * 解析 Morphe/ReVanced 的 `filters` 块或带位置约束的指令序列，保留顺序与 `maxGap`：
     * - `MatchAfterImmediately` -> `maxGap = 0`；
     * - `MatchAfterWithin(N)` -> `maxGap = N`；
     * - `MatchAfterAnywhere` / `MatchFirst` / 缺省 -> `maxGap = null`。
     */
    private fun parseInstructionSteps(filtersBlock: String?, opcodesBlock: String?): List<InstructionStep> {
        val steps = ArrayList<InstructionStep>()
        if (filtersBlock != null) {
            var pos = 0
            var pendingAnyGap = 0
            while (pos < filtersBlock.length) {
                val match = FILTER_CALL.find(filtersBlock, pos) ?: break
                val kind = match.groupValues[1]
                val openParen = match.range.last
                val content = block(filtersBlock, openParen, '(', ')') ?: break
                pos = openParen + content.length + 2

                val explicitGap = parseLocationMaxGap(content)
                if (kind == "anyInstruction") {
                    pendingAnyGap++
                    continue
                }
                val effectiveGap = when {
                    explicitGap != null -> explicitGap + pendingAnyGap
                    pendingAnyGap > 0 -> pendingAnyGap
                    else -> null
                }
                pendingAnyGap = 0

                val step: InstructionStep? = when (kind) {
                    "string" -> {
                        val s = strings(content).firstOrNull()
                        val contains = "StringComparisonType.CONTAINS" in content
                        if (s == null) null
                        else if (contains) InstructionStep(stringContains = s, maxGap = effectiveGap)
                        else InstructionStep(string = s, maxGap = effectiveGap)
                    }
                    "literal" -> {
                        val n = Regex("""(-?(?:0[xX][0-9a-fA-F]+|\d+))L?""").find(content)?.groupValues?.get(1)?.let(::parseLong)
                        n?.let { InstructionStep(number = it, maxGap = effectiveGap) }
                    }
                    "opcode" -> {
                        val op = Regex("""Opcode\.([A-Z0-9_]+)""").find(content)?.groupValues?.get(1)?.let(::normalizeOpcode)
                        op?.let { InstructionStep(opcode = it, maxGap = effectiveGap) }
                    }
                    "methodCall" -> {
                        val defCls = Regex("""definingClass\s*=\s*"(L[^"]+;)"""").find(content)?.groupValues?.get(1)
                        val mName = Regex("""name\s*=\s*"([^"]+)"""").find(content)?.groupValues?.get(1)
                        if (defCls != null && mName != null) {
                            InstructionStep(callExact = "${jvm(defCls)}#$mName", maxGap = effectiveGap)
                        } else null
                    }
                    "fieldAccess" -> {
                        val op = Regex("""Opcode\.([A-Z0-9_]+)""").find(content)?.groupValues?.get(1)?.let(::normalizeOpcode)
                        val access = when {
                            op == null -> FieldAccess.ANY
                            op.startsWith("iget") || op.startsWith("sget") -> FieldAccess.READ
                            op.startsWith("iput") || op.startsWith("sput") -> FieldAccess.WRITE
                            else -> FieldAccess.ANY
                        }
                        InstructionStep(opcode = op, fieldAccess = access, maxGap = effectiveGap)
                    }
                    else -> null
                }
                if (step != null) steps += step
            }
            if (steps.isNotEmpty()) return steps
        }

        // 若未提供 filters 块，检查 opcodes 块是否显式使用了连续模式（含 null 精确单指令占位）
        if (opcodesBlock != null && Regex("""\bnull\b""").containsMatchIn(opcodesBlock)) {
            val tokens = opcodesBlock.split(',').map { it.trim() }.filter { it.isNotEmpty() }
            var gap = 0
            for (tok in tokens) {
                if (tok == "null") {
                    if (steps.isNotEmpty()) gap++
                } else {
                    val op = Regex("""Opcode\.([A-Z0-9_]+)""").find(tok)?.groupValues?.get(1)?.let(::normalizeOpcode) ?: continue
                    val stepGap = if (steps.isEmpty()) null else gap
                    steps += InstructionStep(opcode = op, maxGap = stepGap)
                    gap = 0
                }
            }
            if (steps.size >= 2) return steps
        }
        return emptyList()
    }

    private fun parseLocationMaxGap(argsText: String): Int? {
        if ("MatchAfterImmediately" in argsText) return 0
        Regex("""MatchAfterWithin\s*\(\s*(\d+)\s*\)""").find(argsText)?.groupValues?.get(1)?.toIntOrNull()?.let { return it }
        return null
    }

    /** 将 dexlib2/ReVanced 枚举名（如 `CONST_4`、`MOVE_FROM16`、`ADD_INT_2ADDR`、`INVOKE_VIRTUAL_RANGE`）准确还原为标准 smali 操作码名。 */
    private fun normalizeOpcode(raw: String): String {
        val upper = raw.uppercase(Locale.ROOT)
        OPCODE_EXACT_MAP[upper]?.let { return it }
        val base = upper.lowercase(Locale.ROOT).replace('_', '-')
        for (suffix in SLASH_SUFFIXES) {
            if (base.endsWith("-$suffix")) {
                return base.removeSuffix("-$suffix") + "/$suffix"
            }
        }
        return base
    }

    private val OPCODE_EXACT_MAP = mapOf(
        "CONST_4" to "const/4",
        "CONST_16" to "const/16",
        "CONST_HIGH16" to "const/high16",
        "CONST_WIDE_16" to "const-wide/16",
        "CONST_WIDE_32" to "const-wide/32",
        "CONST_WIDE_HIGH16" to "const-wide/high16",
        "CONST_STRING_JUMBO" to "const-string/jumbo",
        "MOVE_FROM16" to "move/from16",
        "MOVE_16" to "move/16",
        "MOVE_WIDE_FROM16" to "move-wide/from16",
        "MOVE_WIDE_16" to "move-wide/16",
        "MOVE_OBJECT_FROM16" to "move-object/from16",
        "MOVE_OBJECT_16" to "move-object/16",
        "GOTO_16" to "goto/16",
        "GOTO_32" to "goto/32",
    )

    private val SLASH_SUFFIXES = listOf("2addr", "lit16", "lit8", "range", "jumbo", "from16", "high16")

    // ---- QAuxiliary ----

    private val QA_TARGET = Regex("""object\s+(\w+)\s*:\s*DexKitTarget\.\w+\s*\(\s*\)\s*\{""")

    private fun qauxiliary(source: String, group: String): Imported {
        val text = stripComments(source)
        val out = ArrayList<MethodSymbol>()
        val notes = ArrayList<String>()
        val usedIds = HashSet<String>()
        for (m in QA_TARGET.findAll(text)) {
            val body = block(text, m.range.last, '{', '}') ?: continue
            val baseId = "$group.${symbolName(m.groupValues[1])}"
            val trait = Regex("""traitString\s*(?::\s*[\w<>]+\s*)?=\s*arrayOf\s*\(""").find(body)?.let { block(body, it.range.last, '(', ')') }?.let(::strings).orEmpty()
            val declaring = Regex("""declaringClass\s*(?::\s*\w+\s*)?=\s*"([^"]+)"""").find(body)?.groupValues?.get(1)?.replace('/', '.')?.removePrefix("L")?.removeSuffix(";")
            val findMethod = Regex("""findMethod\s*(?::\s*\w+\s*)?=\s*(true|false)""").find(body)?.groupValues?.get(1) != "false"
            if (trait.isEmpty()) { notes += "$baseId：没有特征字符串，跳过"; continue }
            val id = allocateUniqueId(baseId, m.groupValues[1], usedIds, notes)
            if (!findMethod) notes += "$id：找的是类（findMethod = false），DexAdapt 里应写成类符号，这里按方法转"
            // declaringClass 在 QAuxiliary 里常是混淆前的名字、只用于缓存，不一定能直接用：没混淆的才当所属类
            val owner = declaring?.takeIf { d -> d.split('.').all { it.length > 2 } }?.let { TypeRef.Exact(it) }
            val shape = if (trait.size > 1) {
                notes += "$id：QAuxiliary 的 ${trait.size} 个特征字符串是“或”，已完整映射为 anyStrings"
                MethodShape(anyStrings = trait)
            } else {
                MethodShape(strings = listOf(trait.first()))
            }
            out += MethodSymbol(id, MethodQuery(owner = owner, shape = shape))
        }
        return Imported(out, notes)
    }

    // ---- 导出成 ReVanced ----

    /** 把方法符号写成 ReVanced 的 `fingerprint { }`；表达不了的条件写成注释。 */
    fun toRevanced(symbols: List<MethodSymbol>): String = buildString {
        appendLine("// 由 DexAdapt 导出（dexadapt export --to revanced），opcodes 在 ReVanced 里是连续的一段，比 DexAdapt 严，导出后要验证。")
        val usedProps = HashSet<String>()
        for (s in symbols) {
            val q = s.query
            val sh = q.shape
            val rawBase = sanitizePropName(s.id.substringAfterLast('.').replaceFirstChar(Char::lowercaseChar)) + "Fingerprint"
            var propName = rawBase
            if (!usedProps.add(propName)) {
                val qualified = sanitizePropName(
                    s.id.split('.', '-', '_').filter { it.isNotEmpty() }
                        .mapIndexed { i, p -> if (i == 0) p.replaceFirstChar(Char::lowercaseChar) else p.replaceFirstChar(Char::uppercaseChar) }
                        .joinToString(""),
                ) + "Fingerprint"
                propName = qualified
                var n = 2
                while (!usedProps.add(propName)) {
                    propName = "${qualified}_$n"
                    n++
                }
            }
            appendLine()
            appendLine("internal val $propName = fingerprint {")
            sh.isStatic?.let { if (it) appendLine("    accessFlags(AccessFlags.STATIC)") }
            sh.returns?.let { t -> descriptor(t)?.let { appendLine("    returns(\"${escape(it)}\")") } }
            sh.params?.let { ps -> appendLine("    parameters(${ps.joinToString { "\"${escape(descriptor(it) ?: "L")}\"" }})") }
            if (sh.opcodes.isNotEmpty()) appendLine("    opcodes(${sh.opcodes.joinToString { "Opcode." + it.uppercase(Locale.ROOT).replace('-', '_').replace('/', '_') }})")
            if (sh.strings.isNotEmpty()) appendLine("    strings(${sh.strings.joinToString { "\"${escape(it)}\"" }})")
            val custom = buildList {
                sh.name?.let { add("method.name == \"${escape(it)}\"") }
                (q.owner as? TypeRef.Exact)?.let { descriptor(it)?.let { d -> add("classDef.type == \"${escape(d)}\"") } }
            }
            if (custom.isNotEmpty()) appendLine("    custom { method, classDef -> ${custom.joinToString(" && ")} }")
            val lost = buildList {
                if (q.owner != null && q.owner !is TypeRef.Exact) add("所属类是另一个符号")
                if (q.calls.isNotEmpty() || q.callsExact.isNotEmpty()) add("调用关系")
                if (q.calledBy.isNotEmpty()) add("被谁调用")
                if (q.usesFields.isNotEmpty() || q.readsFields.isNotEmpty() || q.writesFields.isNotEmpty()) add("字段读写")
                if (sh.anyStrings.isNotEmpty()) add("或字符串 anyStrings")
                if (sh.stringPrefixes.isNotEmpty() || sh.stringContains.isNotEmpty()) add("前缀/子串匹配")
                if (sh.excludeStrings.isNotEmpty() || sh.excludeStringContains.isNotEmpty()) add("负向排斥字符串")
                if (sh.numbers.isNotEmpty()) add("数字常量 ${sh.numbers}")
                if (sh.annotations.isNotEmpty()) add("注解")
                if (sh.instructionSteps.isNotEmpty()) add("结构化指令步骤")
                if (sh.usesResources.isNotEmpty()) add("资源名 ${sh.usesResources}")
                if (q.packagePrefix != null) add("包 ${q.packagePrefix}")
            }
            if (lost.isNotEmpty()) {
                val comment = "${s.id}：ReVanced 写不了的条件：${lost.joinToString("、")}"
                    .replace("\r\n", " ").replace('\r', ' ').replace('\n', ' ')
                appendLine("    // $comment")
            }
            appendLine("}")
        }
    }

    private fun sanitizePropName(raw: String): String {
        val cleaned = raw.map { if (it.isLetterOrDigit() || it == '_') it else '_' }.joinToString("")
        if (cleaned.isEmpty() || cleaned.all { it == '_' }) return "sym"
        return if (cleaned[0].isDigit()) "_$cleaned" else cleaned
    }

    // ---- 工具 ----

    /** 从 [open] 位置（开括号）取到配对的闭括号之间的内容；字符串里的括号不算。 */
    private fun block(text: String, open: Int, l: Char, r: Char): String? {
        val start = text.indexOf(l, open).takeIf { it >= 0 } ?: return null
        var depth = 0
        var i = start
        var inString = false
        while (i < text.length) {
            val c = text[i]
            if (inString) {
                if (c == '\\') i++ else if (c == '"') inString = false
            } else when (c) {
                '"' -> inString = true
                l -> depth++
                r -> if (--depth == 0) return text.substring(start + 1, i)
            }
            i++
        }
        return null
    }

    private fun strings(text: String): List<String> = Regex(""""((?:[^"\\]|\\.)*)"""").findAll(text).map { unescape(it.groupValues[1]) }.toList()

    private fun unescape(s: String): String = buildString(s.length) {
        var i = 0
        while (i < s.length) {
            val c = s[i]
            if (c == '\\' && i + 1 < s.length) {
                when (val next = s[i + 1]) {
                    '"' -> append('"')
                    '\\' -> append('\\')
                    'n' -> append('\n')
                    'r' -> append('\r')
                    't' -> append('\t')
                    '$' -> append('$')
                    else -> { append('\\'); append(next) }
                }
                i += 2
            } else {
                append(c)
                i++
            }
        }
    }

    private fun escape(s: String): String = Accessors.escapeKotlinString(s)

    /** 单遍词法剥离块注释与单行注释，绝不误伤双引号字符串字面量内部的注释标记。 */
    private fun stripComments(s: String): String = buildString(s.length) {
        var i = 0
        var inString = false
        var inLineComment = false
        var blockCommentDepth = 0
        while (i < s.length) {
            val c = s[i]
            val next = s.getOrNull(i + 1)
            when {
                inLineComment -> {
                    if (c == '\n') {
                        inLineComment = false
                        append('\n')
                    }
                    i++
                }
                blockCommentDepth > 0 -> {
                    if (c == '/' && next == '*') {
                        blockCommentDepth++
                        i += 2
                    } else if (c == '*' && next == '/') {
                        blockCommentDepth--
                        i += 2
                    } else {
                        if (c == '\n') append('\n')
                        i++
                    }
                }
                inString -> {
                    append(c)
                    if (c == '\\' && next != null) {
                        append(next)
                        i += 2
                    } else {
                        if (c == '"') inString = false
                        i++
                    }
                }
                c == '"' -> {
                    inString = true
                    append(c)
                    i++
                }
                c == '/' && next == '/' -> {
                    inLineComment = true
                    i += 2
                }
                c == '/' && next == '*' -> {
                    blockCommentDepth = 1
                    i += 2
                }
                else -> {
                    append(c)
                    i++
                }
            }
        }
    }

    private fun symbolName(raw: String) = raw.removeSuffix("Fingerprint").removeSuffix("Target").replaceFirstChar(Char::lowercaseChar).ifEmpty { raw }

    private fun parseLong(s: String): Long? = when {
        s.startsWith("0x", ignoreCase = true) -> s.substring(2).toLongOrNull(16)
        s.startsWith("-0x", ignoreCase = true) -> ("-" + s.substring(3)).toLongOrNull(16)
        else -> s.toLongOrNull()
    }

    /** 完整的描述符（不是 ReVanced 的前缀写法）。 */
    private fun complete(d: String): Boolean {
        val base = d.trimStart('[')
        return base.length == 1 && base[0] in "VZBSCIJFD" || (base.length >= 3 && base.startsWith("L") && base.endsWith(";"))
    }

    private fun paramType(d: String): TypeRef = if (complete(d)) TypeRef.Exact(jvm(d)) else TypeRef.Any

    /** 描述符 → JVM 名（`Ljava/lang/String;` → `java.lang.String`，`[I` → `int[]`）。 */
    fun jvm(descriptor: String): String {
        require(descriptor.isNotEmpty()) { "bad descriptor: empty" }
        var dims = 0
        while (descriptor.getOrNull(dims) == '[') dims++
        require(dims < descriptor.length) { "bad descriptor $descriptor (missing base type)" }
        val base = when (val c = descriptor[dims]) {
            'V' -> "void"; 'Z' -> "boolean"; 'B' -> "byte"; 'S' -> "short"; 'C' -> "char"
            'I' -> "int"; 'J' -> "long"; 'F' -> "float"; 'D' -> "double"
            'L' -> {
                require(descriptor.endsWith(";") && descriptor.length > dims + 2) { "bad object descriptor $descriptor" }
                descriptor.substring(dims + 1, descriptor.length - 1).replace('/', '.')
            }
            else -> throw IllegalArgumentException("bad descriptor $descriptor ($c)")
        }
        return base + "[]".repeat(dims)
    }

    /** JVM 名 → 描述符；不是写死的类型返回 null。 */
    fun descriptor(t: TypeRef): String? {
        if (t !is TypeRef.Exact) return null
        var name = t.name
        var dims = 0
        while (name.endsWith("[]")) { dims++; name = name.removeSuffix("[]") }
        val base = when (name) {
            "void" -> "V"; "boolean" -> "Z"; "byte" -> "B"; "short" -> "S"; "char" -> "C"
            "int" -> "I"; "long" -> "J"; "float" -> "F"; "double" -> "D"
            else -> "L" + name.replace('.', '/') + ";"
        }
        return "[".repeat(dims) + base
    }
}
