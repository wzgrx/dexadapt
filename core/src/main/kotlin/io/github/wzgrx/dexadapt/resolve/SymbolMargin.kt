package io.github.wzgrx.dexadapt.resolve

import io.github.wzgrx.dexadapt.AliasSymbol
import io.github.wzgrx.dexadapt.ClassQuery
import io.github.wzgrx.dexadapt.ClassSymbol
import io.github.wzgrx.dexadapt.FieldQuery
import io.github.wzgrx.dexadapt.FieldSymbol
import io.github.wzgrx.dexadapt.MethodQuery
import io.github.wzgrx.dexadapt.MethodShape
import io.github.wzgrx.dexadapt.MethodSymbol
import io.github.wzgrx.dexadapt.MethodVariant
import io.github.wzgrx.dexadapt.Symbol
import io.github.wzgrx.dexadapt.TypeRef
import io.github.wzgrx.dexadapt.matrix.Build
import kotlinx.serialization.Serializable

/**
 * 一条查询的“余量”：逐个去掉一个条件，看还剩几个候选。去掉某个条件后不再唯一，说明唯一性只靠这一个条件撑着
 * （“单点依赖”）：下个版本这个条件一变（多了个同形状的兄弟、字段换了类型），查询就会多命中或找不到。
 *
 * 名字（类名、方法名、字段名）和所属类不算可去掉的条件：查询里写名字的都是没混淆、跨版本稳定的身份，
 * 所属类本身的余量在它自己的查询里算。
 */
data class SymbolMargin(val id: String, val drops: List<Drop>) {
    /** 去掉 [constraint] 后的候选数；[UNBOUNDED] 表示没有起点（要扫全部成员），[UNKNOWN] 表示没算出来。 */
    data class Drop(val constraint: String, val count: Int) {
        override fun toString() = "$constraint→" + when (count) {
            UNBOUNDED -> "∞"
            UNKNOWN -> "?"
            else -> count.toString()
        }
    }

    /** 去掉后不再唯一的条件。 */
    val critical: List<Drop> get() = drops.filter { it.count > 1 }
    val singlePoint: Boolean get() = critical.isNotEmpty()

    /**
     * 唯一性全部靠纯形状条件（类型、参数、返回值、静态、父类、包……），没有任何字符串、调用关系、操作码等“锚”支撑：
     * 这种最容易在下个版本被一个新加的同形状成员打破。
     */
    val shapeOnly: Boolean get() = critical.isNotEmpty() && critical.none { isAnchor(it.constraint) }

    companion object {
        const val UNBOUNDED = Int.MAX_VALUE
        const val UNKNOWN = -1

        /** 算作“锚”的条件（字符串、负向排斥、调用 / 被调用、创建、字段读写、Gson 字段名、所属关系、操作码/指令步骤、资源名）。 */
        private val ANCHORS = listOf(
            "strings[", "anyStrings", "stringPrefixes[", "stringContains[", "stringEndsWith[",
            "excludeStrings[", "excludeStringContains[", "excludeMethods[", "excludeCalls[", "excludeCallsExact[", "excludeSuperclasses[",
            "calls[", "callsExact[", "calledBy[", "instantiatedIn[", "declares[", "accessedIn[", "readIn[", "writeIn[",
            "usesFields[", "readsFields[", "writesFields[",
            "fieldNames[", "fieldOf", "samePackageAs", "excludes[", "sourceFile", "annotations[", "numbers[",
            "opcodes", "instructionSteps", "usesResources[", "constantValue",
        )

        /** 类查询里第 i 个方法条件的子条件前缀，例如 `methods[0].strings["x"]`。 */
        private val METHOD_PART = Regex("""^(?:methods|variants)\[\d+]\.""")

        /**
         * [label]（[variants] 给的条件说明）是不是“锚”条件（字符串、调用关系等，去掉它查询就失去起点）。
         * 类查询里方法条件的子条件（`methods[0].strings[...]`）按子条件本身算。
         */
        fun isAnchor(label: String): Boolean = label.replace(METHOD_PART, "").let { l -> ANCHORS.any { l.startsWith(it) } }

        /**
         * 余量分析用的变体：类查询里的一个方法条件能拆成子条件时，只去掉子条件、不整条去掉——
         * 整条去掉总是不唯一（类就是靠这个方法找的），说明不了方法条件里有没有字符串这类锚撑着。
         */
        fun marginVariants(symbol: Symbol): List<Pair<String, Any>> {
            val all = variants(symbol)
            return all.filterNot { (label, _) -> label.startsWith("methods[") && '.' !in label && all.any { it.first.startsWith("$label.") } }
        }

        /** [symbol] 的查询逐个去掉一个条件后的变体（条件说明 to 变体查询）。 */
        fun variants(symbol: Symbol): List<Pair<String, Any>> = when (symbol) {
            is ClassSymbol -> classVariants(symbol.query)
            is MethodSymbol -> methodVariants(symbol.query)
            is FieldSymbol -> fieldVariants(symbol.query)
            is AliasSymbol -> emptyList()
        }

        private fun ref(t: TypeRef?): String = when (t) {
            null -> "null"
            TypeRef.Any -> "*"
            is TypeRef.Exact -> t.name
            is TypeRef.Of -> t.symbol.id
            is TypeRef.SuperOf -> "super(${t.symbol.id})"
            is TypeRef.ReturnOf -> "ret(${t.symbol.id})"
            is TypeRef.ParamOf -> "param(${t.symbol.id},${t.index})"
            is TypeRef.OwnerOf -> "owner(${t.symbol.id})"
            is TypeRef.FieldTypeOf -> "fieldType(${t.symbol.id})"
            is TypeRef.OneOf -> "oneOf(${t.options.joinToString("|", transform = ::ref)})"
            is TypeRef.SubtypeOf -> "subtype(${ref(t.base)})"
            is TypeRef.OuterOf -> "outer(${t.symbol.id})"
            is TypeRef.HierarchyOf -> "hierarchy(${t.symbol.id})"
        }

        private fun <T> List<T>.without(i: Int): List<T> = filterIndexed { j, _ -> j != i }

        private fun classVariants(q: ClassQuery): List<Pair<String, Any>> = buildList {
            if (q.name != null) return@buildList // 按类名找：身份本身，没有可去掉的条件
            q.packagePrefix?.let { add("packagePrefix" to q.copy(packagePrefix = null)) }
            q.superclass?.let { add("superclass" to q.copy(superclass = null)) }
            q.hasAncestor?.let { add("hasAncestor" to q.copy(hasAncestor = null)) }
            q.interfaces.forEachIndexed { i, t -> add("interfaces[${ref(t)}]" to q.copy(interfaces = q.interfaces.without(i))) }
            q.strings.forEachIndexed { i, s -> add("strings[\"$s\"]" to q.copy(strings = q.strings.without(i))) }
            if (q.anyStrings.isNotEmpty()) add("anyStrings" to q.copy(anyStrings = emptyList()))
            q.stringPrefixes.forEachIndexed { i, s -> add("stringPrefixes[\"$s\"]" to q.copy(stringPrefixes = q.stringPrefixes.without(i))) }
            q.stringContains.forEachIndexed { i, s -> add("stringContains[\"$s\"]" to q.copy(stringContains = q.stringContains.without(i))) }
            q.stringEndsWith.forEachIndexed { i, s -> add("stringEndsWith[\"$s\"]" to q.copy(stringEndsWith = q.stringEndsWith.without(i))) }
            q.excludeStrings.forEachIndexed { i, s -> add("excludeStrings[\"$s\"]" to q.copy(excludeStrings = q.excludeStrings.without(i))) }
            q.excludeStringContains.forEachIndexed { i, s -> add("excludeStringContains[\"$s\"]" to q.copy(excludeStringContains = q.excludeStringContains.without(i))) }
            q.excludeMethods.forEachIndexed { i, _ -> add("excludeMethods[$i]" to q.copy(excludeMethods = q.excludeMethods.without(i))) }
            q.excludeSuperclasses.forEachIndexed { i, t -> add("excludeSuperclasses[${ref(t)}]" to q.copy(excludeSuperclasses = q.excludeSuperclasses.without(i))) }
            q.excludePackagePrefixes.forEachIndexed { i, p -> add("excludePackagePrefixes[$p]" to q.copy(excludePackagePrefixes = q.excludePackagePrefixes.without(i))) }
            q.fieldTypes.forEachIndexed { i, t -> add("fieldTypes[${ref(t)}]" to q.copy(fieldTypes = q.fieldTypes.without(i))) }
            q.fieldNames.forEachIndexed { i, n -> add("fieldNames[$n]" to q.copy(fieldNames = q.fieldNames.without(i))) }
            q.methods.forEachIndexed { i, m ->
                // 先去方法条件里的子条件（更细，诊断更准），最后才整条去掉
                for ((label, s) in shapeVariants(m)) add("methods[$i].$label" to q.copy(methods = q.methods.mapIndexed { j, o -> if (j == i) s else o }))
                add("methods[$i]" to q.copy(methods = q.methods.without(i)))
            }
            q.isInterface?.let { add("isInterface" to q.copy(isInterface = null)) }
            q.isAbstract?.let { add("isAbstract" to q.copy(isAbstract = null)) }
            if (q.requiredModifiers != 0) add("requiredModifiers" to q.copy(requiredModifiers = 0))
            if (q.forbiddenModifiers != 0) add("forbiddenModifiers" to q.copy(forbiddenModifiers = 0))
            q.minMethods?.let { add("minMethods" to q.copy(minMethods = null)) }
            q.maxMethods?.let { add("maxMethods" to q.copy(maxMethods = null)) }
            q.minFields?.let { add("minFields" to q.copy(minFields = null)) }
            q.maxFields?.let { add("maxFields" to q.copy(maxFields = null)) }
            q.samePackageAs?.let { add("samePackageAs" to q.copy(samePackageAs = null)) }
            q.fieldOf?.let { add("fieldOf" to q.copy(fieldOf = null)) }
            q.instantiatedIn.forEachIndexed { i, m -> add("instantiatedIn[${m.id}]" to q.copy(instantiatedIn = q.instantiatedIn.without(i))) }
            q.declares.forEachIndexed { i, m -> add("declares[${m.id}]" to q.copy(declares = q.declares.without(i))) }
            q.sourceFile?.let { add("sourceFile" to q.copy(sourceFile = null)) }
            q.annotations.forEachIndexed { i, a -> add("annotations[\"$a\"]" to q.copy(annotations = q.annotations.without(i))) }
        }

        private fun methodVariants(q: MethodQuery): List<Pair<String, Any>> = buildList {
            val s = q.shape
            if (q.owner == null) q.packagePrefix?.let { add("packagePrefix" to q.copy(packagePrefix = null)) }
            for ((label, shape) in shapeVariants(s)) {
                // 空的顶层 shape 表示省略；删掉最后一个条件时仍应检查放宽后的分支。
                val relaxed = if (shape == MethodShape() && q.variants.isNotEmpty())
                    q.copy(shape = shape, variants = listOf(MethodVariant(shape)) + q.variants)
                else q.copy(shape = shape)
                add(label to relaxed)
            }
            q.variants.forEachIndexed { i, v ->
                for ((label, shape) in shapeVariants(v.shape)) {
                    add("variants[$i].$label" to q.copy(variants = q.variants.mapIndexed { j, item ->
                        if (i == j) item.copy(shape = shape) else item
                    }))
                }
            }
            q.calls.forEachIndexed { i, m -> add("calls[${m.id}]" to q.copy(calls = q.calls.without(i))) }
            q.callsExact.forEachIndexed { i, c -> add("callsExact[$c]" to q.copy(callsExact = q.callsExact.without(i))) }
            q.excludeCalls.forEachIndexed { i, m -> add("excludeCalls[${m.id}]" to q.copy(excludeCalls = q.excludeCalls.without(i))) }
            q.excludeCallsExact.forEachIndexed { i, c -> add("excludeCallsExact[$c]" to q.copy(excludeCallsExact = q.excludeCallsExact.without(i))) }
            q.excludeOwnerPrefixes.forEachIndexed { i, p -> add("excludeOwnerPrefixes[$p]" to q.copy(excludeOwnerPrefixes = q.excludeOwnerPrefixes.without(i))) }
            q.usesFields.forEachIndexed { i, f -> add("usesFields[${f.id}]" to q.copy(usesFields = q.usesFields.without(i))) }
            q.readsFields.forEachIndexed { i, f -> add("readsFields[${f.id}]" to q.copy(readsFields = q.readsFields.without(i))) }
            q.writesFields.forEachIndexed { i, f -> add("writesFields[${f.id}]" to q.copy(writesFields = q.writesFields.without(i))) }
            if (q.onlyTheseFields) add("onlyTheseFields" to q.copy(onlyTheseFields = false))
            if (q.noFieldRefs) add("noFieldRefs" to q.copy(noFieldRefs = false))
            q.excludes.forEachIndexed { i, m -> add("excludes[${m.id}]" to q.copy(excludes = q.excludes.without(i))) }
            q.calledBy.forEachIndexed { i, m -> add("calledBy[${m.id}]" to q.copy(calledBy = q.calledBy.without(i))) }
        }

        /** 方法形状逐个去掉一个条件（名字是身份，不去）。 */
        private fun shapeVariants(s: MethodShape): List<Pair<String, MethodShape>> = buildList {
            s.params?.let { add("params" to s.copy(params = null)) }
            s.paramCount?.let { add("paramCount" to s.copy(paramCount = null)) }
            s.minParamCount?.let { add("minParamCount" to s.copy(minParamCount = null)) }
            s.paramsAt.entries.sortedBy { it.key }.forEach { (idx, t) ->
                add("paramsAt[$idx=${ref(t)}]" to s.copy(paramsAt = s.paramsAt - idx))
            }
            s.returns?.let { add("returns" to s.copy(returns = null)) }
            s.isStatic?.let { add("isStatic" to s.copy(isStatic = null)) }
            if (s.requiredModifiers != 0) add("requiredModifiers" to s.copy(requiredModifiers = 0))
            if (s.forbiddenModifiers != 0) add("forbiddenModifiers" to s.copy(forbiddenModifiers = 0))
            s.exactModifiers?.let { add("exactModifiers" to s.copy(exactModifiers = null)) }
            s.strings.forEachIndexed { i, str -> add("strings[\"$str\"]" to s.copy(strings = s.strings.without(i))) }
            if (s.anyStrings.isNotEmpty()) add("anyStrings" to s.copy(anyStrings = emptyList()))
            s.stringPrefixes.forEachIndexed { i, str -> add("stringPrefixes[\"$str\"]" to s.copy(stringPrefixes = s.stringPrefixes.without(i))) }
            s.stringContains.forEachIndexed { i, str -> add("stringContains[\"$str\"]" to s.copy(stringContains = s.stringContains.without(i))) }
            s.excludeStrings.forEachIndexed { i, str -> add("excludeStrings[\"$str\"]" to s.copy(excludeStrings = s.excludeStrings.without(i))) }
            s.excludeStringContains.forEachIndexed { i, str -> add("excludeStringContains[\"$str\"]" to s.copy(excludeStringContains = s.excludeStringContains.without(i))) }
            s.numbers.forEachIndexed { i, n -> add("numbers[$n]" to s.copy(numbers = s.numbers.without(i))) }
            s.annotations.forEachIndexed { i, a -> add("annotations[\"$a\"]" to s.copy(annotations = s.annotations.without(i))) }
            if (s.opcodes.isNotEmpty()) add("opcodes" to s.copy(opcodes = emptyList()))
            if (s.instructionSteps.isNotEmpty()) add("instructionSteps" to s.copy(instructionSteps = emptyList()))
            s.minOpcodes?.let { add("minOpcodes" to s.copy(minOpcodes = null)) }
            s.maxOpcodes?.let { add("maxOpcodes" to s.copy(maxOpcodes = null)) }
            s.usesResources.forEachIndexed { i, r -> add("usesResources[\"$r\"]" to s.copy(usesResources = s.usesResources.without(i))) }
        }

        private fun fieldVariants(q: FieldQuery): List<Pair<String, Any>> = buildList {
            q.type?.let { add("type" to q.copy(type = null)) }
            q.isStatic?.let { add("isStatic" to q.copy(isStatic = null)) }
            if (q.requiredModifiers != 0) add("requiredModifiers" to q.copy(requiredModifiers = 0))
            if (q.forbiddenModifiers != 0) add("forbiddenModifiers" to q.copy(forbiddenModifiers = 0))
            q.accessedIn.forEachIndexed { i, m -> add("accessedIn[${m.id}]" to q.copy(accessedIn = q.accessedIn.without(i))) }
            q.readIn.forEachIndexed { i, m -> add("readIn[${m.id}]" to q.copy(readIn = q.readIn.without(i))) }
            q.writeIn.forEachIndexed { i, m -> add("writeIn[${m.id}]" to q.copy(writeIn = q.writeIn.without(i))) }
            q.annotations.forEachIndexed { i, a -> add("annotations[\"$a\"]" to q.copy(annotations = q.annotations.without(i))) }
            q.constantValue?.let { add("constantValue" to q.copy(constantValue = null)) }
        }
    }
}

/**
 * 已知版本的余量报告（例如生成成 `symbols/margin.json`）：每个版本/构建里单点依赖的查询和它的关键条件。
 * 只是提示，不影响解析；新版本缺符号时，先看是不是这些查询先坏。
 *
 * v0.17.0：新增 [ofBuilds] 与可选 [buildMeta]，支持按 [Build] 维度索引，彻底解决多渠道同 `versionCode` 冲突。
 */
@Serializable
data class MarginReport(
    /** 生成时的目录指纹（[io.github.wzgrx.dexadapt.Catalog.fingerprint]）。 */
    val catalog: String,
    /** 构建标识或版本号 → (符号 id → 去掉后不再唯一的条件，形如 `type→7`)。 */
    val builds: Map<String, Map<String, List<String>>>,
    /** 按 [Build] 维度生成时的构建元数据（默认空，使用旧 [of] 构造时不写入 JSON）。 */
    val buildMeta: Map<String, BuildSummary> = emptyMap(),
) {
    /** 构建元数据摘要（区分同 versionCode 的不同渠道/包名/代码身份）。 */
    @Serializable
    data class BuildSummary(
        val id: String,
        val channel: String,
        val versionCode: Long,
        val versionName: String,
        val packageName: String = "",
        val codeIdentity: String = "",
    )

    /** 任一内置版本里单点依赖的查询。 */
    val singlePoint: Set<String> get() = builds.values.flatMapTo(sortedSetOf()) { it.keys }

    /** 查找指定 [Build] 的单点依赖条目（优先通过 buildMeta 完整身份反查，再按构建键匹配，最后回退到 versionCode 兼容旧报告）。 */
    fun forBuild(build: Build): Map<String, List<String>> {
        if (buildMeta.isNotEmpty()) {
            val exactMeta = buildMeta.entries.firstOrNull { (_, meta) ->
                meta.id == build.id &&
                    meta.channel == build.channel &&
                    meta.versionCode == build.versionCode &&
                    meta.packageName == build.packageName &&
                    meta.codeIdentity == build.codeIdentity
            }?.key
            if (exactMeta != null) return builds[exactMeta].orEmpty()

            if (build.codeIdentity.isEmpty()) {
                val byIdentity = buildMeta.entries.firstOrNull { (_, meta) ->
                    meta.id == build.id &&
                        meta.channel == build.channel &&
                        meta.versionCode == build.versionCode &&
                        (build.packageName.isEmpty() || meta.packageName == build.packageName)
                }?.key
                if (byIdentity != null) return builds[byIdentity].orEmpty()
            }
        }
        return builds[buildKey(build)] ?: builds[build.versionCode.toString()].orEmpty()
    }

    fun toJson(): String = json.encodeToString(serializer(), this)

    companion object {
        const val RESOURCE = "symbols/margin.json"
        private val json = kotlinx.serialization.json.Json {
            prettyPrint = true
            prettyPrintIndent = "  "
            encodeDefaults = false
            ignoreUnknownKeys = true
        }

        fun fromJson(text: String): MarginReport = json.decodeFromString(serializer(), text)

        /** 兼容既有按 `versionCode` 索引的构造方式（适合单渠道或版本码互不冲突场景）。 */
        fun of(catalog: String, margins: Map<Long, List<SymbolMargin>>) = MarginReport(
            catalog = catalog,
            builds = margins.entries.sortedBy { it.key }.associate { (vc, list) ->
                vc.toString() to list.filter { it.singlePoint }.sortedBy { it.id }.associate { m -> m.id to m.critical.map { it.toString() } }
            },
        )

        /** 按完整 [Build] 维度索引，无损区分同 `versionCode` 的不同渠道（如 CN 与 Play）或多包名构建。 */
        fun ofBuilds(catalog: String, margins: Map<Build, List<SymbolMargin>>): MarginReport {
            val sorted = margins.entries.sortedWith(
                compareBy<Map.Entry<Build, List<SymbolMargin>>>({ it.key.channel }, { it.key.versionCode }, { it.key.packageName }, { it.key.id }, { it.key.codeIdentity }),
            )
            val usedKeys = HashSet<String>()
            val buildMap = LinkedHashMap<String, Map<String, List<String>>>()
            val metaMap = LinkedHashMap<String, BuildSummary>()
            for ((b, list) in sorted) {
                val baseKey = buildKey(b)
                var uniqueKey = baseKey
                var suffix = 2
                while (!usedKeys.add(uniqueKey)) {
                    uniqueKey = "$baseKey#$suffix"
                    suffix++
                }
                buildMap[uniqueKey] = list.filter { it.singlePoint }.sortedBy { it.id }.associate { m -> m.id to m.critical.map { it.toString() } }
                metaMap[uniqueKey] = BuildSummary(
                    id = b.id,
                    channel = b.channel,
                    versionCode = b.versionCode,
                    versionName = b.versionName,
                    packageName = b.packageName,
                    codeIdentity = b.codeIdentity,
                )
            }
            return MarginReport(catalog = catalog, builds = buildMap, buildMeta = metaMap)
        }

        internal fun buildKey(b: Build): String =
            b.id.takeIf { it.isNotBlank() } ?: "${b.channel}_${b.versionCode}"
    }
}
