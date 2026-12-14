package io.github.wzgrx.dexadapt.spec

import io.github.wzgrx.dexadapt.AliasSymbol
import io.github.wzgrx.dexadapt.Catalog
import io.github.wzgrx.dexadapt.ChannelScope
import io.github.wzgrx.dexadapt.ClassQuery
import io.github.wzgrx.dexadapt.ClassSymbol
import io.github.wzgrx.dexadapt.CoupledGroup
import io.github.wzgrx.dexadapt.FieldAccess
import io.github.wzgrx.dexadapt.FieldQuery
import io.github.wzgrx.dexadapt.FieldSymbol
import io.github.wzgrx.dexadapt.InstructionStep
import io.github.wzgrx.dexadapt.JointConstraint
import io.github.wzgrx.dexadapt.JointGroup
import io.github.wzgrx.dexadapt.MethodQuery
import io.github.wzgrx.dexadapt.MethodShape
import io.github.wzgrx.dexadapt.MethodSymbol
import io.github.wzgrx.dexadapt.MethodVariant
import io.github.wzgrx.dexadapt.MultiClassSymbol
import io.github.wzgrx.dexadapt.MultiMethodSymbol
import io.github.wzgrx.dexadapt.MultiSymbol
import io.github.wzgrx.dexadapt.NativeQuery
import io.github.wzgrx.dexadapt.NativeSymbol
import io.github.wzgrx.dexadapt.Pin
import io.github.wzgrx.dexadapt.Symbol
import io.github.wzgrx.dexadapt.TypeRef
import io.github.wzgrx.dexadapt.absentIn
import io.github.wzgrx.dexadapt.allowCollisionWith
import io.github.wzgrx.dexadapt.channelScope
import io.github.wzgrx.dexadapt.internal
import io.github.wzgrx.dexadapt.pin
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.doubleOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import kotlinx.serialization.json.longOrNull
import org.snakeyaml.engine.v2.api.Dump
import org.snakeyaml.engine.v2.api.DumpSettings
import org.snakeyaml.engine.v2.api.Load
import org.snakeyaml.engine.v2.api.LoadSettings
import org.snakeyaml.engine.v2.common.FlowStyle

/**
 * 查询定义的数据格式（YAML / JSON，同一个结构），让不写 Kotlin 的模块和命令行工具也能用。语法见 docs/SPEC.md：
 *
 * ```yaml
 * dexadapt: 1
 * app: com.xingin.xhs
 * symbols:
 *   - id: feedCopy.overlay
 *     class: { strings: [feedbackOverlay, dsl/negative_feedback_mask_view] }
 *   - id: feedCopy.showOverlay
 *     method: { owner: $feedCopy.overlay, params: [java.lang.String, int, $feedCopy.feedbackBean], returns: void }
 * ```
 *
 * 类型写法：`$id` 是另一个类符号，`super($id)` 是它的直接父类，`ret($id)` / `param($id, i)` / `owner($id)` /
 * `fieldType($id)` 是多跳关系推导，`oneOf(t1|t2)` / `subtype(t)` / `outer($id)` / `hierarchy($id)` 为 v4 扩展，
 * `*` 是任意类型，其余是 JVM 类型名。
 * 方法、字段引用（calls、usesFields……）写 `$id`。符号可以按任意顺序写，引用在读入时解析。
 */
data class Spec(
    val app: String?,
    val catalog: Catalog,
    /** 多包名/多渠道宿主包名列表（可选，v4 增量字段；为空时不写出，保持 v1/v2/v3 字节级兼容）。 */
    val apps: List<String> = emptyList(),
    /** 顶层原生库与 Flutter AOT 校验声明（可选，v4 增量字段；为空时不写出，不污染 [Catalog.fingerprint]）。 */
    val nativeSymbols: List<NativeSymbol> = emptyList(),
) {
    /** 合并主包名 [app] 与多包名列表 [apps] 后的去重包名集合。 */
    val allApps: List<String> get() = (listOfNotNull(app?.takeIf { it.isNotBlank() }) + apps.filter { it.isNotBlank() }).distinct()

    fun toJson(): String = pretty.encodeToString(JsonElement.serializer(), encode())

    fun toYaml(): String {
        val settings = DumpSettings.builder().setDefaultFlowStyle(FlowStyle.BLOCK).setIndent(2).setIndicatorIndent(2)
            .setIndentWithIndicator(true).setWidth(160).build()
        return Dump(settings).dumpToString(plain(encode()))
    }

    fun encode(): JsonObject = buildJsonObject {
        val usesV4 = apps.isNotEmpty() ||
            nativeSymbols.isNotEmpty() ||
            catalog.multiSymbols.isNotEmpty() ||
            catalog.coupledGroups.isNotEmpty() ||
            catalog.jointGroups.isNotEmpty() ||
            catalog.symbols.any(SpecCodec::usesV4Features)
        val version = when {
            usesV4 -> VERSION
            catalog.symbols.any(SpecCodec::usesV3Features) -> 3
            catalog.symbols.any { it is MethodSymbol && it.query.variants.isNotEmpty() } -> 2
            else -> 1
        }
        put("dexadapt", JsonPrimitive(version))
        app?.let { put("app", JsonPrimitive(it)) }
        if (apps.isNotEmpty()) put("apps", buildJsonArray { apps.forEach { add(JsonPrimitive(it)) } })
        put("symbols", buildJsonArray { catalog.symbols.forEach { add(SpecCodec.symbol(it, catalog.contracts[it.id])) } })
        if (catalog.multiSymbols.isNotEmpty()) {
            put("multiSymbols", buildJsonArray { catalog.multiSymbols.forEach { add(SpecCodec.multiSymbol(it)) } })
        }
        if (catalog.coupledGroups.isNotEmpty()) {
            put("coupledGroups", buildJsonArray { catalog.coupledGroups.forEach { add(SpecCodec.coupledGroup(it)) } })
        }
        if (catalog.jointGroups.isNotEmpty()) {
            put("jointGroups", buildJsonArray { catalog.jointGroups.forEach { add(SpecCodec.jointGroup(it)) } })
        }
        if (nativeSymbols.isNotEmpty()) {
            put("nativeSymbols", buildJsonArray { nativeSymbols.forEach { add(SpecCodec.nativeSymbol(it)) } })
        }
    }

    /** 合并候选定义后重新绑定全部符号引用，保留原契约、多包名、原生符号及构建元数据；跨符号类型替换时自动清理旧类型互斥键；原 spec 不被修改。 */
    fun withSymbols(replacements: Collection<Symbol>): Spec {
        require(replacements.map { it.id }.distinct().size == replacements.size) { "候选符号id重复" }
        val original = encode()
        val replacement = Spec(null, Catalog(replacements.toList())).encode()
        val changed = replacement.getValue("symbols").jsonArray
            .associateBy { it.jsonObject.getValue("id").jsonPrimitive.content }
        val kindKeys = setOf("alias", "class", "method", "field")
        val kindSpecificKeys = kindKeys + setOf("pins", "contract")
        val seen = HashSet<String>()
        val merged = original.getValue("symbols").jsonArray.map { item ->
            val old = item.jsonObject
            val id = old.getValue("id").jsonPrimitive.content
            seen += id
            val next = changed[id]?.jsonObject
            if (next == null) {
                item
            } else {
                val oldKind = kindKeys.firstOrNull { it in old }
                val newKind = kindKeys.firstOrNull { it in next }
                if (oldKind == newKind) {
                    JsonObject(old + next)
                } else {
                    // 跨符号类型替换（如 alias -> class、class -> method）时移除旧类型独占键与不兼容 pins/contract，仅保留通用渠道/元数据
                    JsonObject(old.filterKeys { it !in kindSpecificKeys } + next)
                }
            }
        } + changed.filterKeys { it !in seen }.values
        val version = maxOf(
            original.getValue("dexadapt").jsonPrimitive.long,
            replacement.getValue("dexadapt").jsonPrimitive.long,
        )
        return decode(JsonObject(original + ("symbols" to JsonArray(merged)) + ("dexadapt" to JsonPrimitive(version))))
    }

    companion object {
        const val VERSION = 4
        private val pretty = Json { prettyPrint = true; prettyPrintIndent = "  " }

        fun fromJson(text: String): Spec = decode(Json.parseToJsonElement(text).jsonObject)

        fun fromYaml(text: String): Spec = decode(json(Load(LoadSettings.builder().build()).loadFromString(text)).jsonObject)

        /** 按扩展名选格式（`.json` 以外都按 YAML 读）。 */
        fun read(file: java.io.File): Spec = if (file.name.endsWith(".json")) fromJson(file.readText()) else fromYaml(file.readText())

        fun decode(root: JsonObject): Spec {
            val version = root["dexadapt"]?.let {
                it.jsonPrimitive.longOrNull ?: error("dexadapt 必须是整数版本")
            } ?: 1L
            require(version <= VERSION) { "spec 格式版本 $version 比这个 DexAdapt 新（支持到 $VERSION）" }
            val app = root["app"]?.jsonPrimitive?.contentOrNull
            val apps = root["apps"]?.jsonArray?.map { it.jsonPrimitive.content }.orEmpty()
            val items = root["symbols"]?.jsonArray ?: error("spec 里没有 symbols")
            val objects = items.map { it.jsonObject }
            require(version >= 2 || objects.none { it["method"]?.jsonObject?.get("variants") != null }) {
                "method.variants 需要 dexadapt: 2"
            }
            val contracts = objects.mapNotNull { o ->
                o["contract"]?.let { c -> o.getValue("id").jsonPrimitive.content to Json.decodeFromJsonElement(io.github.wzgrx.dexadapt.Contract.serializer(), c) }
            }.toMap()
            val symbols = SpecCodec.symbols(objects)
            val byId = symbols.associateBy { it.id }
            val multiSymbols = root["multiSymbols"]?.jsonArray?.map { SpecCodec.readMultiSymbol(it.jsonObject, byId) }.orEmpty()
            val coupledGroups = root["coupledGroups"]?.jsonArray?.map { SpecCodec.readCoupledGroup(it.jsonObject) }.orEmpty()
            val jointGroups = root["jointGroups"]?.jsonArray?.map { SpecCodec.readJointGroup(it.jsonObject, byId) }.orEmpty()
            val nativeSymbols = root["nativeSymbols"]?.jsonArray?.let(SpecCodec::readNativeSymbols).orEmpty()
            return Spec(
                app = app,
                catalog = Catalog(symbols, contracts, coupledGroups, multiSymbols, jointGroups),
                apps = apps,
                nativeSymbols = nativeSymbols,
            )
        }

        private fun plain(e: JsonElement): Any? = when (e) {
            is JsonNull -> null
            is JsonObject -> e.mapValuesTo(LinkedHashMap()) { plain(it.value) }
            is JsonArray -> e.map(::plain)
            is JsonPrimitive -> if (e.isString) e.content else e.booleanOrNull ?: e.longOrNull ?: e.doubleOrNull ?: e.content
        }

        private fun json(v: Any?): JsonElement = when (v) {
            null -> JsonNull
            is Map<*, *> -> JsonObject(v.entries.associate { (k, x) -> k.toString() to json(x) })
            is List<*> -> JsonArray(v.map(::json))
            is Boolean -> JsonPrimitive(v)
            is Double, is Float -> JsonPrimitive(v.toDouble())
            is Number -> JsonPrimitive(v.toLong())
            else -> JsonPrimitive(v.toString())
        }
    }
}

/** 符号 ⇄ JSON。只写非默认的字段，读的时候缺的字段取默认值。 */
internal object SpecCodec {
    private val compactJson = Json { encodeDefaults = false }

    /** 规范化紧凑 JSON 字符串，用于 [Catalog.fingerprint]，彻底脱离 Kotlin `data class.toString()`。 */
    fun canonicalSymbolJson(s: Symbol): String =
        compactJson.encodeToString(JsonElement.serializer(), canonicalize(symbol(s, includeBuildOverrides = true)))

    /** 剥离已知构建覆盖（`pins` / `absentIn`）后的规范化紧凑 JSON，用于 [Catalog.runtimeFingerprint]。 */
    fun canonicalRuntimeSymbolJson(s: Symbol): String =
        compactJson.encodeToString(JsonElement.serializer(), canonicalize(symbol(s, includeBuildOverrides = false)))

    fun canonicalMultiSymbolJson(ms: MultiSymbol): String =
        compactJson.encodeToString(JsonElement.serializer(), canonicalize(multiSymbol(ms, includeBuildOverrides = true)))

    fun canonicalRuntimeMultiSymbolJson(ms: MultiSymbol): String =
        compactJson.encodeToString(JsonElement.serializer(), canonicalize(multiSymbol(ms, includeBuildOverrides = false)))

    fun canonicalJointGroupJson(jg: JointGroup): String =
        compactJson.encodeToString(JsonElement.serializer(), canonicalize(jointGroup(jg)))

    private fun canonicalize(e: JsonElement): JsonElement = when (e) {
        is JsonObject -> JsonObject(e.entries.sortedBy { it.key }.associate { (k, v) -> k to canonicalize(v) })
        is JsonArray -> JsonArray(e.map(::canonicalize))
        else -> e
    }

    private fun typeV3(t: TypeRef?): Boolean = when (t) {
        is TypeRef.ReturnOf, is TypeRef.ParamOf, is TypeRef.OwnerOf, is TypeRef.FieldTypeOf -> true
        is TypeRef.SubtypeOf -> typeV3(t.base)
        is TypeRef.OneOf -> t.options.any(::typeV3)
        else -> false
    }

    private fun typeV4(t: TypeRef?): Boolean = when (t) {
        is TypeRef.OneOf, is TypeRef.SubtypeOf, is TypeRef.OuterOf, is TypeRef.HierarchyOf -> true
        else -> false
    }

    private fun shapeV3(sh: MethodShape): Boolean =
        sh.anyStrings.isNotEmpty() || sh.stringPrefixes.isNotEmpty() || sh.stringContains.isNotEmpty() ||
            sh.excludeStrings.isNotEmpty() || sh.excludeStringContains.isNotEmpty() ||
            sh.paramCount != null || sh.minParamCount != null || sh.paramsAt.isNotEmpty() ||
            sh.requiredModifiers != 0 || sh.forbiddenModifiers != 0 || sh.exactModifiers != null ||
            typeV3(sh.returns) || sh.params?.any(::typeV3) == true || sh.paramsAt.values.any(::typeV3)

    private fun shapeV4(sh: MethodShape): Boolean =
        sh.instructionSteps.isNotEmpty() || sh.minOpcodes != null || sh.maxOpcodes != null ||
            sh.includeSynthetic != null || sh.usesResources.isNotEmpty() ||
            typeV4(sh.returns) || sh.params?.any(::typeV4) == true || sh.paramsAt.values.any(::typeV4)

    fun usesV3Features(s: Symbol): Boolean {
        if (!s.channelScope.isDefault || s.allowCollisionWith.isNotEmpty()) return true
        return when (s) {
            is AliasSymbol -> true
            is ClassSymbol -> with(s.query) {
                anyStrings.isNotEmpty() || stringPrefixes.isNotEmpty() || stringContains.isNotEmpty() ||
                    excludeStrings.isNotEmpty() || excludeMethods.isNotEmpty() || excludeSuperclasses.isNotEmpty() ||
                    excludePackagePrefixes.isNotEmpty() || hasAncestor != null ||
                    requiredModifiers != 0 || forbiddenModifiers != 0 ||
                    typeV3(superclass) || typeV3(hasAncestor) || typeV3(samePackageAs) || typeV3(fieldOf) ||
                    interfaces.any(::typeV3) || fieldTypes.any(::typeV3) ||
                    excludeSuperclasses.any(::typeV3) ||
                    methods.any(::shapeV3) || excludeMethods.any(::shapeV3)
            }
            is MethodSymbol -> with(s.query) {
                excludeCalls.isNotEmpty() || excludeCallsExact.isNotEmpty() || excludeOwnerPrefixes.isNotEmpty() ||
                    noFieldRefs || searchHierarchy || readsFields.isNotEmpty() || writesFields.isNotEmpty() ||
                    typeV3(owner) || shapeV3(shape) || variants.any { shapeV3(it.shape) }
            }
            is FieldSymbol -> with(s.query) {
                searchHierarchy || requiredModifiers != 0 || forbiddenModifiers != 0 || typeV3(owner) || typeV3(type)
            }
        }
    }

    fun usesV4Features(s: Symbol): Boolean {
        if (s.internal) return true
        return when (s) {
            is AliasSymbol -> false
            is ClassSymbol -> with(s.query) {
                stringEndsWith.isNotEmpty() || excludeStringContains.isNotEmpty() ||
                    minMethods != null || maxMethods != null || minFields != null || maxFields != null ||
                    mergedClassHint ||
                    typeV4(superclass) || typeV4(hasAncestor) || typeV4(samePackageAs) || typeV4(fieldOf) ||
                    interfaces.any(::typeV4) || fieldTypes.any(::typeV4) || excludeSuperclasses.any(::typeV4) ||
                    methods.any(::shapeV4) || excludeMethods.any(::shapeV4)
            }
            is MethodSymbol -> with(s.query) {
                typeV4(owner) || shapeV4(shape) || variants.any { shapeV4(it.shape) }
            }
            is FieldSymbol -> with(s.query) {
                readIn.isNotEmpty() || writeIn.isNotEmpty() || annotations.isNotEmpty() || constantValue != null ||
                    typeV4(owner) || typeV4(type)
            }
        }
    }

    // ---- 写 ----

    fun symbol(
        s: Symbol,
        contract: io.github.wzgrx.dexadapt.Contract? = null,
        includeBuildOverrides: Boolean = true,
    ): JsonObject = obj {
        put("id", JsonPrimitive(s.id))
        when (s) {
            is ClassSymbol -> put("class", cls(s.query))
            is MethodSymbol -> put("method", method(s.query))
            is FieldSymbol -> put("field", field(s.query))
            is AliasSymbol -> put("alias", JsonPrimitive("$" + s.target.id))
        }
        if (includeBuildOverrides && s.pins.isNotEmpty()) put("pins", obj { s.pins.toSortedMap().forEach { (b, p) -> put(b, pin(p)) } })
        if (includeBuildOverrides && s.absentIn.isNotEmpty()) put("absentIn", strings(s.absentIn.sorted()))
        if (!s.channelScope.isDefault) {
            val sc = s.channelScope
            if (sc.channels.isNotEmpty()) put("channels", strings(sc.channels.sorted()))
            if (sc.absentInChannels.isNotEmpty()) put("absentInChannels", strings(sc.absentInChannels.sorted()))
            sc.minVersionCode?.let { put("minVersionCode", JsonPrimitive(it)) }
            sc.maxVersionCode?.let { put("maxVersionCode", JsonPrimitive(it)) }
        }
        if (s.allowCollisionWith.isNotEmpty()) put("allowCollisionWith", strings(s.allowCollisionWith.sorted()))
        if (s.internal) put("internal", JsonPrimitive(true))
        if (contract != null) put("contract", Json.encodeToJsonElement(io.github.wzgrx.dexadapt.Contract.serializer(), contract))
    }

    fun multiSymbol(ms: MultiSymbol, includeBuildOverrides: Boolean = true): JsonObject = obj {
        put("id", JsonPrimitive(ms.id))
        when (ms) {
            is MultiClassSymbol -> put("class", cls(ms.query))
            is MultiMethodSymbol -> put("method", method(ms.query))
        }
        if (ms.minMatches != 1) put("minMatches", JsonPrimitive(ms.minMatches))
        if (ms.maxMatches != Int.MAX_VALUE) put("maxMatches", JsonPrimitive(ms.maxMatches))
        if (includeBuildOverrides && ms.absentIn.isNotEmpty()) put("absentIn", strings(ms.absentIn.sorted()))
        if (!ms.channelScope.isDefault) {
            val sc = ms.channelScope
            if (sc.channels.isNotEmpty()) put("channels", strings(sc.channels.sorted()))
            if (sc.absentInChannels.isNotEmpty()) put("absentInChannels", strings(sc.absentInChannels.sorted()))
            sc.minVersionCode?.let { put("minVersionCode", JsonPrimitive(it)) }
            sc.maxVersionCode?.let { put("maxVersionCode", JsonPrimitive(it)) }
        }
    }

    fun coupledGroup(cg: CoupledGroup): JsonObject = obj {
        put("name", JsonPrimitive(cg.name))
        put("symbols", strings(cg.symbolIds))
    }

    fun jointGroup(jg: JointGroup): JsonObject = obj {
        put("id", JsonPrimitive(jg.id))
        put("members", strings(jg.members.map { "$" + it.id }))
        if (jg.maxDomainSize != 64) put("maxDomainSize", JsonPrimitive(jg.maxDomainSize))
        put("constraints", JsonArray(jg.constraints.map(::jointConstraint)))
    }

    private fun jointConstraint(c: JointConstraint): JsonObject = obj {
        when (c) {
            is JointConstraint.PairFieldOf -> {
                put("kind", JsonPrimitive("pairFieldOf"))
                put("holder", JsonPrimitive("$" + c.holder.id))
                put("fieldType", JsonPrimitive("$" + c.fieldType.id))
            }
            is JointConstraint.PairCalls -> {
                put("kind", JsonPrimitive("pairCalls"))
                put("caller", JsonPrimitive("$" + c.caller.id))
                put("callee", JsonPrimitive("$" + c.callee.id))
            }
            is JointConstraint.SamePackage -> {
                put("kind", JsonPrimitive("samePackage"))
                put("a", JsonPrimitive("$" + c.a.id))
                put("b", JsonPrimitive("$" + c.b.id))
            }
            is JointConstraint.DistinctTargets -> {
                put("kind", JsonPrimitive("distinctTargets"))
                put("a", JsonPrimitive("$" + c.a.id))
                put("b", JsonPrimitive("$" + c.b.id))
            }
            is JointConstraint.SubtypeOf -> {
                put("kind", JsonPrimitive("subtypeOf"))
                put("sub", JsonPrimitive("$" + c.sub.id))
                put("sup", JsonPrimitive("$" + c.sup.id))
            }
            is JointConstraint.MemberOf -> {
                put("kind", JsonPrimitive("memberOf"))
                put("owner", JsonPrimitive("$" + c.owner.id))
                put("method", JsonPrimitive("$" + c.method.id))
                if (c.searchHierarchy) put("searchHierarchy", JsonPrimitive(true))
            }
            is JointConstraint.FieldMemberOf -> {
                put("kind", JsonPrimitive("fieldMemberOf"))
                put("owner", JsonPrimitive("$" + c.owner.id))
                put("field", JsonPrimitive("$" + c.field.id))
                if (c.searchHierarchy) put("searchHierarchy", JsonPrimitive(true))
            }
            is JointConstraint.UsesField -> {
                put("kind", JsonPrimitive("usesField"))
                put("method", JsonPrimitive("$" + c.method.id))
                put("field", JsonPrimitive("$" + c.field.id))
                if (c.access != FieldAccess.ANY) put("access", JsonPrimitive(c.access.name))
            }
            is JointConstraint.InstantiatedIn -> {
                put("kind", JsonPrimitive("instantiatedIn"))
                put("created", JsonPrimitive("$" + c.created.id))
                put("creator", JsonPrimitive("$" + c.creator.id))
            }
        }
    }

    private fun type(t: TypeRef): String = when (t) {
        is TypeRef.Exact -> t.name
        is TypeRef.Of -> "$" + t.symbol.id
        is TypeRef.SuperOf -> "super($" + t.symbol.id + ")"
        is TypeRef.ReturnOf -> "ret($" + t.symbol.id + ")"
        is TypeRef.ParamOf -> "param($" + t.symbol.id + "," + t.index + ")"
        is TypeRef.OwnerOf -> "owner($" + t.symbol.id + ")"
        is TypeRef.FieldTypeOf -> "fieldType($" + t.symbol.id + ")"
        is TypeRef.OneOf -> "oneOf(" + t.options.joinToString("|", transform = ::type) + ")"
        is TypeRef.SubtypeOf -> "subtype(" + type(t.base) + ")"
        is TypeRef.OuterOf -> "outer($" + t.symbol.id + ")"
        is TypeRef.HierarchyOf -> "hierarchy($" + t.symbol.id + ")"
        TypeRef.Any -> "*"
    }

    private fun strings(list: Collection<String>) = JsonArray(list.map(::JsonPrimitive))
    private fun refs(list: List<Symbol>) = strings(list.map { "$" + it.id })

    private fun MutableMap<String, JsonElement>.opt(key: String, v: JsonElement?) { if (v != null) put(key, v) }
    private fun obj(block: MutableMap<String, JsonElement>.() -> Unit) = JsonObject(LinkedHashMap<String, JsonElement>().apply(block))

    private fun cls(q: ClassQuery) = obj {
        opt("name", q.name?.let(::JsonPrimitive))
        opt("packagePrefix", q.packagePrefix?.let(::JsonPrimitive))
        opt("superclass", q.superclass?.let { JsonPrimitive(type(it)) })
        if (q.interfaces.isNotEmpty()) put("interfaces", strings(q.interfaces.map(::type)))
        if (q.strings.isNotEmpty()) put("strings", strings(q.strings))
        if (q.anyStrings.isNotEmpty()) put("anyStrings", strings(q.anyStrings))
        if (q.stringPrefixes.isNotEmpty()) put("stringPrefixes", strings(q.stringPrefixes))
        if (q.stringContains.isNotEmpty()) put("stringContains", strings(q.stringContains))
        if (q.stringEndsWith.isNotEmpty()) put("stringEndsWith", strings(q.stringEndsWith))
        if (q.excludeStrings.isNotEmpty()) put("excludeStrings", strings(q.excludeStrings))
        if (q.excludeStringContains.isNotEmpty()) put("excludeStringContains", strings(q.excludeStringContains))
        if (q.fieldTypes.isNotEmpty()) put("fieldTypes", strings(q.fieldTypes.map(::type)))
        if (q.fieldNames.isNotEmpty()) put("fieldNames", strings(q.fieldNames))
        if (q.methods.isNotEmpty()) put("methods", JsonArray(q.methods.map(::shape)))
        if (q.excludeMethods.isNotEmpty()) put("excludeMethods", JsonArray(q.excludeMethods.map(::shape)))
        if (q.excludeSuperclasses.isNotEmpty()) put("excludeSuperclasses", strings(q.excludeSuperclasses.map(::type)))
        if (q.excludePackagePrefixes.isNotEmpty()) put("excludePackagePrefixes", strings(q.excludePackagePrefixes))
        opt("hasAncestor", q.hasAncestor?.let { JsonPrimitive(type(it)) })
        opt("interface", q.isInterface?.let(::JsonPrimitive))
        opt("abstract", q.isAbstract?.let(::JsonPrimitive))
        if (q.requiredModifiers != 0) put("requiredModifiers", JsonPrimitive(q.requiredModifiers))
        if (q.forbiddenModifiers != 0) put("forbiddenModifiers", JsonPrimitive(q.forbiddenModifiers))
        opt("minMethods", q.minMethods?.let(::JsonPrimitive))
        opt("maxMethods", q.maxMethods?.let(::JsonPrimitive))
        opt("minFields", q.minFields?.let(::JsonPrimitive))
        opt("maxFields", q.maxFields?.let(::JsonPrimitive))
        if (q.mergedClassHint) put("mergedClassHint", JsonPrimitive(true))
        opt("samePackageAs", q.samePackageAs?.let { JsonPrimitive(type(it)) })
        opt("fieldOf", q.fieldOf?.let { JsonPrimitive(type(it)) })
        if (q.instantiatedIn.isNotEmpty()) put("instantiatedIn", refs(q.instantiatedIn))
        if (q.declares.isNotEmpty()) put("declares", refs(q.declares))
        opt("sourceFile", q.sourceFile?.let(::JsonPrimitive))
        if (q.annotations.isNotEmpty()) put("annotations", strings(q.annotations))
    }

    private fun instructionStep(st: InstructionStep): JsonObject = obj {
        opt("opcode", st.opcode?.let(::JsonPrimitive))
        opt("string", st.string?.let(::JsonPrimitive))
        opt("stringContains", st.stringContains?.let(::JsonPrimitive))
        opt("number", st.number?.let(::JsonPrimitive))
        opt("callExact", st.callExact?.let(::JsonPrimitive))
        opt("callSymbol", st.callSymbol?.let { JsonPrimitive("$" + it.id) })
        opt("fieldSymbol", st.fieldSymbol?.let { JsonPrimitive("$" + it.id) })
        opt("fieldAccess", st.fieldAccess?.let { JsonPrimitive(it.name) })
        opt("maxGap", st.maxGap?.let(::JsonPrimitive))
    }

    private fun shape(s: MethodShape) = obj { shapeInto(s) }

    private fun MutableMap<String, JsonElement>.shapeInto(s: MethodShape) {
        opt("name", s.name?.let(::JsonPrimitive))
        opt("params", s.params?.let { p -> strings(p.map(::type)) })
        opt("returns", s.returns?.let { JsonPrimitive(type(it)) })
        if (s.strings.isNotEmpty()) put("strings", strings(s.strings))
        if (s.anyStrings.isNotEmpty()) put("anyStrings", strings(s.anyStrings))
        if (s.stringPrefixes.isNotEmpty()) put("stringPrefixes", strings(s.stringPrefixes))
        if (s.stringContains.isNotEmpty()) put("stringContains", strings(s.stringContains))
        if (s.excludeStrings.isNotEmpty()) put("excludeStrings", strings(s.excludeStrings))
        if (s.excludeStringContains.isNotEmpty()) put("excludeStringContains", strings(s.excludeStringContains))
        opt("static", s.isStatic?.let(::JsonPrimitive))
        if (s.numbers.isNotEmpty()) put("numbers", JsonArray(s.numbers.map(::JsonPrimitive)))
        if (s.annotations.isNotEmpty()) put("annotations", strings(s.annotations))
        if (s.opcodes.isNotEmpty()) put("opcodes", strings(s.opcodes))
        opt("paramCount", s.paramCount?.let(::JsonPrimitive))
        opt("minParamCount", s.minParamCount?.let(::JsonPrimitive))
        if (s.paramsAt.isNotEmpty()) put("paramsAt", obj {
            s.paramsAt.entries.sortedBy { it.key }.forEach { (idx, t) -> put(idx.toString(), JsonPrimitive(type(t))) }
        })
        if (s.requiredModifiers != 0) put("requiredModifiers", JsonPrimitive(s.requiredModifiers))
        if (s.forbiddenModifiers != 0) put("forbiddenModifiers", JsonPrimitive(s.forbiddenModifiers))
        opt("exactModifiers", s.exactModifiers?.let(::JsonPrimitive))
        if (s.instructionSteps.isNotEmpty()) put("instructionSteps", JsonArray(s.instructionSteps.map(::instructionStep)))
        opt("minOpcodes", s.minOpcodes?.let(::JsonPrimitive))
        opt("maxOpcodes", s.maxOpcodes?.let(::JsonPrimitive))
        opt("includeSynthetic", s.includeSynthetic?.let(::JsonPrimitive))
        if (s.usesResources.isNotEmpty()) put("usesResources", strings(s.usesResources))
    }

    private fun method(q: MethodQuery) = obj {
        opt("owner", q.owner?.let { JsonPrimitive(type(it)) })
        opt("packagePrefix", q.packagePrefix?.let(::JsonPrimitive))
        shapeInto(q.shape)
        if (q.variants.isNotEmpty()) put("variants", JsonArray(q.variants.map { v -> obj {
            shapeInto(v.shape)
            if (v.builds.isNotEmpty()) put("builds", strings(v.builds.sorted()))
            if (v.dexSha256.isNotEmpty()) put("dexSha256", strings(v.dexSha256.sorted()))
        } }))
        if (q.calls.isNotEmpty()) put("calls", refs(q.calls))
        if (q.callsExact.isNotEmpty()) put("callsExact", strings(q.callsExact))
        if (q.excludeCalls.isNotEmpty()) put("excludeCalls", refs(q.excludeCalls))
        if (q.excludeCallsExact.isNotEmpty()) put("excludeCallsExact", strings(q.excludeCallsExact))
        if (q.excludeOwnerPrefixes.isNotEmpty()) put("excludeOwnerPrefixes", strings(q.excludeOwnerPrefixes))
        if (q.usesFields.isNotEmpty()) put("usesFields", refs(q.usesFields))
        if (q.readsFields.isNotEmpty()) put("readsFields", refs(q.readsFields))
        if (q.writesFields.isNotEmpty()) put("writesFields", refs(q.writesFields))
        if (q.onlyTheseFields) put("onlyTheseFields", JsonPrimitive(true))
        if (q.noFieldRefs) put("noFieldRefs", JsonPrimitive(true))
        if (q.searchHierarchy) put("searchHierarchy", JsonPrimitive(true))
        if (q.excludes.isNotEmpty()) put("excludes", refs(q.excludes))
        if (q.calledBy.isNotEmpty()) put("calledBy", refs(q.calledBy))
    }

    private fun field(q: FieldQuery) = obj {
        put("owner", JsonPrimitive(type(q.owner)))
        opt("name", q.name?.let(::JsonPrimitive))
        opt("type", q.type?.let { JsonPrimitive(type(it)) })
        opt("static", q.isStatic?.let(::JsonPrimitive))
        if (q.accessedIn.isNotEmpty()) put("accessedIn", refs(q.accessedIn))
        if (q.readIn.isNotEmpty()) put("readIn", refs(q.readIn))
        if (q.writeIn.isNotEmpty()) put("writeIn", refs(q.writeIn))
        if (q.annotations.isNotEmpty()) put("annotations", strings(q.annotations))
        opt("constantValue", q.constantValue?.let(::JsonPrimitive))
        if (q.searchHierarchy) put("searchHierarchy", JsonPrimitive(true))
        if (q.requiredModifiers != 0) put("requiredModifiers", JsonPrimitive(q.requiredModifiers))
        if (q.forbiddenModifiers != 0) put("forbiddenModifiers", JsonPrimitive(q.forbiddenModifiers))
    }

    private fun pin(p: Pin) = obj {
        when (p) {
            is Pin.Class -> put("class", JsonPrimitive(p.name))
            is Pin.Method -> put("method", JsonPrimitive("${p.owner}#${p.name}(${p.params.joinToString(",")})"))
            is Pin.Field -> put("field", JsonPrimitive("${p.owner}#${p.name}"))
        }
    }

    // ---- 读 ----

    private val VARIANT_KEYS = setOf(
        "name", "params", "returns", "strings", "anyStrings", "stringPrefixes", "stringContains",
        "excludeStrings", "excludeStringContains", "static", "numbers", "annotations", "opcodes",
        "paramCount", "minParamCount", "paramsAt", "requiredModifiers", "forbiddenModifiers", "exactModifiers",
        "instructionSteps", "minOpcodes", "maxOpcodes", "includeSynthetic", "usesResources",
        "builds", "dexSha256",
    )

    /** 按顶层分隔符切分（忽略嵌套圆括号内部的分隔符），用于解析 `oneOf(a|b|subtype(c))`。 */
    private fun splitTopLevel(text: String, sep: Char): List<String> {
        val out = ArrayList<String>()
        var depth = 0
        var start = 0
        for (i in text.indices) {
            when (text[i]) {
                '(' -> depth++
                ')' -> depth--
                sep -> if (depth == 0) {
                    out += text.substring(start, i).trim()
                    start = i + 1
                }
            }
        }
        out += text.substring(start).trim()
        return out.filter { it.isNotEmpty() }
    }

    private fun parseTypeRef(id: String, s: String, ref: (String) -> Symbol): TypeRef {
        val trimmed = s.trim()
        return when {
            trimmed == "*" -> TypeRef.Any
            trimmed.startsWith("oneOf(") && trimmed.endsWith(")") -> {
                val inner = trimmed.removePrefix("oneOf(").removeSuffix(")")
                val parts = splitTopLevel(inner, '|')
                require(parts.isNotEmpty()) { "$id: empty oneOf TypeRef $s" }
                TypeRef.OneOf(parts.map { parseTypeRef(id, it, ref) })
            }
            trimmed.startsWith("subtype(") && trimmed.endsWith(")") ->
                TypeRef.SubtypeOf(parseTypeRef(id, trimmed.removePrefix("subtype(").removeSuffix(")"), ref))
            trimmed.startsWith("outer($") && trimmed.endsWith(")") ->
                TypeRef.OuterOf(ref(trimmed.removePrefix("outer(").removeSuffix(")")) as ClassSymbol)
            trimmed.startsWith("hierarchy($") && trimmed.endsWith(")") ->
                TypeRef.HierarchyOf(ref(trimmed.removePrefix("hierarchy(").removeSuffix(")")) as ClassSymbol)
            trimmed.startsWith("super($") && trimmed.endsWith(")") ->
                TypeRef.SuperOf(ref(trimmed.removePrefix("super(").removeSuffix(")")) as ClassSymbol)
            trimmed.startsWith("ret($") && trimmed.endsWith(")") ->
                TypeRef.ReturnOf(ref(trimmed.removePrefix("ret(").removeSuffix(")")) as MethodSymbol)
            trimmed.startsWith("param($") && trimmed.endsWith(")") -> {
                val inner = trimmed.removePrefix("param(").removeSuffix(")")
                val symRef = inner.substringBefore(',').trim()
                val idx = inner.substringAfter(',').trim().toIntOrNull() ?: error("$id: bad param TypeRef $s")
                TypeRef.ParamOf(ref(symRef) as MethodSymbol, idx)
            }
            trimmed.startsWith("owner($") && trimmed.endsWith(")") ->
                TypeRef.OwnerOf(ref(trimmed.removePrefix("owner(").removeSuffix(")")))
            trimmed.startsWith("fieldType($") && trimmed.endsWith(")") ->
                TypeRef.FieldTypeOf(ref(trimmed.removePrefix("fieldType(").removeSuffix(")")) as FieldSymbol)
            trimmed.startsWith("$") -> TypeRef.Of(ref(trimmed) as ClassSymbol)
            else -> TypeRef.Exact(trimmed)
        }
    }

    private fun JsonObject.str(k: String) = this[k]?.jsonPrimitive?.contentOrNull
    private fun JsonObject.bool(k: String) = this[k]?.jsonPrimitive?.booleanOrNull
    private fun JsonObject.intVal(k: String) = this[k]?.jsonPrimitive?.intOrNull
    private fun JsonObject.longVal(k: String) = this[k]?.jsonPrimitive?.longOrNull
    private fun JsonObject.list(k: String) = this[k]?.jsonArray?.map { it.jsonPrimitive.content }.orEmpty()

    private fun readStep(id: String, o: JsonObject, ref: (String) -> Symbol): InstructionStep = InstructionStep(
        opcode = o.str("opcode"),
        string = o.str("string"),
        stringContains = o.str("stringContains"),
        number = o.longVal("number"),
        callExact = o.str("callExact"),
        callSymbol = o.str("callSymbol")?.let { ref(it) as MethodSymbol },
        fieldSymbol = o.str("fieldSymbol")?.let { ref(it) as FieldSymbol },
        fieldAccess = o.str("fieldAccess")?.let { raw ->
            FieldAccess.entries.firstOrNull { it.name.equals(raw, ignoreCase = true) }
                ?: error("$id: bad fieldAccess $raw")
        },
        maxGap = o.intVal("maxGap"),
    )

    private fun readShape(id: String, o: JsonObject, ref: (String) -> Symbol): MethodShape {
        fun typ(s: String) = parseTypeRef(id, s, ref)
        return MethodShape(
            name = o.str("name"),
            params = o["params"]?.jsonArray?.map { typ(it.jsonPrimitive.content) },
            returns = o.str("returns")?.let(::typ),
            strings = o.list("strings"),
            isStatic = o.bool("static"),
            numbers = o["numbers"]?.jsonArray?.map { it.jsonPrimitive.longOrNull ?: error("$id: numbers must be integers") }.orEmpty(),
            annotations = o.list("annotations"),
            opcodes = o.list("opcodes"),
            anyStrings = o.list("anyStrings"),
            stringPrefixes = o.list("stringPrefixes"),
            stringContains = o.list("stringContains"),
            excludeStrings = o.list("excludeStrings"),
            excludeStringContains = o.list("excludeStringContains"),
            paramCount = o.intVal("paramCount"),
            minParamCount = o.intVal("minParamCount"),
            paramsAt = o["paramsAt"]?.jsonObject?.entries?.associate { (k, v) ->
                (k.toIntOrNull() ?: error("$id: paramsAt key must be int, got $k")) to typ(v.jsonPrimitive.content)
            }.orEmpty(),
            requiredModifiers = o.intVal("requiredModifiers") ?: 0,
            forbiddenModifiers = o.intVal("forbiddenModifiers") ?: 0,
            exactModifiers = o.intVal("exactModifiers"),
            instructionSteps = o["instructionSteps"]?.jsonArray?.map { readStep(id, it.jsonObject, ref) }.orEmpty(),
            minOpcodes = o.intVal("minOpcodes"),
            maxOpcodes = o.intVal("maxOpcodes"),
            includeSynthetic = o.bool("includeSynthetic"),
            usesResources = o.list("usesResources"),
        )
    }

    private fun readClassQuery(id: String, q: JsonObject, ref: (String) -> Symbol): ClassQuery {
        fun typ(s: String) = parseTypeRef(id, s, ref)
        fun methods(k: String) = q.list(k).map { ref(it) as MethodSymbol }
        return ClassQuery(
            name = q.str("name"), packagePrefix = q.str("packagePrefix"), superclass = q.str("superclass")?.let(::typ),
            interfaces = q.list("interfaces").map(::typ), strings = q.list("strings"), fieldTypes = q.list("fieldTypes").map(::typ),
            fieldNames = q.list("fieldNames"), methods = q["methods"]?.jsonArray?.map { readShape(id, it.jsonObject, ref) }.orEmpty(),
            isInterface = q.bool("interface"), isAbstract = q.bool("abstract"), samePackageAs = q.str("samePackageAs")?.let(::typ),
            fieldOf = q.str("fieldOf")?.let(::typ), instantiatedIn = methods("instantiatedIn"), declares = methods("declares"),
            sourceFile = q.str("sourceFile"), annotations = q.list("annotations"),
            anyStrings = q.list("anyStrings"), stringPrefixes = q.list("stringPrefixes"), stringContains = q.list("stringContains"),
            stringEndsWith = q.list("stringEndsWith"),
            excludeStrings = q.list("excludeStrings"),
            excludeStringContains = q.list("excludeStringContains"),
            excludeMethods = q["excludeMethods"]?.jsonArray?.map { readShape(id, it.jsonObject, ref) }.orEmpty(),
            excludeSuperclasses = q.list("excludeSuperclasses").map(::typ),
            excludePackagePrefixes = q.list("excludePackagePrefixes"),
            hasAncestor = q.str("hasAncestor")?.let(::typ),
            requiredModifiers = q.intVal("requiredModifiers") ?: 0,
            forbiddenModifiers = q.intVal("forbiddenModifiers") ?: 0,
            minMethods = q.intVal("minMethods"),
            maxMethods = q.intVal("maxMethods"),
            minFields = q.intVal("minFields"),
            maxFields = q.intVal("maxFields"),
            mergedClassHint = q.bool("mergedClassHint") == true,
        )
    }

    private fun readMethodQuery(id: String, q: JsonObject, ref: (String) -> Symbol): MethodQuery {
        fun typ(s: String) = parseTypeRef(id, s, ref)
        fun methods(k: String) = q.list(k).map { ref(it) as MethodSymbol }
        fun fields(k: String) = q.list(k).map { ref(it) as FieldSymbol }
        return MethodQuery(
            owner = q.str("owner")?.let(::typ), packagePrefix = q.str("packagePrefix"), shape = readShape(id, q, ref),
            calls = methods("calls"), callsExact = q.list("callsExact"),
            usesFields = fields("usesFields"), onlyTheseFields = q.bool("onlyTheseFields") == true,
            excludes = methods("excludes"), calledBy = methods("calledBy"),
            variants = q["variants"]?.jsonArray?.map { item ->
                val variant = item.jsonObject
                val unknown = variant.keys - VARIANT_KEYS
                require(unknown.isEmpty()) { "$id: unsupported method variant keys: $unknown" }
                MethodVariant(readShape(id, variant, ref), variant.list("builds").toSet(), variant.list("dexSha256").toSet())
            }.orEmpty(),
            excludeCalls = methods("excludeCalls"),
            excludeCallsExact = q.list("excludeCallsExact"),
            excludeOwnerPrefixes = q.list("excludeOwnerPrefixes"),
            noFieldRefs = q.bool("noFieldRefs") == true,
            searchHierarchy = q.bool("searchHierarchy") == true,
            readsFields = fields("readsFields"),
            writesFields = fields("writesFields"),
        )
    }

    fun symbols(items: List<JsonObject>): List<Symbol> {
        val byId = LinkedHashMap<String, JsonObject>()
        for (o in items) {
            val id = o["id"]?.jsonPrimitive?.contentOrNull ?: error("symbol without id: $o")
            require(byId.put(id, o) == null) { "duplicate symbol id $id" }
        }
        val built = HashMap<String, Symbol>()
        val building = LinkedHashSet<String>()

        fun build(id: String): Symbol {
            built[id]?.let { return it }
            val o = byId[id] ?: error("reference to unknown symbol \$$id")
            require(building.add(id)) { "dependency cycle: " + (building.dropWhile { it != id } + id).joinToString(" -> ") }
            fun ref(s: String): Symbol = build(s.removePrefix("$").also { require(s.startsWith("$")) { "$id: expected \$id, got $s" } })
            fun typ(s: String): TypeRef = parseTypeRef(id, s, ::ref)
            val symbol: Symbol = when {
                "alias" in o -> AliasSymbol(id, ref(o.getValue("alias").jsonPrimitive.content))
                "class" in o -> ClassSymbol(id, readClassQuery(id, o.getValue("class").jsonObject, ::ref))
                "method" in o -> MethodSymbol(id, readMethodQuery(id, o.getValue("method").jsonObject, ::ref))
                "field" in o -> o.getValue("field").jsonObject.let { q ->
                    FieldSymbol(
                        id,
                        FieldQuery(
                            owner = typ(q.str("owner") ?: error("$id: field needs an owner")), name = q.str("name"),
                            type = q.str("type")?.let(::typ), isStatic = q.bool("static"),
                            accessedIn = q.list("accessedIn").map { ref(it) as MethodSymbol },
                            searchHierarchy = q.bool("searchHierarchy") == true,
                            requiredModifiers = q.intVal("requiredModifiers") ?: 0,
                            forbiddenModifiers = q.intVal("forbiddenModifiers") ?: 0,
                            readIn = q.list("readIn").map { ref(it) as MethodSymbol },
                            writeIn = q.list("writeIn").map { ref(it) as MethodSymbol },
                            annotations = q.list("annotations"),
                            constantValue = q.str("constantValue"),
                        ),
                    )
                }
                else -> error("$id: needs one of class / method / field / alias")
            }
            o["pins"]?.jsonObject?.forEach { (build, p) -> val _ = symbol.pin(build, readPin(id, p.jsonObject)) }
            o["absentIn"]?.jsonArray?.let { a -> val _ = symbol.absentIn(*a.map { it.jsonPrimitive.content }.toTypedArray()) }
            val scope = ChannelScope(
                channels = o.list("channels").toSet(),
                absentInChannels = o.list("absentInChannels").toSet(),
                minVersionCode = o.longVal("minVersionCode"),
                maxVersionCode = o.longVal("maxVersionCode"),
            )
            if (!scope.isDefault) {
                val _ = symbol.channelScope(scope)
            }
            o.list("allowCollisionWith").takeIf { it.isNotEmpty() }?.let { val _ = symbol.allowCollisionWith(*it.toTypedArray()) }
            if (o.bool("internal") == true) {
                val _ = symbol.internal(true)
            }
            val _ = building.remove(id)
            built[id] = symbol
            return symbol
        }
        return byId.keys.map(::build)
    }

    fun readMultiSymbol(o: JsonObject, byId: Map<String, Symbol>): MultiSymbol {
        val id = o.str("id") ?: error("multiSymbol without id: $o")
        fun ref(s: String): Symbol {
            require(s.startsWith("$")) { "$id: expected \$id, got $s" }
            val targetId = s.removePrefix("$")
            return byId[targetId] ?: error("reference to unknown symbol \$$targetId")
        }
        val minMatches = o.intVal("minMatches") ?: 1
        val maxMatches = o.intVal("maxMatches") ?: Int.MAX_VALUE
        val ms: MultiSymbol = when {
            "class" in o -> MultiClassSymbol(id, readClassQuery(id, o.getValue("class").jsonObject, ::ref), minMatches, maxMatches)
            "method" in o -> MultiMethodSymbol(id, readMethodQuery(id, o.getValue("method").jsonObject, ::ref), minMatches, maxMatches)
            else -> error("$id: multiSymbol needs class or method")
        }
        o["absentIn"]?.jsonArray?.let { a -> val _ = ms.absentIn(*a.map { it.jsonPrimitive.content }.toTypedArray()) }
        val scope = ChannelScope(
            channels = o.list("channels").toSet(),
            absentInChannels = o.list("absentInChannels").toSet(),
            minVersionCode = o.longVal("minVersionCode"),
            maxVersionCode = o.longVal("maxVersionCode"),
        )
        if (!scope.isDefault) {
            val _ = ms.channelScope(scope)
        }
        return ms
    }

    fun readCoupledGroup(o: JsonObject): CoupledGroup = CoupledGroup(
        name = o.str("name") ?: error("coupledGroup without name: $o"),
        symbolIds = o.list("symbols"),
    )

    fun readJointGroup(o: JsonObject, byId: Map<String, Symbol>): JointGroup {
        val id = o.str("id") ?: error("jointGroup without id: $o")
        fun ref(s: String): Symbol {
            require(s.startsWith("$")) { "$id: expected \$id, got $s" }
            val targetId = s.removePrefix("$")
            return byId[targetId] ?: error("reference to unknown symbol \$$targetId")
        }
        val members = o.list("members").map(::ref)
        val maxDomain = o.intVal("maxDomainSize") ?: 64
        val constraints = o["constraints"]?.jsonArray?.map { el ->
            val c = el.jsonObject
            when (val kind = c.str("kind")) {
                "pairFieldOf" -> JointConstraint.PairFieldOf(
                    ref(c.str("holder") ?: error("$id: missing holder")) as ClassSymbol,
                    ref(c.str("fieldType") ?: error("$id: missing fieldType")) as ClassSymbol,
                )
                "pairCalls" -> JointConstraint.PairCalls(
                    ref(c.str("caller") ?: error("$id: missing caller")) as MethodSymbol,
                    ref(c.str("callee") ?: error("$id: missing callee")) as MethodSymbol,
                )
                "samePackage" -> JointConstraint.SamePackage(
                    ref(c.str("a") ?: error("$id: missing a")) as ClassSymbol,
                    ref(c.str("b") ?: error("$id: missing b")) as ClassSymbol,
                )
                "distinctTargets" -> JointConstraint.DistinctTargets(
                    ref(c.str("a") ?: error("$id: missing a")),
                    ref(c.str("b") ?: error("$id: missing b")),
                )
                "subtypeOf" -> JointConstraint.SubtypeOf(
                    ref(c.str("sub") ?: error("$id: missing sub")) as ClassSymbol,
                    ref(c.str("sup") ?: error("$id: missing sup")) as ClassSymbol,
                )
                "memberOf" -> JointConstraint.MemberOf(
                    ref(c.str("owner") ?: error("$id: missing owner")) as ClassSymbol,
                    ref(c.str("method") ?: error("$id: missing method")) as MethodSymbol,
                    searchHierarchy = c.bool("searchHierarchy") == true,
                )
                "fieldMemberOf" -> JointConstraint.FieldMemberOf(
                    ref(c.str("owner") ?: error("$id: missing owner")) as ClassSymbol,
                    ref(c.str("field") ?: error("$id: missing field")) as FieldSymbol,
                    searchHierarchy = c.bool("searchHierarchy") == true,
                )
                "usesField" -> JointConstraint.UsesField(
                    ref(c.str("method") ?: error("$id: missing method")) as MethodSymbol,
                    ref(c.str("field") ?: error("$id: missing field")) as FieldSymbol,
                    access = c.str("access")?.let { raw ->
                        FieldAccess.entries.firstOrNull { it.name.equals(raw, ignoreCase = true) }
                            ?: error("$id: bad fieldAccess $raw")
                    } ?: FieldAccess.ANY,
                )
                "instantiatedIn" -> JointConstraint.InstantiatedIn(
                    ref(c.str("created") ?: error("$id: missing created")) as ClassSymbol,
                    ref(c.str("creator") ?: error("$id: missing creator")) as MethodSymbol,
                )
                else -> error("$id: unsupported joint constraint kind=$kind")
            }
        }.orEmpty()
        return JointGroup(id, members, constraints, maxDomain)
    }

    fun nativeSymbol(ns: NativeSymbol): JsonObject = buildJsonObject {
        put("id", JsonPrimitive(ns.id))
        put("native", compactJson.encodeToJsonElement(NativeQuery.serializer(), ns.query))
    }

    fun readNativeSymbols(items: JsonArray): List<NativeSymbol> {
        val seen = HashSet<String>(items.size)
        return items.map { el ->
            val o = el.jsonObject
            val id = o.str("id")?.takeIf { it.isNotBlank() } ?: error("nativeSymbol without id: $o")
            require(seen.add(id)) { "duplicate nativeSymbol id $id" }
            val queryObj = o["native"]?.jsonObject ?: if ("library" in o) {
                JsonObject(o.filterKeys { it != "id" })
            } else {
                error("$id: nativeSymbol needs native object")
            }
            val query = compactJson.decodeFromJsonElement(NativeQuery.serializer(), queryObj)
            NativeSymbol(id, query)
        }
    }

    private fun readPin(id: String, o: JsonObject): Pin {
        o["class"]?.jsonPrimitive?.content?.let { return Pin.Class(it) }
        o["field"]?.jsonPrimitive?.content?.let { return Pin.Field(it.substringBefore('#'), it.substringAfter('#')) }
        o["method"]?.jsonPrimitive?.content?.let { m ->
            val owner = m.substringBefore('#')
            val name = m.substringAfter('#').substringBefore('(')
            val params = m.substringAfter('(').substringBefore(')').split(',').filter { it.isNotEmpty() }
            return Pin.Method(owner, name, params)
        }
        error("$id: bad pin $o")
    }
}
