package io.github.wzgrx.dexadapt

/**
 * A type in a query: either a fixed JVM name (`java.lang.String`, `int`, `java.util.List`)
 * or another symbol that is resolved first.
 */
sealed interface TypeRef {
    data class Exact(val name: String) : TypeRef
    data class Of(val symbol: ClassSymbol) : TypeRef
    /** Matches any type; for obfuscated parameters next to a stable one. */
    data object Any : TypeRef

    /** The direct superclass of another class symbol (for members declared on an obfuscated base). */
    data class SuperOf(val symbol: ClassSymbol) : TypeRef

    /** Resolved return type of another method symbol. */
    data class ReturnOf(val symbol: MethodSymbol) : TypeRef

    /** Resolved parameter type at [index] of another method symbol. */
    data class ParamOf(val symbol: MethodSymbol, val index: Int) : TypeRef {
        init {
            require(index >= 0) { "ParamOf index must be >= 0: $index" }
        }
    }

    /** Resolved declaring owner class of a method/field symbol (or the class itself for a ClassSymbol). */
    data class OwnerOf(val symbol: Symbol) : TypeRef

    /** Resolved field type of another field symbol. */
    data class FieldTypeOf(val symbol: FieldSymbol) : TypeRef
}

fun type(name: String): TypeRef = TypeRef.Exact(name)

/**
 * 渠道与版本适用范围（多渠道一等建模）：声明符号仅存在于特定渠道或特定版本区间，
 * 解析期自动把不适用的渠道/版本归入 `absent`（四态守恒，不算缺失）。
 */
data class ChannelScope(
    /** 仅在这些渠道存在（空集表示全渠道适用）；比较时大小写不敏感。 */
    val channels: Set<String> = emptySet(),
    /** 明确在这些渠道不存在（例如 Play 版砍掉的国内功能）；比较时大小写不敏感。 */
    val absentInChannels: Set<String> = emptySet(),
    /** 最小适用 versionCode（含），null 表示不限。 */
    val minVersionCode: Long? = null,
    /** 最大适用 versionCode（含），null 表示不限。 */
    val maxVersionCode: Long? = null,
) {
    init {
        require(channels.none(String::isBlank)) { "ChannelScope.channels contains blank entry" }
        require(absentInChannels.none(String::isBlank)) { "ChannelScope.absentInChannels contains blank entry" }
        if (minVersionCode != null && maxVersionCode != null) {
            require(minVersionCode <= maxVersionCode) { "minVersionCode ($minVersionCode) > maxVersionCode ($maxVersionCode)" }
        }
    }

    val isDefault: Boolean
        get() = channels.isEmpty() && absentInChannels.isEmpty() && minVersionCode == null && maxVersionCode == null

    /** 判断当前渠道与版本码是否在适用范围内。 */
    fun appliesTo(channel: String?, versionCode: Long?): Boolean {
        if (versionCode != null) {
            if (minVersionCode != null && versionCode < minVersionCode) return false
            if (maxVersionCode != null && versionCode > maxVersionCode) return false
        }
        val norm = channel?.trim()?.lowercase()?.takeIf { it.isNotEmpty() }
        if (norm != null) {
            if (absentInChannels.any { it.trim().lowercase() == norm }) return false
            if (channels.isNotEmpty() && channels.none { it.trim().lowercase() == norm }) return false
        }
        return true
    }
}

/** Description of a class by features that survive R8 renaming between builds. */
data class ClassQuery(
    /** Unobfuscated name (activities, public SDK classes). */
    val name: String? = null,
    /** Restrict to a package, e.g. `com.xingin.matrix`; matches sub-packages too. */
    val packagePrefix: String? = null,
    val superclass: TypeRef? = null,
    val interfaces: List<TypeRef> = emptyList(),
    /** Strings that methods of this class reference (all must appear somewhere in the class). */
    val strings: List<String> = emptyList(),
    /** Field types the class declares (each must be present). */
    val fieldTypes: List<TypeRef> = emptyList(),
    /** Field names that survive R8 (Gson/serialization models keep them). */
    val fieldNames: List<String> = emptyList(),
    /** Methods the class must declare. */
    val methods: List<MethodShape> = emptyList(),
    val isInterface: Boolean? = null,
    val isAbstract: Boolean? = null,
    /**
     * 和另一个类在同一个包里（不含子包）。混淆后的包名各版本不同（如 `h08` / `ev7`），没有字符串的小类
     * 可以借同包里一个能唯一定位的类来找。
     */
    val samePackageAs: TypeRef? = null,
    /**
     * 是这个类里某个字段的声明类型（从那个类的字段类型里找）。两个形状相同的混淆接口，只有一个被某个已知类
     * 当字段用时，靠它区分，不用按版本钉死——新版本本机适配时钉子不起作用。
     */
    val fieldOf: TypeRef? = null,
    /**
     * 在这些方法里被 `new` 出来（方法体调用了它的构造方法）。没有字符串的小事件类、回调类，靠“谁创建它”定位，
     * 不写死混淆名（例如派发“开始播放”事件的方法里只 new 了一个事件类）。
     */
    val instantiatedIn: List<MethodSymbol> = emptyList(),
    /** 声明了这些方法（方法能靠调用关系等找到、类本身只有形状时，用“它是那个方法的所属类”定位）。 */
    val declares: List<MethodSymbol> = emptyList(),
    /** dex 里保留的源文件名（`SourceFile` 属性，很多 App 为了崩溃堆栈留着，例如 `FeedbackOverlay.kt`）。 */
    val sourceFile: String? = null,
    /** 类上的注解，每一项是要出现在某个注解里的文字（注解类型名或它的字符串值）。 */
    val annotations: List<String> = emptyList(),
    // ---- v0.15.0 声明式扩展（全部带默认值，零破坏向后兼容） ----
    /** 至少命中其中一个字符串（OR 语义）。 */
    val anyStrings: List<String> = emptyList(),
    /** 字符串前缀匹配：每个前缀都必须在类的方法字符串中至少匹配一条。 */
    val stringPrefixes: List<String> = emptyList(),
    /** 字符串子串匹配：每个子串都必须在类的方法字符串中至少出现一次。 */
    val stringContains: List<String> = emptyList(),
    /** 负向排斥：类的方法不得引用这些字符串（任意一个出现即排除）。 */
    val excludeStrings: List<String> = emptyList(),
    /** 负向排斥：类不得声明满足这些形状的方法（例如排除带特定日志字符串的干扰服务类）。 */
    val excludeMethods: List<MethodShape> = emptyList(),
    /** 负向排斥：类的直接父类（或传递祖先）不得是这些类型。 */
    val excludeSuperclasses: List<TypeRef> = emptyList(),
    /** 负向排斥：类不得位于这些包前缀下。 */
    val excludePackagePrefixes: List<String> = emptyList(),
    /** 传递祖先约束：类必须直接或间接继承/实现该类型。 */
    val hasAncestor: TypeRef? = null,
    /** 必须具备的访问标志位掩码（`flags and requiredModifiers == requiredModifiers`）。 */
    val requiredModifiers: Int = 0,
    /** 禁止具备的访问标志位掩码（`flags and forbiddenModifiers == 0`）。 */
    val forbiddenModifiers: Int = 0,
)

/** Shape of a method used inside [ClassQuery.methods] or as the main part of a [MethodQuery]. */
data class MethodShape(
    val name: String? = null,
    val params: List<TypeRef>? = null,
    val returns: TypeRef? = null,
    val strings: List<String> = emptyList(),
    val isStatic: Boolean? = null,
    /** 方法体里用到的数字常量（全部要出现），例如特征明显的 magic number、业务码。 */
    val numbers: List<Long> = emptyList(),
    /** 方法上的注解，每一项是要出现在某个注解里的文字，例如 `retrofit2.http.GET`、`/api/sns/v1/note/feed`。 */
    val annotations: List<String> = emptyList(),
    /**
     * 指令过滤器：这些操作码按顺序出现在方法体里（中间可以夹别的指令），写法同 smali，例如
     * `["const-string", "invoke-virtual", "move-result-object"]`。比整段操作码序列宽松，小改动不会断。
     */
    val opcodes: List<String> = emptyList(),
    // ---- v0.15.0 声明式扩展 ----
    /** 至少命中其中一个字符串（OR 语义）。 */
    val anyStrings: List<String> = emptyList(),
    /** 字符串前缀匹配：每个前缀都必须在方法字符串中至少匹配一条。 */
    val stringPrefixes: List<String> = emptyList(),
    /** 字符串子串匹配：每个子串都必须在方法字符串中至少出现一次。 */
    val stringContains: List<String> = emptyList(),
    /** 负向排斥：方法不得引用这些字符串常量。 */
    val excludeStrings: List<String> = emptyList(),
    /** 负向排斥：方法字符串常量不得包含这些子串。 */
    val excludeStringContains: List<String> = emptyList(),
    /** 精确参数个数（无需写满整张 params 列表）。 */
    val paramCount: Int? = null,
    /** 最小参数个数。 */
    val minParamCount: Int? = null,
    /** 局部参数类型约束：下标 → 类型引用（其余位置不限）。 */
    val paramsAt: Map<Int, TypeRef> = emptyMap(),
    /** 必须具备的访问标志位掩码。 */
    val requiredModifiers: Int = 0,
    /** 禁止具备的访问标志位掩码。 */
    val forbiddenModifiers: Int = 0,
    /** 精确访问标志位匹配（若非 null，则 `flags == exactModifiers`）。 */
    val exactModifiers: Int? = null,
)

/** 同一个方法符号的备用签名；选择器只在明确匹配当前构建时缩小查询范围。 */
data class MethodVariant(
    val shape: MethodShape,
    val builds: Set<String> = emptySet(),
    val dexSha256: Set<String> = emptySet(),
) {
    init {
        require(builds.none(String::isBlank)) { "method variant has an empty build selector" }
        require(dexSha256.all { it.matches(Regex("[0-9a-f]{64}")) }) { "method variant requires lowercase SHA-256 selectors" }
    }

    override fun toString() = "MethodVariant(shape=$shape, builds=${builds.sorted()}, dexSha256=${dexSha256.sorted()})"
}

data class MethodQuery(
    val owner: TypeRef? = null,
    /** When [owner] is null, the declaring class is searched in this package. */
    val packagePrefix: String? = null,
    val shape: MethodShape = MethodShape(),
    /** Methods this method calls (each must be invoked somewhere in its body). */
    val calls: List<MethodSymbol> = emptyList(),
    /**
     * Fixed methods this method calls:
     * - `owner#name` (matches any overload on `owner` or its subclass via R8 member rebinding);
     * - `owner#name(p1,p2)ret` (exact parameter types + return type descriptor validation);
     * - `owner#name(p1,p2)` (exact parameter types, any return type).
     */
    val callsExact: List<String> = emptyList(),
    /** Fields this method reads or writes. */
    val usesFields: List<FieldSymbol> = emptyList(),
    /** When true the method touches no field besides [usesFields] (e.g. a plain getter, not `toString`). */
    val onlyTheseFields: Boolean = false,
    /** 排除这些方法（形状相同的兄弟方法里，其它几个已经能靠别的特征唯一找到时用）。 */
    val excludes: List<MethodSymbol> = emptyList(),
    /**
     * 被这些方法调用（每个调用者的方法体里都有对它的调用）。形状相同的兄弟方法里，只有一个被某个能靠字符串
     * 找到的方法调用时，靠它区分。没有 [owner]、字符串和包名时，候选就是调用者调用到的方法。
     */
    val calledBy: List<MethodSymbol> = emptyList(),
    val variants: List<MethodVariant> = emptyList(),
    // ---- v0.15.0 声明式扩展 ----
    /** 负向排斥：方法不得调用这些已解析的方法符号。 */
    val excludeCalls: List<MethodSymbol> = emptyList(),
    /** 负向排斥：方法不得调用这些固定方法（支持 `owner#name` 与 `owner#name(p1,p2)ret`）。 */
    val excludeCallsExact: List<String> = emptyList(),
    /** 负向排斥：方法所属类不得位于这些包前缀下。 */
    val excludeOwnerPrefixes: List<String> = emptyList(),
    /** 当为 true 时，方法体不得读写任何字段（`fieldRefs.isEmpty()`）。 */
    val noFieldRefs: Boolean = false,
    /** 当指定 [owner] 时，沿 superclass 继承链向上查找方法（不再局限于本类直接声明）。 */
    val searchHierarchy: Boolean = false,
    /** 仅匹配读取（iget/sget）了这些字段的方法。 */
    val readsFields: List<FieldSymbol> = emptyList(),
    /** 仅匹配写入（iput/sput）了这些字段的方法。 */
    val writesFields: List<FieldSymbol> = emptyList(),
) {
    /** 备用签名替换整个 shape，所属类和调用关系仍与原签名共用。 */
    fun shapesFor(build: String?, dexSha256: String): List<Pair<String, MethodShape>> {
        if (variants.isEmpty()) return listOf("shape" to shape)
        val indexed = variants.mapIndexed { i, v -> "variants[$i]" to v }
        val exact = indexed.filter { dexSha256 in it.second.dexSha256 }
        val byBuild = indexed.filter { build != null && build in it.second.builds }
        return when {
            exact.isNotEmpty() -> exact.map { (label, v) -> label to v.shape }
            byBuild.isNotEmpty() -> byBuild.map { (label, v) -> label to v.shape }
            else -> (if (shape == MethodShape() && variants.isNotEmpty()) emptyList() else listOf("shape" to shape)) +
                indexed.map { (label, v) -> label to v.shape }
        }
    }
}

data class FieldQuery(
    val owner: TypeRef,
    val name: String? = null,
    val type: TypeRef? = null,
    val isStatic: Boolean? = null,
    /** 被这些方法读或写（只按类型匹配的字段，有多个同类型字段时靠“谁用它”区分）。 */
    val accessedIn: List<MethodSymbol> = emptyList(),
    // ---- v0.15.0 声明式扩展 ----
    /** 沿 [owner] 的 superclass 继承链向上查找字段。 */
    val searchHierarchy: Boolean = false,
    /** 必须具备的访问标志位掩码。 */
    val requiredModifiers: Int = 0,
    /** 禁止具备的访问标志位掩码。 */
    val forbiddenModifiers: Int = 0,
)

/** A per-build override found by hand. The finder still checks that it exists. */
sealed interface Pin {
    data class Class(val name: String) : Pin
    data class Method(val owner: String, val name: String, val params: List<String>) : Pin
    data class Field(val owner: String, val name: String) : Pin
}

/**
 * 一个 Hook 点。[id] 在整个目录里唯一（习惯写成 `组.名字`）。
 *
 * 构建标识（[pins]、[absentIn] 的键）由使用方自己定，例如 `CN_9500803`；只对已知构建生效，
 * 新版本本机适配时不看它们。跨渠道与版本范围用 [channelScope] 声明。
 */
sealed class Symbol(val id: String) {
    /** 确认没有这个符号的构建（该版本没有这个功能）。 */
    var absentIn: Set<String> = emptySet()
        internal set
    /** 某个已知构建里手工钉死的位置（解析器仍会核对它符合查询）。 */
    var pins: Map<String, Pin> = emptyMap()
        internal set
    /** 渠道与版本适用范围矩阵（默认全渠道、全版本适用）。 */
    var channelScope: ChannelScope = ChannelScope()
        internal set
    /** 显式允许与之命中同一目标的符号 id（否则触发全局碰撞阻断）。推荐优先使用 [AliasSymbol]。 */
    var allowCollisionWith: Set<String> = emptySet()
        internal set

    override fun toString() = id
}

class ClassSymbol(id: String, val query: ClassQuery) : Symbol(id)
class MethodSymbol(id: String, val query: MethodQuery) : Symbol(id)
class FieldSymbol(id: String, val query: FieldQuery) : Symbol(id)

/**
 * 显式别名符号：声明 [id] 与 [target] 合法共享同一个底层宿主目标。
 * 解析器自动复用 [target] 的解析结果，且全局碰撞守门与 [io.github.wzgrx.dexadapt.spec.SpecLint] 不会将其误报为碰撞。
 */
class AliasSymbol(id: String, val target: Symbol) : Symbol(id) {
    /** 沿别名链追踪到最终的非别名目标符号；遇到成环时返回 null。 */
    fun canonicalTarget(): Symbol? {
        var cur: Symbol = target
        val seen = HashSet<String>().apply { add(id) }
        while (cur is AliasSymbol) {
            if (!seen.add(cur.id)) return null
            cur = cur.target
        }
        return cur
    }
}

fun <S : Symbol> S.pin(build: String, pin: Pin): S = apply { pins = pins + (build to pin) }
fun <S : Symbol> S.absentIn(vararg builds: String): S = apply { absentIn = absentIn + builds }
fun <S : Symbol> S.channels(vararg channels: String): S = apply {
    channelScope = channelScope.copy(channels = channelScope.channels + channels)
}
fun <S : Symbol> S.absentInChannels(vararg channels: String): S = apply {
    channelScope = channelScope.copy(absentInChannels = channelScope.absentInChannels + channels)
}
fun <S : Symbol> S.versionRange(min: Long? = null, max: Long? = null): S = apply {
    channelScope = channelScope.copy(minVersionCode = min ?: channelScope.minVersionCode, maxVersionCode = max ?: channelScope.maxVersionCode)
}
fun <S : Symbol> S.channelScope(scope: ChannelScope): S = apply { channelScope = scope }
fun <S : Symbol> S.allowCollisionWith(vararg ids: String): S = apply { allowCollisionWith = allowCollisionWith + ids }
