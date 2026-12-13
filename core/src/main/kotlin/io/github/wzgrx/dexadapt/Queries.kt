package io.github.wzgrx.dexadapt

import kotlinx.serialization.Serializable

/**
 * 查询中的类型引用：可以是固定 JVM 类型名（`java.lang.String`、`int`、`java.util.List`），
 * 也可以是先解析的另一个符号、多跳关系推导或抗 R8 复合类型约束。
 */
sealed interface TypeRef {
    data class Exact(val name: String) : TypeRef
    data class Of(val symbol: ClassSymbol) : TypeRef

    /** 匹配任意类型；常用于混淆参数与稳定参数混排的方法签名。 */
    data object Any : TypeRef

    /** 另一个类符号的直接父类（用于查找声明在混淆基类上的成员）。 */
    data class SuperOf(val symbol: ClassSymbol) : TypeRef

    /** 另一个方法符号解析出的返回类型。 */
    data class ReturnOf(val symbol: MethodSymbol) : TypeRef

    /** 另一个方法符号在 [index] 位置解析出的参数类型。 */
    data class ParamOf(val symbol: MethodSymbol, val index: Int) : TypeRef {
        init {
            require(index >= 0) { "ParamOf index must be >= 0: $index" }
        }
    }

    /** 另一个方法/字段符号解析出的所属类（或类符号自身）。 */
    data class OwnerOf(val symbol: Symbol) : TypeRef

    /** 另一个字段符号解析出的字段类型。 */
    data class FieldTypeOf(val symbol: FieldSymbol) : TypeRef

    // ---- v0.17.0 抗 R8 / 继承链扩展 ----

    /** 匹配候选类型列表中的任意一个（例如抗 R8 枚举拆箱：`OneOf(listOf(Of(myEnum), type("int")))`）。 */
    data class OneOf(val options: List<TypeRef>) : TypeRef {
        init {
            require(options.isNotEmpty()) { "TypeRef.OneOf options 不能为空" }
        }
    }

    /** 匹配 [base] 自身或其任意子类/实现类（抗参数接口化/抽象化漂移）。 */
    data class SubtypeOf(val base: TypeRef) : TypeRef

    /** 由内部类/协程状态机/Lambda 类符号反推外部宿主类（沿 `$` 嵌套剥离）。 */
    data class OuterOf(val symbol: ClassSymbol) : TypeRef

    /**
     * 沿 [symbol] 的完整继承链（本类 + 多层父类）查找成员或匹配祖先类型。
     * 用作 [MethodQuery.owner] / [FieldQuery.owner] 时自动展开整个继承链。
     */
    data class HierarchyOf(val symbol: ClassSymbol) : TypeRef
}

fun type(name: String): TypeRef = TypeRef.Exact(name)

/** 指令级字段访问方向约束（服务 [InstructionStep] 与 [JointConstraint.UsesField]）。 */
@Serializable
enum class FieldAccess {
    /** 仅读取（iget/sget）。 */
    READ,
    /** 仅写入（iput/sput）。 */
    WRITE,
    /** 读写均可。 */
    ANY,
}

/**
 * ReVanced / Morphe 级结构化指令过滤器步骤：把操作码、常量、方法调用、字段访问与相对指令距离绑定在同一步。
 *
 * [maxGap] 控制与上一步匹配指令之间的最大间距（去除了 nop/payload 后的线性指令索引差）：
 * - `null`：任意距离（子序列匹配，对应 `MatchAfterAnywhere`）；
 * - `0`：紧邻下一条指令（`curIndex - prevIndex == 1`，对应 `MatchAfterImmediately`）；
 * - `N > 0`：中间最多隔 N 条其他指令（`curIndex - prevIndex <= N + 1`，对应 `MatchAfterWithin(N)`）。
 */
data class InstructionStep(
    /** 精确操作码或前缀（例如 `const-string`、`invoke-`、`iget`）。 */
    val opcode: String? = null,
    /** const-string 精确匹配的字符串常量。 */
    val string: String? = null,
    /** const-string 包含的子串。 */
    val stringContains: String? = null,
    /** const* 指令加载的整型/长整型字面量。 */
    val number: Long? = null,
    /** 固定调用目标（支持 `owner#name`、`owner#name(p1,p2)`、`owner#name(p1,p2)ret`）。 */
    val callExact: String? = null,
    /** 调用已解析的方法符号。 */
    val callSymbol: MethodSymbol? = null,
    /** 读写已解析的字段符号。 */
    val fieldSymbol: FieldSymbol? = null,
    /** 字段访问方向（需配合 [fieldSymbol] 或独立约束当前指令为字段读/写）。 */
    val fieldAccess: FieldAccess? = null,
    /** 与前一步指令之间允许间隔的最大指令条数（null 不限，0 紧邻，N 表示最多隔 N 条）。 */
    val maxGap: Int? = null,
) {
    init {
        if (maxGap != null) {
            require(maxGap >= 0) { "InstructionStep.maxGap 不能为负数: $maxGap" }
        }
    }
}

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

/** 用跨版本抗 R8 混淆的特征描述一个类。 */
data class ClassQuery(
    /** 未混淆的固定类名（Activity、公开 SDK 类）。 */
    val name: String? = null,
    /** 限定包前缀（如 `com.xingin.matrix`），同时匹配子包。 */
    val packagePrefix: String? = null,
    val superclass: TypeRef? = null,
    val interfaces: List<TypeRef> = emptyList(),
    /** 类内方法引用的全部字符串常量（必须全部出现）。 */
    val strings: List<String> = emptyList(),
    /** 类声明的字段类型（每个类型都必须存在）。 */
    val fieldTypes: List<TypeRef> = emptyList(),
    /** 未混淆的字段名（Gson/序列化模型保留的字段名）。 */
    val fieldNames: List<String> = emptyList(),
    /** 类必须声明的方法形状。 */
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
    /** 类上的注解，每一项是要出现在某个注解里的文字（注解类型名或它的编码值）。 */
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
    // ---- v0.17.0 声明式扩展（全部带默认值，零破坏向后兼容） ----
    /** 字符串后缀匹配：每个后缀都必须在类的方法字符串中至少匹配一条。 */
    val stringEndsWith: List<String> = emptyList(),
    /** 负向排斥：类的方法字符串不得包含这些子串。 */
    val excludeStringContains: List<String> = emptyList(),
    /** 类声明的方法总数下限（含）。 */
    val minMethods: Int? = null,
    /** 类声明的方法总数上限（含）。 */
    val maxMethods: Int? = null,
    /** 类声明的字段总数下限（含）。 */
    val minFields: Int? = null,
    /** 类声明的字段总数上限（含）。 */
    val maxFields: Int? = null,
    /**
     * 显式声明目标类可能是 R8 水平合并类（含 `$r8$classId` 分发字段）：
     * 当多个均声明 `mergedClassHint = true` 的类符号落到同一合并物理类时免除碰撞误杀。
     */
    val mergedClassHint: Boolean = false,
)

/** 用于 [ClassQuery.methods] 或 [MethodQuery] 主体的方法形状描述。 */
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
    // ---- v0.17.0 声明式扩展 ----
    /** ReVanced / Morphe 级结构化有序指令步骤（含操作数绑定与距离窗口约束）。 */
    val instructionSteps: List<InstructionStep> = emptyList(),
    /** 方法体有效指令条数下限（不含 nop/payload）。 */
    val minOpcodes: Int? = null,
    /** 方法体有效指令条数上限（不含 nop/payload）。 */
    val maxOpcodes: Int? = null,
    /**
     * 控制 `BRIDGE | SYNTHETIC` 方法的匹配策略：
     * - `null`（默认）：保持兼容 `preferReal` 语义（多命中时优先真实方法）；
     * - `true`：允许直接匹配并保留合成/桥接方法（例如 `$default` 或合成 Lambda 体）；
     * - `false`：硬排除任何带 `BRIDGE` 或 `SYNTHETIC` 标志的方法。
     */
    val includeSynthetic: Boolean? = null,
    /**
     * 方法体引用的 Android 资源名称列表（格式 `type/name`，如 `id/feed_ad_tag`、`string/app_name`）。
     * 解析期通过 [io.github.wzgrx.dexadapt.resolve.SymbolSource.resourceId] 映射为当前构建的资源整型 ID 并核对 `numbers`。
     */
    val usesResources: List<String> = emptyList(),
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
    /** 当 [owner] 为 null 时，在此包前缀下搜索所属类。 */
    val packagePrefix: String? = null,
    val shape: MethodShape = MethodShape(),
    /** 方法体必须调用的方法符号列表（支持 R8 member rebinding）。 */
    val calls: List<MethodSymbol> = emptyList(),
    /**
     * 方法体必须调用的固定方法：
     * - `owner#name`（匹配 `owner` 或其子类重绑定的任意重载）；
     * - `owner#name(p1,p2)ret`（精确参数类型与返回类型校验）；
     * - `owner#name(p1,p2)`（精确参数类型，返回类型不限）。
     */
    val callsExact: List<String> = emptyList(),
    /** 方法体读取或写入的字段符号。 */
    val usesFields: List<FieldSymbol> = emptyList(),
    /** 为 true 时，方法体不得读写 [usesFields] 之外的任何其他字段（如纯 getter）。 */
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
    /** 负向排斥：方法不得调用这些已解析的方法符号（对称支持 R8 member rebinding）。 */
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
    // ---- v0.17.0 声明式扩展 ----
    /** 必须被这些方法读取（iget/sget）。 */
    val readIn: List<MethodSymbol> = emptyList(),
    /** 必须被这些方法写入（iput/sput）。 */
    val writeIn: List<MethodSymbol> = emptyList(),
    /** 字段上的注解，每一项是要出现在某个注解里的文字（例如 `@SerializedName`、Protobuf 字段标签）。 */
    val annotations: List<String> = emptyList(),
    /** 静态常量字段的初始编码值字符串表示（如 `const val` 的字符串/整数/布尔值）。 */
    val constantValue: String? = null,
)

/** 按构建手工钉死的覆盖位置，解析器仍会核验它存在且符合查询条件。 */
sealed interface Pin {
    data class Class(val name: String) : Pin
    data class Method(val owner: String, val name: String, val params: List<String>) : Pin
    data class Field(val owner: String, val name: String) : Pin
}

/**
 * 耦合原子符号组：组内所有非缺席成员必须全部解析成功；一旦任意成员失败或触发碰撞阻断，
 * 整组原子回滚为缺失，绝不让半组符号残留在 [SymbolTable.entries] 中生效。
 */
data class CoupledGroup(
    val name: String,
    val symbolIds: List<String>,
) {
    init {
        require(name.isNotBlank()) { "CoupledGroup.name 不能为空" }
        require(symbolIds.isNotEmpty()) { "CoupledGroup($name) 至少需要一个成员" }
    }
}

/**
 * 一个单目标 Hook 点。[id] 在整个目录里唯一（习惯写成 `组.名字`）。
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

    /** 是否为内部锚点符号：解析期用于支撑下游依赖求解，完成后自动裁剪不落入 [SymbolTable.entries] 与缺失统计。 */
    var internal: Boolean = false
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

/**
 * 多命中符号基类（与单目标 `sealed class Symbol` 解耦，避免破坏下游对 `Symbol` 与 `Resolved` 的穷举分支）：
 * 承接反检测点、多重载 Hook 等“合法命中 1..N 个目标”的场景，结果存入 [SymbolTable.multiEntries]。
 */
sealed class MultiSymbol(
    val id: String,
    val minMatches: Int = 1,
    val maxMatches: Int = Int.MAX_VALUE,
) {
    init {
        require(id.isNotBlank()) { "MultiSymbol.id 不能为空" }
        require(minMatches >= 0) { "MultiSymbol($id).minMatches 不能为负: $minMatches" }
        require(maxMatches >= 1 && maxMatches >= minMatches) {
            "MultiSymbol($id).maxMatches ($maxMatches) 必须 >= max(1, minMatches=$minMatches)"
        }
    }

    /** 确认没有这个多命中符号的构建。 */
    var absentIn: Set<String> = emptySet()
        internal set

    /** 渠道与版本适用范围矩阵。 */
    var channelScope: ChannelScope = ChannelScope()
        internal set

    override fun toString() = id
}

/** 多命中类符号（命中数需落在 `[minMatches, maxMatches]` 区间内）。 */
class MultiClassSymbol(
    id: String,
    val query: ClassQuery,
    minMatches: Int = 1,
    maxMatches: Int = Int.MAX_VALUE,
) : MultiSymbol(id, minMatches, maxMatches)

/** 多命中方法符号（命中数需落在 `[minMatches, maxMatches]` 区间内）。 */
class MultiMethodSymbol(
    id: String,
    val query: MethodQuery,
    minMatches: Int = 1,
    maxMatches: Int = Int.MAX_VALUE,
) : MultiSymbol(id, minMatches, maxMatches)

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
fun <S : Symbol> S.internal(value: Boolean = true): S = apply { internal = value }

fun <S : MultiSymbol> S.absentIn(vararg builds: String): S = apply { absentIn = absentIn + builds }
fun <S : MultiSymbol> S.channels(vararg channels: String): S = apply {
    channelScope = channelScope.copy(channels = channelScope.channels + channels)
}
fun <S : MultiSymbol> S.absentInChannels(vararg channels: String): S = apply {
    channelScope = channelScope.copy(absentInChannels = channelScope.absentInChannels + channels)
}
fun <S : MultiSymbol> S.versionRange(min: Long? = null, max: Long? = null): S = apply {
    channelScope = channelScope.copy(minVersionCode = min ?: channelScope.minVersionCode, maxVersionCode = max ?: channelScope.maxVersionCode)
}
fun <S : MultiSymbol> S.channelScope(scope: ChannelScope): S = apply { channelScope = scope }
