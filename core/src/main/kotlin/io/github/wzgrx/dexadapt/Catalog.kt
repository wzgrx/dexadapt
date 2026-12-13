package io.github.wzgrx.dexadapt

import io.github.wzgrx.dexadapt.resolve.SymbolGraph
import io.github.wzgrx.dexadapt.spec.SpecCodec
import java.security.MessageDigest

/**
 * 一组相关符号的定义。默认 id 是 `<组>.<名字>`，在整个目录里唯一；当 [rawId] 为 true 时直接使用传入名字作为完整 id。
 *
 * ```
 * object SplashSymbols : SymbolGroup("splash") {
 *     val activity = cls("activity", ClassQuery(name = "com.example.SplashActivity"))
 * }
 * ```
 *
 * 同一个组里只能引用**先声明**的符号（Kotlin 按顺序初始化，后声明的拿到的是 null）；[SymbolGraph.problems] 会查出来。
 */
abstract class SymbolGroup(
    val group: String,
    val rawId: Boolean = false,
) {
    private val own = mutableListOf<Symbol>()
    private val ownContracts = LinkedHashMap<String, Contract>()
    private val ownCoupledGroups = mutableListOf<CoupledGroup>()
    private val ownMultiSymbols = mutableListOf<MultiSymbol>()
    private val ownJointGroups = mutableListOf<JointGroup>()

    val symbols: List<Symbol> get() = own

    /** 本组方法符号的契约（[Contract]），按符号 id。 */
    val contracts: Map<String, Contract> get() = ownContracts

    /** 本组声明的耦合原子组（任一成员失败则整组回滚为缺失）。 */
    val coupledGroups: List<CoupledGroup> get() = ownCoupledGroups

    /** 本组声明的多命中符号（结果落入 [SymbolTable.multiEntries]）。 */
    val multiSymbols: List<MultiSymbol> get() = ownMultiSymbols

    /** 本组声明的联合求解子图（AC-3 弧相容 + 有界回溯）。 */
    val jointGroups: List<JointGroup> get() = ownJointGroups

    private fun makeId(name: String): String = if (rawId || group.isEmpty()) name else "$group.$name"

    protected fun cls(name: String, query: ClassQuery) = ClassSymbol(makeId(name), query).also(own::add)
    protected fun method(name: String, query: MethodQuery) = MethodSymbol(makeId(name), query).also(own::add)
    protected fun field(name: String, query: FieldQuery) = FieldSymbol(makeId(name), query).also(own::add)
    protected fun alias(name: String, target: Symbol) = AliasSymbol(makeId(name), target).also(own::add)

    /** 声明内部类锚点符号（仅用于下游依赖推导，解析后不落入 [SymbolTable.entries] 与缺失统计）。 */
    protected fun anchorCls(name: String, query: ClassQuery): ClassSymbol = cls(name, query).internal()

    /** 声明内部方法锚点符号（仅用于下游依赖推导，解析后不落入 [SymbolTable.entries] 与缺失统计）。 */
    protected fun anchorMethod(name: String, query: MethodQuery): MethodSymbol = method(name, query).internal()

    /** 声明内部字段锚点符号（仅用于下游依赖推导，解析后不落入 [SymbolTable.entries] 与缺失统计）。 */
    protected fun anchorField(name: String, query: FieldQuery): FieldSymbol = field(name, query).internal()

    /** 声明多命中类符号（命中数需落在 `[minMatches, maxMatches]`）。 */
    protected fun multiCls(
        name: String,
        query: ClassQuery,
        minMatches: Int = 1,
        maxMatches: Int = Int.MAX_VALUE,
    ): MultiClassSymbol = MultiClassSymbol(makeId(name), query, minMatches, maxMatches).also(ownMultiSymbols::add)

    /** 声明多命中方法符号（命中数需落在 `[minMatches, maxMatches]`）。 */
    protected fun multiMethod(
        name: String,
        query: MethodQuery,
        minMatches: Int = 1,
        maxMatches: Int = Int.MAX_VALUE,
    ): MultiMethodSymbol = MultiMethodSymbol(makeId(name), query, minMatches, maxMatches).also(ownMultiSymbols::add)

    /**
     * 声明耦合原子组：在 [block] 中注册的全部符号构成一组原子事务，任一成员失败或触发碰撞阻断时整组回滚。
     */
    protected fun coupled(name: String, block: () -> Unit): CoupledGroup {
        val before = own.size
        block()
        val captured = own.subList(before, own.size).map { it.id }
        return CoupledGroup(makeId(name), captured).also(ownCoupledGroups::add)
    }

    /** 声明联合求解子图（AC-3 弧相容 + 有界回溯，全组恰好唯一解）。 */
    protected fun joint(
        name: String,
        members: List<Symbol>,
        constraints: List<JointConstraint>,
        maxDomainSize: Int = 64,
    ): JointGroup = JointGroup(makeId(name), members, constraints, maxDomainSize).also(ownJointGroups::add)

    /** 给本组的方法符号写契约（本机适配的新表先观察，满足了才放开）。 */
    protected fun MethodSymbol.contract(contract: Contract): MethodSymbol = also {
        require(it in own) { "${it.id} 不是 $group 组的符号" }
        ownContracts[it.id] = contract
    }
}

/**
 * 一个模块的全部符号（目录）。
 * - [fingerprint] 保持 100% 向后兼容：覆盖全部定义（id、查询、pins、absentIn、渠道矩阵、耦合/多命中/联合组）；
 * - [runtimeFingerprint] 剥离仅用于已知构建的 `pins`/`absentIn`，避免给已知旧版补钉子误击穿手机缓存；
 * - [engineFingerprint] 自动混入官方 [DexAdaptEngine.engineStamp]（含解析器源码摘要与语义纪元），
 *   彻底终结下游手写跨仓 `RESOLVER_SOURCES` 与静默陈旧表问题。
 */
class Catalog(
    val symbols: List<Symbol>,
    val contracts: Map<String, Contract> = emptyMap(),
    val coupledGroups: List<CoupledGroup> = emptyList(),
    val multiSymbols: List<MultiSymbol> = emptyList(),
    val jointGroups: List<JointGroup> = emptyList(),
) {
    constructor(vararg groups: SymbolGroup) : this(
        symbols = groups.flatMap { it.symbols },
        contracts = groups.fold(emptyMap()) { acc, g -> acc + g.contracts },
        coupledGroups = groups.flatMap { it.coupledGroups },
        multiSymbols = groups.flatMap { it.multiSymbols },
        jointGroups = groups.flatMap { it.jointGroups },
    )

    init {
        val allIds = symbols.map { it.id } + multiSymbols.map { it.id }
        val dupes = allIds.groupBy { it }.filterValues { it.size > 1 }.keys
        require(dupes.isEmpty()) { "duplicate symbol ids: $dupes" }
        val symbolIds = symbols.mapTo(HashSet()) { it.id }
        val methods = symbols.filter {
            it is MethodSymbol || (it is AliasSymbol && it.canonicalTarget() is MethodSymbol)
        }.map { it.id }.toSet()
        val stray = contracts.keys - methods
        require(stray.isEmpty()) { "契约只能写在目录里的方法符号上：$stray" }
        for (cg in coupledGroups) {
            val unknown = cg.symbolIds.filter { it !in symbolIds }
            require(unknown.isEmpty()) { "耦合原子组 ${cg.name} 引用了目录外的符号：$unknown" }
        }
        val jointIds = HashSet<String>()
        for (jg in jointGroups) {
            require(jointIds.add(jg.id)) { "重复的联合求解组 id: ${jg.id}" }
            val unknown = jg.members.map { it.id }.filter { it !in symbolIds }
            require(unknown.isEmpty()) { "联合求解组 ${jg.id} 引用了目录外的符号：$unknown" }
        }
    }

    /** 排除内部锚点（`internal = true`）后的全部公开单目标符号。 */
    val publicSymbols: List<Symbol> get() = symbols.filterNot { it.internal }

    /** 依赖图的问题（前向引用、引用了目录外的符号、成环）；空表示没问题。 */
    fun problems(): List<String> = SymbolGraph.problems(symbols, multiSymbols)

    /**
     * 目录指纹（16 位十六进制，规范化结构哈希，完全脱离 `data class.toString()`）。
     *
     * 默认字段不参与序列化，因此给 Query 增量添加带默认值的新字段时，不会击穿任何已有查询的存量缓存。
     * [engine] 是会影响解析结果、但不在查询里的外部盐（解析器版本、解析代码摘要、DexKit 版本等）。
     */
    fun fingerprint(engine: String = ""): String = computeFingerprint(engine = engine, stripBuildOverrides = false)

    /**
     * 运行时目录指纹（16 位十六进制）：剥离仅用于已知构建的 `pins` 与 `absentIn`，
     * 使得增删已知旧版本的钉子/缺席标注时不会导致未适配新版本手机端缓存雪崩。
     */
    fun runtimeFingerprint(engine: String = ""): String = computeFingerprint(engine = engine, stripBuildOverrides = true)

    /**
     * 官方引擎全量指纹（16 位十六进制）：自动混入 [DexAdaptEngine.engineStamp]（含 `RESOLVER_EPOCH`、
     * `BREAKING_EPOCH`、`RECALL_EPOCH`、`DexAdaptEngine.resolverDigest()` 及可选 [dexkitVersion]）。
     * 默认剥离仅用于已知构建的 `pins`/`absentIn`（可通过 [includeBuildOverrides] 控制）。
     */
    fun engineFingerprint(dexkitVersion: String = "", includeBuildOverrides: Boolean = false): String =
        computeFingerprint(
            engine = DexAdaptEngine.engineStamp(dexkitVersion),
            stripBuildOverrides = !includeBuildOverrides,
        )

    private fun computeFingerprint(engine: String, stripBuildOverrides: Boolean): String {
        val md = MessageDigest.getInstance("SHA-256")
        md.update("catalog-fp-v2\n".toByteArray(Charsets.UTF_8))
        if (engine.isNotEmpty()) {
            md.update(engine.toByteArray(Charsets.UTF_8))
            md.update('\n'.code.toByte())
        }
        for (s in symbols) {
            val json = if (stripBuildOverrides) SpecCodec.canonicalRuntimeSymbolJson(s) else SpecCodec.canonicalSymbolJson(s)
            md.update(json.toByteArray(Charsets.UTF_8))
            md.update('\n'.code.toByte())
        }
        // 以下 v0.17.0 扩展仅在非空时参与哈希，确保存量 Catalog 100% 字节级不变。
        if (multiSymbols.isNotEmpty()) {
            md.update("#multi\n".toByteArray(Charsets.UTF_8))
            for (ms in multiSymbols) {
                val json = if (stripBuildOverrides) SpecCodec.canonicalRuntimeMultiSymbolJson(ms) else SpecCodec.canonicalMultiSymbolJson(ms)
                md.update(json.toByteArray(Charsets.UTF_8))
                md.update('\n'.code.toByte())
            }
        }
        if (coupledGroups.isNotEmpty()) {
            md.update("#coupled\n".toByteArray(Charsets.UTF_8))
            for (cg in coupledGroups.sortedBy { it.name }) {
                md.update("${cg.name}:${cg.symbolIds.sorted().joinToString(",")}\n".toByteArray(Charsets.UTF_8))
            }
        }
        if (jointGroups.isNotEmpty()) {
            md.update("#joint\n".toByteArray(Charsets.UTF_8))
            for (jg in jointGroups.sortedBy { it.id }) {
                md.update(SpecCodec.canonicalJointGroupJson(jg).toByteArray(Charsets.UTF_8))
                md.update('\n'.code.toByte())
            }
        }
        return Hex.of(md.digest()).take(16)
    }
}
