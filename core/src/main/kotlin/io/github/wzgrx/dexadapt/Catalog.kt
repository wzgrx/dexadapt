package io.github.wzgrx.dexadapt

import io.github.wzgrx.dexadapt.resolve.SymbolGraph
import io.github.wzgrx.dexadapt.spec.SpecCodec
import java.security.MessageDigest

/**
 * 一组相关符号的定义。id 是 `<组>.<名字>`，在整个目录里唯一。
 *
 * ```
 * object SplashSymbols : SymbolGroup("splash") {
 *     val activity = cls("activity", ClassQuery(name = "com.example.SplashActivity"))
 * }
 * ```
 *
 * 同一个组里只能引用**先声明**的符号（Kotlin 按顺序初始化，后声明的拿到的是 null）；[SymbolGraph.problems] 会查出来。
 */
abstract class SymbolGroup(val group: String) {
    private val own = mutableListOf<Symbol>()
    private val ownContracts = LinkedHashMap<String, Contract>()
    val symbols: List<Symbol> get() = own

    /** 本组方法符号的契约（[Contract]），按符号 id。 */
    val contracts: Map<String, Contract> get() = ownContracts

    protected fun cls(name: String, query: ClassQuery) = ClassSymbol("$group.$name", query).also(own::add)
    protected fun method(name: String, query: MethodQuery) = MethodSymbol("$group.$name", query).also(own::add)
    protected fun field(name: String, query: FieldQuery) = FieldSymbol("$group.$name", query).also(own::add)
    protected fun alias(name: String, target: Symbol) = AliasSymbol("$group.$name", target).also(own::add)

    /** 给本组的方法符号写契约（本机适配的新表先观察，满足了才放开）。 */
    protected fun MethodSymbol.contract(contract: Contract): MethodSymbol = also {
        require(it in own) { "${it.id} 不是 $group 组的符号" }
        ownContracts[it.id] = contract
    }
}

/**
 * 一个模块的全部符号（目录）。[fingerprint] 是全部定义（id、规范化结构查询、钉死的位置、“某版本没有”、渠道矩阵）的确定性摘要：
 * 本机适配生成的表记下它，模块更新改了查询，旧表就算过期、要重扫。
 */
class Catalog(val symbols: List<Symbol>, val contracts: Map<String, Contract> = emptyMap()) {
    constructor(vararg groups: SymbolGroup) : this(groups.flatMap { it.symbols }, groups.fold(emptyMap()) { acc, g -> acc + g.contracts })

    init {
        val dupes = symbols.groupBy { it.id }.filterValues { it.size > 1 }.keys
        require(dupes.isEmpty()) { "duplicate symbol ids: $dupes" }
        val methods = symbols.filter {
            it is MethodSymbol || (it is AliasSymbol && it.canonicalTarget() is MethodSymbol)
        }.map { it.id }.toSet()
        val stray = contracts.keys - methods
        require(stray.isEmpty()) { "契约只能写在目录里的方法符号上：$stray" }
    }

    /** 依赖图的问题（前向引用、引用了目录外的符号、成环）；空表示没问题。 */
    fun problems(): List<String> = SymbolGraph.problems(symbols)

    /**
     * 目录指纹（16 位十六进制，规范化结构哈希，完全脱离 `data class.toString()`）。
     *
     * 默认字段不参与序列化，因此未来给 Query 增加新的可选默认值字段时，不会击穿任何已有查询的存量缓存。
     * [engine] 是会影响解析结果、但不在查询里的东西（解析器版本、解析代码摘要、DexKit 版本……），
     * 由使用方拼好传进来；变了旧表同样过期。
     */
    fun fingerprint(engine: String = ""): String {
        val md = MessageDigest.getInstance("SHA-256")
        md.update("catalog-fp-v2\n".toByteArray(Charsets.UTF_8))
        if (engine.isNotEmpty()) {
            md.update(engine.toByteArray(Charsets.UTF_8))
            md.update('\n'.code.toByte())
        }
        for (s in symbols) {
            md.update(SpecCodec.canonicalSymbolJson(s).toByteArray(Charsets.UTF_8))
            md.update('\n'.code.toByte())
        }
        return Hex.of(md.digest()).take(16)
    }
}
