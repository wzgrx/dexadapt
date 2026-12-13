package io.github.wzgrx.dexadapt.resolve

import io.github.wzgrx.dexadapt.AliasSymbol
import io.github.wzgrx.dexadapt.ClassQuery
import io.github.wzgrx.dexadapt.ClassSymbol
import io.github.wzgrx.dexadapt.FieldSymbol
import io.github.wzgrx.dexadapt.MethodQuery
import io.github.wzgrx.dexadapt.MethodShape
import io.github.wzgrx.dexadapt.MethodSymbol
import io.github.wzgrx.dexadapt.MultiClassSymbol
import io.github.wzgrx.dexadapt.MultiMethodSymbol
import io.github.wzgrx.dexadapt.MultiSymbol
import io.github.wzgrx.dexadapt.Symbol
import io.github.wzgrx.dexadapt.TypeRef

/**
 * 符号之间的依赖（查询里引用的其它符号），以及目录的结构检查（R7）：
 *  - 引用了同一个 SymbolGroup 里**后声明**的符号时，Kotlin 初始化到这里拿到的是 null（`calls`、`usesFields`、
 *    `excludes` 这些列表不会报错），解析时会变成看不懂的空指针；
 *  - 依赖成环会无限递归。
 * 解析器遇到这两种情况给出明确的错误；[problems] 在单测里对整个目录检查一遍，不需要 APK。
 */
object SymbolGraph {
    private fun collectTypeRef(where: String, t: TypeRef?, out: MutableList<Pair<String, Symbol?>>) {
        when (t) {
            is TypeRef.Of -> out += (where to (t.symbol as Symbol?))
            is TypeRef.SuperOf -> out += (where to (t.symbol as Symbol?))
            is TypeRef.ReturnOf -> out += (where to (t.symbol as Symbol?))
            is TypeRef.ParamOf -> out += (where to (t.symbol as Symbol?))
            is TypeRef.OwnerOf -> out += (where to (t.symbol as Symbol?))
            is TypeRef.FieldTypeOf -> out += (where to (t.symbol as Symbol?))
            is TypeRef.OuterOf -> out += (where to (t.symbol as Symbol?))
            is TypeRef.HierarchyOf -> out += (where to (t.symbol as Symbol?))
            is TypeRef.SubtypeOf -> collectTypeRef("$where.base", t.base, out)
            is TypeRef.OneOf -> t.options.forEachIndexed { i, opt -> collectTypeRef("$where[$i]", opt, out) }
            is TypeRef.Exact, TypeRef.Any, null -> {}
        }
    }

    private fun collectShape(where: String, s: MethodShape, out: MutableList<Pair<String, Symbol?>>) {
        s.params?.forEachIndexed { i, p -> collectTypeRef("$where.params[$i]", p, out) }
        s.paramsAt.entries.sortedBy { it.key }.forEach { (idx, p) -> collectTypeRef("$where.paramsAt[$idx]", p, out) }
        collectTypeRef("$where.returns", s.returns, out)
        s.instructionSteps.forEachIndexed { i, step ->
            step.callSymbol?.let { out += ("$where.instructionSteps[$i].callSymbol" to it) }
            step.fieldSymbol?.let { out += ("$where.instructionSteps[$i].fieldSymbol" to it) }
        }
    }

    private fun collectClassQuery(q: ClassQuery, out: MutableList<Pair<String, Symbol?>>) {
        collectTypeRef("superclass", q.superclass, out)
        q.interfaces.forEachIndexed { i, t -> collectTypeRef("interfaces[$i]", t, out) }
        q.fieldTypes.forEachIndexed { i, t -> collectTypeRef("fieldTypes[$i]", t, out) }
        q.methods.forEachIndexed { i, m -> collectShape("methods[$i]", m, out) }
        q.excludeMethods.forEachIndexed { i, m -> collectShape("excludeMethods[$i]", m, out) }
        q.excludeSuperclasses.forEachIndexed { i, t -> collectTypeRef("excludeSuperclasses[$i]", t, out) }
        collectTypeRef("hasAncestor", q.hasAncestor, out)
        collectTypeRef("samePackageAs", q.samePackageAs, out)
        collectTypeRef("fieldOf", q.fieldOf, out)
        q.instantiatedIn.forEachIndexed { i, m -> out += ("instantiatedIn[$i]" to (m as Symbol?)) }
        q.declares.forEachIndexed { i, m -> out += ("declares[$i]" to (m as Symbol?)) }
    }

    private fun collectMethodQuery(q: MethodQuery, out: MutableList<Pair<String, Symbol?>>) {
        collectTypeRef("owner", q.owner, out)
        collectShape("shape", q.shape, out)
        q.variants.forEachIndexed { i, v -> collectShape("variants[$i]", v.shape, out) }
        q.calls.forEachIndexed { i, m -> out += ("calls[$i]" to (m as Symbol?)) }
        q.excludeCalls.forEachIndexed { i, m -> out += ("excludeCalls[$i]" to (m as Symbol?)) }
        q.usesFields.forEachIndexed { i, f -> out += ("usesFields[$i]" to (f as Symbol?)) }
        q.readsFields.forEachIndexed { i, f -> out += ("readsFields[$i]" to (f as Symbol?)) }
        q.writesFields.forEachIndexed { i, f -> out += ("writesFields[$i]" to (f as Symbol?)) }
        q.excludes.forEachIndexed { i, m -> out += ("excludes[$i]" to (m as Symbol?)) }
        q.calledBy.forEachIndexed { i, m -> out += ("calledBy[$i]" to (m as Symbol?)) }
    }

    /** [symbol] 的查询直接引用的符号；列表里的 null 表示前向引用。 */
    fun dependencies(symbol: Symbol): List<Pair<String, Symbol?>> = buildList {
        when (symbol) {
            is ClassSymbol -> collectClassQuery(symbol.query, this)
            is MethodSymbol -> collectMethodQuery(symbol.query, this)
            is FieldSymbol -> with(symbol.query) {
                collectTypeRef("owner", owner, this@buildList)
                collectTypeRef("type", type, this@buildList)
                accessedIn.forEachIndexed { i, m -> add("accessedIn[$i]" to (m as Symbol?)) }
                readIn.forEachIndexed { i, m -> add("readIn[$i]" to (m as Symbol?)) }
                writeIn.forEachIndexed { i, m -> add("writeIn[$i]" to (m as Symbol?)) }
            }
            is AliasSymbol -> {
                add("target" to (symbol.target as Symbol?))
            }
        }
    }

    /** 多命中符号 [multi] 直接引用的单目标符号列表。 */
    fun dependencies(multi: MultiSymbol): List<Pair<String, Symbol?>> = buildList {
        when (multi) {
            is MultiClassSymbol -> collectClassQuery(multi.query, this)
            is MultiMethodSymbol -> collectMethodQuery(multi.query, this)
        }
    }

    /**
     * 构造反向依赖邻接表：`depId -> 直接依赖 depId 的下游符号 id 列表`（确定性排序）。
     * 用于碰撞传递级联阻断（BFS）与依赖影响面分析。
     */
    fun dependentsMap(symbols: List<Symbol>): Map<String, List<String>> {
        val byId = symbols.associateBy { it.id }
        val map = LinkedHashMap<String, MutableList<String>>(symbols.size)
        for (s in symbols) {
            val deps = dependencies(s).mapNotNull { it.second?.id }.filter { it in byId && it != s.id }.distinct()
            for (d in deps) {
                val list = map.getOrPut(d) { ArrayList() }
                list += s.id
            }
        }
        return map
    }

    /** 按 DAG 依赖层级划分拓扑层：同一层内部互不依赖，可安全并行求解；存在环时剩余节点放在末层兜底。 */
    fun topologicalLevels(symbols: List<Symbol>): List<List<Symbol>> {
        val byId = symbols.associateBy { it.id }
        val inDegree = LinkedHashMap<String, Int>(symbols.size)
        val dependents = HashMap<String, MutableList<String>>(symbols.size)
        for (s in symbols) inDegree[s.id] = 0
        for (s in symbols) {
            val deps = dependencies(s).mapNotNull { it.second?.id }.filter { it in byId && it != s.id }.distinct()
            inDegree[s.id] = deps.size
            for (d in deps) {
                val list = dependents.getOrPut(d) { ArrayList() }
                list += s.id
            }
        }
        val levels = ArrayList<List<Symbol>>()
        val remaining = LinkedHashSet(symbols.map { it.id })
        while (remaining.isNotEmpty()) {
            val ready = remaining.filter { (inDegree[it] ?: 0) == 0 }
            if (ready.isEmpty()) {
                levels += remaining.map { byId.getValue(it) }
                break
            }
            levels += ready.map { byId.getValue(it) }
            for (id in ready) {
                val _ = remaining.remove(id)
                for (child in dependents[id].orEmpty()) {
                    inDegree[child] = (inDegree[child] ?: 1) - 1
                }
            }
        }
        return levels
    }

    /** 第一个前向引用（null）的说明；没有为 null。 */
    fun nullReference(symbol: Symbol): String? = dependencies(symbol).firstOrNull { it.second == null }?.let { (where, _) ->
        "forward reference: ${symbol.id} uses a symbol declared later in its group ($where is null)"
    }

    /** 多命中符号的第一个前向引用（null）说明；没有为 null。 */
    fun nullReference(multi: MultiSymbol): String? = dependencies(multi).firstOrNull { it.second == null }?.let { (where, _) ->
        "forward reference: ${multi.id} uses a symbol declared later in its group ($where is null)"
    }

    /** 整个目录的问题：前向引用、引用了不在目录里的符号、依赖成环。空列表表示没问题。 */
    fun problems(symbols: List<Symbol>, multiSymbols: List<MultiSymbol> = emptyList()): List<String> {
        val out = ArrayList<String>()
        val ids = symbols.mapTo(HashSet()) { it.id }
        for (s in symbols) {
            nullReference(s)?.let { out += it }
            dependencies(s).forEach { (where, dep) ->
                if (dep != null && dep.id !in ids) out += "${s.id}.$where refers to ${dep.id}, which is not in the catalog"
            }
        }
        for (m in multiSymbols) {
            nullReference(m)?.let { out += it }
            dependencies(m).forEach { (where, dep) ->
                if (dep != null && dep.id !in ids) out += "${m.id}.$where refers to ${dep.id}, which is not in the catalog"
            }
        }
        // 深度优先找环：0 未访问，1 在栈上，2 已完成。
        val state = HashMap<String, Int>()
        val byId = symbols.associateBy { it.id }
        val stack = ArrayList<String>()
        fun visit(s: Symbol) {
            when (state[s.id]) {
                2 -> return
                1 -> {
                    out += "dependency cycle: " + (stack.dropWhile { it != s.id } + s.id).joinToString(" -> ")
                    return
                }
            }
            state[s.id] = 1
            stack += s.id
            dependencies(s).forEach { (_, dep) -> if (dep != null) visit(byId[dep.id] ?: dep) }
            val _ = stack.removeAt(stack.size - 1)
            state[s.id] = 2
        }
        symbols.forEach(::visit)
        return out
    }
}
