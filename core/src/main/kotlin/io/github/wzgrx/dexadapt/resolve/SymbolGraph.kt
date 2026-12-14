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

import java.util.IdentityHashMap

/**
 * 符号之间的依赖（查询里引用的其它符号），以及目录的结构检查（R7）：
 *  - 引用了同一个 SymbolGroup 里**后声明**的符号时，Kotlin 初始化到这里拿到的是 null（`calls`、`usesFields`、
 *    `excludes` 这些列表不会报错），解析时会变成看不懂的空指针；
 *  - 依赖成环或复合 [TypeRef] 自身成环会无限递归。
 * 解析器遇到这两种情况给出明确的错误；[problems] 在单测里对整个目录检查一遍，不需要 APK。
 */
object SymbolGraph {
    /** 复合 TypeRef 允许的最大嵌套深度（防止恶意或错误构造导致栈溢出）。 */
    private const val MAX_TYPE_REF_DEPTH = 64

    private fun collectTypeRef(
        where: String,
        t: TypeRef?,
        out: MutableList<Pair<String, Symbol?>>,
        typeErrors: MutableList<String>? = null,
        ownerPrefix: String = "",
        activePath: IdentityHashMap<TypeRef, Boolean> = IdentityHashMap(),
        depth: Int = 0,
    ) {
        if (t == null || t is TypeRef.Exact || t is TypeRef.Any) return
        if (depth > MAX_TYPE_REF_DEPTH) {
            typeErrors?.add("${ownerPrefix}$where: type reference nesting exceeds max depth $MAX_TYPE_REF_DEPTH")
            return
        }
        if (t is TypeRef.SubtypeOf || t is TypeRef.OneOf) {
            if (activePath.containsKey(t)) {
                typeErrors?.add("${ownerPrefix}$where: cyclic TypeRef reference detected")
                return
            }
            activePath[t] = true
            try {
                if (t is TypeRef.SubtypeOf) {
                    collectTypeRef("$where.base", t.base, out, typeErrors, ownerPrefix, activePath, depth + 1)
                } else if (t is TypeRef.OneOf) {
                    t.options.forEachIndexed { i, opt ->
                        collectTypeRef("$where[$i]", opt, out, typeErrors, ownerPrefix, activePath, depth + 1)
                    }
                }
            } finally {
                val _ = activePath.remove(t)
            }
            return
        }
        when (t) {
            is TypeRef.Of -> out += (where to (t.symbol as Symbol?))
            is TypeRef.SuperOf -> out += (where to (t.symbol as Symbol?))
            is TypeRef.ReturnOf -> out += (where to (t.symbol as Symbol?))
            is TypeRef.ParamOf -> out += (where to (t.symbol as Symbol?))
            is TypeRef.OwnerOf -> out += (where to (t.symbol as Symbol?))
            is TypeRef.FieldTypeOf -> out += (where to (t.symbol as Symbol?))
            is TypeRef.OuterOf -> out += (where to (t.symbol as Symbol?))
            is TypeRef.HierarchyOf -> out += (where to (t.symbol as Symbol?))
            TypeRef.Any, is TypeRef.Exact -> {}
        }
    }

    private fun collectShape(
        where: String,
        s: MethodShape,
        out: MutableList<Pair<String, Symbol?>>,
        typeErrors: MutableList<String>? = null,
        ownerPrefix: String = "",
    ) {
        s.params?.forEachIndexed { i, p -> collectTypeRef("$where.params[$i]", p, out, typeErrors, ownerPrefix) }
        s.paramsAt.entries.sortedBy { it.key }.forEach { (idx, p) -> collectTypeRef("$where.paramsAt[$idx]", p, out, typeErrors, ownerPrefix) }
        collectTypeRef("$where.returns", s.returns, out, typeErrors, ownerPrefix)
        s.instructionSteps.forEachIndexed { i, step ->
            step.callSymbol?.let { out += ("$where.instructionSteps[$i].callSymbol" to it) }
            step.fieldSymbol?.let { out += ("$where.instructionSteps[$i].fieldSymbol" to it) }
        }
    }

    private fun collectClassQuery(
        q: ClassQuery,
        out: MutableList<Pair<String, Symbol?>>,
        typeErrors: MutableList<String>? = null,
        ownerPrefix: String = "",
    ) {
        collectTypeRef("superclass", q.superclass, out, typeErrors, ownerPrefix)
        q.interfaces.forEachIndexed { i, t -> collectTypeRef("interfaces[$i]", t, out, typeErrors, ownerPrefix) }
        q.fieldTypes.forEachIndexed { i, t -> collectTypeRef("fieldTypes[$i]", t, out, typeErrors, ownerPrefix) }
        q.methods.forEachIndexed { i, m -> collectShape("methods[$i]", m, out, typeErrors, ownerPrefix) }
        q.excludeMethods.forEachIndexed { i, m -> collectShape("excludeMethods[$i]", m, out, typeErrors, ownerPrefix) }
        q.excludeSuperclasses.forEachIndexed { i, t -> collectTypeRef("excludeSuperclasses[$i]", t, out, typeErrors, ownerPrefix) }
        collectTypeRef("hasAncestor", q.hasAncestor, out, typeErrors, ownerPrefix)
        collectTypeRef("samePackageAs", q.samePackageAs, out, typeErrors, ownerPrefix)
        collectTypeRef("fieldOf", q.fieldOf, out, typeErrors, ownerPrefix)
        q.instantiatedIn.forEachIndexed { i, m -> out += ("instantiatedIn[$i]" to (m as Symbol?)) }
        q.declares.forEachIndexed { i, m -> out += ("declares[$i]" to (m as Symbol?)) }
    }

    private fun collectMethodQuery(
        q: MethodQuery,
        out: MutableList<Pair<String, Symbol?>>,
        typeErrors: MutableList<String>? = null,
        ownerPrefix: String = "",
    ) {
        collectTypeRef("owner", q.owner, out, typeErrors, ownerPrefix)
        collectShape("shape", q.shape, out, typeErrors, ownerPrefix)
        q.variants.forEachIndexed { i, v -> collectShape("variants[$i]", v.shape, out, typeErrors, ownerPrefix) }
        q.calls.forEachIndexed { i, m -> out += ("calls[$i]" to (m as Symbol?)) }
        q.excludeCalls.forEachIndexed { i, m -> out += ("excludeCalls[$i]" to (m as Symbol?)) }
        q.usesFields.forEachIndexed { i, f -> out += ("usesFields[$i]" to (f as Symbol?)) }
        q.readsFields.forEachIndexed { i, f -> out += ("readsFields[$i]" to (f as Symbol?)) }
        q.writesFields.forEachIndexed { i, f -> out += ("writesFields[$i]" to (f as Symbol?)) }
        q.excludes.forEachIndexed { i, m -> out += ("excludes[$i]" to (m as Symbol?)) }
        q.calledBy.forEachIndexed { i, m -> out += ("calledBy[$i]" to (m as Symbol?)) }
    }

    private fun collectDependencies(
        symbol: Symbol,
        out: MutableList<Pair<String, Symbol?>>,
        typeErrors: MutableList<String>?,
    ) {
        val prefix = "${symbol.id}."
        when (symbol) {
            is ClassSymbol -> collectClassQuery(symbol.query, out, typeErrors, prefix)
            is MethodSymbol -> collectMethodQuery(symbol.query, out, typeErrors, prefix)
            is FieldSymbol -> with(symbol.query) {
                collectTypeRef("owner", owner, out, typeErrors, prefix)
                collectTypeRef("type", type, out, typeErrors, prefix)
                accessedIn.forEachIndexed { i, m -> out += ("accessedIn[$i]" to (m as Symbol?)) }
                readIn.forEachIndexed { i, m -> out += ("readIn[$i]" to (m as Symbol?)) }
                writeIn.forEachIndexed { i, m -> out += ("writeIn[$i]" to (m as Symbol?)) }
            }
            is AliasSymbol -> {
                out += ("target" to (symbol.target as Symbol?))
            }
        }
    }

    private fun collectDependencies(
        multi: MultiSymbol,
        out: MutableList<Pair<String, Symbol?>>,
        typeErrors: MutableList<String>?,
    ) {
        val prefix = "${multi.id}."
        when (multi) {
            is MultiClassSymbol -> collectClassQuery(multi.query, out, typeErrors, prefix)
            is MultiMethodSymbol -> collectMethodQuery(multi.query, out, typeErrors, prefix)
        }
    }

    /** [symbol] 的查询直接引用的符号；列表里的 null 表示前向引用。 */
    fun dependencies(symbol: Symbol): List<Pair<String, Symbol?>> = buildList {
        collectDependencies(symbol, this, typeErrors = null)
    }

    /** 多命中符号 [multi] 直接引用的单目标符号列表。 */
    fun dependencies(multi: MultiSymbol): List<Pair<String, Symbol?>> = buildList {
        collectDependencies(multi, this, typeErrors = null)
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

    /** 按 DAG 依赖层级划分拓扑层（O(V+E) Kahn 分层队列）：同一层内部互不依赖，可安全并行求解；存在环时剩余节点放在末层兜底。 */
    fun topologicalLevels(symbols: List<Symbol>): List<List<Symbol>> {
        val byId = symbols.associateBy { it.id }
        val orderIndex = HashMap<String, Int>(symbols.size)
        val inDegree = LinkedHashMap<String, Int>(symbols.size)
        val dependents = HashMap<String, MutableList<String>>(symbols.size)
        symbols.forEachIndexed { idx, s ->
            orderIndex[s.id] = idx
            inDegree[s.id] = 0
        }
        for (s in symbols) {
            val deps = dependencies(s).mapNotNull { it.second?.id }.filter { it in byId && it != s.id }.distinct()
            inDegree[s.id] = deps.size
            for (d in deps) {
                val list = dependents.getOrPut(d) { ArrayList() }
                list += s.id
            }
        }
        val levels = ArrayList<List<Symbol>>()
        val remaining = LinkedHashSet<String>(symbols.size)
        for (s in symbols) remaining += s.id
        var current = symbols.map { it.id }.filter { (inDegree[it] ?: 0) == 0 }
        while (current.isNotEmpty()) {
            levels += current.map { byId.getValue(it) }
            val nextSet = LinkedHashSet<String>()
            for (id in current) {
                val _ = remaining.remove(id)
                for (child in dependents[id].orEmpty()) {
                    val deg = (inDegree[child] ?: 1) - 1
                    inDegree[child] = deg
                    if (deg == 0 && child in remaining) {
                        nextSet += child
                    }
                }
            }
            current = if (nextSet.size <= 1) nextSet.toList() else nextSet.sortedBy { orderIndex[it] ?: Int.MAX_VALUE }
        }
        if (remaining.isNotEmpty()) {
            levels += remaining.map { byId.getValue(it) }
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

    /** 整个目录的问题：复合 TypeRef 成环/过深、前向引用、引用了不在目录里的符号、依赖成环（显式迭代栈防深链栈溢出）。空列表表示没问题。 */
    fun problems(symbols: List<Symbol>, multiSymbols: List<MultiSymbol> = emptyList()): List<String> {
        val out = ArrayList<String>()
        val ids = symbols.mapTo(HashSet()) { it.id }
        val depsBySymbolId = HashMap<String, List<Symbol>>(symbols.size)
        for (s in symbols) {
            val deps = ArrayList<Pair<String, Symbol?>>()
            collectDependencies(s, deps, out)
            deps.firstOrNull { it.second == null }?.let { (where, _) ->
                out += "forward reference: ${s.id} uses a symbol declared later in its group ($where is null)"
            }
            val resolvedDeps = ArrayList<Symbol>()
            for ((where, dep) in deps) {
                if (dep != null) {
                    if (dep.id !in ids) {
                        out += "${s.id}.$where refers to ${dep.id}, which is not in the catalog"
                    }
                    resolvedDeps += dep
                }
            }
            depsBySymbolId[s.id] = resolvedDeps
        }
        for (m in multiSymbols) {
            val deps = ArrayList<Pair<String, Symbol?>>()
            collectDependencies(m, deps, out)
            deps.firstOrNull { it.second == null }?.let { (where, _) ->
                out += "forward reference: ${m.id} uses a symbol declared later in its group ($where is null)"
            }
            for ((where, dep) in deps) {
                if (dep != null && dep.id !in ids) {
                    out += "${m.id}.$where refers to ${dep.id}, which is not in the catalog"
                }
            }
        }
        // 显式栈迭代 DFS 找环（避免长依赖链触发 StackOverflowError）：0 未访问，1 在栈上，2 已完成。
        val state = HashMap<String, Int>(symbols.size)
        val byId = symbols.associateBy { it.id }
        class Frame(val id: String, val deps: List<Symbol>, var index: Int = 0)
        val frames = ArrayList<Frame>()
        val path = ArrayList<String>()
        for (root in symbols) {
            if (state[root.id] != null) continue
            state[root.id] = 1
            path += root.id
            frames += Frame(root.id, depsBySymbolId[root.id] ?: dependencies(root).mapNotNull { it.second })
            while (frames.isNotEmpty()) {
                val top = frames[frames.lastIndex]
                if (top.index >= top.deps.size) {
                    val _ = frames.removeAt(frames.lastIndex)
                    val _ = path.removeAt(path.lastIndex)
                    state[top.id] = 2
                    continue
                }
                val rawDep = top.deps[top.index++]
                val dep = byId[rawDep.id] ?: rawDep
                when (state[dep.id]) {
                    2 -> {}
                    1 -> {
                        out += "dependency cycle: " + (path.dropWhile { it != dep.id } + dep.id).joinToString(" -> ")
                    }
                    else -> {
                        state[dep.id] = 1
                        path += dep.id
                        val nextDeps = depsBySymbolId[dep.id] ?: dependencies(dep).mapNotNull { it.second }
                        frames += Frame(dep.id, nextDeps)
                    }
                }
            }
        }
        return out
    }
}
