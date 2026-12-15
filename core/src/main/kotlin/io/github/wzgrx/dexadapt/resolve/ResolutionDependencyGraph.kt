package io.github.wzgrx.dexadapt.resolve

import io.github.wzgrx.dexadapt.AliasSymbol
import io.github.wzgrx.dexadapt.Catalog
import io.github.wzgrx.dexadapt.CoupledGroup
import io.github.wzgrx.dexadapt.JointGroup
import io.github.wzgrx.dexadapt.MultiSymbol
import io.github.wzgrx.dexadapt.Symbol

/**
 * 当前目录的统一依赖与原子组闭包图（DA20-09 / DA20-10）：
 * 统一表达单目标符号、Alias、内部符号、多命中符号、联合求解组与耦合原子组的正向依赖、反向依赖与同组传播边，
 * 并通过邻接表与工作队列以 `O(V + E)` 复杂度完成失效闭包传播与分阶段闭包规划。
 */
internal class ResolutionDependencyGraph private constructor(
    val catalog: Catalog,
    val symbolsById: Map<String, Symbol>,
    val multiById: Map<String, MultiSymbol>,
    val forwardDeps: Map<String, Set<String>>,
    val reverseDeps: Map<String, Set<String>>,
    val coupledPeers: Map<String, Set<String>>,
    val jointPeers: Map<String, Set<String>>,
    val jointGroupsByMember: Map<String, List<JointGroup>>,
    val aliasToCanonical: Map<String, String>,
    val canonicalToAliases: Map<String, Set<String>>,
) {
    /**
     * 基于初始失效集合执行 `O(V + E)` 不动点闭包传播：
     * 1. 依赖项失效 → 使所有直接/间接依赖它的符号（含多命中符号）失效；
     * 2. 任一耦合成员失效 → 整组耦合原子成员失效；
     * 3. 任一联合求解成员失效 → 整组联合求解成员失效；
     * 4. Alias 与规范目标双向保持一致；
     * 5. 多命中符号默认加入重算集合。
     */
    fun computeInvalidationClosure(initialInvalid: Set<String>): Set<String> {
        val invalid = LinkedHashSet<String>(initialInvalid.size + catalog.multiSymbols.size)
        val queue = ArrayDeque<String>()

        fun enqueue(id: String) {
            if (invalid.add(id)) {
                queue.addLast(id)
            }
        }

        for (id in initialInvalid) enqueue(id)
        for (ms in catalog.multiSymbols) enqueue(ms.id)

        while (queue.isNotEmpty()) {
            val cur = queue.removeFirst()
            // 1. 反向依赖传播
            for (dep in reverseDeps[cur].orEmpty()) {
                enqueue(dep)
            }
            // 2. 耦合原子组传播
            for (peer in coupledPeers[cur].orEmpty()) {
                enqueue(peer)
            }
            // 3. 联合求解组传播
            for (peer in jointPeers[cur].orEmpty()) {
                enqueue(peer)
            }
            // 4. Alias 与规范目标双向一致
            for (aliasId in canonicalToAliases[cur].orEmpty()) {
                enqueue(aliasId)
            }
            aliasToCanonical[cur]?.let { canonicalId ->
                // 若 Alias 本身失效但目标未变，仅保持目标校验状态；若目标失效则上面的 canonicalToAliases 已传播到 Alias
                val _ = canonicalId
            }
        }
        return invalid
    }

    /**
     * 为优先 ID 集合计算分阶段闭合集合（单目标符号 + 多命中符号 + 前置依赖 + 耦合组 + 联合组完整闭包），
     * 确保阶段 1 绝不撕裂任何依赖、耦合组或联合组。
     */
    fun computePriorityClosure(priorityIds: Set<String>): Set<String> {
        if (priorityIds.isEmpty()) return emptySet()
        val closure = LinkedHashSet<String>()
        val queue = ArrayDeque<String>()

        fun enqueue(id: String) {
            if ((id in symbolsById || id in multiById) && closure.add(id)) {
                queue.addLast(id)
            }
        }

        for (id in priorityIds) {
            enqueue(id)
        }
        while (queue.isNotEmpty()) {
            val cur = queue.removeFirst()
            for (dep in forwardDeps[cur].orEmpty()) {
                enqueue(dep)
            }
            for (peer in coupledPeers[cur].orEmpty()) {
                enqueue(peer)
            }
            for (peer in jointPeers[cur].orEmpty()) {
                enqueue(peer)
            }
        }
        return closure
    }

    companion object {
        fun build(catalog: Catalog): ResolutionDependencyGraph {
            val symbolsById = LinkedHashMap<String, Symbol>(catalog.symbols.size)
            for (s in catalog.symbols) symbolsById[s.id] = s
            val multiById = LinkedHashMap<String, MultiSymbol>(catalog.multiSymbols.size)
            for (ms in catalog.multiSymbols) multiById[ms.id] = ms

            val forward = HashMap<String, MutableSet<String>>()
            val reverse = HashMap<String, MutableSet<String>>()
            val aliasToCanonical = HashMap<String, String>()
            val canonicalToAliases = HashMap<String, MutableSet<String>>()

            fun addEdge(from: String, to: String) {
                forward.getOrPut(from) { LinkedHashSet() }.add(to)
                reverse.getOrPut(to) { LinkedHashSet() }.add(from)
            }

            for (s in catalog.symbols) {
                for ((_, dep) in SymbolGraph.dependencies(s)) {
                    if (dep != null && dep.id in symbolsById) {
                        addEdge(s.id, dep.id)
                    }
                }
                if (s is AliasSymbol) {
                    val canonical = s.canonicalTarget()
                    if (canonical != null && canonical.id in symbolsById) {
                        aliasToCanonical[s.id] = canonical.id
                        canonicalToAliases.getOrPut(canonical.id) { LinkedHashSet() }.add(s.id)
                    }
                }
            }
            for (ms in catalog.multiSymbols) {
                for ((_, dep) in SymbolGraph.dependencies(ms)) {
                    if (dep != null && dep.id in symbolsById) {
                        addEdge(ms.id, dep.id)
                    }
                }
            }

            val coupledPeers = HashMap<String, MutableSet<String>>()
            for (cg: CoupledGroup in catalog.coupledGroups) {
                val valid = cg.symbolIds.filter { it in symbolsById }
                for (id in valid) {
                    val peers = coupledPeers.getOrPut(id) { LinkedHashSet() }
                    for (other in valid) {
                        if (other != id) peers.add(other)
                    }
                }
            }

            val jointPeers = HashMap<String, MutableSet<String>>()
            val jointGroupsByMember = HashMap<String, MutableList<JointGroup>>()
            for (jg in catalog.jointGroups) {
                val valid = jg.members.map { it.id }.filter { it in symbolsById }
                for (id in valid) {
                    jointGroupsByMember.getOrPut(id) { ArrayList() }.add(jg)
                    val peers = jointPeers.getOrPut(id) { LinkedHashSet() }
                    for (other in valid) {
                        if (other != id) peers.add(other)
                    }
                }
            }

            return ResolutionDependencyGraph(
                catalog = catalog,
                symbolsById = symbolsById,
                multiById = multiById,
                forwardDeps = forward,
                reverseDeps = reverse,
                coupledPeers = coupledPeers,
                jointPeers = jointPeers,
                jointGroupsByMember = jointGroupsByMember,
                aliasToCanonical = aliasToCanonical,
                canonicalToAliases = canonicalToAliases,
            )
        }
    }
}
