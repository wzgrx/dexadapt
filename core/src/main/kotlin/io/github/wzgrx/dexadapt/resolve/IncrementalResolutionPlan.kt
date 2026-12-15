package io.github.wzgrx.dexadapt.resolve

import io.github.wzgrx.dexadapt.Catalog
import io.github.wzgrx.dexadapt.JointGroup
import io.github.wzgrx.dexadapt.MultiSymbol
import io.github.wzgrx.dexadapt.Resolved
import io.github.wzgrx.dexadapt.Symbol

/**
 * 增量分阶段解析执行计划（DA20-09 / DA20-10）：
 * 统一承载已证明与冷扫等价的验证候选集合、差量补扫闭包、按阶段划分的符号批次及每批按需延迟求解的联合组。
 */
internal data class IncrementalResolutionPlan(
    val stages: List<StageSlice>,
    val verifiedEntries: Map<String, Resolved>,
    val metrics: WarmStartMetrics,
) {
    internal data class StageSlice(
        val symbols: List<Symbol>,
        val multiSymbols: List<MultiSymbol>,
        val jointGroups: List<JointGroup>,
    )

    companion object {
        fun build(
            catalog: Catalog,
            graph: ResolutionDependencyGraph,
            priorityIds: Set<String>,
            verifiedEntries: Map<String, Resolved>,
            metrics: WarmStartMetrics,
        ): IncrementalResolutionPlan {
            val validPriority = priorityIds.filterTo(LinkedHashSet()) { it in graph.symbolsById || it in graph.multiById }
            val priorityClosure = if (validPriority.isEmpty()) emptySet() else graph.computePriorityClosure(validPriority)
            val allSymbolIds = catalog.symbols.mapTo(LinkedHashSet()) { it.id }
            val allMultiIds = catalog.multiSymbols.mapTo(LinkedHashSet()) { it.id }
            val hasTwoStages = priorityClosure.isNotEmpty() &&
                (priorityClosure.size < allSymbolIds.size + allMultiIds.size)

            val rawBatches: List<Pair<List<Symbol>, List<MultiSymbol>>> = if (hasTwoStages) {
                val firstSymbols = catalog.symbols.filter { it.id in priorityClosure }
                val firstMulti = catalog.multiSymbols.filter { it.id in priorityClosure }
                val restSymbols = catalog.symbols.filter { it.id !in priorityClosure }
                val restMulti = catalog.multiSymbols.filter { it.id !in priorityClosure }
                listOf(firstSymbols to firstMulti, restSymbols to restMulti)
                    .filter { (syms, multis) -> syms.isNotEmpty() || multis.isNotEmpty() }
            } else {
                listOf(catalog.symbols to catalog.multiSymbols)
            }

            // 按阶段延迟分配联合求解组：优先批仅挂载涉及本批符号的联合组，绝不将无关联合组提前到首批之前
            val assignedJointIds = HashSet<String>()
            val slices = rawBatches.mapIndexed { idx, (syms, multis) ->
                val stageSymIds = syms.mapTo(HashSet()) { it.id }
                val stageJoints = if (idx == rawBatches.lastIndex) {
                    catalog.jointGroups.filter { assignedJointIds.add(it.id) }
                } else {
                    catalog.jointGroups.filter { jg ->
                        jg.id !in assignedJointIds && jg.members.any { it.id in stageSymIds }
                    }.onEach { assignedJointIds.add(it.id) }
                }
                StageSlice(symbols = syms, multiSymbols = multis, jointGroups = stageJoints)
            }
            return IncrementalResolutionPlan(
                stages = slices,
                verifiedEntries = verifiedEntries,
                metrics = metrics,
            )
        }
    }
}
