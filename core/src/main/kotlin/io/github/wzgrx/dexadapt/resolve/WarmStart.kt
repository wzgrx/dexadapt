package io.github.wzgrx.dexadapt.resolve

import io.github.wzgrx.dexadapt.AliasSymbol
import io.github.wzgrx.dexadapt.Catalog
import io.github.wzgrx.dexadapt.ClassSymbol
import io.github.wzgrx.dexadapt.FieldSymbol
import io.github.wzgrx.dexadapt.MethodSymbol
import io.github.wzgrx.dexadapt.Resolved
import io.github.wzgrx.dexadapt.ScanTiming
import io.github.wzgrx.dexadapt.Symbol
import io.github.wzgrx.dexadapt.SymbolTable
import io.github.wzgrx.dexadapt.TypeRef
import io.github.wzgrx.dexadapt.isStagedPartial
import java.util.concurrent.CancellationException

/** Warm-Start 增量验证量化指标（DA20-09 / 四下游观测）。 */
internal data class WarmStartMetrics(
    val seedCandidates: Int = 0,
    val verifiedCandidates: Int = 0,
    val candidateMissing: Int = 0,
    val candidateRejected: Int = 0,
    val dependencyInvalidated: Int = 0,
    val groupInvalidated: Int = 0,
    val rescannedSymbols: Int = 0,
)

/**
 * 跨版本 Warm-Start 候选重新验证引擎（DA20-09）：
 *
 * 严格遵循语义等价红线：`SemanticResult(Warm(C, D, S)) == SemanticResult(Full(C, D))`。
 * 仅当当前数据源实现 [CandidateLookup] 并确认候选存在，且当前查询的完整候选空间可在当前版本被完全枚举并证明
 * 唯一等价命中该候选时（例如精确类名的 [ClassSymbol]、有界已验证所属类的 [MethodSymbol]/[FieldSymbol] 及
 * 目标已验证的 [AliasSymbol]），才接纳进入已验证集合；任何无法证明候选空间完整性或遇新增竞争候选、排名变化、
 * 联合组约束或历史 `missing`/`absent` 的符号一律进入差量补扫闭包。
 */
internal object WarmStart {
    data class ValidationOutcome(
        val verifiedEntries: Map<String, Resolved>,
        val metrics: WarmStartMetrics,
    )

    fun validate(
        catalog: Catalog,
        graph: ResolutionDependencyGraph,
        seed: SymbolTable?,
        source: SymbolSource,
        timing: ScanTiming,
        isSkipped: (Symbol) -> Boolean,
        hasPin: (Symbol) -> Boolean,
        verifySingleInCompleteSpace: (Symbol, Resolved, Map<String, Resolved>) -> Boolean,
    ): ValidationOutcome {
        if (seed == null) {
            return ValidationOutcome(emptyMap(), WarmStartMetrics(rescannedSymbols = catalog.symbols.count { !isSkipped(it) }))
        }
        // 1. 校验历史表适用范围：必须是完整表且内部集合无冲突
        val seedUsable = timing.measure("warm_seed_validation") {
            !seed.isStagedPartial && isSeedStructurallyValid(seed)
        }
        if (!seedUsable) {
            return ValidationOutcome(emptyMap(), WarmStartMetrics(rescannedSymbols = catalog.symbols.count { !isSkipped(it) }))
        }

        // 2. 数据源必须声明可信的候选存在性查询能力（CandidateLookup）；未知能力回退标准求解
        val lookup = source as? CandidateLookup
            ?: return ValidationOutcome(emptyMap(), WarmStartMetrics(rescannedSymbols = catalog.symbols.count { !isSkipped(it) }))

        val seedAbsent = seed.absent.toHashSet()
        val jointMemberIds = catalog.jointGroups.flatMapTo(HashSet()) { jg -> jg.members.map { it.id } }

        // 按 DAG 拓扑序遍历，使上游符号先完成验证供下游（Method/Field/Alias）使用
        val topoOrder = SymbolGraph.topologicalLevels(catalog.symbols).flatten()
        val provisionallyVerified = LinkedHashMap<String, Resolved>()
        val initialInvalid = LinkedHashSet<String>()

        var seedCandidates = 0
        var candidateMissing = 0
        var candidateRejected = 0

        for (symbol in topoOrder) {
            if (isSkipped(symbol)) {
                // 当前版本已跳过，不纳入复用候选
                continue
            }
            // 历史 missing 或 absent 绝不直接继承
            if (symbol.id in seed.missing || symbol.id in seedAbsent) {
                initialInvalid.add(symbol.id)
                continue
            }
            val candidate = seed.entries[symbol.id]
            if (candidate == null) {
                initialInvalid.add(symbol.id)
                continue
            }
            seedCandidates++

            // 带手工 pin 的符号直接走标准 checkPin（本身已是 O(1) classByName）
            if (hasPin(symbol)) {
                candidateRejected++
                initialInvalid.add(symbol.id)
                continue
            }

            // 联合求解组成员：任一成员存在域变化或竞争风险，均需整组重新求解以保证 AC-3 语义 100% 等价
            if (symbol.id in jointMemberIds) {
                candidateRejected++
                initialInvalid.add(symbol.id)
                continue
            }

            // 类型种类必须匹配规范目标
            val effective = if (symbol is AliasSymbol) symbol.canonicalTarget() else symbol
            val kindMatches = when (effective) {
                is ClassSymbol -> candidate is Resolved.Class
                is MethodSymbol -> candidate is Resolved.Method
                is FieldSymbol -> candidate is Resolved.Field
                else -> false
            }
            if (!kindMatches) {
                candidateRejected++
                initialInvalid.add(symbol.id)
                continue
            }

            // 前置依赖必须全部已在本轮验证通过（若有任何依赖被失效，先记为失效等待闭包处理）
            val deps = graph.forwardDeps[symbol.id].orEmpty()
            if (deps.any { it !in provisionallyVerified }) {
                initialInvalid.add(symbol.id)
                continue
            }

            // 查询当前数据源中的候选存在性（Boolean? 三态契约；非致命查询异常按未知能力安全回退标准冷扫）
            val exists = timing.measure("warm_candidate_lookup") {
                try {
                    lookup.contains(candidate)
                } catch (e: CancellationException) {
                    throw e
                } catch (e: InterruptedException) {
                    Thread.currentThread().interrupt()
                    throw e
                } catch (e: VirtualMachineError) {
                    throw e
                } catch (_: Exception) {
                    null
                } catch (_: LinkageError) {
                    null
                }
            }
            when (exists) {
                false -> {
                    candidateMissing++
                    initialInvalid.add(symbol.id)
                    continue
                }
                null -> {
                    candidateRejected++
                    initialInvalid.add(symbol.id)
                    continue
                }
                true -> Unit
            }

            // 强制门禁 #8：仅在当前查询的完整候选空间可证明唯一等价命中 candidate 时才接纳复用
            val proven = timing.measure("warm_candidate_verify") {
                if (symbol is AliasSymbol) {
                    val target = symbol.canonicalTarget()
                    target != null && provisionallyVerified[target.id] == candidate
                } else if (hasBoundedCompleteCandidateSpace(symbol)) {
                    verifySingleInCompleteSpace(symbol, candidate, provisionallyVerified)
                } else {
                    false
                }
            }
            if (proven) {
                provisionallyVerified[symbol.id] = candidate
            } else {
                candidateRejected++
                initialInvalid.add(symbol.id)
            }
        }

        // 3. O(V + E) 依赖与原子组失效闭包传播
        val invalidClosure = timing.measure("warm_dependency_closure") {
            graph.computeInvalidationClosure(initialInvalid)
        }
        val finalVerified = LinkedHashMap<String, Resolved>()
        var depOrGroupInvalidated = 0
        for ((id, resolved) in provisionallyVerified) {
            if (id in invalidClosure) {
                depOrGroupInvalidated++
            } else {
                finalVerified[id] = resolved
            }
        }

        val activeCount = catalog.symbols.count { !isSkipped(it) }
        val rescanned = (activeCount - finalVerified.size).coerceAtLeast(0)
        return ValidationOutcome(
            verifiedEntries = finalVerified,
            metrics = WarmStartMetrics(
                seedCandidates = seedCandidates,
                verifiedCandidates = finalVerified.size,
                candidateMissing = candidateMissing,
                candidateRejected = candidateRejected,
                dependencyInvalidated = depOrGroupInvalidated,
                groupInvalidated = catalog.coupledGroups.count { cg -> cg.symbolIds.any { it in invalidClosure } } +
                    catalog.jointGroups.count { jg -> jg.members.any { it.id in invalidClosure } },
                rescannedSymbols = rescanned,
            ),
        )
    }

    /**
     * 判断符号的查询是否具备可 O(1) 枚举完整候选空间的严格约束：
     * - [ClassSymbol]：仅当指定精确完整类名 `query.name != null` 时，完整候选空间至多 1 个类；
     * - [MethodSymbol]：当指定精确所属类 `query.owner != null`（非 `Any`/`SubtypeOf`）且不包含复杂跨类调用者扫描时，
     *   完整候选空间即所属类（或继承链）上的全部方法；
     * - [FieldSymbol]：始终由 `query.owner` 锚定所属类，完整候选空间即所属类（或继承链）上的全部字段。
     */
    internal fun hasBoundedCompleteCandidateSpace(symbol: Symbol): Boolean = when (symbol) {
        is ClassSymbol -> symbol.query.name != null
        is MethodSymbol -> {
            val owner = symbol.query.owner
            owner != null && isExactBoundedOwner(owner)
        }
        is FieldSymbol -> isExactBoundedOwner(symbol.query.owner)
        is AliasSymbol -> true
    }

    private fun isExactBoundedOwner(ref: TypeRef): Boolean = when (ref) {
        is TypeRef.Exact,
        is TypeRef.Of,
        is TypeRef.SuperOf,
        is TypeRef.ReturnOf,
        is TypeRef.ParamOf,
        is TypeRef.OwnerOf,
        is TypeRef.FieldTypeOf,
        is TypeRef.OuterOf,
        is TypeRef.HierarchyOf -> true
        is TypeRef.OneOf -> ref.options.isNotEmpty() && ref.options.all(::isExactBoundedOwner)
        TypeRef.Any, is TypeRef.SubtypeOf -> false
    }

    private fun isSeedStructurallyValid(seed: SymbolTable): Boolean {
        val stagedFlag = seed.staged
        if (stagedFlag != null && seed.partial != stagedFlag) return false
        val entries = seed.entries.keys
        val multi = seed.multiEntries.keys
        val missing = seed.missing.keys
        val absent = seed.absent.toHashSet()
        if (entries.any { it in multi || it in missing || it in absent }) return false
        if (multi.any { it in missing || it in absent }) return false
        if (missing.any { it in absent }) return false
        return true
    }
}
