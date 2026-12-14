package io.github.wzgrx.dexadapt.resolve

import io.github.wzgrx.dexadapt.ClassSymbol
import io.github.wzgrx.dexadapt.FieldAccess
import io.github.wzgrx.dexadapt.FieldSymbol
import io.github.wzgrx.dexadapt.JointConstraint
import io.github.wzgrx.dexadapt.JointGroup
import io.github.wzgrx.dexadapt.MethodSymbol
import io.github.wzgrx.dexadapt.Resolved
import io.github.wzgrx.dexadapt.Symbol

/**
 * 显式联合求解子图求解器（AC-3 弧相容 + MRV 有界回溯）。
 *
 * 坚守 DexAdapt 唯一命中铁律：
 * - 先为每个成员构建候选域（受 `maxDomainSize` 保护，防组合爆炸）；
 * - 执行 AC-3 弧相容持续缩小候选域；
 * - 按最小剩余值（MRV）启发式回溯枚举合法赋值元组，最多收集 2 组解即止：
 *   - 恰好 1 解 → 全组唯一命中；
 *   - 0 解 → 报无一致解；
 *   - ≥ 2 解 → 报多解歧义并附两组解差分对比，绝不猜测。
 */
internal object JointSolver {
    sealed interface Candidate {
        val resolved: Resolved
        val label: String

        data class Cls(val view: ClassView) : Candidate {
            override val resolved: Resolved = Resolved.Class(view.name)
            override val label: String = view.name
        }

        data class Mtd(val view: MethodView) : Candidate {
            override val resolved: Resolved = Resolved.Method(view.owner, view.name, view.params, view.returns)
            override val label: String = view.signature
        }

        data class Fld(val view: FieldView) : Candidate {
            override val resolved: Resolved = Resolved.Field(view.owner, view.name, view.type)
            override val label: String = "${view.owner}#${view.name}:${view.type}"
        }
    }

    sealed interface Outcome {
        data class Unique(val assignment: Map<String, Resolved>) : Outcome
        data class Failed(val reason: String, val status: String, val diffsByMember: Map<String, List<CandidateDiff>> = emptyMap()) : Outcome
    }

    private data class BinaryConstraint(
        val leftId: String,
        val rightId: String,
        val check: (Candidate, Candidate) -> Boolean,
    )

    fun solve(
        group: JointGroup,
        domainsProvider: (Symbol) -> List<Candidate>,
        isSubclass: (String, String) -> Boolean,
        invokes: (MethodView, MethodView) -> Boolean,
        checkCancelled: () -> Unit = {},
    ): Outcome {
        val memberIds = group.members.map { it.id }
        val domains = LinkedHashMap<String, MutableList<Candidate>>(group.members.size)

        // 1. 收集各成员候选域并执行有界门禁
        for (member in group.members) {
            checkCancelled()
            val cands = domainsProvider(member)
            if (cands.isEmpty()) {
                return Outcome.Failed(
                    reason = "joint group '${group.id}': member ${member.id} has 0 candidates",
                    status = "no_match",
                )
            }
            if (cands.size > group.maxDomainSize) {
                return Outcome.Failed(
                    reason = "joint group '${group.id}': member ${member.id} has ${cands.size} candidates (exceeds maxDomainSize=${group.maxDomainSize})",
                    status = "ambiguous",
                )
            }
            domains[member.id] = ArrayList(cands)
        }

        // 2. 将声明式 JointConstraint 编译为双向二元约束弧
        val constraints = ArrayList<BinaryConstraint>(group.constraints.size)
        val neighbors = LinkedHashMap<String, MutableList<Pair<String, BinaryConstraint>>>()
        for (id in memberIds) neighbors[id] = ArrayList()

        for (c in group.constraints) {
            val bc = compileConstraint(c, isSubclass, invokes)
            constraints += bc
            neighbors.getValue(bc.leftId) += (bc.rightId to bc)
            if (bc.leftId != bc.rightId) {
                neighbors.getValue(bc.rightId) += (bc.leftId to BinaryConstraint(bc.rightId, bc.leftId) { a, b -> bc.check(b, a) })
            }
        }

        // 3. AC-3 弧相容剪枝
        val queue = ArrayDeque<Pair<String, BinaryConstraint>>()
        for ((src, edges) in neighbors) {
            for ((_, edge) in edges) {
                queue.addLast(src to edge)
            }
        }
        while (queue.isNotEmpty()) {
            checkCancelled()
            val (xi, edge) = queue.removeFirst()
            val xj = edge.rightId
            val domI = domains.getValue(xi)
            val domJ = domains.getValue(xj)
            var revised = false
            val iter = domI.iterator()
            while (iter.hasNext()) {
                val vi = iter.next()
                // 自环约束（xi == xj）必须校验同一候选自身满足 edge.check(vi, vi)，不可与其他候选混配
                val supported = if (xi == xj) edge.check(vi, vi) else domJ.any { vj -> edge.check(vi, vj) }
                if (!supported) {
                    iter.remove()
                    revised = true
                }
            }
            if (domI.isEmpty()) {
                return Outcome.Failed(
                    reason = "joint group '${group.id}': no consistent assignment (domain of $xi emptied by arc consistency)",
                    status = "no_match",
                )
            }
            if (revised) {
                // 先按相邻变量 ID 去重，避免多条并行约束导致同一邻居的反向弧被重复入队
                val adjacentIds = neighbors.getValue(xi).mapTo(LinkedHashSet()) { it.first }
                for (xk in adjacentIds) {
                    if (xk == xj) continue
                    for ((target, edgeFromK) in neighbors.getValue(xk)) {
                        if (target == xi) {
                            queue.addLast(xk to edgeFromK)
                        }
                    }
                }
            }
        }

        // 4. MRV 有界回溯搜索（最多寻找 2 组解即停）
        val solutions = ArrayList<Map<String, Candidate>>(2)
        val current = LinkedHashMap<String, Candidate>(memberIds.size)

        fun isConsistent(varId: String, value: Candidate): Boolean {
            for ((otherId, edge) in neighbors.getValue(varId)) {
                val otherVal = if (otherId == varId) value else (current[otherId] ?: continue)
                if (!edge.check(value, otherVal)) return false
            }
            return true
        }

        fun backtrack() {
            checkCancelled()
            if (solutions.size >= 2) return
            if (current.size == memberIds.size) {
                solutions += LinkedHashMap(current)
                return
            }
            // 选择尚未赋值且候选域最小的变量（MRV）
            var nextId: String? = null
            var minSize = Int.MAX_VALUE
            for (id in memberIds) {
                if (id in current) continue
                val size = domains.getValue(id).size
                if (size < minSize) {
                    minSize = size
                    nextId = id
                }
            }
            val chosen = nextId ?: return
            for (cand in domains.getValue(chosen)) {
                if (!isConsistent(chosen, cand)) continue
                current[chosen] = cand
                backtrack()
                val _ = current.remove(chosen)
                if (solutions.size >= 2) return
            }
        }

        backtrack()

        return when (solutions.size) {
            0 -> Outcome.Failed(
                reason = "joint group '${group.id}': no consistent assignment satisfying all ${group.constraints.size} constraints",
                status = "no_match",
            )
            1 -> Outcome.Unique(solutions[0].mapValues { it.value.resolved })
            else -> {
                val diffsByMember = LinkedHashMap<String, List<CandidateDiff>>()
                for (id in memberIds) {
                    val grouped = LinkedHashMap<String, MutableList<Pair<Int, Map<String, Candidate>>>>()
                    solutions.forEachIndexed { solIdx, sol ->
                        val label = sol.getValue(id).label
                        grouped.getOrPut(label) { ArrayList() } += (solIdx to sol)
                    }
                    diffsByMember[id] = grouped.map { (candLabel, matchingSolutions) ->
                        val features = matchingSolutions.mapNotNull { (solIdx, sol) ->
                            val peerSummary = sol.entries
                                .filter { it.key != id }
                                .joinToString(", ") { "${it.key}=${it.value.label}" }
                            if (peerSummary.isEmpty()) null else "solution#$solIdx: $peerSummary"
                        }
                        CandidateDiff(
                            candidate = candLabel,
                            distinguishingFeatures = features,
                        )
                    }
                }
                Outcome.Failed(
                    reason = "joint group '${group.id}': multiple consistent solutions (>=2), refusing ambiguous match",
                    status = "ambiguous",
                    diffsByMember = diffsByMember,
                )
            }
        }
    }

    private fun compileConstraint(
        c: JointConstraint,
        isSubclass: (String, String) -> Boolean,
        invokes: (MethodView, MethodView) -> Boolean,
    ): BinaryConstraint = when (c) {
        is JointConstraint.PairFieldOf -> BinaryConstraint(c.holder.id, c.fieldType.id) { a, b ->
            val holder = (a as? Candidate.Cls)?.view ?: return@BinaryConstraint false
            val fType = (b as? Candidate.Cls)?.view ?: return@BinaryConstraint false
            holder.fields.any { it.type == fType.name }
        }
        is JointConstraint.PairCalls -> BinaryConstraint(c.caller.id, c.callee.id) { a, b ->
            val caller = (a as? Candidate.Mtd)?.view ?: return@BinaryConstraint false
            val callee = (b as? Candidate.Mtd)?.view ?: return@BinaryConstraint false
            invokes(caller, callee)
        }
        is JointConstraint.SamePackage -> BinaryConstraint(c.a.id, c.b.id) { a, b ->
            val ca = (a as? Candidate.Cls)?.view ?: return@BinaryConstraint false
            val cb = (b as? Candidate.Cls)?.view ?: return@BinaryConstraint false
            packageOf(ca.name) == packageOf(cb.name)
        }
        is JointConstraint.DistinctTargets -> BinaryConstraint(c.a.id, c.b.id) { a, b ->
            a.resolved != b.resolved
        }
        is JointConstraint.SubtypeOf -> BinaryConstraint(c.sub.id, c.sup.id) { a, b ->
            val sub = (a as? Candidate.Cls)?.view ?: return@BinaryConstraint false
            val sup = (b as? Candidate.Cls)?.view ?: return@BinaryConstraint false
            sub.name == sup.name || isSubclass(sub.name, sup.name)
        }
        is JointConstraint.MemberOf -> BinaryConstraint(c.owner.id, c.method.id) { a, b ->
            val owner = (a as? Candidate.Cls)?.view ?: return@BinaryConstraint false
            val method = (b as? Candidate.Mtd)?.view ?: return@BinaryConstraint false
            method.owner == owner.name || (c.searchHierarchy && isSubclass(owner.name, method.owner))
        }
        is JointConstraint.FieldMemberOf -> BinaryConstraint(c.owner.id, c.field.id) { a, b ->
            val owner = (a as? Candidate.Cls)?.view ?: return@BinaryConstraint false
            val field = (b as? Candidate.Fld)?.view ?: return@BinaryConstraint false
            field.owner == owner.name || (c.searchHierarchy && isSubclass(owner.name, field.owner))
        }
        is JointConstraint.UsesField -> BinaryConstraint(c.method.id, c.field.id) { a, b ->
            val method = (a as? Candidate.Mtd)?.view ?: return@BinaryConstraint false
            val field = (b as? Candidate.Fld)?.view ?: return@BinaryConstraint false
            val key = "${field.owner}#${field.name}"
            when (c.access) {
                FieldAccess.READ -> key in method.fieldReads
                FieldAccess.WRITE -> key in method.fieldWrites
                FieldAccess.ANY -> key in method.fieldRefs
            }
        }
        is JointConstraint.InstantiatedIn -> BinaryConstraint(c.created.id, c.creator.id) { a, b ->
            val created = (a as? Candidate.Cls)?.view ?: return@BinaryConstraint false
            val creator = (b as? Candidate.Mtd)?.view ?: return@BinaryConstraint false
            creator.calls.any { it.startsWith("${created.name}#<init>(") }
        }
    }
}
