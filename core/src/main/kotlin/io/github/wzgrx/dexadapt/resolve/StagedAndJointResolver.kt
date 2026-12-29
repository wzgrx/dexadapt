package io.github.wzgrx.dexadapt.resolve

import io.github.wzgrx.dexadapt.AliasSymbol
import io.github.wzgrx.dexadapt.ClassQuery
import io.github.wzgrx.dexadapt.ClassSymbol
import io.github.wzgrx.dexadapt.Collision
import io.github.wzgrx.dexadapt.DexAdaptEngine
import io.github.wzgrx.dexadapt.FieldSymbol
import io.github.wzgrx.dexadapt.JointGroup
import io.github.wzgrx.dexadapt.MethodQuery
import io.github.wzgrx.dexadapt.MethodSymbol
import io.github.wzgrx.dexadapt.MultiClassSymbol
import io.github.wzgrx.dexadapt.MultiMethodSymbol
import io.github.wzgrx.dexadapt.MultiSymbol
import io.github.wzgrx.dexadapt.Resolved
import io.github.wzgrx.dexadapt.Symbol
import io.github.wzgrx.dexadapt.SymbolTable
import io.github.wzgrx.dexadapt.resolve.SymbolResolver.Unresolved
import io.github.wzgrx.dexadapt.spec.SpecLint
import java.util.IdentityHashMap

internal fun SymbolResolver.runTableInStages(
    stages: List<List<Symbol>>,
    onStage: (SymbolTable) -> Unit,
    onProgress: (done: Int, total: Int) -> Unit,
): SymbolTable {
    val all = stages.flatten().distinctBy { it.id }
    val internalIds = all.filter { it.internal }.mapTo(HashSet()) { it.id }
    val entries = sortedMapOf<String, Resolved>()
    val missing = sortedMapOf<String, String>()
    val diagOut = sortedMapOf<String, ResolutionFunnel>()
    val absentList = ArrayList<String>()
    for (s in all) {
        if (isSkipped(s)) {
            absentList += s.id
            timing.record("symbol_absent", 0, symbol = s.id)
        }
    }
    for (ms in multiSymbols) {
        if (isSkippedMulti(ms)) {
            absentList += ms.id
            timing.record("symbol_absent", 0, symbol = ms.id)
        }
    }
    val stageAbsentPublic = absentList.filterNot { it in internalIds }.distinct().sorted()
    val totalProgress = all.size + multiSymbols.size
    val solvedJointIds = HashSet<String>()
    val allById = all.associateBy { it.id }
    val jointByMemberId = HashMap<String, MutableList<JointGroup>>()
    for (jg in jointGroups) {
        for (m in jg.members) {
            jointByMemberId.getOrPut(m.id) { ArrayList() }.add(jg)
        }
    }

    var count = 0
    val visited = HashSet<String>()
    stages.forEachIndexed { i, stage ->
        context.checkCancelled()
        val pending = stage.filter { visited.add(it.id) }
        val pendingIds = pending.mapTo(HashSet()) { it.id }
        val stageJoints = if (i == stages.lastIndex) {
            jointGroups.filter { solvedJointIds.add(it.id) }
        } else {
            // 计算本阶段符号的传递前置依赖闭包（含经由普通符号或联合组传递触达的联合组成员），
            // 确保任何依赖联合组成员的符号在单独解析前均先完成对应联合消歧
            val closureIds = HashSet<String>(pendingIds)
            val depQueue = ArrayDeque<Symbol>()
            for (s in pending) depQueue.addLast(s)
            while (depQueue.isNotEmpty()) {
                val cur = depQueue.removeFirst()
                for ((_, dep) in SymbolGraph.dependencies(cur)) {
                    if (dep != null && closureIds.add(dep.id)) {
                        depQueue.addLast(allById[dep.id] ?: dep)
                    }
                }
                for (jg in jointByMemberId[cur.id].orEmpty()) {
                    for (m in jg.members) {
                        if (closureIds.add(m.id)) {
                            depQueue.addLast(allById[m.id] ?: m)
                        }
                    }
                }
            }
            jointGroups.filter { jg -> jg.id !in solvedJointIds && jg.members.any { it.id in closureIds } }
                .onEach { solvedJointIds.add(it.id) }
        }
        // 按本阶段需要求解的符号与相关联合组做精准预取，不再把整个目录的联合组提前到首批之前（DA20-10 C）
        val stagePrefetchSymbols = LinkedHashMap<String, Symbol>()
        for (s in pending) {
            if (!isSkipped(s)) stagePrefetchSymbols[s.id] = s
        }
        for (jg in stageJoints) {
            for (m in jg.members) {
                if (!isSkipped(m)) stagePrefetchSymbols[m.id] = m
            }
        }
        val plan = buildPrefetchPlan(
            stagePrefetchSymbols.values.toList(),
            if (i == stages.lastIndex) multiSymbols.filterNot(::isSkippedMulti) else emptyList(),
        )
        if (!plan.isEmpty) {
            timing.measure("stage_strings_prefetch") {
                if (!source.prefetch(plan)) {
                    source.prefetchStrings(plan.exactStrings + plan.classExactStrings)
                }
            }
        }
        if (stageJoints.isNotEmpty()) {
            solveJointGroupSubset(stageJoints, all)
        }
        for (s in pending) {
            context.checkCancelled()
            if (!isSkipped(s)) {
                resolve(s).fold(
                    { entries[s.id] = it },
                    { err ->
                        missing[s.id] = err.message ?: err.toString()
                        val funnel = (err as? Unresolved)?.funnel ?: sessionDiagnostics[s.id]
                        if (funnel != null) diagOut[s.id] = funnel
                    },
                )
            }
            onProgress(++count, totalProgress)
        }
        flushCacheCounts()
        if (i < stages.lastIndex) {
            val stageEntries = entries.toSortedMap()
            val stageMissing = missing.toSortedMap()
            val stageDiags = diagOut.toSortedMap()
            val stageSymbols = all.filter { it.id in visited }
            val stageCollisions = enforceCollisions(stageSymbols, stageEntries, stageMissing, stageDiags, recordGlobally = false)
            if (coupledGroups.isNotEmpty()) {
                enforceCoupledGroups(stageSymbols, absentList.toSet(), stageEntries, stageMissing, stageDiags, recordGlobally = false)
            }
            for (id in internalIds) {
                val _ = stageEntries.remove(id)
                val _ = stageMissing.remove(id)
                val _ = stageDiags.remove(id)
            }
            onStage(
                SymbolTable(
                    versionCode = versionCode,
                    dexSha256 = source.dexSha256,
                    entries = stageEntries.toMap(),
                    missing = stageMissing.toMap(),
                    absent = stageAbsentPublic.toList(),
                    partial = true,
                    staged = true,
                    collisions = stageCollisions.toList(),
                    diagnostics = stageDiags.toMap(),
                    engineEpoch = if (recordEngineEpoch) DexAdaptEngine.RESOLVER_EPOCH else null,
                ),
            )
        }
    }
    return finishTable(
        symbols = all,
        absentList = absentList,
        entries = entries,
        missing = missing,
        diagOut = diagOut,
        onMultiProgress = { onProgress(++count, totalProgress) },
    )
}

/**
 * 求解全部显式联合子图（[JointGroup]）：
 * 先基于传递外部依赖构造组间依赖图并按确定性拓扑序（同层按 `id` 字典序）求解，
 * 避免目录声明顺序影响解析正确性；仅在全组恰好存在唯一合法赋值时将结果写入 [done]。
 */
internal fun SymbolResolver.solveJointGroups(allSymbols: List<Symbol>) {
    solveJointGroupSubset(jointGroups, allSymbols)
}

internal fun SymbolResolver.solveJointGroupSubset(groups: List<JointGroup>, allSymbols: List<Symbol>) {
    if (groups.isEmpty()) return
    val byId = allSymbols.associateBy { it.id }
    val extDepsByGroup = IdentityHashMap<JointGroup, Set<String>>(groups.size)
    val memberIdsByGroup = IdentityHashMap<JointGroup, Set<String>>(groups.size)
    for (jg in groups) {
        val mIds = jg.members.mapTo(HashSet()) { it.id }
        memberIdsByGroup[jg] = mIds
        extDepsByGroup[jg] = transitiveExternalDependencies(jg, mIds, byId)
    }

    // 先按组 ID 确定性排序，再执行组间拓扑排序（与 Catalog.fingerprint 顺序一致）
    val pending = groups.sortedBy { it.id }.toMutableList()
    while (pending.isNotEmpty()) {
        val next = pending.firstOrNull { group ->
            val deps = extDepsByGroup[group].orEmpty()
            pending.none { other ->
                other !== group && memberIdsByGroup[other].orEmpty().any { it in deps }
            }
        }
        if (next == null) {
            val cycleGroups = pending.joinToString { it.id }
            for (jg in pending) {
                val reason = "joint group '${jg.id}': cyclic dependency among joint groups [$cycleGroups]"
                for (member in jg.members) {
                    val funnel = ResolutionFunnel(
                        symbolId = member.id,
                        status = "error",
                        confidence = Confidence.UNRESOLVED,
                        summary = reason,
                    )
                    sessionDiagnostics[member.id] = funnel
                    done[member.id] = Result.failure(Unresolved(reason, funnel = funnel))
                }
            }
            break
        }
        val _ = pending.remove(next)
        solveOneJointGroup(next, memberIdsByGroup.getValue(next), byId)
    }
}

/** 收集联合组经由普通符号传递到达的全部外部符号 ID（用于组间拓扑排序）。 */
internal fun SymbolResolver.transitiveExternalDependencies(
    group: JointGroup,
    memberIds: Set<String>,
    byId: Map<String, Symbol>,
): Set<String> {
    val visited = HashSet<String>()
    val queue = ArrayDeque<Symbol>()
    for (m in group.members) {
        for ((_, dep) in SymbolGraph.dependencies(m)) {
            if (dep != null && dep.id !in memberIds && visited.add(dep.id)) {
                queue.addLast(byId[dep.id] ?: dep)
            }
        }
    }
    while (queue.isNotEmpty()) {
        val cur = queue.removeFirst()
        for ((_, dep) in SymbolGraph.dependencies(cur)) {
            if (dep != null && dep.id !in memberIds && visited.add(dep.id)) {
                queue.addLast(byId[dep.id] ?: dep)
            }
        }
    }
    return visited
}

internal fun SymbolResolver.solveOneJointGroup(jg: JointGroup, memberIds: Set<String>, byId: Map<String, Symbol>) {
    // 先确保子图成员依赖的外部符号已提前解析
    for (m in jg.members) {
        for ((_, dep) in SymbolGraph.dependencies(m)) {
            if (dep != null && dep.id !in memberIds && !isSkipped(dep)) {
                val _ = resolve(byId[dep.id] ?: dep)
            }
        }
    }
    val skippedMember = jg.members.firstOrNull(::isSkipped)
    if (skippedMember != null) return

    val domainError = arrayOfNulls<Throwable>(1)
    val outcome = safeResolveCatch {
        JointSolver.solve(
            group = jg,
            domainsProvider = { member -> collectJointCandidates(member) },
            isSubclass = ::isSubclassOf,
            invokes = ::invokes,
            checkCancelled = context::checkCancelled,
        )
    }.getOrElse { err ->
        domainError[0] = err
        JointSolver.Outcome.Failed(
            reason = "joint group '${jg.id}': ${err.message ?: err}",
            status = if ((err as? Unresolved)?.dependencyId != null) "blocked" else "error",
        )
    }

    when (outcome) {
        is JointSolver.Outcome.Unique -> {
            for ((id, resolved) in outcome.assignment) {
                done[id] = Result.success(resolved)
            }
        }
        is JointSolver.Outcome.Failed -> {
            for (member in jg.members) {
                val diffs = outcome.diffsByMember[member.id].orEmpty()
                val funnel = ResolutionFunnel(
                    symbolId = member.id,
                    status = outcome.status,
                    confidence = Confidence.UNRESOLVED,
                    ambiguityDiffs = diffs,
                    summary = outcome.reason,
                )
                sessionDiagnostics[member.id] = funnel
                done[member.id] = Result.failure(Unresolved(outcome.reason, cause = domainError[0], funnel = funnel))
            }
        }
    }
}

internal fun SymbolResolver.collectJointCandidates(member: Symbol): List<JointSolver.Candidate> = when (member) {
    is ClassSymbol -> findClasses(member.query, allowScan = false).map { JointSolver.Candidate.Cls(it) }
    is MethodSymbol -> {
        val q = member.query
        val methods = if (q.variants.isEmpty()) {
            QueryHelpers.preferRealMethods(findMethods(q), q.shape.includeSynthetic)
        } else {
            methodMatches(q).flatMap { it.second }.distinctBy { it.signature }.sortedBy { it.signature }
        }
        methods.map { JointSolver.Candidate.Mtd(it) }
    }
    is FieldSymbol -> findFields(member.query).map { JointSolver.Candidate.Fld(it) }
    is AliasSymbol -> emptyList()
}

/**
 * 全局碰撞守门：检测同组与跨组未声明碰撞（自动豁免显式 [AliasSymbol]、`allowCollisionWith` 与双向 `mergedClassHint`）。
 * 开启 [strictCollisions] 时，通过 [SymbolGraph.dependentsMap] 执行 BFS 传递级联阻断：
 * 所有直接或间接依赖被碰撞阻断符号的下游符号（含 `AliasSymbol`、`MethodSymbol`、`FieldSymbol`、`ClassSymbol`）
 * 全部级联失效并清除出 [entries]，彻底杜绝被污染的下游条目残留。
 */
internal fun SymbolResolver.enforceCollisions(
    symbols: List<Symbol>,
    entries: MutableMap<String, Resolved>,
    missing: MutableMap<String, String>,
    diagOut: MutableMap<String, ResolutionFunnel>,
    recordGlobally: Boolean = true,
): List<Collision> {
    val byId = symbols.associateBy { it.id }
    val byTarget = entries.entries.groupBy({ it.value }, { it.key })
    val collisions = ArrayList<Collision>()
    val blockedIds = LinkedHashMap<String, String>()
    for ((target, ids) in byTarget) {
        if (ids.size < 2) continue
        val undeclared = SpecLint.undeclaredCollisions(ids, byId)
        if (undeclared.isEmpty()) continue
        val sameGroup = undeclared.groupBy { it.substringBefore('.') }.values.any { it.size > 1 }
        collisions += Collision(target, undeclared.sorted(), sameGroup)
        if (strictCollisions) {
            val targetText = describeResolved(target)
            val r8Merged = (target as? Resolved.Class)?.let { isR8MergedClass(source.classByName(it.name)) } == true
            for (id in undeclared) {
                val others = undeclared.filter { it != id }.sorted()
                val reason = "collision: collided with [${others.joinToString()}] on $targetText (add exclude constraints or declare AliasSymbol)"
                blockedIds[id] = reason
                val funnel = ResolutionFunnel(
                    symbolId = id,
                    status = "collision",
                    confidence = Confidence.UNRESOLVED,
                    summary = reason,
                    r8Merged = r8Merged,
                    r8MergedHint = r8Merged,
                )
                if (recordGlobally) sessionDiagnostics[id] = funnel
                diagOut[id] = funnel
            }
        }
    }
    if (strictCollisions && blockedIds.isNotEmpty()) {
        val dependents = SymbolGraph.dependentsMap(symbols)
        val queue = ArrayDeque<String>()
        for (rootId in blockedIds.keys) queue.addLast(rootId)
        while (queue.isNotEmpty()) {
            val parentId = queue.removeFirst()
            val parentReason = blockedIds[parentId] ?: continue
            for (childId in dependents[parentId].orEmpty()) {
                if (childId in blockedIds) continue
                // 仅对已在 entries 中或本身为 AliasSymbol 的下游符号执行级联失效，避免覆盖原本独立失败原因
                if (childId !in entries && byId[childId] !is AliasSymbol) continue
                val cascadeReason = "depends on $parentId: $parentReason"
                blockedIds[childId] = cascadeReason
                val funnel = ResolutionFunnel(
                    symbolId = childId,
                    status = "collision_cascade",
                    confidence = Confidence.UNRESOLVED,
                    summary = cascadeReason,
                )
                if (recordGlobally) sessionDiagnostics[childId] = funnel
                diagOut[childId] = funnel
                queue.addLast(childId)
            }
        }
        for ((id, reason) in blockedIds) {
            val _ = entries.remove(id)
            missing[id] = reason
        }
    }
    return collisions
}

/** 耦合原子组校验：迭代执行至不动点，确保跨组级联失效不会破坏其余耦合组的原子完整性。 */
internal fun SymbolResolver.enforceCoupledGroups(
    symbols: List<Symbol>,
    absentIds: Set<String>,
    entries: MutableMap<String, Resolved>,
    missing: MutableMap<String, String>,
    diagOut: MutableMap<String, ResolutionFunnel>,
    recordGlobally: Boolean = true,
) {
    val dependents = SymbolGraph.dependentsMap(symbols)
    while (true) {
        val before = entries.size
        enforceCoupledGroupsOnce(dependents, absentIds, entries, missing, diagOut, recordGlobally)
        if (entries.size == before) break
    }
}

internal fun SymbolResolver.enforceCoupledGroupsOnce(
    dependents: Map<String, List<String>>,
    absentIds: Set<String>,
    entries: MutableMap<String, Resolved>,
    missing: MutableMap<String, String>,
    diagOut: MutableMap<String, ResolutionFunnel>,
    recordGlobally: Boolean,
) {
    val rolledBack = LinkedHashMap<String, String>()
    for (cg in coupledGroups) {
        val applicable = cg.symbolIds.filter { it !in absentIds }
        if (applicable.isEmpty()) continue
        val failed = applicable.filter { it !in entries }
        if (failed.isEmpty()) continue
        val reason = "coupled group '${cg.name}' incomplete: member(s) [${failed.sorted().joinToString()}] failed"
        for (id in applicable) {
            if (id in entries) {
                val _ = entries.remove(id)
                missing[id] = reason
                rolledBack[id] = reason
                val funnel = ResolutionFunnel(
                    symbolId = id,
                    status = "coupled_incomplete",
                    confidence = Confidence.UNRESOLVED,
                    summary = reason,
                )
                if (recordGlobally) sessionDiagnostics[id] = funnel
                diagOut[id] = funnel
            }
        }
    }
    if (rolledBack.isNotEmpty()) {
        val queue = ArrayDeque<String>()
        for (id in rolledBack.keys) queue.addLast(id)
        while (queue.isNotEmpty()) {
            val parentId = queue.removeFirst()
            val parentReason = rolledBack[parentId] ?: continue
            for (childId in dependents[parentId].orEmpty()) {
                if (childId in rolledBack || childId !in entries) continue
                val cascadeReason = "depends on $parentId: $parentReason"
                val _ = entries.remove(childId)
                missing[childId] = cascadeReason
                rolledBack[childId] = cascadeReason
                val funnel = ResolutionFunnel(
                    symbolId = childId,
                    status = "coupled_incomplete",
                    confidence = Confidence.UNRESOLVED,
                    summary = cascadeReason,
                )
                if (recordGlobally) sessionDiagnostics[childId] = funnel
                diagOut[childId] = funnel
                queue.addLast(childId)
            }
        }
    }
}

/** 构建全量预取计划：覆盖类顶层串、类内方法强串、方法串、前缀串与子串。 */
internal fun SymbolResolver.buildPrefetchPlan(symbols: List<Symbol>, multi: List<MultiSymbol>): PrefetchPlan {
    val exact = LinkedHashSet<String>()
    val classExact = LinkedHashSet<String>()
    val prefixes = LinkedHashSet<String>()
    val contains = LinkedHashSet<String>()

    fun collectClassQuery(q: ClassQuery) {
        if (q.name != null) return
        classExact.addAll(q.strings)
        classExact.addAll(q.anyStrings)
        exact.addAll(q.strings)
        exact.addAll(q.anyStrings)
        prefixes.addAll(q.stringPrefixes)
        contains.addAll(q.stringContains)
        for (sh in q.methods) {
            exact.addAll(sh.strings)
            exact.addAll(sh.anyStrings)
            prefixes.addAll(sh.stringPrefixes)
            contains.addAll(sh.stringContains)
            sh.instructionSteps.forEach { st ->
                st.string?.let(exact::add)
                st.stringContains?.let(contains::add)
            }
        }
    }

    fun collectMethodQuery(q: MethodQuery) {
        if (q.owner != null) return
        for ((_, sh) in q.shapesFor(build, source.dexSha256)) {
            exact.addAll(sh.strings)
            exact.addAll(sh.anyStrings)
            prefixes.addAll(sh.stringPrefixes)
            contains.addAll(sh.stringContains)
            sh.instructionSteps.forEach { st ->
                st.string?.let(exact::add)
                st.stringContains?.let(contains::add)
            }
        }
    }

    for (s in symbols) {
        when (s) {
            is ClassSymbol -> collectClassQuery(s.query)
            is MethodSymbol -> collectMethodQuery(s.query)
            is FieldSymbol, is AliasSymbol -> {}
        }
    }
    for (ms in multi) {
        when (ms) {
            is MultiClassSymbol -> collectClassQuery(ms.query)
            is MultiMethodSymbol -> collectMethodQuery(ms.query)
        }
    }
    return PrefetchPlan(exactStrings = exact, classExactStrings = classExact, prefixStrings = prefixes, containsStrings = contains)
}
