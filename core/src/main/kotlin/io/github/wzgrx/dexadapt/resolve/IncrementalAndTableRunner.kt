package io.github.wzgrx.dexadapt.resolve

import io.github.wzgrx.dexadapt.AliasSymbol
import io.github.wzgrx.dexadapt.Catalog
import io.github.wzgrx.dexadapt.ClassSymbol
import io.github.wzgrx.dexadapt.DexAdaptEngine
import io.github.wzgrx.dexadapt.FieldSymbol
import io.github.wzgrx.dexadapt.MethodSymbol
import io.github.wzgrx.dexadapt.Resolved
import io.github.wzgrx.dexadapt.Symbol
import io.github.wzgrx.dexadapt.SymbolTable
import io.github.wzgrx.dexadapt.resolve.SymbolResolver.Unresolved
import java.util.Collections
import java.util.concurrent.Callable
import java.util.concurrent.CancellationException
import java.util.concurrent.ExecutionException
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger

/** 超过这么久的符号记一笔，方便找出手机上慢的查询。 */
private const val SLOW_MS = 1500L

internal fun SymbolResolver.runIncrementalSession(
    catalog: Catalog,
    seed: SymbolTable?,
    priorityIds: Set<String>,
    onStage: (SymbolTable) -> Unit,
    onProgress: (done: Int, total: Int) -> Unit,
): SymbolTable {
    context.checkCancelled()
    val graph = ResolutionDependencyGraph.build(catalog)
    // 验证会话只增量写入已证明的依赖，失败诊断和临时缓存不进入正式求解。
    val verifier = createCatalogSession(catalog)
    val validation = WarmStart.validate(
        catalog = catalog,
        graph = graph,
        seed = seed,
        source = source,
        timing = timing,
        isSkipped = ::isSkipped,
        hasPin = { s -> pinFor(s) != null },
        checkCancelled = context::checkCancelled,
        onVerified = { id, resolved -> verifier.done[id] = Result.success(resolved) },
        verifySingleInCompleteSpace = verifier::verifyCandidateInCompleteSpace,
    )
    // 闭包收敛后一次性提交，回滚的候选仍走标准求解。
    for ((id, resolved) in validation.verifiedEntries) {
        context.checkCancelled()
        done[id] = Result.success(resolved)
    }

    val plan = IncrementalResolutionPlan.build(
        catalog = catalog,
        graph = graph,
        priorityIds = priorityIds,
        verifiedEntries = validation.verifiedEntries,
        metrics = validation.metrics,
    )

    val allSymbols = catalog.symbols
    val internalIds = allSymbols.filter { it.internal }.mapTo(HashSet()) { it.id }
    val entries = sortedMapOf<String, Resolved>()
    val multiOut = sortedMapOf<String, List<Resolved>>()
    val missing = sortedMapOf<String, String>()
    val diagOut = sortedMapOf<String, ResolutionFunnel>()
    val absentList = ArrayList<String>()
    for (s in allSymbols) {
        if (isSkipped(s)) {
            absentList += s.id
            timing.record("symbol_absent", 0, symbol = s.id)
        }
    }
    for (ms in catalog.multiSymbols) {
        if (isSkippedMulti(ms)) {
            absentList += ms.id
            timing.record("symbol_absent", 0, symbol = ms.id)
        }
    }
    val stageAbsentPublic = absentList.filterNot { it in internalIds }.distinct().sorted()
    val totalProgress = allSymbols.size + catalog.multiSymbols.size
    var completed = 0
    val visitedSymbols = HashSet<String>()
    val visitedMulti = HashSet<String>()

    plan.stages.forEachIndexed { idx, slice ->
        context.checkCancelled()
        val pendingSymbols = slice.symbols.filter { visitedSymbols.add(it.id) }
        val pendingMulti = slice.multiSymbols.filter { visitedMulti.add(it.id) }

        // 仅预取本阶段未验证且未跳过的差量符号与本阶段多命中符号（已验证候选绝不重复预取）
        val toPrefetchSymbols = pendingSymbols.filter { !isSkipped(it) && it.id !in validation.verifiedEntries }
        val toPrefetchMulti = pendingMulti.filterNot(::isSkippedMulti)
        val prefetchPlan = buildPrefetchPlan(toPrefetchSymbols, toPrefetchMulti)
        if (!prefetchPlan.isEmpty) {
            timing.measure("stage_strings_prefetch") {
                if (!source.prefetch(prefetchPlan)) {
                    source.prefetchStrings(prefetchPlan.exactStrings + prefetchPlan.classExactStrings)
                }
            }
        }

        // 按阶段延迟求解联合子图：优先批仅求解自身涉及的联合组，绝不提前触发非优先批联合求解
        if (slice.jointGroups.isNotEmpty()) {
            timing.measure("warm_joint_resolution") {
                solveJointGroupSubset(slice.jointGroups, allSymbols)
            }
        }

        // 求解本阶段单目标符号（已验证符号直接命中 done，零重复求解）
        timing.measure("warm_delta_scan") {
            for (s in pendingSymbols) {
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
                onProgress(++completed, totalProgress)
            }
            for (ms in pendingMulti) {
                context.checkCancelled()
                if (!isSkippedMulti(ms)) {
                    resolveMulti(ms).fold(
                        { multiOut[ms.id] = it },
                        { err ->
                            missing[ms.id] = err.message ?: err.toString()
                            val funnel = (err as? Unresolved)?.funnel ?: sessionDiagnostics[ms.id]
                            if (funnel != null) diagOut[ms.id] = funnel
                        },
                    )
                }
                onProgress(++completed, totalProgress)
            }
        }
        flushCacheCounts()

        if (idx < plan.stages.lastIndex) {
            // 构造完全独立不可变的阶段快照，确保后续求解绝不污染已交付的阶段表
            val stageEntries = entries.toSortedMap()
            val stageMulti = multiOut.entries.associateTo(sortedMapOf()) { (k, v) -> k to v.toList() }
            val stageMissing = missing.toSortedMap()
            val stageDiags = diagOut.toSortedMap()
            val stageSymbols = allSymbols.filter { it.id in visitedSymbols }
            val stageCollisions = enforceCollisions(stageSymbols, stageEntries, stageMissing, stageDiags, recordGlobally = false)
            if (coupledGroups.isNotEmpty()) {
                enforceCoupledGroups(stageSymbols, absentList.toSet(), stageEntries, stageMissing, stageDiags, recordGlobally = false)
            }
            for (id in internalIds) {
                val _ = stageEntries.remove(id)
                val _ = stageMissing.remove(id)
                val _ = stageDiags.remove(id)
            }
            val stageTable = SymbolTable(
                versionCode = versionCode,
                dexSha256 = source.dexSha256,
                entries = stageEntries.toMap(),
                missing = stageMissing.toMap(),
                absent = stageAbsentPublic.toList(),
                partial = true,
                staged = true,
                collisions = stageCollisions.toList(),
                diagnostics = stageDiags.toMap(),
                multiEntries = stageMulti.toMap(),
                engineEpoch = if (recordEngineEpoch) DexAdaptEngine.RESOLVER_EPOCH else null,
            )
            timing.measure("warm_stage_delivery") {
                onStage(stageTable)
            }
        }
    }

    return timing.measure("warm_full_delivery") {
        finishTable(
            symbols = allSymbols,
            absentList = absentList,
            entries = entries,
            missing = missing,
            diagOut = diagOut,
            onMultiProgress = {},
            precomputedMulti = multiOut,
        )
    }
}

/**
 * 在完整候选空间内重新验证单个历史候选：
 * 仅对完整候选空间可 O(1) 枚举的查询（精确类名、有界所属类方法/字段）执行与标准解析完全一致的唯一性证明。
 */
internal fun SymbolResolver.verifyCandidateInCompleteSpace(
    symbol: Symbol,
    candidate: Resolved,
    verifiedSoFar: Map<String, Resolved>,
): Boolean {
    return safeResolveCatch {
        when (symbol) {
            is ClassSymbol -> {
                val exactName = symbol.query.name ?: return@safeResolveCatch false
                if (candidate !is Resolved.Class || candidate.name != exactName) return@safeResolveCatch false
                val c = source.classByName(exactName) ?: return@safeResolveCatch false
                matches(c, symbol.query)
            }
            is MethodSymbol -> {
                if (candidate !is Resolved.Method) return@safeResolveCatch false
                val m = resolveMethod(symbol)
                Resolved.Method(m.owner, m.name, m.params, m.returns) == candidate
            }
            is FieldSymbol -> {
                if (candidate !is Resolved.Field) return@safeResolveCatch false
                val f = singleField(symbol, findFields(symbol.query))
                Resolved.Field(f.owner, f.name, f.type) == candidate
            }
            is AliasSymbol -> {
                val target = symbol.canonicalTarget() ?: return@safeResolveCatch false
                verifiedSoFar[target.id] == candidate
            }
        }
    }.getOrDefault(false)
}

internal fun SymbolResolver.runTableWithVerifiedEntries(
    symbols: List<Symbol>,
    verifiedEntries: Map<String, Resolved>,
    onProgress: (done: Int, total: Int) -> Unit,
): SymbolTable {
    if (verifiedEntries.isNotEmpty()) {
        check(done.isEmpty() && resolving.get().isEmpty()) { "incremental resolution needs a fresh resolver" }
        val byId = symbols.associateBy { it.id }
        for ((id, value) in verifiedEntries) {
            val symbol = byId[id]
            val effective = if (symbol is AliasSymbol) symbol.canonicalTarget() else symbol
            require(symbol != null && !isSkipped(symbol) && when (effective) {
                is ClassSymbol -> value is Resolved.Class
                is FieldSymbol -> value is Resolved.Field
                is MethodSymbol -> value is Resolved.Method
                else -> false
            }) { "invalid verified entry: $id" }
        }
        verifiedEntries.forEach { (id, value) -> done[id] = Result.success(value) }
    }
    val entries = sortedMapOf<String, Resolved>()
    val missing = sortedMapOf<String, String>()
    val diagOut = sortedMapOf<String, ResolutionFunnel>()

    context.checkCancelled()
    val activeSymbols = symbols.filter { !isSkipped(it) && it.id !in verifiedEntries }
    val activeMulti = multiSymbols.filter { !isSkippedMulti(it) }
    val plan = buildPrefetchPlan(activeSymbols, activeMulti)
    timing.measure("strings_prefetch") {
        if (!source.prefetch(plan)) {
            source.prefetchStrings(plan.exactStrings + plan.classExactStrings)
        }
    }

    val absentList = ArrayList<String>()
    for (s in symbols) {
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

    // 1. 优先求解显式联合子图（结果写入 done，供后续常规符号与下游依赖无缝消费）
    if (jointGroups.isNotEmpty()) {
        solveJointGroups(symbols)
    }

    // 2. 求解全部常规单目标符号（parallelism > 1 时按 DAG 拓扑层并行求解并确定性归并）
    val totalProgress = symbols.size + multiSymbols.size
    val completed = AtomicInteger(0)

    fun recordSingleResult(s: Symbol, res: Result<Resolved>) {
        res.fold(
            { entries[s.id] = it },
            { err ->
                missing[s.id] = err.message ?: err.toString()
                val funnel = (err as? Unresolved)?.funnel ?: sessionDiagnostics[s.id]
                if (funnel != null) diagOut[s.id] = funnel
            },
        )
    }

    if (parallelism > 1 && activeSymbols.size > 1) {
        val activeIds = activeSymbols.mapTo(HashSet()) { it.id }
        val levels = SymbolGraph.topologicalLevels(symbols)
        val workers = minOf(parallelism, activeSymbols.size)
        val counter = AtomicInteger(0)
        val pool = Executors.newFixedThreadPool(workers) { task ->
            Thread(task, "bg-wk-${counter.incrementAndGet()}").apply { isDaemon = true }
        }
        try {
            for (level in levels) {
                context.checkCancelled()
                val toRun = level.filter { !isSkipped(it) && it.id in activeIds && !done.containsKey(it.id) }
                if (toRun.size <= 1) {
                    for (s in toRun) {
                        val started = System.nanoTime()
                        val _ = resolve(s)
                        val ms = (System.nanoTime() - started) / 1_000_000
                        if (ms >= SLOW_MS) log("  ${s.id}: ${ms}ms")
                    }
                } else {
                    val futures = pool.invokeAll(
                        toRun.map { s ->
                            Callable {
                                val started = System.nanoTime()
                                val res = resolve(s)
                                val ms = (System.nanoTime() - started) / 1_000_000
                                if (ms >= SLOW_MS) log("  ${s.id}: ${ms}ms")
                                s to res
                            }
                        },
                    )
                    for (f in futures) {
                        try {
                            val _ = f.get()
                        } catch (e: ExecutionException) {
                            val cause = e.cause
                            if (cause is VirtualMachineError) throw cause
                            if (cause is CancellationException) throw cause
                            if (cause is Error) throw cause
                            throw cause ?: e
                        }
                    }
                }
                // 对本层全部符号按确定性顺序汇报进度
                for (s in level) {
                    onProgress(completed.incrementAndGet(), totalProgress)
                }
            }
        } finally {
            val _ = pool.shutdownNow()
        }
        // 按符号原顺序归并结果（100% 确定性）
        for (s in symbols) {
            if (!isSkipped(s)) {
                recordSingleResult(s, resolve(s))
            }
        }
    } else {
        symbols.forEach { s ->
            context.checkCancelled()
            val started = System.nanoTime()
            if (!isSkipped(s)) {
                recordSingleResult(s, resolve(s))
            }
            val ms = (System.nanoTime() - started) / 1_000_000
            if (ms >= SLOW_MS) log("  ${s.id}: ${ms}ms")
            onProgress(completed.incrementAndGet(), totalProgress)
        }
    }

    return finishTable(
        symbols = symbols,
        absentList = absentList,
        entries = entries,
        missing = missing,
        diagOut = diagOut,
        onMultiProgress = { onProgress(completed.incrementAndGet(), totalProgress) },
    )
}

/** 统一执行多命中符号求解、全局碰撞阻断、耦合组不动点回滚、多命中级联回滚、共享诊断提交与表元数据组装。 */
internal fun SymbolResolver.finishTable(
    symbols: List<Symbol>,
    absentList: List<String>,
    entries: MutableMap<String, Resolved>,
    missing: MutableMap<String, String>,
    diagOut: MutableMap<String, ResolutionFunnel>,
    onMultiProgress: () -> Unit,
    precomputedMulti: MutableMap<String, List<Resolved>>? = null,
): SymbolTable {
    val multiOut = precomputedMulti ?: sortedMapOf()

    // 3. 求解多命中符号（MultiClassSymbol / MultiMethodSymbol；若分阶段已预计算则不重复求解）
    if (precomputedMulti == null) {
        for (ms in multiSymbols) {
            context.checkCancelled()
            if (!isSkippedMulti(ms)) {
                resolveMulti(ms).fold(
                    { multiOut[ms.id] = it },
                    { err ->
                        missing[ms.id] = err.message ?: err.toString()
                        val funnel = (err as? Unresolved)?.funnel ?: sessionDiagnostics[ms.id]
                        if (funnel != null) diagOut[ms.id] = funnel
                    },
                )
            }
            onMultiProgress()
        }
    }

    val initiallyResolved = entries.keys.toSet()

    // 4. 全局碰撞检测与 BFS 传递级联阻断
    val collisions = enforceCollisions(symbols, entries, missing, diagOut, recordGlobally = true)

    // 5. 耦合原子组不动点校验与全组回滚（含下游级联清理）
    if (coupledGroups.isNotEmpty()) {
        enforceCoupledGroups(symbols, absentList.toSet(), entries, missing, diagOut, recordGlobally = true)
    }

    // 5.5 单符号因碰撞或耦合回滚被移除后，级联撤销依赖该单符号的 MultiSymbol 结果
    val removed = initiallyResolved - entries.keys
    if (removed.isNotEmpty() && multiOut.isNotEmpty()) {
        for (ms in multiSymbols) {
            val dep = SymbolGraph.dependencies(ms)
                .mapNotNull { it.second?.id }
                .firstOrNull { it in removed } ?: continue
            if (multiOut.remove(ms.id) != null) {
                val parentReason = missing[dep] ?: "依赖符号已回滚"
                val reason = "depends on $dep: $parentReason"
                missing[ms.id] = reason
                val status = diagOut[dep]?.status ?: "coupled_incomplete"
                val funnel = ResolutionFunnel(
                    symbolId = ms.id,
                    status = status,
                    confidence = Confidence.UNRESOLVED,
                    summary = reason,
                )
                diagOut[ms.id] = funnel
                sessionDiagnostics[ms.id] = funnel
            }
        }
    }

    // 只发布本次求解的最终诊断，保留内部锚点，避免后续裁剪改变快照。
    val snapshot = Collections.unmodifiableMap(diagOut.toSortedMap())

    // 6. 裁剪内部锚点（internal = true）：不落入最终 entries / missing / absent / diagnostics / confidenceScores / deoptimizeCallers
    val internalIds = symbols.filter { it.internal }.mapTo(HashSet()) { it.id }
    if (internalIds.isNotEmpty()) {
        for (id in internalIds) {
            val _ = entries.remove(id)
            val _ = missing.remove(id)
            val _ = diagOut.remove(id)
        }
    }
    val finalAbsent = absentList.filterNot { it in internalIds }.distinct().sorted()

    val scoresOut = if (!recordConfidenceScores) {
        emptyMap()
    } else {
        val map = sortedMapOf<String, Double>()
        for (s in symbols) {
            if (!s.internal && s.id in entries) {
                map[s.id] = confidenceScore(s)
            }
        }
        map
    }

    val deoptOut = if (!recordInlineCallers) {
        emptyMap()
    } else {
        collectInlineCallers(symbols, entries)
    }

    flushCacheCounts()
    recordedDiagnostics.set(snapshot)
    return SymbolTable(
        versionCode = versionCode,
        dexSha256 = source.dexSha256,
        entries = entries,
        missing = missing,
        absent = finalAbsent,
        collisions = collisions,
        diagnostics = diagOut,
        multiEntries = multiOut,
        confidenceScores = scoresOut,
        engineEpoch = if (recordEngineEpoch) DexAdaptEngine.RESOLVER_EPOCH else null,
        deoptimizeCallers = deoptOut,
    )
}

/** 为已解析的高内联风险短方法采集调用者签名（服务 ART 15–17 运行时批量反优化调用者）。 */
internal fun SymbolResolver.collectInlineCallers(
    symbols: List<Symbol>,
    entries: Map<String, Resolved>,
): Map<String, List<String>> {
    val out = sortedMapOf<String, List<String>>()
    for (s in symbols) {
        if (s.internal) continue
        val resolved = entries[s.id] as? Resolved.Method ?: continue
        if (resolved.name == "<clinit>") continue
        val mv = source.classByName(resolved.owner)?.methods?.firstOrNull {
            it.name == resolved.name && it.params == resolved.params && it.returns == resolved.returns
        } ?: continue
        val isAbstractOrNative = (mv.flags and (AccessFlag.ABSTRACT or AccessFlag.NATIVE)) != 0
        if (isAbstractOrNative) continue
        val highInlineRisk = (mv.flags and (AccessFlag.PRIVATE or AccessFlag.FINAL)) != 0 ||
            (mv.opcodes.isNotEmpty() && mv.opcodes.size <= 16)
        if (!highInlineRisk) continue
        val callers = source.callerSignaturesOf(mv.signature, limit = 16)
        if (callers.isNotEmpty()) {
            out[s.id] = callers
        }
    }
    return out
}
