package io.github.wzgrx.dexadapt.resolve

import io.github.wzgrx.dexadapt.AliasSymbol
import io.github.wzgrx.dexadapt.Catalog
import io.github.wzgrx.dexadapt.ClassQuery
import io.github.wzgrx.dexadapt.ClassSymbol
import io.github.wzgrx.dexadapt.Collision
import io.github.wzgrx.dexadapt.CoupledGroup
import io.github.wzgrx.dexadapt.DexAdaptEngine
import io.github.wzgrx.dexadapt.FieldAccess
import io.github.wzgrx.dexadapt.FieldQuery
import io.github.wzgrx.dexadapt.FieldSymbol
import io.github.wzgrx.dexadapt.InstructionStep
import io.github.wzgrx.dexadapt.JointGroup
import io.github.wzgrx.dexadapt.MethodQuery
import io.github.wzgrx.dexadapt.MethodShape
import io.github.wzgrx.dexadapt.MethodSymbol
import io.github.wzgrx.dexadapt.MultiClassSymbol
import io.github.wzgrx.dexadapt.MultiMethodSymbol
import io.github.wzgrx.dexadapt.MultiSymbol
import io.github.wzgrx.dexadapt.Pin
import io.github.wzgrx.dexadapt.Resolved
import io.github.wzgrx.dexadapt.ScanContext
import io.github.wzgrx.dexadapt.ScanTiming
import io.github.wzgrx.dexadapt.Symbol
import io.github.wzgrx.dexadapt.SymbolTable
import io.github.wzgrx.dexadapt.TypeRef
import io.github.wzgrx.dexadapt.spec.SpecLint
import java.util.Collections
import java.util.IdentityHashMap
import java.util.concurrent.Callable
import java.util.concurrent.CancellationException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutionException
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

/**
 * 按查询在一个 APK（[source]）里找符号：只有恰好一个成员匹配才算找到（多命中符号 [MultiSymbol] 除外）。
 * [pinFor] 给出某个已知版本手工钉死的位置（本机适配的新版本没有，返回 null 就按查询找）；
 * [skip] 为真的符号不找（已知版本或渠道确认没有这个功能），依赖它的符号也跟着找不到，不会误命中别的成员。
 *
 * v0.17.0 核心引擎升级：
 *  - 全局碰撞支持通过 [SymbolGraph.dependentsMap] 做 BFS 传递级联阻断，杜绝受污染的下游方法/字段残留；
 *  - 严禁吞噬 [VirtualMachineError] 与 [CancellationException]；
 *  - `calls` / `excludeCalls` 与 `callsExact` / `calledBy` 完全对称支持 R8 member rebinding；
 *  - 支持 `dexadapt: 4` 新原语：`TypeRef.OneOf`/`SubtypeOf`/`OuterOf`/`HierarchyOf`、ReVanced/Morphe 级
 *    [InstructionStep]、`usesResources`、`minOpcodes`/`maxOpcodes`/`includeSynthetic`、`FieldQuery.readIn`/`writeIn`/
 *    `annotations`/`constantValue`、内部锚点、耦合原子组、多命中符号与 [JointGroup] AC-3 联合求解；
 *  - 支持 [withParallelism] 按 [SymbolGraph.topologicalLevels] 并发求解与确定性归并；
 *  - 诊断漏斗升级 Top-3 剩余谓词通过率排序与量化置信分。
 */
class SymbolResolver internal constructor(
    private val source: SymbolSource,
    private val versionCode: Long,
    private val pinFor: (Symbol) -> Pin?,
    private val skip: (Symbol) -> Boolean,
    private val log: (String) -> Unit,
    private val build: String?,
    private val channel: String? = null,
    private var strictCollisions: Boolean = true,
) {
    constructor(
        source: SymbolSource,
        versionCode: Long,
        pinFor: (Symbol) -> Pin? = { null },
        skip: (Symbol) -> Boolean = { false },
        log: (String) -> Unit = {},
    ) : this(source, versionCode, pinFor, skip, log, null, null, true)

    private val done = ConcurrentHashMap<String, Result<Resolved>>()
    private val sessionDiagnostics = ConcurrentHashMap<String, ResolutionFunnel>()
    private val recordedDiagnostics = AtomicReference<Map<String, ResolutionFunnel>>()
    private val classStringsCache = ConcurrentHashMap<String, Set<String>>()
    private val subclassCache = ConcurrentHashMap<Pair<String, String>, Boolean>()
    private val cacheCounts = ConcurrentHashMap<String, AtomicLong>()
    private val resolving = ThreadLocal.withInitial { LinkedHashSet<String>() }
    private val nestedNanos = ThreadLocal.withInitial { ArrayList<Long>() }

    private var context = ScanContext.NONE
    private var timing = ScanTiming.NONE
    private var parallelism = 1
    private var coupledGroups: List<CoupledGroup> = emptyList()
    private var multiSymbols: List<MultiSymbol> = emptyList()
    private var jointGroups: List<JointGroup> = emptyList()
    private var recordConfidenceScores: Boolean = false
    private var recordEngineEpoch: Boolean = false
    private var recordInlineCallers: Boolean = false

    private fun flushCacheCounts() {
        cacheCounts.forEach { (id, counter) ->
            val count = counter.getAndSet(0L)
            if (count > 0L) timing.record("symbol_cache_hits", 0, symbol = id, cached = true, count = count)
        }
        cacheCounts.clear()
    }

    fun withTiming(value: ScanTiming): SymbolResolver {
        check(done.isEmpty())
        timing = value
        context = context.withTiming(value)
        return this
    }

    /** 配置单次扫描运行上下文（承载计时器、协作取消探针、截止时间与运行标识），向后兼容 [withTiming]。 */
    fun withContext(value: ScanContext): SymbolResolver {
        check(done.isEmpty())
        context = value
        timing = value.timing
        return this
    }

    /** 配置全局碰撞是否默认硬阻断（默认 true；关闭时仍记录 [SymbolTable.collisions] 并交由 [SpecLint] 审计）。 */
    fun withStrictCollisions(enabled: Boolean): SymbolResolver {
        check(done.isEmpty())
        strictCollisions = enabled
        return this
    }

    /** 配置拓扑层并行求解线程数（默认 1 保持单线程确定性顺序；`> 1` 时按 DAG 拓扑层并行求解并确定性归并）。 */
    fun withParallelism(threads: Int): SymbolResolver {
        require(threads >= 1) { "parallelism 必须 >= 1: $threads" }
        check(done.isEmpty())
        parallelism = threads
        return this
    }

    /** 配置耦合原子符号组（任一非缺席成员失败则整组回滚为缺失）。 */
    fun withCoupledGroups(groups: List<CoupledGroup>): SymbolResolver {
        check(done.isEmpty())
        coupledGroups = groups
        return this
    }

    /** 配置多命中符号集合（结果落入 [SymbolTable.multiEntries]）。 */
    fun withMultiSymbols(symbols: List<MultiSymbol>): SymbolResolver {
        check(done.isEmpty())
        multiSymbols = symbols
        return this
    }

    /** 配置显式联合求解子图（AC-3 弧相容 + 有界回溯，坚守唯一解铁律）。 */
    fun withJointGroups(groups: List<JointGroup>): SymbolResolver {
        check(done.isEmpty())
        jointGroups = groups
        return this
    }

    /** 是否将每个命中符号的 0.0–1.0 量化置信分写入 [SymbolTable.confidenceScores]（默认 false 保持旧 JSON 字节一致）。 */
    fun withConfidenceScores(enabled: Boolean): SymbolResolver {
        check(done.isEmpty())
        recordConfidenceScores = enabled
        return this
    }

    /** 是否将当前解析器纪元 [DexAdaptEngine.RESOLVER_EPOCH] 写入 [SymbolTable.engineEpoch]（默认 false）。 */
    fun withEngineEpoch(enabled: Boolean): SymbolResolver {
        check(done.isEmpty())
        recordEngineEpoch = enabled
        return this
    }

    /** 是否为高内联风险方法（`private`/`final`/操作码数 ≤ 16）自动附带调用者签名表至 [SymbolTable.deoptimizeCallers]（默认 false，服务 ART 15–17 反优化调用者）。 */
    fun withInlineCallers(enabled: Boolean): SymbolResolver {
        check(done.isEmpty())
        recordInlineCallers = enabled
        return this
    }

    class Unresolved(
        message: String,
        val dependencyId: String? = null,
        cause: Throwable? = null,
        val funnel: ResolutionFunnel? = null,
    ) : Exception(message, cause)

    private fun blockedBy(id: String, cause: Throwable): Unresolved =
        Unresolved("depends on $id: ${cause.message}", id, cause)

    private inline fun <T> safeResolveCatch(block: () -> T): Result<T> = try {
        Result.success(block())
    } catch (e: CancellationException) {
        throw e
    } catch (e: InterruptedException) {
        Thread.currentThread().interrupt()
        throw e
    } catch (e: VirtualMachineError) {
        throw e
    } catch (e: Exception) {
        Result.failure(e)
    } catch (e: LinkageError) {
        Result.failure(e)
    }

    companion object {
        /** 标了 [io.github.wzgrx.dexadapt.absentIn] 或超出 [io.github.wzgrx.dexadapt.ChannelScope] 的符号原因。 */
        const val ABSENT = "absent in this build (absentIn)"

        /** 超过这么久的符号记一笔，方便找出手机上慢的查询。 */
        private const val SLOW_MS = 1500L

        /** 近邻打分最多评估前 256 个候选，防止巨型池诊断卡顿。 */
        private const val NEAR_MISS_CAP = 256

        internal fun inferChannel(build: String?, explicitChannel: String?): String? {
            explicitChannel?.trim()?.takeIf { it.isNotEmpty() }?.let { return it }
            val b = build?.trim()?.takeIf { '_' in it } ?: return null
            return b.substringBefore('_').takeIf { it.isNotEmpty() }
        }

        /**
         * 统一判断符号在指定构建、渠道与版本码下是否确认不存在（`absentIn` 或超出 [io.github.wzgrx.dexadapt.ChannelScope]）。
         * 供 CLI 增量矩阵与解析器共用，彻底消除逻辑分叉。
         */
        fun isAbsentInBuild(
            symbol: Symbol,
            buildId: String? = null,
            channel: String? = null,
            versionCode: Long? = null,
        ): Boolean {
            if (buildId != null && buildId in symbol.absentIn) return true
            val effectiveChannel = inferChannel(buildId, channel)
            if (!symbol.channelScope.isDefault && !symbol.channelScope.appliesTo(effectiveChannel, versionCode)) return true
            return false
        }

        /** 统一判断多命中符号在指定构建、渠道与版本码下是否确认不存在。 */
        fun isAbsentInBuild(
            symbol: MultiSymbol,
            buildId: String? = null,
            channel: String? = null,
            versionCode: Long? = null,
        ): Boolean {
            if (buildId != null && buildId in symbol.absentIn) return true
            val effectiveChannel = inferChannel(buildId, channel)
            if (!symbol.channelScope.isDefault && !symbol.channelScope.appliesTo(effectiveChannel, versionCode)) return true
            return false
        }
    }

    private fun isSkipped(symbol: Symbol): Boolean =
        skip(symbol) || isAbsentInBuild(symbol, build, channel, versionCode)

    private fun isSkippedMulti(symbol: MultiSymbol): Boolean =
        isAbsentInBuild(symbol, build, channel, versionCode)

    /** 获取最近一次解析中记录的结构化诊断快照（按符号 ID 确定性排序）。 */
    fun diagnosticsSnapshot(): Map<String, ResolutionFunnel> =
        recordedDiagnostics.get() ?: Collections.unmodifiableMap(sessionDiagnostics.toSortedMap())

    fun lastDiagnostic(symbolId: String): ResolutionFunnel? = (recordedDiagnostics.get() ?: sessionDiagnostics)[symbolId]

    /** 创建单次目录解析隔离会话，杜绝同一解析器先后处理不同 Catalog 时的配置与缓存残留（DA20-10）。 */
    private fun createCatalogSession(catalog: Catalog): SymbolResolver {
        val session = SymbolResolver(
            source = source,
            versionCode = versionCode,
            pinFor = pinFor,
            skip = skip,
            log = log,
            build = build,
            channel = channel,
            strictCollisions = strictCollisions,
        )
        session.context = context
        session.timing = timing
        session.parallelism = parallelism
        session.coupledGroups = catalog.coupledGroups
        session.multiSymbols = catalog.multiSymbols
        session.jointGroups = catalog.jointGroups
        session.recordConfidenceScores = recordConfidenceScores
        session.recordEngineEpoch = recordEngineEpoch
        session.recordInlineCallers = recordInlineCallers
        return session
    }

    /** 直接解析整个 [Catalog]（单会话隔离，自动装载其耦合原子组、多命中符号与联合求解子图）。 */
    fun table(
        catalog: Catalog,
        onProgress: (done: Int, total: Int) -> Unit = { _, _ -> },
    ): SymbolTable = tableWithVerifiedEntries(catalog, emptyMap(), onProgress)

    /** 完整目录增量解析入口：单会话隔离装载 [Catalog] 全部原语并安全复用已验证单目标条目。 */
    fun tableWithVerifiedEntries(
        catalog: Catalog,
        verifiedEntries: Map<String, Resolved>,
        onProgress: (done: Int, total: Int) -> Unit = { _, _ -> },
    ): SymbolTable {
        val session = createCatalogSession(catalog)
        val result = session.tableWithVerifiedEntries(catalog.symbols, verifiedEntries, onProgress)
        recordedDiagnostics.set(session.diagnosticsSnapshot())
        return result
    }

    /**
     * 跨版本 Warm-Start 与单会话分阶段统一解析入口（DA20-09 / DA20-10）：
     * - 仅将历史表 [seed] 视为候选提示，在当前版本完整候选空间内重新证明等价性后再接纳，
     *   保证与完整冷扫 `table(catalog)` 100% 语义等价；
     * - 通过 `O(V + E)` 依赖与原子组闭包计算差量补扫集合，已验证符号不再重复预取或重算；
     * - 优先批与完整批共享同一次解析会话，联合求解组按阶段延迟执行，阶段快照独立不可变且进度单调不归零。
     */
    fun tableIncrementally(
        catalog: Catalog,
        seed: SymbolTable?,
        priorityIds: Set<String>,
        onStage: (SymbolTable) -> Unit,
        onProgress: (done: Int, total: Int) -> Unit,
    ): SymbolTable {
        val session = createCatalogSession(catalog)
        val result = session.runIncrementalSession(catalog, seed, priorityIds, onStage, onProgress)
        recordedDiagnostics.set(session.diagnosticsSnapshot())
        return result
    }

    private fun runIncrementalSession(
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
    private fun verifyCandidateInCompleteSpace(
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

    fun table(symbols: List<Symbol>, onProgress: (done: Int, total: Int) -> Unit = { _, _ -> }): SymbolTable =
        tableWithVerifiedEntries(symbols, emptyMap(), onProgress)

    /**
     * 桌面增量解析。调用方必须保证复用项来自相同的代码、构建、解析器和完整递归查询指纹，
     * 只传成功解析的项。使用一个全新的解析器；失败与缺省仍按当前目录处理。
     */
    fun tableWithVerifiedEntries(
        symbols: List<Symbol>,
        verifiedEntries: Map<String, Resolved>,
        onProgress: (done: Int, total: Int) -> Unit = { _, _ -> },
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
    private fun finishTable(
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
    private fun collectInlineCallers(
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

    /**
     * 按需解析（设计 10.8）：按 [stages] 的顺序一批批解析（例如先解析开着的功能要用的符号），每批解析完交出一张
     * 到目前为止的部分表（[SymbolTable.partial] = true 且 [SymbolTable.staged] = true），最后返回完整表。
     * 依赖只解析一次（后面的批次直接用结果），最终表与 [table] 保持联合求解、多命中与置信度完全一致。
     */
    fun tableInStages(
        stages: List<List<Symbol>>,
        onStage: (SymbolTable) -> Unit,
        onProgress: (done: Int, total: Int) -> Unit = { _, _ -> },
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
    private fun solveJointGroups(allSymbols: List<Symbol>) {
        solveJointGroupSubset(jointGroups, allSymbols)
    }

    private fun solveJointGroupSubset(groups: List<JointGroup>, allSymbols: List<Symbol>) {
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
    private fun transitiveExternalDependencies(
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

    private fun solveOneJointGroup(jg: JointGroup, memberIds: Set<String>, byId: Map<String, Symbol>) {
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

    private fun collectJointCandidates(member: Symbol): List<JointSolver.Candidate> = when (member) {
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
    private fun enforceCollisions(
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
    private fun enforceCoupledGroups(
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

    private fun enforceCoupledGroupsOnce(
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
    private fun buildPrefetchPlan(symbols: List<Symbol>, multi: List<MultiSymbol>): PrefetchPlan {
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

    /** 解析单个多命中符号（命中数必须位于 `[minMatches, maxMatches]`）。 */
    fun resolveMulti(symbol: MultiSymbol): Result<List<Resolved>> = safeResolveCatch {
        if (isSkippedMulti(symbol)) throw Unresolved(ABSENT)
        SymbolGraph.nullReference(symbol)?.let { throw Unresolved(it) }
        val resolved: List<Resolved> = when (symbol) {
            is MultiClassSymbol -> {
                findClasses(symbol.query, allowScan = false)
                    .sortedBy { it.name }
                    .map { Resolved.Class(it.name) }
            }
            is MultiMethodSymbol -> {
                val q = symbol.query
                val matched = if (q.variants.isEmpty()) {
                    QueryHelpers.preferRealMethods(findMethods(q), q.shape.includeSynthetic)
                } else {
                    methodMatches(q).flatMap { it.second }.distinctBy { it.signature }
                }
                matched.sortedBy { it.signature }.map { Resolved.Method(it.owner, it.name, it.params, it.returns) }
            }
        }
        if (resolved.size < symbol.minMatches) {
            val reason = "multi-match underflow: got ${resolved.size}, expected at least ${symbol.minMatches}"
            val funnel = ResolutionFunnel(symbol.id, "no_match", Confidence.UNRESOLVED, summary = reason)
            sessionDiagnostics[symbol.id] = funnel
            throw Unresolved(reason, funnel = funnel)
        }
        if (resolved.size > symbol.maxMatches) {
            val reason = "multi-match overflow: got ${resolved.size}, expected at most ${symbol.maxMatches}"
            val funnel = ResolutionFunnel(
                symbolId = symbol.id,
                status = "ambiguous",
                confidence = Confidence.UNRESOLVED,
                ambiguityDiffs = resolved.take(4).map { CandidateDiff(describeResolved(it)) },
                summary = reason,
            )
            sessionDiagnostics[symbol.id] = funnel
            throw Unresolved(reason, funnel = funnel)
        }
        resolved
    }

    fun resolve(symbol: Symbol): Result<Resolved> {
        if (timing === ScanTiming.NONE) return resolveInternal(symbol)
        done[symbol.id]?.let {
            val _ = cacheCounts.computeIfAbsent(symbol.id) { AtomicLong(0L) }.incrementAndGet()
            return it
        }
        val began = timing.now()
        val cpu = timing.cpu()
        val stack = nestedNanos.get()
        val _ = stack.add(0L)
        return try {
            resolveInternal(symbol)
        } finally {
            val elapsed = timing.now() - began
            val child = stack.removeAt(stack.lastIndex)
            if (stack.isNotEmpty()) stack[stack.lastIndex] += elapsed
            timing.record(
                "symbol_resolve", elapsed, cpu?.let { old -> timing.cpu()?.minus(old) },
                symbol.id, cached = false, selfNanos = (elapsed - child).coerceAtLeast(0),
            )
        }
    }

    private fun resolveInternal(symbol: Symbol): Result<Resolved> {
        context.checkCancelled()
        done[symbol.id]?.let { return it }
        val activeChain = resolving.get()
        if (symbol.id in activeChain) {
            // 成环：不缓存，交给链上最外层的符号记成失败。
            return Result.failure(Unresolved("dependency cycle: " + (activeChain.dropWhile { it != symbol.id } + symbol.id).joinToString(" -> ")))
        }
        activeChain += symbol.id
        val result = try {
            safeResolveCatch {
                if (isSkipped(symbol)) throw Unresolved(ABSENT)
                SymbolGraph.nullReference(symbol)?.let { throw Unresolved(it) }
                if (symbol is AliasSymbol) {
                    resolve(symbol.target).getOrElse { throw blockedBy(symbol.target.id, it) }
                } else {
                    when (val pin = pinFor(symbol)) {
                        null -> when (symbol) {
                            is ClassSymbol -> Resolved.Class(singleClass(symbol).name)
                            is MethodSymbol -> resolveMethod(symbol).let { Resolved.Method(it.owner, it.name, it.params, it.returns) }
                            is FieldSymbol -> singleField(symbol, findFields(symbol.query)).let { Resolved.Field(it.owner, it.name, it.type) }
                            is AliasSymbol -> error("unreachable")
                        }
                        else -> checkPin(symbol, pin)
                    }
                }
            }
        } finally {
            val _ = activeChain.remove(symbol.id)
        }
        // 成环时链上的中间符号不缓存（它们的失败原因取决于从哪个符号进来）。
        if (activeChain.isEmpty() || result.isSuccess || (result.exceptionOrNull()?.message?.contains("dependency cycle") != true)) {
            done[symbol.id] = result
        }
        return result
    }

    /**
     * 对任意符号运行结构化过滤漏斗诊断（无论成功、0 命中还是多命中），
     * 返回逐谓词剩余候选数、瓶颈条件、Top-3 近邻候选、多候选差分特征与量化置信分。
     */
    fun diagnose(symbol: Symbol): ResolutionFunnel {
        val start = System.nanoTime()
        if (isSkipped(symbol)) {
            return ResolutionFunnel(symbol.id, "absent", Confidence.UNRESOLVED, elapsedMicros = (System.nanoTime() - start) / 1000, summary = ABSENT, score = 0.0)
        }
        if (symbol is AliasSymbol) {
            val targetRes = resolve(symbol.target)
            val elapsed = (System.nanoTime() - start) / 1000
            return targetRes.fold(
                { ResolutionFunnel(symbol.id, "resolved", Confidence.ALIAS, elapsedMicros = elapsed, summary = "alias -> ${symbol.target.id} (${describeResolved(it)})", score = confidenceScore(symbol)) },
                { ResolutionFunnel(symbol.id, "blocked", Confidence.UNRESOLVED, elapsedMicros = elapsed, summary = "alias -> ${symbol.target.id}: ${it.message}", score = 0.0) },
            )
        }
        if (pinFor(symbol) != null) {
            val res = resolve(symbol)
            val elapsed = (System.nanoTime() - start) / 1000
            return res.fold(
                { ResolutionFunnel(symbol.id, "resolved", Confidence.PINNED, elapsedMicros = elapsed, summary = "pinned -> ${describeResolved(it)}", score = confidenceScore(symbol)) },
                { ResolutionFunnel(symbol.id, "no_match", Confidence.UNRESOLVED, elapsedMicros = elapsed, summary = it.message ?: "pin failed", score = 0.0) },
            )
        }
        return safeResolveCatch {
            when (symbol) {
                is ClassSymbol -> diagnoseClass(symbol, symbol.query, start)
                is MethodSymbol -> diagnoseMethod(symbol, symbol.query, start)
                is FieldSymbol -> diagnoseField(symbol, symbol.query, start)
                is AliasSymbol -> error("unreachable")
            }
        }.getOrElse { err ->
            val status = if ((err as? Unresolved)?.dependencyId != null) "blocked" else "error"
            ResolutionFunnel(symbol.id, status, Confidence.UNRESOLVED, elapsedMicros = (System.nanoTime() - start) / 1000, summary = err.message ?: err.toString(), score = 0.0)
        }
    }

    /** 估算符号查询的置信度等级。 */
    fun confidenceOf(symbol: Symbol): Confidence {
        if (symbol is AliasSymbol) return Confidence.ALIAS
        if (pinFor(symbol) != null) return Confidence.PINNED
        return when (symbol) {
            is ClassSymbol -> with(symbol.query) {
                when {
                    name != null || strings.isNotEmpty() || anyStrings.isNotEmpty() || stringPrefixes.isNotEmpty() ||
                        stringContains.isNotEmpty() || stringEndsWith.isNotEmpty() || fieldNames.isNotEmpty() ||
                        annotations.isNotEmpty() || sourceFile != null || methods.any(::shapeHasStrongAnchor) -> Confidence.ANCHORED
                    instantiatedIn.isNotEmpty() || declares.isNotEmpty() || fieldOf != null || samePackageAs != null -> Confidence.RELATIONAL
                    else -> Confidence.STRUCTURAL_ONLY
                }
            }
            is MethodSymbol -> with(symbol.query) {
                val shapes = shapesFor(build, source.dexSha256).map { it.second }
                when {
                    shapes.any(::shapeHasStrongAnchor) || callsExact.isNotEmpty() -> Confidence.ANCHORED
                    calls.isNotEmpty() || calledBy.isNotEmpty() || usesFields.isNotEmpty() || readsFields.isNotEmpty() || writesFields.isNotEmpty() || owner != null -> Confidence.RELATIONAL
                    else -> Confidence.STRUCTURAL_ONLY
                }
            }
            is FieldSymbol -> with(symbol.query) {
                when {
                    (name != null && name.length > 2) || annotations.isNotEmpty() || constantValue != null -> Confidence.ANCHORED
                    accessedIn.isNotEmpty() || readIn.isNotEmpty() || writeIn.isNotEmpty() -> Confidence.RELATIONAL
                    else -> Confidence.STRUCTURAL_ONLY
                }
            }
            is AliasSymbol -> Confidence.ALIAS
        }
    }

    /** 计算 0.0–1.0 量化置信度分，供诊断漏斗、审计门禁与自动修复排序消费。 */
    fun confidenceScore(symbol: Symbol): Double {
        if (symbol is AliasSymbol) {
            val target = symbol.canonicalTarget() ?: return 0.0
            return (confidenceScore(target) * 0.98).coerceIn(0.0, 0.99)
        }
        val level = confidenceOf(symbol)
        return when (level) {
            Confidence.UNRESOLVED -> 0.0
            Confidence.PINNED -> 0.95
            Confidence.ALIAS -> 0.90
            Confidence.ANCHORED -> {
                var bonus = 0.0
                when (symbol) {
                    is ClassSymbol -> with(symbol.query) {
                        if (name != null) bonus += 0.18
                        bonus += minOf(0.12, (strings.size + anyStrings.size + stringPrefixes.size + stringContains.size + stringEndsWith.size) * 0.04)
                        bonus += minOf(0.06, (annotations.size + fieldNames.size + if (sourceFile != null) 1 else 0) * 0.03)
                        if (excludeStrings.isNotEmpty() || excludeStringContains.isNotEmpty() || excludeMethods.isNotEmpty() || excludeSuperclasses.isNotEmpty()) bonus += 0.04
                    }
                    is MethodSymbol -> with(symbol.query) {
                        val sh = shape
                        bonus += minOf(0.12, (sh.strings.size + sh.annotations.size + sh.usesResources.size + sh.instructionSteps.size) * 0.04)
                        if (callsExact.isNotEmpty() || calls.isNotEmpty() || calledBy.isNotEmpty()) bonus += 0.06
                        if (sh.excludeStrings.isNotEmpty() || excludeCalls.isNotEmpty() || excludeCallsExact.isNotEmpty()) bonus += 0.04
                    }
                    is FieldSymbol -> with(symbol.query) {
                        if (name != null) bonus += 0.10
                        if (annotations.isNotEmpty() || constantValue != null) bonus += 0.08
                        if (accessedIn.isNotEmpty() || readIn.isNotEmpty() || writeIn.isNotEmpty()) bonus += 0.05
                    }
                    is AliasSymbol -> {}
                }
                (0.75 + bonus).coerceIn(0.75, 0.99)
            }
            Confidence.RELATIONAL -> {
                var bonus = 0.0
                when (symbol) {
                    is ClassSymbol -> with(symbol.query) {
                        bonus += minOf(0.18, (instantiatedIn.size + declares.size + (if (fieldOf != null) 1 else 0) + (if (samePackageAs != null) 1 else 0)) * 0.06)
                    }
                    is MethodSymbol -> with(symbol.query) {
                        bonus += minOf(0.20, (calls.size + calledBy.size + usesFields.size + readsFields.size + writesFields.size) * 0.05)
                    }
                    is FieldSymbol -> with(symbol.query) {
                        bonus += minOf(0.18, (accessedIn.size + readIn.size + writeIn.size) * 0.06)
                    }
                    is AliasSymbol -> {}
                }
                (0.60 + bonus).coerceIn(0.60, 0.85)
            }
            Confidence.STRUCTURAL_ONLY -> 0.42
        }
    }

    private fun shapeHasStrongAnchor(s: MethodShape): Boolean =
        s.strings.isNotEmpty() || s.anyStrings.isNotEmpty() || s.stringPrefixes.isNotEmpty() || s.stringContains.isNotEmpty() ||
            s.numbers.isNotEmpty() || s.annotations.isNotEmpty() || s.instructionSteps.isNotEmpty() || s.usesResources.isNotEmpty() ||
            (s.name != null && s.name != "<init>" && s.name.length > 2)

    /** 分级回退（设计 10.8）推测出的位置和推测方法。 */
    data class Guess(val resolved: Resolved, val how: String)

    /**
     * [symbol] 按查询解析不到时推测位置（只推测、不当真）：
     * 1. 逐个去掉一个条件（先去形状条件，最后才去字符串、调用关系这些锚），去掉后唯一的；
     * 2. [previous]（别的版本解析出的位置）在这个安装包里原样还在的。
     */
    fun guess(symbol: Symbol, previous: List<Resolved> = emptyList()): Guess? {
        if (symbol is AliasSymbol || isSkipped(symbol) || pinFor(symbol) != null || resolve(symbol).isSuccess) return null
        // 不放宽多签名查询：这可能把签名间的冲突误当成可恢复的旧位置。
        if (symbol is MethodSymbol && symbol.query.variants.isNotEmpty()) return null
        val variants = SymbolMargin.variants(symbol).sortedBy { (label, _) -> if (SymbolMargin.isAnchor(label)) 1 else 0 }
        for ((label, q) in variants) {
            val found: List<Resolved> = safeResolveCatch {
                when (q) {
                    is ClassQuery -> findClasses(q).map { Resolved.Class(it.name) }
                    is MethodQuery ->
                        if (q.owner == null && !hasMethodStringEntry(q.shape) && q.packagePrefix == null && q.calledBy.isEmpty()) emptyList()
                        else QueryHelpers.preferRealMethods(findMethods(q), q.shape.includeSynthetic).map { Resolved.Method(it.owner, it.name, it.params, it.returns) }
                    is FieldQuery -> findFields(q).map { Resolved.Field(it.owner, it.name, it.type) }
                    else -> emptyList()
                }
            }.getOrDefault(emptyList())
            if (found.size == 1) return Guess(found[0], "去掉条件 $label 后唯一")
        }
        previous.distinct().firstOrNull(::exists)?.let { return Guess(it, "别的版本解析出的位置在这个安装包里还在") }
        return null
    }

    /** 给 [table] 里解析不到的符号做推测（[previous] 给出某个符号在别的版本的位置）。 */
    fun withGuesses(table: SymbolTable, symbols: List<Symbol>, previous: (String) -> List<Resolved> = { emptyList() }): SymbolTable {
        val guesses = sortedMapOf<String, SymbolTable.Guessed>()
        for (s in symbols) {
            if (s.id !in table.missing) continue
            guess(s, previous(s.id))?.let { g -> guesses[s.id] = SymbolTable.Guessed(g.resolved, g.how) }
        }
        return if (guesses.isEmpty()) table else table.copy(guesses = guesses)
    }

    private fun exists(r: Resolved): Boolean = when (r) {
        is Resolved.Class -> source.classByName(r.name) != null
        is Resolved.Method -> source.classByName(r.owner)?.methods?.any { it.name == r.name && it.params == r.params && it.returns == r.returns } == true
        is Resolved.Field -> source.classByName(r.owner)?.fields?.any { it.name == r.name && it.type == r.type } == true
    }

    /**
     * [symbol] 的余量（见 [SymbolMargin]）：逐个去掉一个条件后的候选数。钉死、跳过、别名、没解析出来、按类名找的符号
     * 返回 null。只在电脑上用（去掉起点条件后会扫全部类）。
     */
    fun margin(symbol: Symbol): SymbolMargin? {
        if (symbol is AliasSymbol || pinFor(symbol) != null || isSkipped(symbol) || resolve(symbol).isFailure) return null
        val variants = SymbolMargin.marginVariants(symbol)
        if (variants.isEmpty()) return null
        return SymbolMargin(symbol.id, variants.map { (label, q) -> SymbolMargin.Drop(label, count(q)) })
    }

    private fun count(q: Any): Int = safeResolveCatch {
        when (q) {
            is ClassQuery -> findClasses(q, allowScan = true).size
            is MethodQuery ->
                if (q.owner == null && q.packagePrefix == null && q.calledBy.isEmpty() &&
                    q.shapesFor(build, source.dexSha256).any { !hasMethodStringEntry(it.second) }) SymbolMargin.UNBOUNDED
                else methodMatches(q).flatMap { it.second }.distinctBy { it.signature }.size
            is FieldQuery -> findFields(q).size
            else -> SymbolMargin.UNKNOWN
        }
    }.getOrDefault(SymbolMargin.UNKNOWN)

    private fun isR8MergedClass(c: ClassView?): Boolean =
        c != null && R8MergeDetector.isHorizontallyMerged(c)

    private fun singleClass(symbol: ClassSymbol): ClassView {
        val q = symbol.query
        val pool = classCandidatePool(q, allowScan = false)
        val found = ArrayList<ClassView>()
        val seen = HashSet<String>()
        val buffered = ArrayList<ClassView>()
        for (c in pool) {
            if (!seen.add(c.name)) continue
            if (buffered.size < NEAR_MISS_CAP) buffered += c
            if (matches(c, q)) found += c
        }
        if (found.size == 1) return found[0]
        if (found.isEmpty()) {
            val funnel = diagnoseClass(symbol, q, System.nanoTime(), precomputedPool = buffered)
            sessionDiagnostics[symbol.id] = funnel
            log("  ${symbol.id}: 0 matches (${funnel.compactSummary()})")
            throw Unresolved("no match (${funnel.compactSummary()})", funnel = funnel)
        }
        val funnel = buildClassAmbiguityFunnel(symbol, found)
        sessionDiagnostics[symbol.id] = funnel
        log("  ${symbol.id}: ${found.size} matches")
        val detail = funnel.compactSummary().takeIf { it.isNotEmpty() }?.let { " ($it)" }.orEmpty()
        throw Unresolved("${found.size} matches: " + found.take(4).joinToString { describe(it) } + detail, funnel = funnel)
    }

    private fun singleMethod(
        symbol: MethodSymbol,
        found: List<MethodView>,
        q: MethodQuery = symbol.query,
        precomputedPool: List<MethodView>? = null,
    ): MethodView = when (found.size) {
        1 -> found[0]
        0 -> {
            val funnel = diagnoseMethod(symbol, q, System.nanoTime(), precomputedPool = precomputedPool)
            sessionDiagnostics[symbol.id] = funnel
            log("  ${symbol.id}: 0 matches (${funnel.compactSummary()})")
            throw Unresolved("no match (${funnel.compactSummary()})", funnel = funnel)
        }
        else -> {
            val funnel = buildMethodAmbiguityFunnel(symbol, found)
            sessionDiagnostics[symbol.id] = funnel
            log("  ${symbol.id}: ${found.size} matches")
            val detail = funnel.compactSummary().takeIf { it.isNotEmpty() }?.let { " ($it)" }.orEmpty()
            throw Unresolved("${found.size} matches: " + found.take(4).joinToString { describe(it) } + detail, funnel = funnel)
        }
    }

    private fun singleField(symbol: FieldSymbol, found: List<FieldView>): FieldView = when (found.size) {
        1 -> found[0]
        0 -> {
            val funnel = diagnoseField(symbol, symbol.query, System.nanoTime())
            sessionDiagnostics[symbol.id] = funnel
            log("  ${symbol.id}: 0 matches (${funnel.compactSummary()})")
            throw Unresolved("no match (${funnel.compactSummary()})", funnel = funnel)
        }
        else -> {
            val funnel = buildFieldAmbiguityFunnel(symbol, found)
            sessionDiagnostics[symbol.id] = funnel
            log("  ${symbol.id}: ${found.size} matches")
            val detail = funnel.compactSummary().takeIf { it.isNotEmpty() }?.let { " ($it)" }.orEmpty()
            throw Unresolved("${found.size} matches: " + found.take(4).joinToString { describe(it) } + detail, funnel = funnel)
        }
    }

    private fun <T> singleRaw(symbol: Symbol, found: List<T>): T = when (found.size) {
        1 -> found[0]
        0 -> throw Unresolved("no match")
        else -> throw Unresolved("${found.size} matches: " + found.take(4).joinToString { describe(it) })
    }.also { if (found.size != 1) log("  ${symbol.id}: ${found.size} matches") }

    private fun describe(item: Any?): String = when (item) {
        is ClassView -> item.name
        is MethodView -> item.signature
        is FieldView -> "${item.owner}#${item.name}"
        else -> item.toString()
    }

    private fun describeResolved(r: Resolved): String = when (r) {
        is Resolved.Class -> r.name
        is Resolved.Method -> "${r.owner}#${r.name}(${r.params.joinToString(",")})${r.returns}"
        is Resolved.Field -> "${r.owner}#${r.name}:${r.type}"
    }

    /**
     * 钉死的位置：成员必须存在，并且符合查询里不依赖“唯一”的条件（R4）——类要满足类查询，方法要满足形状
     * （名字、参数、返回值、静态）和所属类，字段要满足名字、类型、静态。
     */
    private fun checkPin(symbol: Symbol, pin: Pin): Resolved = when (pin) {
        is Pin.Class -> {
            val c = source.classByName(pin.name) ?: throw Unresolved("pinned class ${pin.name} missing")
            if (symbol is ClassSymbol && !matches(c, symbol.query.copy(name = null))) throw Unresolved("pinned class ${pin.name} does not match the query")
            Resolved.Class(c.name)
        }
        is Pin.Method -> {
            val candidates = source.classByName(pin.owner)?.methods.orEmpty().filter { it.name == pin.name && it.params == pin.params }
            if (candidates.isEmpty()) throw Unresolved("pinned method ${pin.owner}#${pin.name}${pin.params} missing")
            val m = if (symbol is MethodSymbol) {
                val q = symbol.query
                val ownerOk = q.owner?.let { ownerMatches(pin.owner, it, q.searchHierarchy) }
                    ?: (q.packagePrefix == null || matchesPackagePrefix(pin.owner, q.packagePrefix))
                val shapes = q.shapesFor(build, source.dexSha256)
                if (q.variants.isNotEmpty()) shapes.forEach { (_, s) -> checkShapeDependencies(s) }
                val compatible = if (!ownerOk) emptyList() else candidates.filter { m -> shapes.any { (_, s) -> matches(m, s) } }
                if (compatible.isEmpty()) throw Unresolved("pinned method ${candidates.first().signature} does not match the query")
                singleRaw(symbol, QueryHelpers.preferRealMethods(compatible, q.shape.includeSynthetic))
            } else throw Unresolved("method pin requires a method symbol")
            Resolved.Method(m.owner, m.name, m.params, m.returns)
        }
        is Pin.Field -> {
            val f = source.classByName(pin.owner)?.fields?.firstOrNull { it.name == pin.name }
                ?: throw Unresolved("pinned field ${pin.owner}#${pin.name} missing")
            if (symbol is FieldSymbol) {
                val ownerOk = ownerMatches(f.owner, symbol.query.owner, symbol.query.searchHierarchy)
                if (!ownerOk || !fieldMatches(f, symbol.query)) throw Unresolved("pinned field ${f.owner}#${f.name} does not match the query")
            }
            Resolved.Field(f.owner, f.name, f.type)
        }
    }

    private fun ownerMatches(actualOwner: String, ownerRef: TypeRef, searchHierarchy: Boolean): Boolean = when (ownerRef) {
        is TypeRef.HierarchyOf -> {
            val child = typeName(TypeRef.Of(ownerRef.symbol))
            actualOwner == child || isSubclassOf(child, actualOwner)
        }
        is TypeRef.OneOf -> evalOneOf(ownerRef.options) { ownerMatches(actualOwner, it, searchHierarchy) }
        is TypeRef.SubtypeOf -> matchesSubtype(actualOwner, ownerRef.base)
        else -> {
            val targetOwner = typeName(ownerRef)
            actualOwner == targetOwner || (searchHierarchy && isSubclassOf(targetOwner, actualOwner))
        }
    }

    /** 跨版本 `TypeRef.OneOf` 容错求值：任一候选项能正常解析即合法，仅全部候选项均无法解析时才抛出首个依赖异常。 */
    private inline fun evalOneOf(options: List<TypeRef>, predicate: (TypeRef) -> Boolean): Boolean {
        var anyResolved = false
        var firstError: Unresolved? = null
        for (opt in options) {
            try {
                val matched = predicate(opt)
                anyResolved = true
                if (matched) return true
            } catch (e: Unresolved) {
                if (firstError == null) firstError = e
            }
        }
        if (!anyResolved && firstError != null) throw firstError
        return false
    }

    private fun typeName(ref: TypeRef): String = when (ref) {
        TypeRef.Any -> throw Unresolved("TypeRef.Any is only allowed in type-matching positions")
        is TypeRef.Exact -> ref.name
        is TypeRef.Of -> (resolve(ref.symbol).getOrElse { throw blockedBy(ref.symbol.id, it) } as Resolved.Class).name
        is TypeRef.SuperOf -> {
            val child = typeName(TypeRef.Of(ref.symbol))
            source.classByName(child)?.superName ?: throw Unresolved("$child has no known superclass")
        }
        is TypeRef.ReturnOf -> (resolve(ref.symbol).getOrElse { throw blockedBy(ref.symbol.id, it) } as Resolved.Method).returns
        is TypeRef.ParamOf -> {
            val m = resolve(ref.symbol).getOrElse { throw blockedBy(ref.symbol.id, it) } as Resolved.Method
            m.params.getOrNull(ref.index) ?: throw Unresolved("${ref.symbol.id} has ${m.params.size} params, index ${ref.index} out of bounds")
        }
        is TypeRef.OwnerOf -> when (val r = resolve(ref.symbol).getOrElse { throw blockedBy(ref.symbol.id, it) }) {
            is Resolved.Class -> r.name
            is Resolved.Method -> r.owner
            is Resolved.Field -> r.owner
        }
        is TypeRef.FieldTypeOf -> (resolve(ref.symbol).getOrElse { throw blockedBy(ref.symbol.id, it) } as Resolved.Field).type
        is TypeRef.OuterOf -> resolveOuterClass(typeName(TypeRef.Of(ref.symbol)))
        is TypeRef.HierarchyOf -> typeName(TypeRef.Of(ref.symbol))
        is TypeRef.OneOf -> throw Unresolved("TypeRef.OneOf cannot be reduced to a single class name")
        is TypeRef.SubtypeOf -> throw Unresolved("TypeRef.SubtypeOf cannot be reduced to a single class name")
    }

    /** 解析内部类/协程状态机/Lambda 的外部宿主类（沿 `$` 逐级剥离并优先命中数据源中实际存在的宿主类）。 */
    private fun resolveOuterClass(innerName: String): String {
        val lastDollar = innerName.lastIndexOf('$')
        if (lastDollar <= 0) throw Unresolved("$innerName has no enclosing outer class")
        var cur = innerName
        while (true) {
            val idx = cur.lastIndexOf('$')
            if (idx <= 0) break
            val candidate = cur.substring(0, idx)
            if (source.classByName(candidate) != null) return candidate
            cur = candidate
        }
        return innerName.substring(0, lastDollar)
    }

    /** 通用类型匹配（完整支持 `Any`/`OneOf`/`SubtypeOf`/`OuterOf`/`HierarchyOf` 及全部既有精确 `TypeRef`）。 */
    private fun matchesType(actual: String, expected: TypeRef): Boolean = when (expected) {
        TypeRef.Any -> true
        is TypeRef.OneOf -> evalOneOf(expected.options) { matchesType(actual, it) }
        is TypeRef.SubtypeOf -> matchesSubtype(actual, expected.base)
        is TypeRef.HierarchyOf -> {
            val start = typeName(TypeRef.Of(expected.symbol))
            actual == start || isSubclassOf(start, actual)
        }
        else -> actual == typeName(expected)
    }

    private fun matchesSubtype(actual: String, base: TypeRef): Boolean = when (base) {
        TypeRef.Any -> true
        is TypeRef.OneOf -> evalOneOf(base.options) { matchesSubtype(actual, it) }
        is TypeRef.SubtypeOf -> matchesSubtype(actual, base.base)
        else -> {
            val baseName = typeName(base)
            actual == baseName || isSubclassOf(actual, baseName)
        }
    }

    /** 展开作为 `MethodQuery.owner` / `FieldQuery.owner` 时的全部目标类视图（支持 `HierarchyOf` 与跨版本容错 `OneOf`）。 */
    private fun resolveOwnerClassesOrEmpty(owner: TypeRef, searchHierarchy: Boolean): List<ClassView> = when (owner) {
        is TypeRef.HierarchyOf -> {
            val start = typeName(TypeRef.Of(owner.symbol))
            hierarchyClasses(start)
        }
        is TypeRef.OneOf -> {
            val out = LinkedHashMap<String, ClassView>()
            var anyOptionResolved = false
            var firstError: Unresolved? = null
            for (opt in owner.options) {
                try {
                    val found = resolveOwnerClassesOrEmpty(opt, searchHierarchy)
                    anyOptionResolved = true
                    for (c in found) out.putIfAbsent(c.name, c)
                } catch (e: Unresolved) {
                    if (firstError == null) firstError = e
                }
            }
            if (out.isEmpty() && !anyOptionResolved && firstError != null) throw firstError
            out.values.toList()
        }
        else -> {
            val ownerName = typeName(owner)
            if (searchHierarchy) hierarchyClasses(ownerName) else listOfNotNull(source.classByName(ownerName))
        }
    }

    private fun resolveOwnerClasses(owner: TypeRef, searchHierarchy: Boolean): List<ClassView> {
        val out = resolveOwnerClassesOrEmpty(owner, searchHierarchy)
        if (out.isEmpty()) throw Unresolved("owner $owner missing")
        return out
    }

    private fun resolvedMethod(symbol: MethodSymbol): Resolved.Method =
        resolve(symbol).getOrElse { throw blockedBy(symbol.id, it) } as Resolved.Method

    private fun methodSignature(symbol: MethodSymbol): String {
        val m = resolvedMethod(symbol)
        return MethodView.signature(m.owner, m.name, m.params, m.returns)
    }

    /** 已解析方法在数据源里的样子（要用它的调用、字段引用）。 */
    private fun methodView(symbol: MethodSymbol): MethodView {
        val m = resolvedMethod(symbol)
        return source.classByName(m.owner)?.methods?.firstOrNull { it.name == m.name && it.params == m.params && it.returns == m.returns }
            ?: throw Unresolved("depends on ${symbol.id}: ${m.owner}#${m.name} not in the source", symbol.id)
    }

    /** [pattern] 按顺序出现在 [ops] 里（中间可以有别的）。 */
    private fun isSubsequence(pattern: List<String>, ops: List<String>): Boolean {
        var i = 0
        for (op in ops) if (i < pattern.size && op == pattern[i]) i++
        return i == pattern.size
    }

    /**
     * ReVanced / Morphe 级结构化指令步骤匹配（多项式 $O(K \cdot M)$ 可达位置 DP，绝无回溯指数爆炸）。
     * - 当数据源提供完整指令流（如桌面 `DexIndex`）时，严格校验每步的操作码+操作数及相邻步 `maxGap` 指令距离；
     * - 当数据源未提供逐指令操作数流（如手机端 DexKit）时，降级校验操作码窗口与方法级操作数集合。
     */
    private fun matchesInstructionSteps(m: MethodView, steps: List<InstructionStep>): Boolean {
        if (steps.isEmpty()) return true
        // 先提前解析步骤依赖的符号（确保依赖错误如实抛出而非被误判为普通不匹配）
        val resolvedCalls = arrayOfNulls<Resolved.Method>(steps.size)
        val resolvedFields = arrayOfNulls<String>(steps.size)
        for (i in steps.indices) {
            steps[i].callSymbol?.let { resolvedCalls[i] = resolvedMethod(it) }
            steps[i].fieldSymbol?.let { resolvedFields[i] = fieldKey(it) }
        }

        val insns = m.instructions
        if (insns.isNotEmpty()) {
            return matchStepsOnStream(insns, steps, resolvedCalls, resolvedFields)
        }

        // 数据源无逐指令操作数流时的降级逻辑：
        // 1) 若全部步骤仅用 opcode + maxGap，直接在 m.opcodes 上做精确索引窗口 DP
        val opcodeOnly = steps.all {
            it.string == null && it.stringContains == null && it.number == null &&
                it.callExact == null && it.callSymbol == null && it.fieldSymbol == null && it.fieldAccess == null
        }
        if (opcodeOnly) {
            if (m.opcodes.isEmpty()) return false
            val synthetic = m.opcodes.mapIndexed { idx, op -> MethodInstruction(idx, op) }
            return matchStepsOnStream(synthetic, steps, resolvedCalls, resolvedFields)
        }

        // 2) 含操作数的降级模式（如 DexKit 手机端）：核对操作码序列 + 方法级集合特征
        val requiredOps = steps.mapNotNull { it.opcode }
        if (requiredOps.isNotEmpty() && m.opcodes.isNotEmpty()) {
            var pos = 0
            for (op in m.opcodes) {
                if (pos < requiredOps.size && matchesOpcode(op, requiredOps[pos])) pos++
            }
            if (pos < requiredOps.size) return false
        }
        for (i in steps.indices) {
            val st = steps[i]
            if (st.string != null && st.string !in m.strings) return false
            if (st.stringContains != null && m.strings.none { st.stringContains in it }) return false
            if (st.number != null && st.number !in m.numbers) return false
            if (st.callExact != null && m.calls.none { matchesExactCall(it, st.callExact, allowSubclass = true) }) return false
            val callTarget = resolvedCalls[i]
            if (callTarget != null && m.calls.none { matchesMethodCall(it, callTarget, allowSubclass = true) }) return false
            val fieldTarget = resolvedFields[i]
            if (fieldTarget != null) {
                val ok = when (st.fieldAccess ?: FieldAccess.ANY) {
                    FieldAccess.READ -> fieldTarget in m.fieldReads
                    FieldAccess.WRITE -> fieldTarget in m.fieldWrites
                    FieldAccess.ANY -> fieldTarget in m.fieldRefs
                }
                if (!ok) return false
            } else if (st.fieldAccess != null) {
                val ok = when (st.fieldAccess) {
                    FieldAccess.READ -> m.fieldReads.isNotEmpty()
                    FieldAccess.WRITE -> m.fieldWrites.isNotEmpty()
                    FieldAccess.ANY -> m.fieldRefs.isNotEmpty()
                }
                if (!ok) return false
            }
        }
        return true
    }

    private fun matchStepsOnStream(
        insns: List<MethodInstruction>,
        steps: List<InstructionStep>,
        resolvedCalls: Array<Resolved.Method?>,
        resolvedFields: Array<String?>,
    ): Boolean {
        var reachable = ArrayList<Int>()
        for (insn in insns) {
            if (matchesSingleInstruction(insn, steps[0], resolvedCalls[0], resolvedFields[0])) {
                reachable += insn.index
            }
        }
        if (reachable.isEmpty()) return false

        for (s in 1 until steps.size) {
            val step = steps[s]
            val callTarget = resolvedCalls[s]
            val fieldTarget = resolvedFields[s]
            val matched = ArrayList<Int>()
            for (insn in insns) {
                if (matchesSingleInstruction(insn, step, callTarget, fieldTarget)) {
                    matched += insn.index
                }
            }
            if (matched.isEmpty()) return false

            val gap = step.maxGap
            val next = ArrayList<Int>()
            if (gap == null) {
                val minPrev = reachable[0]
                for (cur in matched) {
                    if (cur > minPrev) next += cur
                }
            } else {
                // 双指针求满足 `1 <= cur - prev <= gap + 1` 的全部可达 cur
                val maxDelta = gap + 1
                var p = 0
                for (cur in matched) {
                    val lowerBound = cur - maxDelta
                    while (p < reachable.size && reachable[p] < lowerBound) p++
                    if (p < reachable.size && reachable[p] < cur) {
                        next += cur
                    }
                }
            }
            if (next.isEmpty()) return false
            reachable = next
        }
        return true
    }

    private fun matchesSingleInstruction(
        insn: MethodInstruction,
        step: InstructionStep,
        callTarget: Resolved.Method?,
        fieldTarget: String?,
    ): Boolean {
        if (step.opcode != null && !matchesOpcode(insn.opcode, step.opcode)) return false
        if (step.string != null && insn.string != step.string) return false
        if (step.stringContains != null && (insn.string == null || step.stringContains !in insn.string)) return false
        if (step.number != null && insn.number != step.number) return false
        if (step.callExact != null && (insn.call == null || !matchesExactCall(insn.call, step.callExact, allowSubclass = true))) return false
        if (callTarget != null && (insn.call == null || !matchesMethodCall(insn.call, callTarget, allowSubclass = true))) return false
        if (fieldTarget != null && insn.field != fieldTarget) return false
        if (step.fieldAccess != null) {
            val accessOk = when (step.fieldAccess) {
                FieldAccess.READ -> insn.fieldAccess == FieldAccess.READ
                FieldAccess.WRITE -> insn.fieldAccess == FieldAccess.WRITE
                FieldAccess.ANY -> insn.fieldAccess != null
            }
            if (!accessOk) return false
        }
        return true
    }

    private fun matchesOpcode(actual: String, pattern: String): Boolean =
        actual == pattern || actual.startsWith(pattern)

    /** 判断方法体是否引用了所有声明的 Android 资源名（`type/name`）。 */
    private fun matchesResources(m: MethodView, resources: List<String>): Boolean {
        if (resources.isEmpty()) return true
        for (res in resources) {
            val slash = res.indexOf('/')
            if (slash <= 0 || slash + 1 >= res.length) return false
            val resType = res.substring(0, slash)
            val resName = res.substring(slash + 1)
            val id = source.resourceId(resType, resName) ?: return false
            if (id.toLong() !in m.numbers) return false
        }
        return true
    }

    /** [caller] 的方法体调用了 [m]（引用可能写在 m 所属类的子类上，R8 member rebinding）。 */
    private fun invokes(caller: MethodView, m: MethodView): Boolean {
        if (m.signature in caller.calls) return true
        if (m.name == "<init>" || m.name == "<clinit>") return false
        val rest = m.signature.substring(m.owner.length)
        return caller.calls.any { it.endsWith(rest) && isSubclassOf(it.dropLast(rest.length), m.owner) }
    }

    /** 校验调用签名 [callSig] 是否命中已解析目标方法 [target]（支持 R8 member rebinding）。 */
    private fun matchesMethodCall(callSig: String, target: Resolved.Method, allowSubclass: Boolean): Boolean {
        val exactSig = MethodView.signature(target.owner, target.name, target.params, target.returns)
        if (callSig == exactSig) return true
        if (!allowSubclass || target.name == "<init>" || target.name == "<clinit>") return false
        val rest = exactSig.substring(target.owner.length)
        if (!callSig.endsWith(rest)) return false
        val callOwner = callSig.dropLast(rest.length)
        return callOwner == target.owner || isSubclassOf(callOwner, target.owner)
    }

    private fun fieldKey(symbol: FieldSymbol): String {
        val f = resolve(symbol).getOrElse { throw blockedBy(symbol.id, it) } as Resolved.Field
        return "${f.owner}#${f.name}"
    }

    /** 同时用到 [strings] 全部字符串的方法（按倒排表大小升序求交集，最小表先行，避免高频短串分配大表）。 */
    private fun methodsUsingAll(strings: List<String>): Collection<MethodView> {
        if (strings.isEmpty()) return emptyList()
        if (strings.size == 1) return source.methodsUsingString(strings[0])
        val lists = strings.map { source.methodsUsingString(it) }
        if (lists.any { it.isEmpty() }) return emptyList()
        val sorted = lists.sortedBy { it.size }
        var acc = LinkedHashMap<String, MethodView>(sorted[0].size * 2)
        for (m in sorted[0]) acc[m.signature] = m
        for (idx in 1 until sorted.size) {
            val next = LinkedHashMap<String, MethodView>(minOf(acc.size, sorted[idx].size) * 2)
            for (m in sorted[idx]) {
                val sig = m.signature
                if (sig in acc) next[sig] = m
            }
            acc = next
            if (acc.isEmpty()) break
        }
        return acc.values
    }

    private fun methodsUsingAny(strings: List<String>): Collection<MethodView> {
        val acc = LinkedHashMap<String, MethodView>()
        for (s in strings) {
            for (m in source.methodsUsingString(s)) {
                val _ = acc.putIfAbsent(m.signature, m)
            }
        }
        return acc.values
    }

    private fun hasMethodStringEntry(shape: MethodShape): Boolean =
        shape.strings.isNotEmpty() || shape.anyStrings.isNotEmpty() ||
            shape.stringPrefixes.isNotEmpty() || shape.stringContains.isNotEmpty()

    private fun classStrings(c: ClassView): Set<String> = classStringsCache.computeIfAbsent(c.name) {
        if (c.methods.isEmpty()) emptySet()
        else {
            val set = HashSet<String>()
            for (m in c.methods) set.addAll(m.strings)
            set
        }
    }

    /**
     * 巨型类字符串见证早停匹配：当类方法较多时无需一口气合并全类字符串大集合，
     * 命中任一负向排斥串即刻返回 false，正见证全部集齐即可提前停止扫描剩余方法。
     */
    private fun matchesClassStrings(c: ClassView, q: ClassQuery): Boolean {
        val hasPos = q.strings.isNotEmpty() || q.anyStrings.isNotEmpty() ||
            q.stringPrefixes.isNotEmpty() || q.stringContains.isNotEmpty() || q.stringEndsWith.isNotEmpty()
        val hasNeg = q.excludeStrings.isNotEmpty() || q.excludeStringContains.isNotEmpty()
        if (!hasPos && !hasNeg) return true

        // 若已缓存或小类（<= 24 方法），直接走缓存集合复用
        val cached = classStringsCache[c.name]
        if (cached != null || c.methods.size <= 24) {
            val all = cached ?: classStrings(c)
            if (q.strings.isNotEmpty() && !all.containsAll(q.strings)) return false
            if (q.anyStrings.isNotEmpty() && q.anyStrings.none { it in all }) return false
            if (q.stringPrefixes.isNotEmpty() && !q.stringPrefixes.all { p -> all.any { it.startsWith(p) } }) return false
            if (q.stringContains.isNotEmpty() && !q.stringContains.all { sub -> all.any { sub in it } }) return false
            if (q.stringEndsWith.isNotEmpty() && !q.stringEndsWith.all { suf -> all.any { it.endsWith(suf) } }) return false
            if (q.excludeStrings.isNotEmpty() && q.excludeStrings.any { it in all }) return false
            if (q.excludeStringContains.isNotEmpty() && q.excludeStringContains.any { sub -> all.any { sub in it } }) return false
            return true
        }

        // 大类早停遍历：逐方法更新待见证集合，负向排斥命中即刻中止
        val pendingExact = if (q.strings.isEmpty()) null else HashSet(q.strings)
        var anyOk = q.anyStrings.isEmpty()
        val pendingPrefix = if (q.stringPrefixes.isEmpty()) null else HashSet(q.stringPrefixes)
        val pendingContains = if (q.stringContains.isEmpty()) null else HashSet(q.stringContains)
        val pendingEnds = if (q.stringEndsWith.isEmpty()) null else HashSet(q.stringEndsWith)
        val exExact = if (q.excludeStrings.isEmpty()) null else HashSet(q.excludeStrings)

        for (m in c.methods) {
            val ms = m.strings
            if (ms.isEmpty()) continue
            if (exExact != null && ms.any { it in exExact }) return false
            if (q.excludeStringContains.isNotEmpty() && ms.any { s -> q.excludeStringContains.any { it in s } }) return false
            if (pendingExact != null && pendingExact.isNotEmpty()) {
                val _ = pendingExact.removeAll(ms)
            }
            if (!anyOk && q.anyStrings.any { it in ms }) anyOk = true
            if (pendingPrefix != null && pendingPrefix.isNotEmpty()) {
                val _ = pendingPrefix.removeIf { p -> ms.any { it.startsWith(p) } }
            }
            if (pendingContains != null && pendingContains.isNotEmpty()) {
                val _ = pendingContains.removeIf { sub -> ms.any { sub in it } }
            }
            if (pendingEnds != null && pendingEnds.isNotEmpty()) {
                val _ = pendingEnds.removeIf { suf -> ms.any { it.endsWith(suf) } }
            }
            // 无负向排斥时，只要全部正见证都集齐即可早停！
            if (!hasNeg &&
                (pendingExact == null || pendingExact.isEmpty()) &&
                anyOk &&
                (pendingPrefix == null || pendingPrefix.isEmpty()) &&
                (pendingContains == null || pendingContains.isEmpty()) &&
                (pendingEnds == null || pendingEnds.isEmpty())
            ) {
                return true
            }
        }
        return (pendingExact == null || pendingExact.isEmpty()) &&
            anyOk &&
            (pendingPrefix == null || pendingPrefix.isEmpty()) &&
            (pendingContains == null || pendingContains.isEmpty()) &&
            (pendingEnds == null || pendingEnds.isEmpty())
    }

    // 空列表表示索引已查过但没有命中。仅在数据源不支持该索引时尝试下一个入口。
    private fun methodsUsingPattern(prefixes: List<String>, substrings: List<String>): List<MethodView>? =
        prefixes.firstOrNull()?.let(source::methodsUsingStringPrefix)
            ?: substrings.firstOrNull()?.let(source::methodsUsingStringContains)

    private fun findClasses(
        q: ClassQuery,
        allowScan: Boolean = false,
        candidates: Sequence<ClassView> = classCandidatePool(q, allowScan),
    ): List<ClassView> = candidates.filter { matches(it, q) }.distinctBy { it.name }.toList()

    /** 通过一组精确字符串反查同时包含它们的候选类（优先直走 `source.classesUsingString` 批量类缓存）。 */
    private fun classesByAllStrings(strings: List<String>): Sequence<ClassView> {
        val directLists = strings.map { source.classesUsingString(it) }
        if (directLists.all { it != null }) {
            val nonNull = directLists.mapNotNull { it }
            if (nonNull.any { it.isEmpty() }) return emptySequence()
            val sorted = nonNull.sortedBy { it.size }
            if (sorted.size == 1) return sorted[0].asSequence()
            var acc = LinkedHashMap<String, ClassView>(sorted[0].size * 2)
            for (c in sorted[0]) acc[c.name] = c
            for (i in 1 until sorted.size) {
                val next = LinkedHashMap<String, ClassView>(minOf(acc.size, sorted[i].size) * 2)
                for (c in sorted[i]) {
                    if (c.name in acc) next[c.name] = c
                }
                acc = next
                if (acc.isEmpty()) break
            }
            return acc.values.asSequence()
        }
        val lists = strings.map { source.methodsUsingString(it) }
        if (lists.any { it.isEmpty() }) return emptySequence()
        val sorted = lists.sortedBy { it.size }
        val owners = sorted[0].mapTo(HashSet()) { it.owner }
        for (i in 1 until sorted.size) {
            val next = sorted[i].mapTo(HashSet()) { it.owner }
            val _ = owners.retainAll(next)
            if (owners.isEmpty()) break
        }
        return owners.asSequence().mapNotNull { source.classByName(it) }
    }

    /** 诊断专用：通过一组字符串的并集快速构建非空候选类池，避免多字符串交集归零时退化为全包扫描。 */
    private fun classesByAnyStrings(strings: List<String>): List<ClassView> {
        val out = LinkedHashMap<String, ClassView>()
        for (s in strings) {
            val direct = source.classesUsingString(s)
            if (direct != null) {
                for (c in direct) out.putIfAbsent(c.name, c)
            } else {
                for (m in source.methodsUsingString(s)) {
                    if (m.owner !in out) {
                        source.classByName(m.owner)?.let { out[m.owner] = it }
                    }
                }
            }
        }
        return out.values.toList()
    }

    /** 利用 `ClassQuery.methods` 中的强字符串锚点反查候选类，彻底避免全包/全类枚举。 */
    private fun classesByMethodStrings(methods: List<MethodShape>): Sequence<ClassView>? {
        val allExact = methods.flatMap { it.strings }.distinct()
        if (allExact.isNotEmpty()) return classesByAllStrings(allExact)
        val firstAny = methods.firstOrNull { it.anyStrings.isNotEmpty() }
        if (firstAny != null) {
            return firstAny.anyStrings.asSequence()
                .flatMap { source.methodsUsingString(it).asSequence() }
                .map { it.owner }.distinct().mapNotNull { source.classByName(it) }
        }
        for (sh in methods) {
            val found = methodsUsingPattern(sh.stringPrefixes, sh.stringContains)
            if (found != null) {
                return found.asSequence().map { it.owner }.distinct().mapNotNull { source.classByName(it) }
            }
        }
        return null
    }

    private fun classCandidatePool(q: ClassQuery, allowScan: Boolean): Sequence<ClassView> = when {
        q.name != null -> listOfNotNull(source.classByName(q.name)).asSequence()
        q.declares.isNotEmpty() ->
            sequenceOf(methodView(q.declares.first()).owner).mapNotNull { source.classByName(it) }
        q.instantiatedIn.isNotEmpty() ->
            methodView(q.instantiatedIn.first()).calls.asSequence()
                .filter { it.substringAfter('#').startsWith("<init>(") }
                .map { it.substringBefore('#') }.distinct().mapNotNull { source.classByName(it) }
        q.fieldOf != null -> {
            val holder = typeName(q.fieldOf)
            val owner = source.classByName(holder) ?: throw Unresolved("field holder $holder missing")
            owner.fields.asSequence().map { it.type }.distinct().mapNotNull { source.classByName(it) }
        }
        q.strings.isNotEmpty() -> classesByAllStrings(q.strings)
        q.anyStrings.isNotEmpty() ->
            q.anyStrings.asSequence().flatMap { s ->
                source.classesUsingString(s)?.asSequence()
                    ?: source.methodsUsingString(s).asSequence().map { it.owner }.distinct().mapNotNull { source.classByName(it) }
            }.distinctBy { it.name }
        else -> methodsUsingPattern(q.stringPrefixes, q.stringContains)?.let { methods ->
            methods.asSequence().map { it.owner }.distinct().mapNotNull { source.classByName(it) }
        } ?: classesByMethodStrings(q.methods)
    } ?: when {
        q.samePackageAs != null ->
            source.classesInExactPackage(packageOf(typeName(q.samePackageAs)))
        else -> {
            require(
                allowScan || q.packagePrefix != null || q.superclass != null || q.hasAncestor != null ||
                    q.fieldNames.isNotEmpty() || q.methods.isNotEmpty() || q.fieldTypes.isNotEmpty() ||
                    q.stringPrefixes.isNotEmpty() || q.stringContains.isNotEmpty() || q.stringEndsWith.isNotEmpty() ||
                    q.sourceFile != null || q.annotations.isNotEmpty(),
            ) {
                "class query needs a name, strings, package, superclass, field names or methods"
            }
            Sequence { source.candidateClasses(q, ::typeName).iterator() }
        }
    }

    private fun matches(c: ClassView, q: ClassQuery): Boolean {
        q.packagePrefix?.let { if (!matchesPackagePrefix(c.name, it)) return false }
        if (q.excludePackagePrefixes.any { matchesPackagePrefix(c.name, it) }) return false
        q.samePackageAs?.let { if (packageOf(c.name) != packageOf(typeName(it))) return false }
        q.fieldOf?.let { holder -> if (source.classByName(typeName(holder))?.fields?.none { it.type == c.name } != false) return false }
        if (q.isInterface != null && c.isInterface != q.isInterface) return false
        if (q.isAbstract != null && c.isAbstract != q.isAbstract) return false
        if (q.requiredModifiers != 0 && (c.flags and q.requiredModifiers) != q.requiredModifiers) return false
        if (q.forbiddenModifiers != 0 && (c.flags and q.forbiddenModifiers) != 0) return false
        q.minMethods?.let { if (c.methods.size < it) return false }
        q.maxMethods?.let { if (c.methods.size > it) return false }
        q.minFields?.let { if (c.fields.size < it) return false }
        q.maxFields?.let { if (c.fields.size > it) return false }
        q.superclass?.let { sc ->
            val sup = c.superName ?: return false
            if (!matchesType(sup, sc)) return false
        }
        q.hasAncestor?.let { anc ->
            if (!matchesSubtype(c.name, anc)) return false
        }
        if (q.excludeSuperclasses.isNotEmpty()) {
            for (ex in q.excludeSuperclasses) {
                val sup = c.superName
                if ((sup != null && matchesType(sup, ex)) || matchesSubtype(c.name, ex)) return false
            }
        }
        if (q.interfaces.any { req -> c.interfaces.none { matchesType(it, req) } }) return false
        if (q.fieldTypes.isNotEmpty()) {
            val types = c.fields.mapTo(HashSet()) { it.type }
            if (q.fieldTypes.any { req -> types.none { matchesType(it, req) } }) return false
        }
        if (q.fieldNames.isNotEmpty()) {
            val names = c.fields.mapTo(HashSet()) { it.name }
            if (!names.containsAll(q.fieldNames)) return false
        }
        if (!matchesClassStrings(c, q)) return false
        if (q.methods.isNotEmpty() && !q.methods.all { shape -> c.methods.any { matches(it, shape) } }) return false
        if (q.excludeMethods.isNotEmpty() && q.excludeMethods.any { shape -> c.methods.any { matches(it, shape) } }) return false
        if (q.declares.isNotEmpty() && !q.declares.all { methodView(it).owner == c.name }) return false
        q.sourceFile?.let { if (c.sourceFile != it) return false }
        if (q.annotations.isNotEmpty() && !q.annotations.all { a -> c.annotations.any { it.contains(a) } }) return false
        return q.instantiatedIn.all { m -> methodView(m).calls.any { it.startsWith(c.name + "#<init>(") } }
    }

    private fun matchesPackagePrefix(className: String, prefix: String): Boolean =
        if (prefix.isEmpty()) '.' !in className else className.startsWith("$prefix.")

    private fun matches(m: MethodView, s: MethodShape): Boolean {
        if (s.name != null && m.name != s.name) return false
        if (s.isStatic != null && m.isStatic != s.isStatic) return false
        if (s.includeSynthetic == false && (m.flags and (AccessFlag.BRIDGE or AccessFlag.SYNTHETIC)) != 0) return false
        if (s.requiredModifiers != 0 && (m.flags and s.requiredModifiers) != s.requiredModifiers) return false
        if (s.forbiddenModifiers != 0 && (m.flags and s.forbiddenModifiers) != 0) return false
        if (s.exactModifiers != null && m.flags != s.exactModifiers) return false
        s.params?.let { p ->
            if (m.params.size != p.size) return false
            if (p.indices.any { i -> !matchesType(m.params[i], p[i]) }) return false
        }
        s.paramCount?.let { if (m.params.size != it) return false }
        s.minParamCount?.let { if (m.params.size < it) return false }
        if (s.paramsAt.isNotEmpty()) {
            for ((idx, ref) in s.paramsAt) {
                if (idx !in m.params.indices) return false
                if (!matchesType(m.params[idx], ref)) return false
            }
        }
        s.returns?.let { if (!matchesType(m.returns, it)) return false }
        if (s.strings.isNotEmpty() && !m.strings.containsAll(s.strings)) return false
        if (s.anyStrings.isNotEmpty() && s.anyStrings.none { it in m.strings }) return false
        if (s.stringPrefixes.isNotEmpty() && !s.stringPrefixes.all { p -> m.strings.any { it.startsWith(p) } }) return false
        if (s.stringContains.isNotEmpty() && !s.stringContains.all { sub -> m.strings.any { sub in it } }) return false
        if (s.excludeStrings.isNotEmpty() && s.excludeStrings.any { it in m.strings }) return false
        if (s.excludeStringContains.isNotEmpty() && s.excludeStringContains.any { sub -> m.strings.any { sub in it } }) return false
        if (s.numbers.isNotEmpty() && !m.numbers.containsAll(s.numbers)) return false
        if (s.usesResources.isNotEmpty() && !matchesResources(m, s.usesResources)) return false
        if (s.annotations.isNotEmpty() && !s.annotations.all { a -> m.annotations.any { it.contains(a) } }) return false
        s.minOpcodes?.let { if (m.opcodes.size < it) return false }
        s.maxOpcodes?.let { if (m.opcodes.size > it) return false }
        if (s.opcodes.isNotEmpty() && !isSubsequence(s.opcodes, m.opcodes)) return false
        return s.instructionSteps.isEmpty() || matchesInstructionSteps(m, s.instructionSteps)
    }

    private fun checkTypeRefDependencies(t: TypeRef?) {
        when (t) {
            null, TypeRef.Any, is TypeRef.Exact -> {}
            is TypeRef.OneOf -> {
                var anyResolved = false
                var firstError: Unresolved? = null
                for (opt in t.options) {
                    try {
                        checkTypeRefDependencies(opt)
                        anyResolved = true
                    } catch (e: Unresolved) {
                        if (firstError == null) firstError = e
                    }
                }
                if (!anyResolved && firstError != null) throw firstError
            }
            is TypeRef.SubtypeOf -> checkTypeRefDependencies(t.base)
            else -> {
                val _ = typeName(t)
            }
        }
    }

    private fun checkShapeDependencies(s: MethodShape) {
        s.params?.forEach(::checkTypeRefDependencies)
        s.paramsAt.values.forEach(::checkTypeRefDependencies)
        checkTypeRefDependencies(s.returns)
        s.instructionSteps.forEach { st ->
            st.callSymbol?.let { val _ = resolvedMethod(it) }
            st.fieldSymbol?.let { val _ = fieldKey(it) }
        }
    }

    private fun methodMatches(q: MethodQuery): List<Pair<String, List<MethodView>>> =
        q.shapesFor(build, source.dexSha256).map { (label, shape) ->
            if (q.variants.isNotEmpty()) checkShapeDependencies(shape)
            label to QueryHelpers.preferRealMethods(findMethods(q.copy(shape = shape, variants = emptyList())), shape.includeSynthetic)
        }

    private fun resolveMethod(symbol: MethodSymbol): MethodView {
        val q = symbol.query
        if (q.variants.isEmpty()) {
            val (found, bufferedPool) = findMethodsWithPool(q)
            return singleMethod(symbol, QueryHelpers.preferRealMethods(found, q.shape.includeSynthetic), q, precomputedPool = bufferedPool)
        }
        val branches = methodMatches(q)
        val found = branches.flatMap { it.second }.distinctBy { it.signature }.sortedBy { it.signature }
        if (found.size == 1) return found.single()
        val summary = branches.joinToString("; ") { (label, methods) ->
            "$label=${methods.size}" + methods.map { it.signature }.sorted().take(4)
                .joinToString(prefix = "[", postfix = "]")
        }
        val reason = if (found.isEmpty()) "no match" else "${found.size} matches"
        val funnel = ResolutionFunnel(
            symbolId = symbol.id,
            status = if (found.isEmpty()) "no_match" else "ambiguous",
            confidence = Confidence.UNRESOLVED,
            ambiguityDiffs = if (found.size > 1) methodAmbiguityDiffs(found) else emptyList(),
            summary = "$reason across method shapes: $summary",
            score = 0.0,
        )
        sessionDiagnostics[symbol.id] = funnel
        throw Unresolved("$reason across method shapes: $summary", funnel = funnel)
    }

    private fun hierarchyClasses(startClass: String): List<ClassView> = source.hierarchy(startClass, maxDepth = 64)

    /** 将调用签名解析为实际声明的方法视图（普通方法支持沿继承链向上解析，覆盖 R8 member rebinding 继承方法）。 */
    private fun resolveCalledSignature(sig: String): MethodView? {
        val hash = sig.indexOf('#')
        if (hash <= 0) return null
        val owner = sig.substring(0, hash)
        val suffix = sig.substring(hash + 1)
        val direct = source.classByName(owner)?.methods?.firstOrNull { it.signature == sig }
        if (direct != null) return direct
        if (suffix.startsWith("<")) return null
        return hierarchyClasses(owner).firstNotNullOfOrNull { cls ->
            cls.methods.firstOrNull { it.signature.substringAfter('#') == suffix }
        }
    }

    private fun findMethods(q: MethodQuery): List<MethodView> = findMethodsWithPool(q).first

    private fun findMethodsWithPool(q: MethodQuery): Pair<List<MethodView>, List<MethodView>> {
        val owner = q.owner
        val prefix = q.packagePrefix
        val callTargets = q.calls.map(::resolvedMethod)
        val callSigs = callTargets.map { MethodView.signature(it.owner, it.name, it.params, it.returns) }
        val excludedCallTargets = q.excludeCalls.map(::resolvedMethod)
        val excludedCallSigs = excludedCallTargets.map { MethodView.signature(it.owner, it.name, it.params, it.returns) }
        val fields = q.usesFields.map(::fieldKey)
        val readFields = q.readsFields.map(::fieldKey)
        val writeFields = q.writesFields.map(::fieldKey)
        val fieldsSetSize = fields.toSet().size
        val excluded = q.excludes.mapTo(HashSet(), ::methodSignature)
        val callers = q.calledBy.map(::methodView)
        val callerSigs = callers.map { it.signature }

        val candidates: Sequence<MethodView> = when {
            owner != null -> resolveOwnerClasses(owner, q.searchHierarchy).asSequence().flatMap { it.methods.asSequence() }
            q.shape.strings.isNotEmpty() -> methodsUsingAll(q.shape.strings).asSequence()
            q.shape.anyStrings.isNotEmpty() -> methodsUsingAny(q.shape.anyStrings).asSequence()
            else -> methodsUsingPattern(q.shape.stringPrefixes, q.shape.stringContains)?.asSequence()
        } ?: when {
            prefix != null -> source.candidateMethodsInPackage(
                prefix, q, ::typeName, callSigs, fields, readFields, writeFields, excludedCallSigs, callerSigs,
            )
            callers.isNotEmpty() -> callers.first().calls.asSequence().mapNotNull(::resolveCalledSignature)
            else -> throw Unresolved("method query needs an owner, strings, package or callers")
        }

        val bufferedPool = ArrayList<MethodView>()
        val seenPool = HashSet<String>()
        val base = ArrayList<MethodView>()

        for (m in candidates) {
            if (!seenPool.add(m.signature)) continue
            if (bufferedPool.size < NEAR_MISS_CAP) bufferedPool += m
            val ok = (q.packagePrefix == null || matchesPackagePrefix(m.owner, q.packagePrefix)) &&
                q.excludeOwnerPrefixes.none { matchesPackagePrefix(m.owner, it) } &&
                m.signature !in excluded &&
                matches(m, q.shape) &&
                // excludeCalls 对称支持 R8 member rebinding（与 excludeCallsExact 一致）
                (excludedCallTargets.isEmpty() || excludedCallTargets.none { ex -> m.calls.any { matchesMethodCall(it, ex, allowSubclass = true) } }) &&
                (q.excludeCallsExact.isEmpty() || q.excludeCallsExact.none { exact -> m.calls.any { matchesExactCall(it, exact, allowSubclass = true) } }) &&
                m.fieldRefs.containsAll(fields) &&
                (readFields.isEmpty() || m.fieldReads.containsAll(readFields)) &&
                (writeFields.isEmpty() || m.fieldWrites.containsAll(writeFields)) &&
                (!q.onlyTheseFields || m.fieldRefs.size == fieldsSetSize) &&
                (!q.noFieldRefs || m.fieldRefs.isEmpty()) &&
                callers.all { invokes(it, m) }
            if (ok) base += m
        }

        // calls 与 callsExact 合并为联合谓词统一执行严格匹配与子类重绑定回退，避免先按 calls 严格截断丢弃合法组合候选
        val filtered: List<MethodView> = if (callTargets.isEmpty() && q.callsExact.isEmpty()) {
            base
        } else {
            fun accepts(m: MethodView, allowSubclass: Boolean): Boolean =
                callTargets.all { t -> m.calls.any { matchesMethodCall(it, t, allowSubclass) } } &&
                    q.callsExact.all { exact -> m.calls.any { matchesExactCall(it, exact, allowSubclass) } }
            base.filter { accepts(it, allowSubclass = false) }
                .ifEmpty { base.filter { accepts(it, allowSubclass = true) } }
        }
        return filtered to bufferedPool
    }

    /**
     * 精确匹配固定方法调用：
     * - `owner#name`：匹配任意重载（原行为）；
     * - `owner#name(p1,p2)ret`：完整校验参数类型与返回类型描述符；
     * - `owner#name(p1,p2)`：完整校验参数类型列表，返回类型不限。
     */
    internal fun matchesExactCall(call: String, exact: String, allowSubclass: Boolean): Boolean {
        val hashIdx = exact.indexOf('#')
        if (hashIdx <= 0) return false
        val exactOwner = exact.substring(0, hashIdx)
        val parenIdx = exact.indexOf('(', hashIdx + 1)
        if (parenIdx < 0) {
            // 仅 owner#name：通配参数和返回值
            if (call.startsWith("$exact(")) return true
            if (!allowSubclass) return false
            val exactName = exact.substring(hashIdx + 1)
            if (exactName == "<init>" || exactName == "<clinit>") return false
            return callsViaSubclass(call, exactOwner, exactName, paramAndRetSuffix = null)
        }
        val closeIdx = exact.indexOf(')', parenIdx + 1)
        if (closeIdx < parenIdx) return false
        val hasReturn = closeIdx + 1 < exact.length
        val directMatch = if (hasReturn) call == exact else call.startsWith(exact)
        if (directMatch) return true
        if (!allowSubclass) return false
        val exactName = exact.substring(hashIdx + 1, parenIdx)
        if (exactName == "<init>" || exactName == "<clinit>") return false
        val suffix = exact.substring(parenIdx) // "(p1,p2)ret" or "(p1,p2)"
        return callsViaSubclass(call, exactOwner, exactName, paramAndRetSuffix = suffix, hasReturn = hasReturn)
    }

    /** [call]（`owner#name(…)…`）是不是 [exactOwner] 上同名（及同描述符）方法、只是引用写在了子类上。 */
    private fun callsViaSubclass(
        call: String,
        exactOwner: String,
        exactName: String,
        paramAndRetSuffix: String?,
        hasReturn: Boolean = false,
    ): Boolean {
        val callHash = call.indexOf('#')
        if (callHash <= 0) return false
        val callOwner = call.substring(0, callHash)
        val callParen = call.indexOf('(', callHash + 1)
        if (callParen <= callHash) return false
        if (call.substring(callHash + 1, callParen) != exactName) return false
        if (paramAndRetSuffix != null) {
            val callSuffix = call.substring(callParen)
            val suffixOk = if (hasReturn) callSuffix == paramAndRetSuffix else callSuffix.startsWith(paramAndRetSuffix)
            if (!suffixOk) return false
        }
        return callOwner == exactOwner || isSubclassOf(callOwner, exactOwner)
    }

    private fun isSubclassOf(child: String, ancestor: String): Boolean {
        if (child == ancestor) return true
        val key = child to ancestor
        subclassCache[key]?.let { return it }
        val matched = source.hasAncestor(child, ancestor, maxDepth = 64)
        subclassCache[key] = matched
        return matched
    }

    private fun findFields(q: FieldQuery): List<FieldView> {
        val owners = resolveOwnerClasses(q.owner, q.searchHierarchy)
        return owners.flatMap { it.fields }.filter { fieldMatches(it, q) }
    }

    private fun fieldMatches(f: FieldView, q: FieldQuery): Boolean {
        val key = "${f.owner}#${f.name}"
        return (q.name == null || f.name == q.name) &&
            (q.type?.let { matchesType(f.type, it) } ?: true) &&
            (q.isStatic == null || f.isStatic == q.isStatic) &&
            (q.requiredModifiers == 0 || (f.flags and q.requiredModifiers) == q.requiredModifiers) &&
            (q.forbiddenModifiers == 0 || (f.flags and q.forbiddenModifiers) == 0) &&
            q.accessedIn.all { m -> key in methodView(m).fieldRefs } &&
            q.readIn.all { m -> key in methodView(m).fieldReads } &&
            q.writeIn.all { m -> key in methodView(m).fieldWrites } &&
            (q.annotations.isEmpty() || q.annotations.all { a -> f.annotations.any { a in it } }) &&
            (q.constantValue == null || f.constantValue == q.constantValue)
    }

    // ---- 结构化过滤漏斗诊断（复用候选池 + Top-3 剩余谓词通过率排序 + 多命中差分） ----

    /** 对前 256 个近邻候选按剩余谓词（从瓶颈阶段起）的通过率降序打分取 Top-3。 */
    private fun <T> rankNearMisses(
        candidates: List<T>,
        remainingPredicates: List<Pair<String, (T) -> Boolean>>,
        labelOf: (T) -> String,
    ): List<CandidateDiff> {
        if (candidates.isEmpty() || remainingPredicates.isEmpty()) return emptyList()
        val capped = candidates.take(NEAR_MISS_CAP)
        data class Scored(val label: String, val passed: Int, val failed: List<String>)
        val scored = capped.map { item ->
            var passed = 0
            val failed = ArrayList<String>()
            for ((predName, pred) in remainingPredicates) {
                if (pred(item)) passed++ else failed += predName
            }
            Scored(labelOf(item), passed, failed)
        }
        return scored
            .sortedWith(compareByDescending<Scored> { it.passed }.thenBy { it.label })
            .take(3)
            .map { CandidateDiff(it.label, failedPredicates = it.failed) }
    }

    private fun diagnoseClass(
        symbol: ClassSymbol,
        q: ClassQuery,
        startNanos: Long,
        precomputedPool: List<ClassView>? = null,
    ): ResolutionFunnel {
        val stages = ArrayList<FunnelStage>()
        // 优先复用传入的候选池（绝不退化为全包枚举，也不重复触发前缀/子串全量索引查询）；
        // 仅当传入为空且是多精确字符串交集归零时，回退至精确字符串并集以保留缺失字符串漏斗与近邻排序。
        var pool: List<ClassView> = when {
            precomputedPool != null -> when {
                precomputedPool.isNotEmpty() -> precomputedPool
                q.strings.size > 1 -> classesByAnyStrings(q.strings)
                else -> emptyList()
            }
            q.name != null -> listOfNotNull(source.classByName(q.name))
            q.strings.isNotEmpty() -> classesByAnyStrings(q.strings)
            q.anyStrings.isNotEmpty() -> classesByAnyStrings(q.anyStrings)
            q.stringPrefixes.isNotEmpty() || q.stringContains.isNotEmpty() ->
                methodsUsingPattern(q.stringPrefixes, q.stringContains)
                    ?.map { it.owner }?.distinct()?.mapNotNull { source.classByName(it) }
                    .orEmpty()
            q.declares.isNotEmpty() -> listOfNotNull(source.classByName(methodView(q.declares.first()).owner))
            q.instantiatedIn.isNotEmpty() ->
                methodView(q.instantiatedIn.first()).calls.asSequence()
                    .filter { it.substringAfter('#').startsWith("<init>(") }
                    .map { it.substringBefore('#') }.distinct().mapNotNull { source.classByName(it) }.toList()
            q.fieldOf != null -> {
                val holder = typeName(q.fieldOf)
                source.classByName(holder)?.fields.orEmpty().map { it.type }.distinct().mapNotNull { source.classByName(it) }
            }
            q.samePackageAs != null -> source.classesInExactPackage(packageOf(typeName(q.samePackageAs))).toList()
            else -> safeResolveCatch {
                classCandidatePool(q, allowScan = true).distinctBy { it.name }.toList()
            }.getOrDefault(emptyList())
        }.distinctBy { it.name }
        stages += FunnelStage("pool", pool.size, 0)

        val predicates = ArrayList<Pair<String, (ClassView) -> Boolean>>()
        fun pred(label: String, fn: (ClassView) -> Boolean) { predicates += (label to fn) }

        q.name?.let { expected -> pred("name($expected)") { it.name == expected } }
        q.packagePrefix?.let { p -> pred("packagePrefix($p)") { matchesPackagePrefix(it.name, p) } }
        if (q.excludePackagePrefixes.isNotEmpty()) pred("excludePackagePrefixes") { c -> q.excludePackagePrefixes.none { matchesPackagePrefix(c.name, it) } }
        q.samePackageAs?.let { ref -> val pkg = packageOf(typeName(ref)); pred("samePackageAs") { packageOf(it.name) == pkg } }
        q.isInterface?.let { v -> pred("isInterface=$v") { it.isInterface == v } }
        q.isAbstract?.let { v -> pred("isAbstract=$v") { it.isAbstract == v } }
        if (q.requiredModifiers != 0) pred("requiredModifiers") { (it.flags and q.requiredModifiers) == q.requiredModifiers }
        if (q.forbiddenModifiers != 0) pred("forbiddenModifiers") { (it.flags and q.forbiddenModifiers) == 0 }
        q.minMethods?.let { n -> pred("minMethods>=$n") { it.methods.size >= n } }
        q.maxMethods?.let { n -> pred("maxMethods<=$n") { it.methods.size <= n } }
        q.minFields?.let { n -> pred("minFields>=$n") { it.fields.size >= n } }
        q.maxFields?.let { n -> pred("maxFields<=$n") { it.fields.size <= n } }
        // 字符串锚点优先于结构谓词，使缺失字符串被精准识别为瓶颈，并在近邻打分时综合后续字段/方法通过率
        q.strings.forEach { s -> pred("strings[\"$s\"]") { s in classStrings(it) } }
        if (q.anyStrings.isNotEmpty()) pred("anyStrings") { c -> val all = classStrings(c); q.anyStrings.any { it in all } }
        q.stringPrefixes.forEach { p -> pred("stringPrefixes[\"$p\"]") { c -> classStrings(c).any { it.startsWith(p) } } }
        q.stringContains.forEach { sub -> pred("stringContains[\"$sub\"]") { c -> classStrings(c).any { sub in it } } }
        q.stringEndsWith.forEach { suf -> pred("stringEndsWith[\"$suf\"]") { c -> classStrings(c).any { it.endsWith(suf) } } }
        q.excludeStrings.forEach { ex -> pred("excludeStrings[\"$ex\"]") { ex !in classStrings(it) } }
        q.excludeStringContains.forEach { sub -> pred("excludeStringContains[\"$sub\"]") { c -> classStrings(c).none { sub in it } } }
        q.superclass?.let { sc -> pred("superclass($sc)") { it.superName != null && matchesType(it.superName ?: "", sc) } }
        q.hasAncestor?.let { anc -> pred("hasAncestor($anc)") { matchesSubtype(it.name, anc) } }
        q.excludeSuperclasses.forEach { ex ->
            pred("excludeSuperclass($ex)") { c ->
                val sup = c.superName
                (sup == null || !matchesType(sup, ex)) && !matchesSubtype(c.name, ex)
            }
        }
        q.interfaces.forEach { iface -> pred("interface($iface)") { c -> c.interfaces.any { matchesType(it, iface) } } }
        q.fieldNames.forEach { fn -> pred("fieldName($fn)") { c -> c.fields.any { it.name == fn } } }
        q.fieldTypes.forEach { ft -> pred("fieldType($ft)") { c -> c.fields.any { matchesType(it.type, ft) } } }
        q.methods.forEachIndexed { i, sh -> pred("methods[$i]") { c -> c.methods.any { matches(it, sh) } } }
        q.excludeMethods.forEachIndexed { i, sh -> pred("excludeMethods[$i]") { c -> c.methods.none { matches(it, sh) } } }
        q.sourceFile?.let { sf -> pred("sourceFile($sf)") { it.sourceFile == sf } }
        q.annotations.forEach { a -> pred("annotations[\"$a\"]") { c -> c.annotations.any { a in it } } }
        q.declares.forEach { d -> val owner = methodView(d).owner; pred("declares(${d.id})") { it.name == owner } }
        q.instantiatedIn.forEach { m -> val calls = methodView(m).calls; pred("instantiatedIn(${m.id})") { c -> calls.any { it.startsWith(c.name + "#<init>(") } } }

        var lastNonEmpty = pool
        var bottleneck = "pool"
        var bottleneckIdx = -1
        for (i in predicates.indices) {
            if (pool.isEmpty()) break
            val (label, fn) = predicates[i]
            val next = pool.filter(fn)
            stages += FunnelStage(label, next.size, pool.size - next.size)
            if (next.isEmpty() && pool.isNotEmpty()) {
                lastNonEmpty = pool
                bottleneck = label
                bottleneckIdx = i
            }
            pool = next
        }

        val elapsed = (System.nanoTime() - startNanos) / 1000
        return when (pool.size) {
            1 -> {
                val winner = pool.single()
                ResolutionFunnel(
                    symbolId = symbol.id,
                    status = "resolved",
                    confidence = confidenceOf(symbol),
                    stages = stages,
                    elapsedMicros = elapsed,
                    summary = winner.name,
                    score = confidenceScore(symbol),
                    r8Merged = isR8MergedClass(winner),
                )
            }
            0 -> {
                val near = if (bottleneckIdx >= 0) rankNearMisses(lastNonEmpty, predicates.drop(bottleneckIdx)) { it.name } else emptyList()
                val anyMerged = lastNonEmpty.take(NEAR_MISS_CAP).any(::isR8MergedClass)
                ResolutionFunnel(
                    symbolId = symbol.id,
                    status = "no_match",
                    confidence = Confidence.UNRESOLVED,
                    stages = stages,
                    nearMisses = near,
                    elapsedMicros = elapsed,
                    summary = "dropped to 0 at $bottleneck",
                    score = 0.0,
                    r8Merged = anyMerged,
                    r8MergedHint = anyMerged,
                )
            }
            else -> buildClassAmbiguityFunnel(symbol, pool, stages, elapsed)
        }
    }

    private fun diagnoseMethod(
        symbol: MethodSymbol,
        q: MethodQuery,
        startNanos: Long,
        precomputedPool: List<MethodView>? = null,
    ): ResolutionFunnel {
        val stages = ArrayList<FunnelStage>()
        var pool: List<MethodView> = when {
            precomputedPool != null -> when {
                precomputedPool.isNotEmpty() -> precomputedPool
                q.shape.strings.size > 1 -> q.shape.strings.flatMap { source.methodsUsingString(it) }
                else -> emptyList()
            }
            q.owner != null -> resolveOwnerClasses(q.owner, q.searchHierarchy).flatMap { it.methods }
            q.shape.strings.isNotEmpty() -> q.shape.strings.flatMap { source.methodsUsingString(it) }
            q.shape.anyStrings.isNotEmpty() -> methodsUsingAny(q.shape.anyStrings).toList()
            else -> methodsUsingPattern(q.shape.stringPrefixes, q.shape.stringContains)
                ?: when {
                    q.packagePrefix != null -> source.classesInPackage(q.packagePrefix).flatMap { it.methods.asSequence() }.toList()
                    q.calledBy.isNotEmpty() -> methodView(q.calledBy.first()).calls.mapNotNull(::resolveCalledSignature)
                    else -> emptyList()
                }
        }.distinctBy { it.signature }

        stages += FunnelStage("pool", pool.size, 0)

        val predicates = ArrayList<Pair<String, (MethodView) -> Boolean>>()
        fun pred(label: String, fn: (MethodView) -> Boolean) { predicates += (label to fn) }

        q.packagePrefix?.let { p -> pred("packagePrefix($p)") { matchesPackagePrefix(it.owner, p) } }
        if (q.excludeOwnerPrefixes.isNotEmpty()) pred("excludeOwnerPrefixes") { m -> q.excludeOwnerPrefixes.none { matchesPackagePrefix(m.owner, it) } }
        val sh = q.shape
        sh.name?.let { n -> pred("name=$n") { it.name == n } }
        sh.isStatic?.let { v -> pred("isStatic=$v") { it.isStatic == v } }
        if (sh.includeSynthetic == false) pred("excludeSynthetic") { (it.flags and (AccessFlag.BRIDGE or AccessFlag.SYNTHETIC)) == 0 }
        if (sh.requiredModifiers != 0) pred("requiredModifiers") { (it.flags and sh.requiredModifiers) == sh.requiredModifiers }
        if (sh.forbiddenModifiers != 0) pred("forbiddenModifiers") { (it.flags and sh.forbiddenModifiers) == 0 }
        sh.exactModifiers?.let { em -> pred("exactModifiers=$em") { it.flags == em } }
        sh.paramCount?.let { pc -> pred("paramCount=$pc") { it.params.size == pc } }
        sh.minParamCount?.let { mc -> pred("minParamCount=$mc") { it.params.size >= mc } }
        sh.params?.let { p ->
            pred("params(${p.size})") { m ->
                m.params.size == p.size && p.indices.none { i -> !matchesType(m.params[i], p[i]) }
            }
        }
        sh.paramsAt.entries.sortedBy { it.key }.forEach { (idx, ref) ->
            pred("paramsAt[$idx]") { m -> idx in m.params.indices && matchesType(m.params[idx], ref) }
        }
        sh.returns?.let { r -> pred("returns=$r") { matchesType(it.returns, r) } }
        sh.strings.forEach { s -> pred("strings[\"$s\"]") { s in it.strings } }
        if (sh.anyStrings.isNotEmpty()) pred("anyStrings") { m -> sh.anyStrings.any { it in m.strings } }
        sh.stringPrefixes.forEach { p -> pred("stringPrefixes[\"$p\"]") { m -> m.strings.any { it.startsWith(p) } } }
        sh.stringContains.forEach { sub -> pred("stringContains[\"$sub\"]") { m -> m.strings.any { sub in it } } }
        sh.excludeStrings.forEach { ex -> pred("excludeStrings[\"$ex\"]") { ex !in it.strings } }
        sh.excludeStringContains.forEach { sub -> pred("excludeStringContains[\"$sub\"]") { m -> m.strings.none { sub in it } } }
        sh.numbers.forEach { n -> pred("numbers[$n]") { n in it.numbers } }
        sh.usesResources.forEach { r -> pred("usesResources[\"$r\"]") { matchesResources(it, listOf(r)) } }
        sh.annotations.forEach { a -> pred("annotations[\"$a\"]") { m -> m.annotations.any { a in it } } }
        sh.minOpcodes?.let { n -> pred("minOpcodes>=$n") { it.opcodes.size >= n } }
        sh.maxOpcodes?.let { n -> pred("maxOpcodes<=$n") { it.opcodes.size <= n } }
        if (sh.opcodes.isNotEmpty()) pred("opcodes(${sh.opcodes.size})") { isSubsequence(sh.opcodes, it.opcodes) }
        if (sh.instructionSteps.isNotEmpty()) pred("instructionSteps(${sh.instructionSteps.size})") { matchesInstructionSteps(it, sh.instructionSteps) }
        q.calls.forEach { c ->
            val target = resolvedMethod(c)
            pred("calls[${c.id}]") { m -> m.calls.any { matchesMethodCall(it, target, allowSubclass = true) } }
        }
        q.excludeCalls.forEach { c ->
            val target = resolvedMethod(c)
            pred("excludeCalls[${c.id}]") { m -> m.calls.none { matchesMethodCall(it, target, allowSubclass = true) } }
        }
        q.callsExact.forEach { ex -> pred("callsExact[$ex]") { m -> m.calls.any { matchesExactCall(it, ex, allowSubclass = true) } } }
        q.excludeCallsExact.forEach { ex -> pred("excludeCallsExact[$ex]") { m -> m.calls.none { matchesExactCall(it, ex, allowSubclass = true) } } }
        q.usesFields.forEach { f -> val fk = fieldKey(f); pred("usesFields[${f.id}]") { fk in it.fieldRefs } }
        q.readsFields.forEach { f -> val fk = fieldKey(f); pred("readsFields[${f.id}]") { fk in it.fieldReads } }
        q.writesFields.forEach { f -> val fk = fieldKey(f); pred("writesFields[${f.id}]") { fk in it.fieldWrites } }
        if (q.onlyTheseFields) {
            val expected = q.usesFields.map(::fieldKey).toSet().size
            pred("onlyTheseFields") { it.fieldRefs.size == expected }
        }
        if (q.noFieldRefs) pred("noFieldRefs") { it.fieldRefs.isEmpty() }
        if (q.excludes.isNotEmpty()) {
            val excluded = q.excludes.mapTo(HashSet(), ::methodSignature)
            pred("excludes") { it.signature !in excluded }
        }
        q.calledBy.forEach { c -> val mv = methodView(c); pred("calledBy[${c.id}]") { invokes(mv, it) } }

        var lastNonEmpty = pool
        var bottleneck = "pool"
        var bottleneckIdx = -1
        for (i in predicates.indices) {
            if (pool.isEmpty()) break
            val (label, fn) = predicates[i]
            val next = pool.filter(fn)
            stages += FunnelStage(label, next.size, pool.size - next.size)
            if (next.isEmpty() && pool.isNotEmpty()) {
                lastNonEmpty = pool
                bottleneck = label
                bottleneckIdx = i
            }
            pool = next
        }

        val real = QueryHelpers.preferRealMethods(pool, sh.includeSynthetic)
        val elapsed = (System.nanoTime() - startNanos) / 1000
        return when (real.size) {
            1 -> ResolutionFunnel(
                symbolId = symbol.id,
                status = "resolved",
                confidence = confidenceOf(symbol),
                stages = stages,
                elapsedMicros = elapsed,
                summary = real.single().signature,
                score = confidenceScore(symbol),
            )
            0 -> {
                val near = if (bottleneckIdx >= 0) rankNearMisses(lastNonEmpty, predicates.drop(bottleneckIdx)) { it.signature } else emptyList()
                ResolutionFunnel(
                    symbolId = symbol.id,
                    status = "no_match",
                    confidence = Confidence.UNRESOLVED,
                    stages = stages,
                    nearMisses = near,
                    elapsedMicros = elapsed,
                    summary = "dropped to 0 at $bottleneck",
                    score = 0.0,
                )
            }
            else -> buildMethodAmbiguityFunnel(symbol, real, stages, elapsed)
        }
    }

    private fun diagnoseField(symbol: FieldSymbol, q: FieldQuery, startNanos: Long): ResolutionFunnel {
        val stages = ArrayList<FunnelStage>()
        var pool: List<FieldView> = resolveOwnerClasses(q.owner, q.searchHierarchy).flatMap { it.fields }
        stages += FunnelStage("pool", pool.size, 0)

        val predicates = ArrayList<Pair<String, (FieldView) -> Boolean>>()
        fun pred(label: String, fn: (FieldView) -> Boolean) { predicates += (label to fn) }

        q.name?.let { n -> pred("name=$n") { it.name == n } }
        q.type?.let { t -> pred("type=$t") { matchesType(it.type, t) } }
        q.isStatic?.let { v -> pred("isStatic=$v") { it.isStatic == v } }
        if (q.requiredModifiers != 0) pred("requiredModifiers") { (it.flags and q.requiredModifiers) == q.requiredModifiers }
        if (q.forbiddenModifiers != 0) pred("forbiddenModifiers") { (it.flags and q.forbiddenModifiers) == 0 }
        q.accessedIn.forEach { m -> val refs = methodView(m).fieldRefs; pred("accessedIn[${m.id}]") { "${it.owner}#${it.name}" in refs } }
        q.readIn.forEach { m -> val refs = methodView(m).fieldReads; pred("readIn[${m.id}]") { "${it.owner}#${it.name}" in refs } }
        q.writeIn.forEach { m -> val refs = methodView(m).fieldWrites; pred("writeIn[${m.id}]") { "${it.owner}#${it.name}" in refs } }
        q.annotations.forEach { a -> pred("annotations[\"$a\"]") { f -> f.annotations.any { a in it } } }
        q.constantValue?.let { cv -> pred("constantValue=$cv") { it.constantValue == cv } }

        var lastNonEmpty = pool
        var bottleneck = "pool"
        var bottleneckIdx = -1
        for (i in predicates.indices) {
            if (pool.isEmpty()) break
            val (label, fn) = predicates[i]
            val next = pool.filter(fn)
            stages += FunnelStage(label, next.size, pool.size - next.size)
            if (next.isEmpty() && pool.isNotEmpty()) {
                lastNonEmpty = pool
                bottleneck = label
                bottleneckIdx = i
            }
            pool = next
        }

        val elapsed = (System.nanoTime() - startNanos) / 1000
        return when (pool.size) {
            1 -> ResolutionFunnel(
                symbolId = symbol.id,
                status = "resolved",
                confidence = confidenceOf(symbol),
                stages = stages,
                elapsedMicros = elapsed,
                summary = describe(pool.single()),
                score = confidenceScore(symbol),
            )
            0 -> {
                val near = if (bottleneckIdx >= 0) rankNearMisses(lastNonEmpty, predicates.drop(bottleneckIdx)) { describe(it) } else emptyList()
                ResolutionFunnel(
                    symbolId = symbol.id,
                    status = "no_match",
                    confidence = Confidence.UNRESOLVED,
                    stages = stages,
                    nearMisses = near,
                    elapsedMicros = elapsed,
                    summary = "dropped to 0 at $bottleneck",
                    score = 0.0,
                )
            }
            else -> buildFieldAmbiguityFunnel(symbol, pool, stages, elapsed)
        }
    }

    private fun buildClassAmbiguityFunnel(
        symbol: ClassSymbol,
        found: List<ClassView>,
        stages: List<FunnelStage> = emptyList(),
        elapsedMicros: Long = 0,
    ): ResolutionFunnel {
        val sample = found.take(4)
        val stringSets = sample.associate { it.name to classStrings(it) }
        val diffs = sample.map { c ->
            val otherStrings = stringSets.filterKeys { it != c.name }.values.flatten().toSet()
            val uniqueStrings = stringSets.getValue(c.name).filter { it.length in 3..64 && it !in otherStrings }.sorted().take(2)
            val feats = buildList {
                c.superName?.let { add("super=$it") }
                if (c.sourceFile != null) add("source=${c.sourceFile}")
                if (uniqueStrings.isNotEmpty()) add("uniqueStrings=${uniqueStrings.joinToString(",")}")
                add("methods=${c.methods.size},fields=${c.fields.size}")
            }
            CandidateDiff(c.name, distinguishingFeatures = feats)
        }
        val anyMerged = sample.any(::isR8MergedClass)
        return ResolutionFunnel(
            symbolId = symbol.id,
            status = "ambiguous",
            confidence = Confidence.UNRESOLVED,
            stages = stages,
            ambiguityDiffs = diffs,
            elapsedMicros = elapsedMicros,
            summary = "${found.size} class candidates",
            score = 0.0,
            r8Merged = anyMerged,
            r8MergedHint = anyMerged,
        )
    }

    private fun buildMethodAmbiguityFunnel(
        symbol: MethodSymbol,
        found: List<MethodView>,
        stages: List<FunnelStage> = emptyList(),
        elapsedMicros: Long = 0,
    ): ResolutionFunnel = ResolutionFunnel(
        symbolId = symbol.id,
        status = "ambiguous",
        confidence = Confidence.UNRESOLVED,
        stages = stages,
        ambiguityDiffs = methodAmbiguityDiffs(found),
        elapsedMicros = elapsedMicros,
        summary = "${found.size} method candidates",
        score = 0.0,
    )

    private fun methodAmbiguityDiffs(found: List<MethodView>): List<CandidateDiff> {
        val sample = found.take(4)
        return sample.map { m ->
            val others = sample.filter { it.signature != m.signature }
            val otherStrings = others.flatMapTo(HashSet()) { it.strings }
            val otherCalls = others.flatMapTo(HashSet()) { it.calls }
            val uniqueStrings = m.strings.filter { it.length in 3..64 && it !in otherStrings }.sorted().take(2)
            val uniqueCalls = m.calls.filter { it !in otherCalls }.sorted().take(2)
            val feats = buildList {
                add(if (m.isStatic) "static" else "instance")
                if (uniqueStrings.isNotEmpty()) add("uniqueStrings=${uniqueStrings.joinToString(",")}")
                if (uniqueCalls.isNotEmpty()) add("uniqueCalls=${uniqueCalls.joinToString(",")}")
                if (m.fieldRefs.isNotEmpty()) add("fieldRefs=${m.fieldRefs.size}")
            }
            CandidateDiff(m.signature, distinguishingFeatures = feats)
        }
    }

    private fun buildFieldAmbiguityFunnel(
        symbol: FieldSymbol,
        found: List<FieldView>,
        stages: List<FunnelStage> = emptyList(),
        elapsedMicros: Long = 0,
    ): ResolutionFunnel {
        val diffs = found.take(4).map { f ->
            CandidateDiff(describe(f), distinguishingFeatures = listOf("type=${f.type}", if (f.isStatic) "static" else "instance", "flags=0x${f.flags.toString(16)}"))
        }
        return ResolutionFunnel(
            symbolId = symbol.id,
            status = "ambiguous",
            confidence = Confidence.UNRESOLVED,
            stages = stages,
            ambiguityDiffs = diffs,
            elapsedMicros = elapsedMicros,
            summary = "${found.size} field candidates",
            score = 0.0,
        )
    }
}

/**
 * 解析一个构建的常用写法：[build] 是已知构建的标识时用它的钉子（[io.github.wzgrx.dexadapt.Symbol.pins]）和
 * “没有”的标注（[io.github.wzgrx.dexadapt.Symbol.absentIn]）；为 null 时按未知版本解析（本机适配的做法：只看查询）。
 */
fun SymbolResolver.Companion.forBuild(source: SymbolSource, versionCode: Long, build: String?, log: (String) -> Unit = {}): SymbolResolver =
    forBuild(source, versionCode, build, channel = null, strictCollisions = true, log = log)

/**
 * 支持显式渠道（用于 [io.github.wzgrx.dexadapt.ChannelScope] 自动标 `absent`）及碰撞策略配置的构建解析器入口。
 */
fun SymbolResolver.Companion.forBuild(
    source: SymbolSource,
    versionCode: Long,
    build: String?,
    channel: String?,
    strictCollisions: Boolean = true,
    log: (String) -> Unit = {},
): SymbolResolver =
    if (build == null) SymbolResolver(source, versionCode, pinFor = { null }, skip = { false }, log = log, build = null, channel = channel, strictCollisions = strictCollisions)
    else SymbolResolver(source, versionCode, pinFor = { it.pins[build] }, skip = { build in it.absentIn }, log = log, build = build, channel = channel, strictCollisions = strictCollisions)

/** 每条查询的余量（逐个去掉一个条件后的候选数）；钉死、跳过、别名、没解析出来、按类名找的不算。 */
fun SymbolResolver.margins(symbols: List<Symbol>): List<SymbolMargin> = symbols.mapNotNull(::margin)
