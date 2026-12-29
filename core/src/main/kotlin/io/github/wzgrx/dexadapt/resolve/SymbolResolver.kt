package io.github.wzgrx.dexadapt.resolve

import io.github.wzgrx.dexadapt.AliasSymbol
import io.github.wzgrx.dexadapt.Catalog
import io.github.wzgrx.dexadapt.ClassQuery
import io.github.wzgrx.dexadapt.ClassSymbol
import io.github.wzgrx.dexadapt.Collision
import io.github.wzgrx.dexadapt.CoupledGroup
import io.github.wzgrx.dexadapt.DexAdaptEngine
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
    internal val source: SymbolSource,
    private val versionCode: Long,
    private val pinFor: (Symbol) -> Pin?,
    private val skip: (Symbol) -> Boolean,
    private val log: (String) -> Unit,
    internal val build: String?,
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
    internal val sessionDiagnostics = ConcurrentHashMap<String, ResolutionFunnel>()
    private val recordedDiagnostics = AtomicReference<Map<String, ResolutionFunnel>>()
    internal val classStringsCache = ConcurrentHashMap<String, Set<String>>()
    internal val subclassCache = ConcurrentHashMap<Pair<String, String>, Boolean>()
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

    internal fun blockedBy(id: String, cause: Throwable): Unresolved =
        Unresolved("depends on $id: ${cause.message}", id, cause)

    internal inline fun <T> safeResolveCatch(block: () -> T): Result<T> = try {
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
        internal const val NEAR_MISS_CAP = 256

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

    internal fun isR8MergedClass(c: ClassView?): Boolean =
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

    internal fun singleMethod(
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

    internal fun describe(item: Any?): String = when (item) {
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

    internal fun typeName(ref: TypeRef): String = when (ref) {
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
    internal fun matchesType(actual: String, expected: TypeRef): Boolean = when (expected) {
        TypeRef.Any -> true
        is TypeRef.OneOf -> evalOneOf(expected.options) { matchesType(actual, it) }
        is TypeRef.SubtypeOf -> matchesSubtype(actual, expected.base)
        is TypeRef.HierarchyOf -> {
            val start = typeName(TypeRef.Of(expected.symbol))
            actual == start || isSubclassOf(start, actual)
        }
        else -> actual == typeName(expected)
    }

    internal fun matchesSubtype(actual: String, base: TypeRef): Boolean = when (base) {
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

    internal fun resolveOwnerClasses(owner: TypeRef, searchHierarchy: Boolean): List<ClassView> {
        val out = resolveOwnerClassesOrEmpty(owner, searchHierarchy)
        if (out.isEmpty()) throw Unresolved("owner $owner missing")
        return out
    }

    internal fun resolvedMethod(symbol: MethodSymbol): Resolved.Method =
        resolve(symbol).getOrElse { throw blockedBy(symbol.id, it) } as Resolved.Method

    internal fun methodSignature(symbol: MethodSymbol): String {
        val m = resolvedMethod(symbol)
        return MethodView.signature(m.owner, m.name, m.params, m.returns)
    }

    /** 已解析方法在数据源里的样子（要用它的调用、字段引用）。 */
    internal fun methodView(symbol: MethodSymbol): MethodView {
        val m = resolvedMethod(symbol)
        return source.classByName(m.owner)?.methods?.firstOrNull { it.name == m.name && it.params == m.params && it.returns == m.returns }
            ?: throw Unresolved("depends on ${symbol.id}: ${m.owner}#${m.name} not in the source", symbol.id)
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
