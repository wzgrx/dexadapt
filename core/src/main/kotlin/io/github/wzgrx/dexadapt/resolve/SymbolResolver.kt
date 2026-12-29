package io.github.wzgrx.dexadapt.resolve

import io.github.wzgrx.dexadapt.AliasSymbol
import io.github.wzgrx.dexadapt.Catalog
import io.github.wzgrx.dexadapt.ClassQuery
import io.github.wzgrx.dexadapt.ClassSymbol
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
import io.github.wzgrx.dexadapt.spec.SpecLint
import java.util.Collections
import java.util.concurrent.CancellationException
import java.util.concurrent.ConcurrentHashMap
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
    internal val versionCode: Long,
    internal val pinFor: (Symbol) -> Pin?,
    private val skip: (Symbol) -> Boolean,
    internal val log: (String) -> Unit,
    internal val build: String?,
    private val channel: String? = null,
    strictCollisions: Boolean = true,
) {
    constructor(
        source: SymbolSource,
        versionCode: Long,
        pinFor: (Symbol) -> Pin? = { null },
        skip: (Symbol) -> Boolean = { false },
        log: (String) -> Unit = {},
    ) : this(source, versionCode, pinFor, skip, log, null, null, true)

    internal val done = ConcurrentHashMap<String, Result<Resolved>>()
    internal val sessionDiagnostics = ConcurrentHashMap<String, ResolutionFunnel>()
    internal val recordedDiagnostics = AtomicReference<Map<String, ResolutionFunnel>>()
    internal val classStringsCache = ConcurrentHashMap<String, Set<String>>()
    internal val subclassCache = ConcurrentHashMap<Pair<String, String>, Boolean>()
    private val cacheCounts = ConcurrentHashMap<String, AtomicLong>()
    internal val resolving = ThreadLocal.withInitial { LinkedHashSet<String>() }
    private val nestedNanos = ThreadLocal.withInitial { ArrayList<Long>() }

    internal var strictCollisions = strictCollisions
        private set
    internal var context = ScanContext.NONE
        private set
    internal var timing = ScanTiming.NONE
        private set
    internal var parallelism = 1
        private set
    internal var coupledGroups: List<CoupledGroup> = emptyList()
        private set
    internal var multiSymbols: List<MultiSymbol> = emptyList()
        private set
    internal var jointGroups: List<JointGroup> = emptyList()
        private set
    internal var recordConfidenceScores: Boolean = false
        private set
    internal var recordEngineEpoch: Boolean = false
        private set
    internal var recordInlineCallers: Boolean = false
        private set

    internal fun flushCacheCounts() {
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

    internal fun isSkipped(symbol: Symbol): Boolean =
        skip(symbol) || isAbsentInBuild(symbol, build, channel, versionCode)

    internal fun isSkippedMulti(symbol: MultiSymbol): Boolean =
        isAbsentInBuild(symbol, build, channel, versionCode)

    /** 获取最近一次解析中记录的结构化诊断快照（按符号 ID 确定性排序）。 */
    fun diagnosticsSnapshot(): Map<String, ResolutionFunnel> =
        recordedDiagnostics.get() ?: Collections.unmodifiableMap(sessionDiagnostics.toSortedMap())

    fun lastDiagnostic(symbolId: String): ResolutionFunnel? = (recordedDiagnostics.get() ?: sessionDiagnostics)[symbolId]

    /** 创建单次目录解析隔离会话，杜绝同一解析器先后处理不同 Catalog 时的配置与缓存残留（DA20-10）。 */
    internal fun createCatalogSession(catalog: Catalog): SymbolResolver {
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
    ): SymbolTable = runTableWithVerifiedEntries(symbols, verifiedEntries, onProgress)

    /**
     * 按需解析（设计 10.8）：按 [stages] 的顺序一批批解析（例如先解析开着的功能要用的符号），每批解析完交出一张
     * 到目前为止的部分表（[SymbolTable.partial] = true 且 [SymbolTable.staged] = true），最后返回完整表。
     * 依赖只解析一次（后面的批次直接用结果），最终表与 [table] 保持联合求解、多命中与置信度完全一致。
     */
    fun tableInStages(
        stages: List<List<Symbol>>,
        onStage: (SymbolTable) -> Unit,
        onProgress: (done: Int, total: Int) -> Unit = { _, _ -> },
    ): SymbolTable = runTableInStages(stages, onStage, onProgress)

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
