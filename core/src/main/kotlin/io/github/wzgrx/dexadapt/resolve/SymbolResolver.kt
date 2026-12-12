package io.github.wzgrx.dexadapt.resolve

import io.github.wzgrx.dexadapt.AliasSymbol
import io.github.wzgrx.dexadapt.ClassQuery
import io.github.wzgrx.dexadapt.ClassSymbol
import io.github.wzgrx.dexadapt.Collision
import io.github.wzgrx.dexadapt.FieldQuery
import io.github.wzgrx.dexadapt.FieldSymbol
import io.github.wzgrx.dexadapt.MethodQuery
import io.github.wzgrx.dexadapt.MethodShape
import io.github.wzgrx.dexadapt.MethodSymbol
import io.github.wzgrx.dexadapt.Pin
import io.github.wzgrx.dexadapt.Resolved
import io.github.wzgrx.dexadapt.ScanTiming
import io.github.wzgrx.dexadapt.Symbol
import io.github.wzgrx.dexadapt.SymbolTable
import io.github.wzgrx.dexadapt.TypeRef
import io.github.wzgrx.dexadapt.spec.SpecLint

/**
 * 按查询在一个 APK（[source]）里找符号：只有恰好一个成员匹配才算找到。
 * [pinFor] 给出某个已知版本手工钉死的位置（本机适配的新版本没有，返回 null 就按查询找）；
 * [skip] 为真的符号不找（已知版本或渠道确认没有这个功能），依赖它的符号也跟着找不到，不会误命中别的成员。
 *
 * v0.15.0 防误判与诊断增强：
 *  - 一等公民负向排斥约束（`excludeStrings`/`excludeMethods`/`excludeCalls`/`excludeCallsExact`/`excludeSuperclasses` 等）；
 *  - 灵活字符串模式（`anyStrings`、`stringPrefixes`、`stringContains`）；
 *  - `callsExact` 完整支持精确参数与返回值描述符校验（`owner#name(p1,p2)ret`）；
 *  - 修复默认包 `samePackageAs` 边界 Bug；
 *  - 全局未声明碰撞默认硬阻断（除非显式声明 [AliasSymbol] 或 `allowCollisionWith`）；
 *  - 0 命中与多候选歧义自动输出结构化 [ResolutionFunnel] 过滤漏斗与候选差分诊断。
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

    private val done = HashMap<String, Result<Resolved>>()
    private val recordedDiagnostics = LinkedHashMap<String, ResolutionFunnel>()
    private val classStringsCache = HashMap<String, Set<String>>()
    private val subclassCache = HashMap<Pair<String, String>, Boolean>()
    private var timing = ScanTiming.NONE
    private val nestedNanos = ArrayList<Long>()
    private val cacheCounts = HashMap<String, Long>()
    private fun flushCacheCounts() {
        cacheCounts.forEach { (id, count) -> timing.record("symbol_cache_hits", 0, symbol = id, cached = true, count = count) }
        cacheCounts.clear()
    }

    fun withTiming(value: ScanTiming): SymbolResolver { check(done.isEmpty()); timing = value; return this }

    /** 配置全局碰撞是否默认硬阻断（默认 true；关闭时仍记录 [SymbolTable.collisions] 并交由 [SpecLint] 审计）。 */
    fun withStrictCollisions(enabled: Boolean): SymbolResolver { check(done.isEmpty()); strictCollisions = enabled; return this }

    /** 正在解析的符号（依赖链），用来发现成环。 */
    private val resolving = LinkedHashSet<String>()

    class Unresolved(
        message: String,
        val dependencyId: String? = null,
        cause: Throwable? = null,
        val funnel: ResolutionFunnel? = null,
    ) : Exception(message, cause)

    private fun blockedBy(id: String, cause: Throwable): Unresolved =
        Unresolved("depends on $id: ${cause.message}", id, cause)

    companion object {
        /** 标了 [io.github.wzgrx.dexadapt.absentIn] 或超出 [io.github.wzgrx.dexadapt.ChannelScope] 的符号原因。 */
        const val ABSENT = "absent in this build (absentIn)"

        /** 超过这么久的符号记一笔，方便找出手机上慢的查询。 */
        private const val SLOW_MS = 1500L

        internal fun inferChannel(build: String?, explicitChannel: String?): String? {
            explicitChannel?.trim()?.takeIf { it.isNotEmpty() }?.let { return it }
            val b = build?.trim()?.takeIf { '_' in it } ?: return null
            return b.substringBefore('_').takeIf { it.isNotEmpty() }
        }
    }

    private fun isSkipped(symbol: Symbol): Boolean {
        if (skip(symbol)) return true
        val effectiveChannel = inferChannel(build, channel)
        if (!symbol.channelScope.isDefault && !symbol.channelScope.appliesTo(effectiveChannel, versionCode)) return true
        return false
    }

    /** 获取最近一次解析中记录的结构化诊断快照（按符号 ID）。 */
    fun diagnosticsSnapshot(): Map<String, ResolutionFunnel> = LinkedHashMap(recordedDiagnostics)

    fun lastDiagnostic(symbolId: String): ResolutionFunnel? = recordedDiagnostics[symbolId]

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
            check(done.isEmpty() && resolving.isEmpty()) { "incremental resolution needs a fresh resolver" }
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
        timing.measure("strings_prefetch") { source.prefetchStrings(queryStrings(symbols.filter { !isSkipped(it) && it.id !in verifiedEntries })) }
        val absent = symbols.filter(::isSkipped).map { it.id }.distinct().sorted()
        absent.forEach { timing.record("symbol_absent", 0, symbol = it) }
        symbols.forEachIndexed { i, s ->
            val started = System.nanoTime()
            if (!isSkipped(s)) {
                resolve(s).fold(
                    { entries[s.id] = it },
                    { err ->
                        missing[s.id] = err.message ?: err.toString()
                        val funnel = (err as? Unresolved)?.funnel ?: recordedDiagnostics[s.id]
                        if (funnel != null) diagOut[s.id] = funnel
                    },
                )
            }
            val ms = (System.nanoTime() - started) / 1_000_000
            if (ms >= SLOW_MS) log("  ${s.id}: ${ms}ms")
            onProgress(i + 1, symbols.size)
        }
        val collisions = enforceCollisions(symbols, entries, missing, diagOut)
        flushCacheCounts()
        return SymbolTable(
            versionCode = versionCode,
            dexSha256 = source.dexSha256,
            entries = entries,
            missing = missing,
            absent = absent,
            collisions = collisions,
            diagnostics = diagOut,
        )
    }

    /**
     * 按需解析（设计 10.8）：按 [stages] 的顺序一批批解析（例如先解析开着的功能要用的符号），每批解析完交出一张
     * 到目前为止的部分表（[SymbolTable.partial]），最后返回完整表。依赖只解析一次（后面的批次直接用结果）。
     */
    fun tableInStages(stages: List<List<Symbol>>, onStage: (SymbolTable) -> Unit, onProgress: (done: Int, total: Int) -> Unit = { _, _ -> }): SymbolTable {
        val all = stages.flatten().distinctBy { it.id }
        val entries = sortedMapOf<String, Resolved>()
        val missing = sortedMapOf<String, String>()
        val diagOut = sortedMapOf<String, ResolutionFunnel>()
        val absent = all.filter(::isSkipped).map { it.id }.sorted()
        absent.forEach { timing.record("symbol_absent", 0, symbol = it) }
        var count = 0
        val visited = HashSet<String>()
        stages.forEachIndexed { i, stage ->
            val pending = stage.filter { visited.add(it.id) }
            timing.measure("stage_strings_prefetch") { source.prefetchStrings(queryStrings(pending.filterNot(::isSkipped))) }
            for (s in pending) {
                if (!isSkipped(s)) {
                    resolve(s).fold(
                        { entries[s.id] = it },
                        { err ->
                            missing[s.id] = err.message ?: err.toString()
                            val funnel = (err as? Unresolved)?.funnel ?: recordedDiagnostics[s.id]
                            if (funnel != null) diagOut[s.id] = funnel
                        },
                    )
                }
                onProgress(++count, all.size)
            }
            flushCacheCounts()
            if (i < stages.lastIndex) {
                val stageEntries = entries.toSortedMap()
                val stageMissing = missing.toSortedMap()
                val stageDiags = diagOut.toSortedMap()
                val stageCollisions = enforceCollisions(all.filter { it.id in visited }, stageEntries, stageMissing, stageDiags)
                onStage(
                    SymbolTable(
                        versionCode, source.dexSha256, stageEntries, stageMissing, absent,
                        partial = true, collisions = stageCollisions, diagnostics = stageDiags,
                    ),
                )
            }
        }
        val collisions = enforceCollisions(all, entries, missing, diagOut)
        flushCacheCounts()
        return SymbolTable(
            versionCode = versionCode,
            dexSha256 = source.dexSha256,
            entries = entries,
            missing = missing,
            absent = absent,
            collisions = collisions,
            diagnostics = diagOut,
        )
    }

    /** 全局碰撞守门：检测同组与跨组未声明碰撞（自动豁免显式 AliasSymbol 与 allowCollisionWith）。 */
    private fun enforceCollisions(
        symbols: List<Symbol>,
        entries: MutableMap<String, Resolved>,
        missing: MutableMap<String, String>,
        diagOut: MutableMap<String, ResolutionFunnel>,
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
                for (id in undeclared) {
                    val others = undeclared.filter { it != id }.sorted()
                    val reason = "collision: collided with [${others.joinToString()}] on $targetText (add exclude constraints or declare AliasSymbol)"
                    blockedIds[id] = reason
                    val funnel = ResolutionFunnel(
                        symbolId = id,
                        status = "collision",
                        confidence = Confidence.UNRESOLVED,
                        summary = reason,
                    )
                    recordedDiagnostics[id] = funnel
                    diagOut[id] = funnel
                }
            }
        }
        if (strictCollisions && blockedIds.isNotEmpty()) {
            // 连带把指向被阻断目标的 AliasSymbol 一并移除，防止悬空引用撞车目标
            val aliasesToBlock = symbols.filterIsInstance<AliasSymbol>().filter { it.canonicalTarget()?.id in blockedIds }
            for (alias in aliasesToBlock) {
                val root = alias.canonicalTarget()!!.id
                val reason = "depends on $root: ${blockedIds.getValue(root)}"
                blockedIds[alias.id] = reason
            }
            for ((id, reason) in blockedIds) {
                entries.remove(id)
                missing[id] = reason
            }
        }
        return collisions
    }

    /** 查询里用来找起点的字符串（类查询的 strings/anyStrings、方法查询的 shape.strings/anyStrings）。 */
    private fun queryStrings(symbols: List<Symbol>): Set<String> = symbols.flatMapTo(LinkedHashSet()) { s ->
        when (s) {
            is ClassSymbol -> if (s.query.name == null) s.query.strings + s.query.anyStrings else emptyList()
            is MethodSymbol -> if (s.query.owner == null) s.query.shapesFor(build, source.dexSha256).flatMap { it.second.strings + it.second.anyStrings } else emptyList()
            is FieldSymbol, is AliasSymbol -> emptyList()
        }
    }

    fun resolve(symbol: Symbol): Result<Resolved> {
        if (timing === ScanTiming.NONE) return resolveInternal(symbol)
        done[symbol.id]?.let {
            cacheCounts[symbol.id] = (cacheCounts[symbol.id] ?: 0L) + 1
            return it
        }
        val began = timing.now()
        val cpu = timing.cpu()
        nestedNanos.add(0)
        return try { resolveInternal(symbol) } finally {
            val elapsed = timing.now() - began
            val child = nestedNanos.removeAt(nestedNanos.lastIndex)
            if (nestedNanos.isNotEmpty()) nestedNanos[nestedNanos.lastIndex] += elapsed
            timing.record(
                "symbol_resolve", elapsed, cpu?.let { old -> timing.cpu()?.minus(old) },
                symbol.id, cached = false, selfNanos = (elapsed - child).coerceAtLeast(0),
            )
        }
    }

    private fun resolveInternal(symbol: Symbol): Result<Resolved> {
        done[symbol.id]?.let { return it }
        if (symbol.id in resolving) {
            // 成环：不缓存，交给链上最外层的符号记成失败。
            return Result.failure(Unresolved("dependency cycle: " + (resolving.dropWhile { it != symbol.id } + symbol.id).joinToString(" -> ")))
        }
        resolving += symbol.id
        val result = try {
            runCatching {
                if (isSkipped(symbol)) throw Unresolved(ABSENT)
                SymbolGraph.nullReference(symbol)?.let { throw Unresolved(it) }
                if (symbol is AliasSymbol) {
                    resolve(symbol.target).getOrElse { throw blockedBy(symbol.target.id, it) }
                } else {
                    when (val pin = pinFor(symbol)) {
                        null -> when (symbol) {
                            is ClassSymbol -> Resolved.Class(singleClass(symbol, findClasses(symbol.query)).name)
                            is MethodSymbol -> resolveMethod(symbol).let { Resolved.Method(it.owner, it.name, it.params, it.returns) }
                            is FieldSymbol -> singleField(symbol, findFields(symbol.query)).let { Resolved.Field(it.owner, it.name, it.type) }
                            is AliasSymbol -> error("unreachable")
                        }
                        else -> checkPin(symbol, pin)
                    }
                }
            }
        } finally {
            resolving -= symbol.id
        }
        // 成环时链上的中间符号不缓存（它们的失败原因取决于从哪个符号进来）。
        if (resolving.isEmpty() || result.isSuccess || (result.exceptionOrNull()?.message?.contains("dependency cycle") != true)) done[symbol.id] = result
        return result
    }

    /**
     * 对任意符号运行结构化过滤漏斗诊断（无论成功、0 命中还是多命中），
     * 返回逐谓词剩余候选数、瓶颈条件、近邻候选及多候选差分特征。
     */
    fun diagnose(symbol: Symbol): ResolutionFunnel {
        val start = System.nanoTime()
        if (isSkipped(symbol)) {
            return ResolutionFunnel(symbol.id, "absent", Confidence.UNRESOLVED, elapsedMicros = (System.nanoTime() - start) / 1000, summary = ABSENT)
        }
        if (symbol is AliasSymbol) {
            val targetRes = resolve(symbol.target)
            val elapsed = (System.nanoTime() - start) / 1000
            return targetRes.fold(
                { ResolutionFunnel(symbol.id, "resolved", Confidence.ALIAS, elapsedMicros = elapsed, summary = "alias -> ${symbol.target.id} (${describeResolved(it)})") },
                { ResolutionFunnel(symbol.id, "blocked", Confidence.UNRESOLVED, elapsedMicros = elapsed, summary = "alias -> ${symbol.target.id}: ${it.message}") },
            )
        }
        if (pinFor(symbol) != null) {
            val res = resolve(symbol)
            val elapsed = (System.nanoTime() - start) / 1000
            return res.fold(
                { ResolutionFunnel(symbol.id, "resolved", Confidence.PINNED, elapsedMicros = elapsed, summary = "pinned -> ${describeResolved(it)}") },
                { ResolutionFunnel(symbol.id, "no_match", Confidence.UNRESOLVED, elapsedMicros = elapsed, summary = it.message ?: "pin failed") },
            )
        }
        return runCatching {
            when (symbol) {
                is ClassSymbol -> diagnoseClass(symbol, symbol.query, start)
                is MethodSymbol -> diagnoseMethod(symbol, symbol.query, start)
                is FieldSymbol -> diagnoseField(symbol, symbol.query, start)
                is AliasSymbol -> error("unreachable")
            }
        }.getOrElse { err ->
            val status = if ((err as? Unresolved)?.dependencyId != null) "blocked" else "error"
            ResolutionFunnel(symbol.id, status, Confidence.UNRESOLVED, elapsedMicros = (System.nanoTime() - start) / 1000, summary = err.message ?: err.toString())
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
                        stringContains.isNotEmpty() || fieldNames.isNotEmpty() || annotations.isNotEmpty() ||
                        sourceFile != null || methods.any(::shapeHasStrongAnchor) -> Confidence.ANCHORED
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
                    name != null && name.length > 2 -> Confidence.ANCHORED
                    accessedIn.isNotEmpty() -> Confidence.RELATIONAL
                    else -> Confidence.STRUCTURAL_ONLY
                }
            }
            is AliasSymbol -> Confidence.ALIAS
        }
    }

    private fun shapeHasStrongAnchor(s: MethodShape): Boolean =
        s.strings.isNotEmpty() || s.anyStrings.isNotEmpty() || s.stringPrefixes.isNotEmpty() || s.stringContains.isNotEmpty() ||
            s.numbers.isNotEmpty() || s.annotations.isNotEmpty() || (s.name != null && s.name != "<init>" && s.name.length > 2)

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
            val found: List<Resolved> = runCatching {
                when (q) {
                    is ClassQuery -> findClasses(q).map { Resolved.Class(it.name) }
                    is MethodQuery ->
                        if (q.owner == null && !hasMethodStringEntry(q.shape) && q.packagePrefix == null && q.calledBy.isEmpty()) emptyList()
                        else preferReal(findMethods(q)).map { Resolved.Method(it.owner, it.name, it.params, it.returns) }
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

    private fun count(q: Any): Int = runCatching {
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

    /** 多个命中时去掉桥接 / 合成方法；只剩一个就用它，否则原样交给 [single] 报“多个命中”。 */
    private fun preferReal(found: List<MethodView>): List<MethodView> {
        if (found.size <= 1) return found
        val real = found.filter { it.flags and (AccessFlag.BRIDGE or AccessFlag.SYNTHETIC) == 0 }
        return if (real.isEmpty()) found else real
    }

    private fun singleClass(symbol: ClassSymbol, found: List<ClassView>): ClassView = when (found.size) {
        1 -> found[0]
        0 -> {
            val funnel = diagnoseClass(symbol, symbol.query, System.nanoTime())
            recordedDiagnostics[symbol.id] = funnel
            log("  ${symbol.id}: 0 matches (${funnel.compactSummary()})")
            throw Unresolved("no match (${funnel.compactSummary()})", funnel = funnel)
        }
        else -> {
            val funnel = buildClassAmbiguityFunnel(symbol, found)
            recordedDiagnostics[symbol.id] = funnel
            log("  ${symbol.id}: ${found.size} matches")
            val detail = funnel.compactSummary().takeIf { it.isNotEmpty() }?.let { " ($it)" }.orEmpty()
            throw Unresolved("${found.size} matches: " + found.take(4).joinToString { describe(it) } + detail, funnel = funnel)
        }
    }

    private fun singleMethod(symbol: MethodSymbol, found: List<MethodView>, q: MethodQuery = symbol.query): MethodView = when (found.size) {
        1 -> found[0]
        0 -> {
            val funnel = diagnoseMethod(symbol, q, System.nanoTime())
            recordedDiagnostics[symbol.id] = funnel
            log("  ${symbol.id}: 0 matches (${funnel.compactSummary()})")
            throw Unresolved("no match (${funnel.compactSummary()})", funnel = funnel)
        }
        else -> {
            val funnel = buildMethodAmbiguityFunnel(symbol, found)
            recordedDiagnostics[symbol.id] = funnel
            log("  ${symbol.id}: ${found.size} matches")
            val detail = funnel.compactSummary().takeIf { it.isNotEmpty() }?.let { " ($it)" }.orEmpty()
            throw Unresolved("${found.size} matches: " + found.take(4).joinToString { describe(it) } + detail, funnel = funnel)
        }
    }

    private fun singleField(symbol: FieldSymbol, found: List<FieldView>): FieldView = when (found.size) {
        1 -> found[0]
        0 -> {
            val funnel = diagnoseField(symbol, symbol.query, System.nanoTime())
            recordedDiagnostics[symbol.id] = funnel
            log("  ${symbol.id}: 0 matches (${funnel.compactSummary()})")
            throw Unresolved("no match (${funnel.compactSummary()})", funnel = funnel)
        }
        else -> {
            val funnel = buildFieldAmbiguityFunnel(symbol, found)
            recordedDiagnostics[symbol.id] = funnel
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
                val ownerOk = q.owner?.let {
                    val targetOwner = typeName(it)
                    targetOwner == pin.owner || (q.searchHierarchy && isSubclassOf(targetOwner, pin.owner))
                } ?: (q.packagePrefix == null || pin.owner.startsWith(q.packagePrefix + "."))
                val shapes = q.shapesFor(build, source.dexSha256)
                if (q.variants.isNotEmpty()) shapes.forEach { (_, s) -> checkShapeDependencies(s) }
                val compatible = if (!ownerOk) emptyList() else candidates.filter { m -> shapes.any { (_, s) -> matches(m, s) } }
                if (compatible.isEmpty()) throw Unresolved("pinned method ${candidates.first().signature} does not match the query")
                singleRaw(symbol, preferReal(compatible))
            } else throw Unresolved("method pin requires a method symbol")
            Resolved.Method(m.owner, m.name, m.params, m.returns)
        }
        is Pin.Field -> {
            val f = source.classByName(pin.owner)?.fields?.firstOrNull { it.name == pin.name }
                ?: throw Unresolved("pinned field ${pin.owner}#${pin.name} missing")
            if (symbol is FieldSymbol) {
                val expectedOwner = typeName(symbol.query.owner)
                val ownerOk = expectedOwner == f.owner || (symbol.query.searchHierarchy && isSubclassOf(expectedOwner, f.owner))
                if (!ownerOk || !fieldMatches(f, symbol.query)) throw Unresolved("pinned field ${f.owner}#${f.name} does not match the query")
            }
            Resolved.Field(f.owner, f.name, f.type)
        }
    }

    private fun typeName(ref: TypeRef): String = when (ref) {
        TypeRef.Any -> throw Unresolved("TypeRef.Any is only allowed in method parameter lists")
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
    }

    private fun methodSignature(symbol: MethodSymbol): String {
        val m = resolve(symbol).getOrElse { throw blockedBy(symbol.id, it) } as Resolved.Method
        return MethodView.signature(m.owner, m.name, m.params, m.returns)
    }

    /** 已解析方法在数据源里的样子（要用它的调用、字段引用）。 */
    private fun methodView(symbol: MethodSymbol): MethodView {
        val m = resolve(symbol).getOrElse { throw blockedBy(symbol.id, it) } as Resolved.Method
        return source.classByName(m.owner)?.methods?.firstOrNull { it.name == m.name && it.params == m.params && it.returns == m.returns }
            ?: throw Unresolved("depends on ${symbol.id}: ${m.owner}#${m.name} not in the source", symbol.id)
    }

    /** [pattern] 按顺序出现在 [ops] 里（中间可以有别的）。 */
    private fun isSubsequence(pattern: List<String>, ops: List<String>): Boolean {
        var i = 0
        for (op in ops) if (i < pattern.size && op == pattern[i]) i++
        return i == pattern.size
    }

    /** [caller] 的方法体调用了 [m]（引用可能写在 m 所属类的子类上，R8 member rebinding）。 */
    private fun invokes(caller: MethodView, m: MethodView): Boolean {
        if (m.signature in caller.calls) return true
        val rest = m.signature.substring(m.owner.length)
        return caller.calls.any { it.endsWith(rest) && isSubclassOf(it.dropLast(rest.length), m.owner) }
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
            for (m in source.methodsUsingString(s)) acc.putIfAbsent(m.signature, m)
        }
        return acc.values
    }

    private fun hasMethodStringEntry(shape: MethodShape): Boolean =
        shape.strings.isNotEmpty() || shape.anyStrings.isNotEmpty() ||
            shape.stringPrefixes.isNotEmpty() || shape.stringContains.isNotEmpty()

    private fun classStrings(c: ClassView): Set<String> = classStringsCache.getOrPut(c.name) {
        if (c.methods.isEmpty()) emptySet()
        else {
            val set = HashSet<String>()
            for (m in c.methods) set.addAll(m.strings)
            set
        }
    }

    private fun findClasses(q: ClassQuery, allowScan: Boolean = false): List<ClassView> {
        q.name?.let { name -> return listOfNotNull(source.classByName(name)).filter { matches(it, q) } }
        val candidates: Sequence<ClassView> = classCandidatePool(q, allowScan)
        return candidates.filter { matches(it, q) }.distinctBy { it.name }.toList()
    }

    private fun classCandidatePool(q: ClassQuery, allowScan: Boolean): Sequence<ClassView> = when {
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
        q.strings.isNotEmpty() -> {
            val lists = q.strings.map { source.methodsUsingString(it) }
            if (lists.any { it.isEmpty() }) emptySequence()
            else {
                val sorted = lists.sortedBy { it.size }
                val owners = sorted[0].mapTo(HashSet()) { it.owner }
                for (i in 1 until sorted.size) {
                    val next = sorted[i].mapTo(HashSet()) { it.owner }
                    owners.retainAll(next)
                    if (owners.isEmpty()) break
                }
                owners.asSequence().mapNotNull { source.classByName(it) }
            }
        }
        q.anyStrings.isNotEmpty() ->
            q.anyStrings.asSequence().flatMap { source.methodsUsingString(it).asSequence() }
                .map { it.owner }.distinct().mapNotNull { source.classByName(it) }
        q.stringPrefixes.isNotEmpty() && source.methodsUsingStringPrefix(q.stringPrefixes.first()) != null ->
            source.methodsUsingStringPrefix(q.stringPrefixes.first())!!.asSequence()
                .map { it.owner }.distinct().mapNotNull { source.classByName(it) }
        q.stringContains.isNotEmpty() && source.methodsUsingStringContains(q.stringContains.first()) != null ->
            source.methodsUsingStringContains(q.stringContains.first())!!.asSequence()
                .map { it.owner }.distinct().mapNotNull { source.classByName(it) }
        q.samePackageAs != null ->
            source.classesInExactPackage(packageOf(typeName(q.samePackageAs)))
        else -> {
            require(
                allowScan || q.packagePrefix != null || q.superclass != null || q.hasAncestor != null ||
                    q.fieldNames.isNotEmpty() || q.methods.isNotEmpty() || q.fieldTypes.isNotEmpty() ||
                    q.stringPrefixes.isNotEmpty() || q.stringContains.isNotEmpty() ||
                    q.sourceFile != null || q.annotations.isNotEmpty(),
            ) {
                "class query needs a name, strings, package, superclass, field names or methods"
            }
            source.candidateClasses(q, ::typeName)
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
        q.superclass?.let { if (c.superName != typeName(it)) return false }
        q.hasAncestor?.let { anc ->
            val target = typeName(anc)
            if (c.name != target && !isSubclassOf(c.name, target)) return false
        }
        if (q.excludeSuperclasses.isNotEmpty()) {
            for (ex in q.excludeSuperclasses) {
                val exName = typeName(ex)
                if (c.superName == exName || isSubclassOf(c.name, exName)) return false
            }
        }
        if (q.interfaces.any { typeName(it) !in c.interfaces }) return false
        if (q.fieldTypes.isNotEmpty()) {
            val types = c.fields.mapTo(HashSet()) { it.type }
            if (q.fieldTypes.any { typeName(it) !in types }) return false
        }
        if (q.fieldNames.isNotEmpty()) {
            val names = c.fields.mapTo(HashSet()) { it.name }
            if (!names.containsAll(q.fieldNames)) return false
        }
        val needsStrings = q.strings.isNotEmpty() || q.anyStrings.isNotEmpty() || q.stringPrefixes.isNotEmpty() ||
            q.stringContains.isNotEmpty() || q.excludeStrings.isNotEmpty()
        if (needsStrings) {
            val all = classStrings(c)
            if (q.strings.isNotEmpty() && !all.containsAll(q.strings)) return false
            if (q.anyStrings.isNotEmpty() && q.anyStrings.none { it in all }) return false
            if (q.stringPrefixes.isNotEmpty() && !q.stringPrefixes.all { p -> all.any { it.startsWith(p) } }) return false
            if (q.stringContains.isNotEmpty() && !q.stringContains.all { sub -> all.any { sub in it } }) return false
            if (q.excludeStrings.isNotEmpty() && q.excludeStrings.any { it in all }) return false
        }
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
        if (s.requiredModifiers != 0 && (m.flags and s.requiredModifiers) != s.requiredModifiers) return false
        if (s.forbiddenModifiers != 0 && (m.flags and s.forbiddenModifiers) != 0) return false
        if (s.exactModifiers != null && m.flags != s.exactModifiers) return false
        s.params?.let { p ->
            if (m.params.size != p.size) return false
            if (p.indices.any { i -> p[i] != TypeRef.Any && m.params[i] != typeName(p[i]) }) return false
        }
        s.paramCount?.let { if (m.params.size != it) return false }
        s.minParamCount?.let { if (m.params.size < it) return false }
        if (s.paramsAt.isNotEmpty()) {
            for ((idx, ref) in s.paramsAt) {
                if (idx !in m.params.indices) return false
                if (ref != TypeRef.Any && m.params[idx] != typeName(ref)) return false
            }
        }
        s.returns?.let { if (m.returns != typeName(it)) return false }
        if (s.strings.isNotEmpty() && !m.strings.containsAll(s.strings)) return false
        if (s.anyStrings.isNotEmpty() && s.anyStrings.none { it in m.strings }) return false
        if (s.stringPrefixes.isNotEmpty() && !s.stringPrefixes.all { p -> m.strings.any { it.startsWith(p) } }) return false
        if (s.stringContains.isNotEmpty() && !s.stringContains.all { sub -> m.strings.any { sub in it } }) return false
        if (s.excludeStrings.isNotEmpty() && s.excludeStrings.any { it in m.strings }) return false
        if (s.excludeStringContains.isNotEmpty() && s.excludeStringContains.any { sub -> m.strings.any { sub in it } }) return false
        if (s.numbers.isNotEmpty() && !m.numbers.containsAll(s.numbers)) return false
        if (s.annotations.isNotEmpty() && !s.annotations.all { a -> m.annotations.any { it.contains(a) } }) return false
        return s.opcodes.isEmpty() || isSubsequence(s.opcodes, m.opcodes)
    }

    private fun checkShapeDependencies(s: MethodShape) {
        s.params?.filterNot { it == TypeRef.Any }?.forEach(::typeName)
        s.paramsAt.values.filterNot { it == TypeRef.Any }.forEach(::typeName)
        s.returns?.let(::typeName)
    }

    private fun methodMatches(q: MethodQuery): List<Pair<String, List<MethodView>>> =
        q.shapesFor(build, source.dexSha256).map { (label, shape) ->
            if (q.variants.isNotEmpty()) checkShapeDependencies(shape)
            label to preferReal(findMethods(q.copy(shape = shape, variants = emptyList())))
        }

    private fun resolveMethod(symbol: MethodSymbol): MethodView {
        val q = symbol.query
        if (q.variants.isEmpty()) return singleMethod(symbol, preferReal(findMethods(q)), q)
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
        )
        recordedDiagnostics[symbol.id] = funnel
        throw Unresolved("$reason across method shapes: $summary", funnel = funnel)
    }

    private fun hierarchyClasses(startClass: String): List<ClassView> {
        val out = ArrayList<ClassView>()
        val seen = HashSet<String>()
        var cur: String? = startClass
        while (cur != null && seen.size < 64 && seen.add(cur)) {
            val c = source.classByName(cur) ?: break
            out += c
            cur = c.superName
        }
        return out
    }

    private fun findMethods(q: MethodQuery): List<MethodView> {
        val owner = q.owner
        val prefix = q.packagePrefix
        val calls = q.calls.map(::methodSignature)
        val excludedCalls = q.excludeCalls.map(::methodSignature)
        val fields = q.usesFields.map(::fieldKey)
        val readFields = q.readsFields.map(::fieldKey)
        val writeFields = q.writesFields.map(::fieldKey)
        val fieldsSetSize = fields.toSet().size
        val excluded = q.excludes.mapTo(HashSet(), ::methodSignature)
        val callers = q.calledBy.map(::methodView)

        val candidates: Sequence<MethodView> = when {
            owner != null -> {
                val ownerName = typeName(owner)
                if (q.searchHierarchy) {
                    val chain = hierarchyClasses(ownerName)
                    if (chain.isEmpty()) throw Unresolved("owner $ownerName missing")
                    chain.asSequence().flatMap { it.methods.asSequence() }
                } else {
                    source.classByName(ownerName)?.methods?.asSequence() ?: throw Unresolved("owner $ownerName missing")
                }
            }
            q.shape.strings.isNotEmpty() -> methodsUsingAll(q.shape.strings).asSequence()
            q.shape.anyStrings.isNotEmpty() -> methodsUsingAny(q.shape.anyStrings).asSequence()
            q.shape.stringPrefixes.isNotEmpty() && source.methodsUsingStringPrefix(q.shape.stringPrefixes.first()) != null ->
                source.methodsUsingStringPrefix(q.shape.stringPrefixes.first())!!.asSequence()
            q.shape.stringContains.isNotEmpty() && source.methodsUsingStringContains(q.shape.stringContains.first()) != null ->
                source.methodsUsingStringContains(q.shape.stringContains.first())!!.asSequence()
            prefix != null -> source.candidateMethodsInPackage(prefix, q, ::typeName, calls, (fields + readFields + writeFields).distinct())
            callers.isNotEmpty() -> callers.first().calls.asSequence().mapNotNull { sig ->
                val cls = source.classByName(sig.substringBefore('#')) ?: return@mapNotNull null
                cls.methods.firstOrNull { it.signature == sig }
            }
            else -> throw Unresolved("method query needs an owner, strings, package or callers")
        }

        val base = candidates.filter { m ->
            (q.packagePrefix == null || matchesPackagePrefix(m.owner, q.packagePrefix)) &&
                q.excludeOwnerPrefixes.none { matchesPackagePrefix(m.owner, it) } &&
                m.signature !in excluded &&
                matches(m, q.shape) &&
                m.calls.containsAll(calls) &&
                (excludedCalls.isEmpty() || excludedCalls.none { it in m.calls }) &&
                (q.excludeCallsExact.isEmpty() || q.excludeCallsExact.none { exact -> m.calls.any { matchesExactCall(it, exact, allowSubclass = true) } }) &&
                m.fieldRefs.containsAll(fields) &&
                (readFields.isEmpty() || m.fieldReads.containsAll(readFields)) &&
                (writeFields.isEmpty() || m.fieldWrites.containsAll(writeFields)) &&
                (!q.onlyTheseFields || m.fieldRefs.size == fieldsSetSize) &&
                (!q.noFieldRefs || m.fieldRefs.isEmpty()) &&
                callers.all { invokes(it, m) }
        }.distinctBy { it.signature }.toList()

        if (q.callsExact.isEmpty()) return base
        // 先按写明的类精确匹配；一个都没有时，再认调用到它子类上的同名/同描述符方法（R8 member rebinding，R6）。
        return base.filter { m -> q.callsExact.all { exact -> m.calls.any { matchesExactCall(it, exact, allowSubclass = false) } } }
            .ifEmpty { base.filter { m -> q.callsExact.all { exact -> m.calls.any { matchesExactCall(it, exact, allowSubclass = true) } } } }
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
            return callsViaSubclass(call, exactOwner, exact.substring(hashIdx + 1), paramAndRetSuffix = null)
        }
        val closeIdx = exact.indexOf(')', parenIdx + 1)
        if (closeIdx < parenIdx) return false
        val hasReturn = closeIdx + 1 < exact.length
        val directMatch = if (hasReturn) call == exact else call.startsWith(exact)
        if (directMatch) return true
        if (!allowSubclass) return false
        val exactName = exact.substring(hashIdx + 1, parenIdx)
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
        val visited = HashSet<String>()
        val queue = ArrayDeque<String>()
        queue.addLast(child)
        var matched = false
        while (queue.isNotEmpty()) {
            val cur = queue.removeFirst()
            if (!visited.add(cur)) continue
            val c = source.classByName(cur) ?: continue
            if (c.superName == ancestor || ancestor in c.interfaces) {
                matched = true
                break
            }
            c.superName?.let(queue::addLast)
            c.interfaces.forEach(queue::addLast)
        }
        subclassCache[key] = matched
        return matched
    }

    private fun findFields(q: FieldQuery): List<FieldView> {
        val ownerName = typeName(q.owner)
        val fields: List<FieldView> = if (q.searchHierarchy) {
            val chain = hierarchyClasses(ownerName)
            if (chain.isEmpty()) throw Unresolved("owner $ownerName missing")
            chain.flatMap { it.fields }
        } else {
            val owner = source.classByName(ownerName) ?: throw Unresolved("owner $ownerName missing")
            owner.fields
        }
        return fields.filter { fieldMatches(it, q) }
    }

    private fun fieldMatches(f: FieldView, q: FieldQuery): Boolean =
        (q.name == null || f.name == q.name) &&
            (q.type?.let { f.type == typeName(it) } ?: true) &&
            (q.isStatic == null || f.isStatic == q.isStatic) &&
            (q.requiredModifiers == 0 || (f.flags and q.requiredModifiers) == q.requiredModifiers) &&
            (q.forbiddenModifiers == 0 || (f.flags and q.forbiddenModifiers) == 0) &&
            q.accessedIn.all { m -> "${f.owner}#${f.name}" in methodView(m).fieldRefs }

    // ---- 结构化过滤漏斗诊断（0 命中逐谓词回溯 + Top-3 近邻 + 多命中差分） ----

    private fun diagnoseClass(symbol: ClassSymbol, q: ClassQuery, startNanos: Long): ResolutionFunnel {
        val stages = ArrayList<FunnelStage>()
        var pool: List<ClassView> = when {
            q.name != null -> listOfNotNull(source.classByName(q.name))
            q.packagePrefix != null -> source.classesInPackage(q.packagePrefix).toList()
            q.samePackageAs != null -> source.classesInExactPackage(packageOf(typeName(q.samePackageAs))).toList()
            else -> runCatching { classCandidatePool(q, allowScan = true).distinctBy { it.name }.toList() }.getOrDefault(emptyList())
        }
        stages += FunnelStage("pool", pool.size, 0)
        var lastNonEmpty = pool
        var bottleneck = "pool"

        fun apply(label: String, pred: (ClassView) -> Boolean) {
            if (pool.isEmpty()) return
            val next = pool.filter(pred)
            stages += FunnelStage(label, next.size, pool.size - next.size)
            if (next.isEmpty() && pool.isNotEmpty()) {
                lastNonEmpty = pool
                bottleneck = label
            }
            pool = next
        }

        q.packagePrefix?.let { p -> apply("packagePrefix($p)") { matchesPackagePrefix(it.name, p) } }
        if (q.excludePackagePrefixes.isNotEmpty()) apply("excludePackagePrefixes") { c -> q.excludePackagePrefixes.none { matchesPackagePrefix(c.name, it) } }
        q.samePackageAs?.let { ref -> val pkg = packageOf(typeName(ref)); apply("samePackageAs") { packageOf(it.name) == pkg } }
        q.isInterface?.let { v -> apply("isInterface=$v") { it.isInterface == v } }
        q.isAbstract?.let { v -> apply("isAbstract=$v") { it.isAbstract == v } }
        if (q.requiredModifiers != 0) apply("requiredModifiers") { (it.flags and q.requiredModifiers) == q.requiredModifiers }
        if (q.forbiddenModifiers != 0) apply("forbiddenModifiers") { (it.flags and q.forbiddenModifiers) == 0 }
        q.superclass?.let { sc -> val n = typeName(sc); apply("superclass($n)") { it.superName == n } }
        q.hasAncestor?.let { anc -> val n = typeName(anc); apply("hasAncestor($n)") { it.name == n || isSubclassOf(it.name, n) } }
        q.excludeSuperclasses.forEach { ex -> val n = typeName(ex); apply("excludeSuperclass($n)") { it.superName != n && !isSubclassOf(it.name, n) } }
        q.interfaces.forEach { iface -> val n = typeName(iface); apply("interface($n)") { n in it.interfaces } }
        q.fieldNames.forEach { fn -> apply("fieldName($fn)") { c -> c.fields.any { it.name == fn } } }
        q.fieldTypes.forEach { ft -> val n = typeName(ft); apply("fieldType($n)") { c -> c.fields.any { it.type == n } } }
        q.strings.forEach { s -> apply("strings[\"$s\"]") { s in classStrings(it) } }
        if (q.anyStrings.isNotEmpty()) apply("anyStrings") { c -> val all = classStrings(c); q.anyStrings.any { it in all } }
        q.stringPrefixes.forEach { p -> apply("stringPrefixes[\"$p\"]") { c -> classStrings(c).any { it.startsWith(p) } } }
        q.stringContains.forEach { sub -> apply("stringContains[\"$sub\"]") { c -> classStrings(c).any { sub in it } } }
        q.excludeStrings.forEach { ex -> apply("excludeStrings[\"$ex\"]") { ex !in classStrings(it) } }
        q.methods.forEachIndexed { i, sh -> apply("methods[$i]") { c -> c.methods.any { matches(it, sh) } } }
        q.excludeMethods.forEachIndexed { i, sh -> apply("excludeMethods[$i]") { c -> c.methods.none { matches(it, sh) } } }
        q.sourceFile?.let { sf -> apply("sourceFile($sf)") { it.sourceFile == sf } }
        q.annotations.forEach { a -> apply("annotations[\"$a\"]") { c -> c.annotations.any { a in it } } }
        q.declares.forEach { d -> val owner = methodView(d).owner; apply("declares(${d.id})") { it.name == owner } }
        q.instantiatedIn.forEach { m -> val calls = methodView(m).calls; apply("instantiatedIn(${m.id})") { c -> calls.any { it.startsWith(c.name + "#<init>(") } } }

        val elapsed = (System.nanoTime() - startNanos) / 1000
        return when (pool.size) {
            1 -> ResolutionFunnel(symbol.id, "resolved", confidenceOf(symbol), stages, elapsedMicros = elapsed, summary = pool.single().name)
            0 -> ResolutionFunnel(
                symbol.id, "no_match", Confidence.UNRESOLVED, stages,
                nearMisses = lastNonEmpty.take(3).map { CandidateDiff(it.name, listOf(bottleneck)) },
                elapsedMicros = elapsed,
                summary = "dropped to 0 at $bottleneck",
            )
            else -> buildClassAmbiguityFunnel(symbol, pool, stages, elapsed)
        }
    }

    private fun diagnoseMethod(symbol: MethodSymbol, q: MethodQuery, startNanos: Long): ResolutionFunnel {
        val stages = ArrayList<FunnelStage>()
        var pool: List<MethodView> = when {
            q.owner != null -> {
                val ownerName = typeName(q.owner)
                if (q.searchHierarchy) hierarchyClasses(ownerName).flatMap { it.methods }
                else source.classByName(ownerName)?.methods.orEmpty()
            }
            q.packagePrefix != null -> source.classesInPackage(q.packagePrefix).flatMap { it.methods.asSequence() }.toList()
            q.shape.strings.isNotEmpty() -> source.methodsUsingString(q.shape.strings.first())
            q.shape.anyStrings.isNotEmpty() -> methodsUsingAny(q.shape.anyStrings).toList()
            q.calledBy.isNotEmpty() -> methodView(q.calledBy.first()).calls.mapNotNull { sig ->
                source.classByName(sig.substringBefore('#'))?.methods?.firstOrNull { it.signature == sig }
            }
            else -> emptyList()
        }.distinctBy { it.signature }

        stages += FunnelStage("pool", pool.size, 0)
        var lastNonEmpty = pool
        var bottleneck = "pool"

        fun apply(label: String, pred: (MethodView) -> Boolean) {
            if (pool.isEmpty()) return
            val next = pool.filter(pred)
            stages += FunnelStage(label, next.size, pool.size - next.size)
            if (next.isEmpty() && pool.isNotEmpty()) {
                lastNonEmpty = pool
                bottleneck = label
            }
            pool = next
        }

        q.packagePrefix?.let { p -> apply("packagePrefix($p)") { matchesPackagePrefix(it.owner, p) } }
        if (q.excludeOwnerPrefixes.isNotEmpty()) apply("excludeOwnerPrefixes") { m -> q.excludeOwnerPrefixes.none { matchesPackagePrefix(m.owner, it) } }
        val sh = q.shape
        sh.name?.let { n -> apply("name=$n") { it.name == n } }
        sh.isStatic?.let { v -> apply("isStatic=$v") { it.isStatic == v } }
        if (sh.requiredModifiers != 0) apply("requiredModifiers") { (it.flags and sh.requiredModifiers) == sh.requiredModifiers }
        if (sh.forbiddenModifiers != 0) apply("forbiddenModifiers") { (it.flags and sh.forbiddenModifiers) == 0 }
        sh.exactModifiers?.let { em -> apply("exactModifiers=$em") { it.flags == em } }
        sh.paramCount?.let { pc -> apply("paramCount=$pc") { it.params.size == pc } }
        sh.minParamCount?.let { mc -> apply("minParamCount=$mc") { it.params.size >= mc } }
        sh.params?.let { p ->
            apply("params(${p.size})") { m ->
                m.params.size == p.size && p.indices.none { i -> p[i] != TypeRef.Any && m.params[i] != typeName(p[i]) }
            }
        }
        sh.paramsAt.entries.sortedBy { it.key }.forEach { (idx, ref) ->
            apply("paramsAt[$idx]") { m -> idx in m.params.indices && (ref == TypeRef.Any || m.params[idx] == typeName(ref)) }
        }
        sh.returns?.let { r -> val rn = typeName(r); apply("returns=$rn") { it.returns == rn } }
        sh.strings.forEach { s -> apply("strings[\"$s\"]") { s in it.strings } }
        if (sh.anyStrings.isNotEmpty()) apply("anyStrings") { m -> sh.anyStrings.any { it in m.strings } }
        sh.stringPrefixes.forEach { p -> apply("stringPrefixes[\"$p\"]") { m -> m.strings.any { it.startsWith(p) } } }
        sh.stringContains.forEach { sub -> apply("stringContains[\"$sub\"]") { m -> m.strings.any { sub in it } } }
        sh.excludeStrings.forEach { ex -> apply("excludeStrings[\"$ex\"]") { ex !in it.strings } }
        sh.excludeStringContains.forEach { sub -> apply("excludeStringContains[\"$sub\"]") { m -> m.strings.none { sub in it } } }
        sh.numbers.forEach { n -> apply("numbers[$n]") { n in it.numbers } }
        sh.annotations.forEach { a -> apply("annotations[\"$a\"]") { m -> m.annotations.any { a in it } } }
        if (sh.opcodes.isNotEmpty()) apply("opcodes(${sh.opcodes.size})") { isSubsequence(sh.opcodes, it.opcodes) }
        q.calls.forEach { c -> val sig = methodSignature(c); apply("calls[${c.id}]") { sig in it.calls } }
        q.excludeCalls.forEach { c -> val sig = methodSignature(c); apply("excludeCalls[${c.id}]") { sig !in it.calls } }
        q.callsExact.forEach { ex -> apply("callsExact[$ex]") { m -> m.calls.any { matchesExactCall(it, ex, allowSubclass = true) } } }
        q.excludeCallsExact.forEach { ex -> apply("excludeCallsExact[$ex]") { m -> m.calls.none { matchesExactCall(it, ex, allowSubclass = true) } } }
        q.usesFields.forEach { f -> val fk = fieldKey(f); apply("usesFields[${f.id}]") { fk in it.fieldRefs } }
        q.readsFields.forEach { f -> val fk = fieldKey(f); apply("readsFields[${f.id}]") { fk in it.fieldReads } }
        q.writesFields.forEach { f -> val fk = fieldKey(f); apply("writesFields[${f.id}]") { fk in it.fieldWrites } }
        if (q.onlyTheseFields) {
            val expected = q.usesFields.map(::fieldKey).toSet().size
            apply("onlyTheseFields") { it.fieldRefs.size == expected }
        }
        if (q.noFieldRefs) apply("noFieldRefs") { it.fieldRefs.isEmpty() }
        if (q.excludes.isNotEmpty()) {
            val excluded = q.excludes.mapTo(HashSet(), ::methodSignature)
            apply("excludes") { it.signature !in excluded }
        }
        q.calledBy.forEach { c -> val mv = methodView(c); apply("calledBy[${c.id}]") { invokes(mv, it) } }

        val real = preferReal(pool)
        val elapsed = (System.nanoTime() - startNanos) / 1000
        return when (real.size) {
            1 -> ResolutionFunnel(symbol.id, "resolved", confidenceOf(symbol), stages, elapsedMicros = elapsed, summary = real.single().signature)
            0 -> ResolutionFunnel(
                symbol.id, "no_match", Confidence.UNRESOLVED, stages,
                nearMisses = lastNonEmpty.take(3).map { CandidateDiff(it.signature, listOf(bottleneck)) },
                elapsedMicros = elapsed,
                summary = "dropped to 0 at $bottleneck",
            )
            else -> buildMethodAmbiguityFunnel(symbol, real, stages, elapsed)
        }
    }

    private fun diagnoseField(symbol: FieldSymbol, q: FieldQuery, startNanos: Long): ResolutionFunnel {
        val stages = ArrayList<FunnelStage>()
        val ownerName = typeName(q.owner)
        var pool: List<FieldView> = if (q.searchHierarchy) hierarchyClasses(ownerName).flatMap { it.fields } else source.classByName(ownerName)?.fields.orEmpty()
        stages += FunnelStage("pool", pool.size, 0)
        var lastNonEmpty = pool
        var bottleneck = "pool"

        fun apply(label: String, pred: (FieldView) -> Boolean) {
            if (pool.isEmpty()) return
            val next = pool.filter(pred)
            stages += FunnelStage(label, next.size, pool.size - next.size)
            if (next.isEmpty() && pool.isNotEmpty()) {
                lastNonEmpty = pool
                bottleneck = label
            }
            pool = next
        }

        q.name?.let { n -> apply("name=$n") { it.name == n } }
        q.type?.let { t -> val tn = typeName(t); apply("type=$tn") { it.type == tn } }
        q.isStatic?.let { v -> apply("isStatic=$v") { it.isStatic == v } }
        if (q.requiredModifiers != 0) apply("requiredModifiers") { (it.flags and q.requiredModifiers) == q.requiredModifiers }
        if (q.forbiddenModifiers != 0) apply("forbiddenModifiers") { (it.flags and q.forbiddenModifiers) == 0 }
        q.accessedIn.forEach { m -> val refs = methodView(m).fieldRefs; apply("accessedIn[${m.id}]") { "${it.owner}#${it.name}" in refs } }

        val elapsed = (System.nanoTime() - startNanos) / 1000
        return when (pool.size) {
            1 -> ResolutionFunnel(symbol.id, "resolved", confidenceOf(symbol), stages, elapsedMicros = elapsed, summary = describe(pool.single()))
            0 -> ResolutionFunnel(
                symbol.id, "no_match", Confidence.UNRESOLVED, stages,
                nearMisses = lastNonEmpty.take(3).map { CandidateDiff(describe(it), listOf(bottleneck)) },
                elapsedMicros = elapsed,
                summary = "dropped to 0 at $bottleneck",
            )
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
        return ResolutionFunnel(symbol.id, "ambiguous", Confidence.UNRESOLVED, stages, ambiguityDiffs = diffs, elapsedMicros = elapsedMicros, summary = "${found.size} class candidates")
    }

    private fun buildMethodAmbiguityFunnel(
        symbol: MethodSymbol,
        found: List<MethodView>,
        stages: List<FunnelStage> = emptyList(),
        elapsedMicros: Long = 0,
    ): ResolutionFunnel = ResolutionFunnel(
        symbol.id, "ambiguous", Confidence.UNRESOLVED, stages,
        ambiguityDiffs = methodAmbiguityDiffs(found),
        elapsedMicros = elapsedMicros,
        summary = "${found.size} method candidates",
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
        return ResolutionFunnel(symbol.id, "ambiguous", Confidence.UNRESOLVED, stages, ambiguityDiffs = diffs, elapsedMicros = elapsedMicros, summary = "${found.size} field candidates")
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
