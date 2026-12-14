package io.github.wzgrx.dexadapt.resolve

import io.github.wzgrx.dexadapt.Catalog
import io.github.wzgrx.dexadapt.ChannelScope
import io.github.wzgrx.dexadapt.ClassQuery
import io.github.wzgrx.dexadapt.ClassSymbol
import io.github.wzgrx.dexadapt.CoupledGroup
import io.github.wzgrx.dexadapt.FieldQuery
import io.github.wzgrx.dexadapt.FieldSymbol
import io.github.wzgrx.dexadapt.JointConstraint
import io.github.wzgrx.dexadapt.JointGroup
import io.github.wzgrx.dexadapt.MethodQuery
import io.github.wzgrx.dexadapt.MethodShape
import io.github.wzgrx.dexadapt.MethodSymbol
import io.github.wzgrx.dexadapt.MultiClassSymbol
import io.github.wzgrx.dexadapt.Symbol
import io.github.wzgrx.dexadapt.SymbolTable
import io.github.wzgrx.dexadapt.TypeRef
import io.github.wzgrx.dexadapt.channelScope
import io.github.wzgrx.dexadapt.isStagedPartial
import org.junit.Assert.assertEquals
import org.junit.Test
import kotlin.random.Random

/**
 * DA-03 增量 / 分阶段 / 完整 / 并行 / 串行 / 缓存命中与重复执行语义等价性属性测试。
 *
 * 使用固定随机种子批量生成多组 Catalog、合成 DEX 模型与变体，覆盖：
 * - `absent` / `missing` / `notApplicable`（不同渠道与版本范围）
 * - `multiEntries`（多命中符号）
 * - `coupledGroups`（正常整组成功 + 失败整组回滚）
 * - `jointGroups`（联合约束消歧）
 * - 输入符号与类顺序随机打乱（乱序不变性）
 *
 * 严格断言：
 * `Full == StagedComplete == Parallel(4) == Serial(1) == CacheHit == CacheMiss == RepeatedRun`！
 */
class ResolutionEquivalencePropertyTest {

    private data class CanonicalSnapshot(
        val entries: Map<String, Any>,
        val multiEntries: Map<String, List<Any>>,
        val absent: List<String>,
        val notApplicable: Set<String>,
        val missingKeys: Set<String>,
        val stagedPartial: Boolean,
    )

    private fun canonicalize(table: SymbolTable): CanonicalSnapshot = CanonicalSnapshot(
        entries = table.entries.toSortedMap(),
        multiEntries = table.multiEntries.toSortedMap(),
        absent = table.absent.sorted(),
        notApplicable = table.notApplicable.toSortedSet(),
        missingKeys = table.missing.keys.toSortedSet(),
        stagedPartial = table.isStagedPartial,
    )

    private fun generateScenario(seed: Long): Pair<List<FakeClass>, Catalog> {
        val rng = Random(seed)
        val classes = ArrayList<FakeClass>()
        val symbols = ArrayList<Symbol>()
        val coupledGroups = ArrayList<CoupledGroup>()
        val multiSymbols = ArrayList<MultiClassSymbol>()
        val jointGroups = ArrayList<JointGroup>()

        // 1. 常规层级符号（Class -> Method + Field）
        val groupCount = 4 + rng.nextInt(4)
        for (g in 0 until groupCount) {
            val pkg = "com.prop.s$seed.g$g"
            val clsName = "$pkg.Host${g}"
            val anchor = "anchor.$seed.$g"
            val mAnchor = "method.$seed.$g"
            classes += FakeClass(clsName)
                .field("f$g", "java.lang.String")
                .method("m$g", listOf("int"), "void", strings = setOf(anchor, mAnchor))

            val clsSym = ClassSymbol("g$g.cls", ClassQuery(strings = listOf(anchor)))
            val mSym = MethodSymbol("g$g.m", MethodQuery(owner = TypeRef.Of(clsSym), shape = MethodShape(strings = listOf(mAnchor))))
            val fSym = FieldSymbol("g$g.f", FieldQuery(owner = TypeRef.Of(clsSym), type = TypeRef.Exact("java.lang.String")))
            symbols += listOf(clsSym, mSym, fSym)
        }

        // 2. absent / missing / channelScope(notApplicable) 符号
        val absentSym = ClassSymbol(
            id = "special.absent",
            query = ClassQuery(strings = listOf("never.exists.$seed")),
        ).channelScope(ChannelScope(absentInChannels = setOf("play")))
        val missingSym = ClassSymbol(
            id = "special.missing",
            query = ClassQuery(strings = listOf("truly.missing.$seed")),
        )
        val versionScopedSym = ClassSymbol(
            id = "special.versionOutOfRange",
            query = ClassQuery(strings = listOf("out.of.range.$seed")),
        ).channelScope(ChannelScope(minVersionCode = 5000L))
        symbols += listOf(absentSym, missingSym, versionScopedSym)

        // 3. 耦合原子组：一组成功 + 一组部分失败触发整组原子回滚
        val okC1 = FakeClass("com.prop.s$seed.coupled.OkA").method("run", strings = setOf("coupled.ok.a.$seed"))
        val okC2 = FakeClass("com.prop.s$seed.coupled.OkB").method("run", strings = setOf("coupled.ok.b.$seed"))
        val failC1 = FakeClass("com.prop.s$seed.coupled.HalfA").method("run", strings = setOf("coupled.half.a.$seed"))
        classes += listOf(okC1, okC2, failC1)

        val okSymA = ClassSymbol("coupled.okA", ClassQuery(strings = listOf("coupled.ok.a.$seed")))
        val okSymB = ClassSymbol("coupled.okB", ClassQuery(strings = listOf("coupled.ok.b.$seed")))
        val halfSymA = ClassSymbol("coupled.halfA", ClassQuery(strings = listOf("coupled.half.a.$seed")))
        val halfSymB = ClassSymbol("coupled.halfB", ClassQuery(strings = listOf("coupled.half.missing.$seed")))
        symbols += listOf(okSymA, okSymB, halfSymA, halfSymB)
        coupledGroups += CoupledGroup("coupled.ok", listOf(okSymA.id, okSymB.id))
        coupledGroups += CoupledGroup("coupled.half", listOf(halfSymA.id, halfSymB.id))

        // 4. 多命中符号（MultiClassSymbol）
        val multiCount = 2 + rng.nextInt(3)
        for (i in 0 until multiCount) {
            classes += FakeClass("com.prop.s$seed.multi.Item$i")
                .method("tag", strings = setOf("multi.shared.$seed", "multi.item.$seed.$i"))
        }
        multiSymbols += MultiClassSymbol(
            id = "multi.items",
            query = ClassQuery(strings = listOf("multi.shared.$seed")),
            minMatches = multiCount,
            maxMatches = multiCount,
        )

        // 5. 联合求解子图（两个同前缀模糊类通过 PairFieldOf 约束精确唯一消歧）
        val jointCallerName = "com.prop.s$seed.joint.Caller"
        val jointCalleeName = "com.prop.s$seed.joint.Callee"
        val jointNoiseName = "com.prop.s$seed.joint.Noise"
        classes += FakeClass(jointCallerName)
            .field("calleeRef", jointCalleeName)
            .method("exec", strings = setOf("joint.pool.$seed"))
        classes += FakeClass(jointCalleeName).method("work", strings = setOf("joint.pool.$seed"))
        classes += FakeClass(jointNoiseName).method("idle", strings = setOf("joint.pool.$seed"))

        val jCaller = ClassSymbol("joint.caller", ClassQuery(strings = listOf("joint.pool.$seed")))
        val jCallee = ClassSymbol("joint.callee", ClassQuery(strings = listOf("joint.pool.$seed")))
        symbols += listOf(jCaller, jCallee)
        jointGroups += JointGroup(
            id = "joint.pair",
            members = listOf(jCaller, jCallee),
            constraints = listOf(JointConstraint.PairFieldOf(jCaller, jCallee)),
        )

        return classes to Catalog(
            symbols = symbols,
            coupledGroups = coupledGroups,
            multiSymbols = multiSymbols,
            jointGroups = jointGroups,
        )
    }

    private fun resolveFull(
        source: SymbolSource,
        catalog: Catalog,
        parallelism: Int,
        verifiedEntries: Map<String, io.github.wzgrx.dexadapt.Resolved> = emptyMap(),
    ): SymbolTable = SymbolResolver.forBuild(source, versionCode = 1000L, build = null, channel = "play")
        .withParallelism(parallelism)
        .tableWithVerifiedEntries(catalog, verifiedEntries)

    private fun resolveStaged(
        source: SymbolSource,
        catalog: Catalog,
        stage1Ids: Set<String>,
    ): SymbolTable {
        val byId = catalog.symbols.associateBy { it.id }
        // 保持耦合组与联合组与依赖闭包的合法阶段划分
        val closure = LinkedHashSet<String>()
        val queue = ArrayDeque<String>()
        fun addId(id: String) {
            if (id in byId && closure.add(id)) queue.addLast(id)
        }
        stage1Ids.forEach(::addId)
        while (queue.isNotEmpty()) {
            val cur = queue.removeFirst()
            val sym = byId[cur] ?: continue
            for ((_, dep) in SymbolGraph.dependencies(sym)) {
                dep?.id?.let(::addId)
            }
            for (cg in catalog.coupledGroups) {
                if (cur in cg.symbolIds) cg.symbolIds.forEach(::addId)
            }
            for (jg in catalog.jointGroups) {
                val ids = jg.members.map { it.id }
                if (cur in ids) ids.forEach(::addId)
            }
        }
        val stage1 = catalog.symbols.filter { it.id in closure }
        val stage2 = catalog.symbols.filter { it.id !in closure }
        val stages = listOf(stage1, stage2).filter { it.isNotEmpty() }

        val resolver = SymbolResolver.forBuild(source, versionCode = 1000L, build = null, channel = "play")
            .withCoupledGroups(catalog.coupledGroups)
            .withMultiSymbols(catalog.multiSymbols)
            .withJointGroups(catalog.jointGroups)
        return resolver.tableInStages(stages, onStage = {})
    }

    @Test
    fun `固定种子属性测试：Full == StagedComplete == Parallel(4) == Serial(1) == CacheHit == CacheMiss == RepeatedRun`() {
        val seeds = listOf(101L, 202L, 303L, 404L, 505L, 606L, 707L, 808L)
        for (seed in seeds) {
            val (classes, catalog) = generateScenario(seed)
            val source = FakeSource(classes)
            val rng = Random(seed * 31L)

            // 1. Serial(1) = Full 基准（CacheMiss）
            val serial1 = resolveFull(source, catalog, parallelism = 1)
            val baseline = canonicalize(serial1)

            // 确认关键结构确实在每个随机场景中被真实触发
            assertEquals("seed=$seed 应包含耦合失败回滚", true, "coupled.halfA" in serial1.missing)
            assertEquals("seed=$seed 应包含耦合成功组", true, "coupled.okA" in serial1.entries && "coupled.okB" in serial1.entries)
            assertEquals("seed=$seed 应包含联合求解组", true, "joint.caller" in serial1.entries && "joint.callee" in serial1.entries)
            assertEquals("seed=$seed 应包含多命中符号", true, "multi.items" in serial1.multiEntries)
            assertEquals("seed=$seed 应区分 absent 与 missing", true, "special.absent" in serial1.absent && "special.missing" in serial1.missing)

            // 2. RepeatedRun（同配置二次重复执行）
            val repeated = resolveFull(source, catalog, parallelism = 1)
            assertEquals("seed=$seed Serial(1) vs RepeatedRun 不等价", baseline, canonicalize(repeated))

            // 3. Parallel(4)
            val parallel4 = resolveFull(source, catalog, parallelism = 4)
            assertEquals("seed=$seed Full vs Parallel(4) 不等价", baseline, canonicalize(parallel4))

            // 4. StagedComplete（随机抽取部分符号作为阶段 1）
            val stage1Pick = catalog.symbols.shuffled(rng).take(3).mapTo(LinkedHashSet()) { it.id }
            val staged = resolveStaged(source, catalog, stage1Pick)
            assertEquals("seed=$seed Full vs StagedComplete 不等价", baseline, canonicalize(staged))

            // 5. CacheHit（增量复用一半已验证非联合组条目，避免跳过联合求解成员）
            val jointIds = catalog.jointGroups.flatMap { g -> g.members.map { it.id } }.toSet()
            val coupledIds = catalog.coupledGroups.flatMap { it.symbolIds }.toSet()
            val reusable = serial1.entries.filterKeys { it !in jointIds && it !in coupledIds }
                .entries.take(serial1.entries.size / 2)
                .associate { it.key to it.value }
            val incrementalCacheHit = resolveFull(source, catalog, parallelism = 2, verifiedEntries = reusable)
            assertEquals("seed=$seed Full vs Incremental(CacheHit) 不等价", baseline, canonicalize(incrementalCacheHit))

            // 6. 输入乱序（类列表与符号声明顺序全部随机打乱）
            val shuffledSource = FakeSource(classes.shuffled(rng))
            val shuffledCatalog = Catalog(
                symbols = catalog.symbols.shuffled(rng),
                coupledGroups = catalog.coupledGroups.shuffled(rng),
                multiSymbols = catalog.multiSymbols.shuffled(rng),
                jointGroups = catalog.jointGroups.shuffled(rng),
            )
            val permuted = resolveFull(shuffledSource, shuffledCatalog, parallelism = 4)
            assertEquals("seed=$seed 输入乱序后结果必须保持语义等价", baseline, canonicalize(permuted))
        }
    }
}
