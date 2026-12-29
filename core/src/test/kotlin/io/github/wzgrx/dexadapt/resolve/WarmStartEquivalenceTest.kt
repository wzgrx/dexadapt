package io.github.wzgrx.dexadapt.resolve

import io.github.wzgrx.dexadapt.AliasSymbol
import io.github.wzgrx.dexadapt.Catalog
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
import io.github.wzgrx.dexadapt.Resolved
import io.github.wzgrx.dexadapt.ScanContext
import io.github.wzgrx.dexadapt.ScanTiming
import io.github.wzgrx.dexadapt.Symbol
import io.github.wzgrx.dexadapt.SymbolTable
import io.github.wzgrx.dexadapt.TypeRef
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.util.concurrent.CancellationException
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CountDownLatch
import kotlin.random.Random

class WarmStartEquivalenceTest {
    private data class FakeField(
        override val owner: String,
        override val name: String,
        override val type: String,
        override val flags: Int = AccessFlag.PRIVATE,
    ) : FieldView

    private data class FakeMethod(
        override val owner: String,
        override val name: String,
        override val params: List<String> = emptyList(),
        override val returns: String = "void",
        override val flags: Int = AccessFlag.PUBLIC,
        override val strings: Set<String> = emptySet(),
        override val calls: Set<String> = emptySet(),
        override val fieldRefs: Set<String> = emptySet(),
    ) : MethodView

    private data class FakeClass(
        override val name: String,
        override val superName: String? = "java.lang.Object",
        override val interfaces: List<String> = emptyList(),
        override val flags: Int = AccessFlag.PUBLIC,
        override val fields: List<FieldView> = emptyList(),
        override val methods: List<MethodView> = emptyList(),
    ) : ClassView

    private open class FakeSource(
        private val classesList: List<ClassView>,
        override val dexSha256: String = "a".repeat(64),
    ) : SymbolSource {
        private val byName = classesList.associateBy { it.name }
        val prefetchedStrings = LinkedHashSet<String>()

        override fun classByName(name: String): ClassView? = byName[name]
        override fun methodsUsingString(s: String): List<MethodView> =
            classesList.flatMap { it.methods }.filter { s in it.strings }
        override fun classesUsingString(s: String): List<ClassView> =
            classesList.filter { c -> c.methods.any { s in it.strings } }
        override fun classesInPackage(packagePrefix: String): Sequence<ClassView> =
            classesList.asSequence().filter {
                packagePrefix.isEmpty() || it.name.startsWith("$packagePrefix.")
            }
        override fun classesInExactPackage(pkg: String): Sequence<ClassView> =
            classesList.asSequence().filter { packageOf(it.name) == pkg }
        override fun candidateClasses(q: ClassQuery, typeName: (TypeRef) -> String): Sequence<ClassView> =
            classesList.asSequence()
        override fun prefetch(plan: PrefetchPlan): Boolean {
            prefetchedStrings.addAll(plan.exactStrings)
            prefetchedStrings.addAll(plan.classExactStrings)
            return true
        }
    }

    private class LookupFakeSource(
        classesList: List<ClassView>,
        dexSha256: String = "a".repeat(64),
        private val lookupBehavior: (Resolved, FakeSource) -> Boolean? = { cand, src ->
            when (cand) {
                is Resolved.Class -> src.classByName(cand.name) != null
                is Resolved.Method -> src.classByName(cand.owner)?.methods?.any {
                    it.name == cand.name && it.params == cand.params && it.returns == cand.returns
                } == true
                is Resolved.Field -> src.classByName(cand.owner)?.fields?.any {
                    it.name == cand.name && it.type == cand.type
                } == true
            }
        },
    ) : FakeSource(classesList, dexSha256), CandidateLookup {
        override fun contains(candidate: Resolved): Boolean? = lookupBehavior(candidate, this)
    }

    private fun assertSemanticallyEqual(cold: SymbolTable, warm: SymbolTable, context: String = "") {
        assertEquals("$context entries 不一致", cold.entries, warm.entries)
        assertEquals("$context multiEntries 不一致", cold.multiEntries, warm.multiEntries)
        assertEquals("$context missing keys 不一致", cold.missing.keys, warm.missing.keys)
        assertEquals("$context absent 不一致", cold.absent, warm.absent)
        assertEquals("$context collisions 不一致", cold.collisions, warm.collisions)
        assertEquals("$context confidenceScores 不一致", cold.confidenceScores, warm.confidenceScores)
    }

    private fun warmResolve(source: SymbolSource, catalog: Catalog, seed: SymbolTable?, priority: Set<String> = emptySet()): SymbolTable =
        SymbolResolver(source, versionCode = 12280L)
            .withConfidenceScores(true)
            .tableIncrementally(catalog, seed, priority, onStage = {}, onProgress = { _, _ -> })

    private fun coldResolve(source: SymbolSource, catalog: Catalog): SymbolTable =
        SymbolResolver(source, versionCode = 12280L)
            .withConfidenceScores(true)
            .table(catalog)

    @Test
    fun unchangedCandidate_revalidatedWithoutRedundantPrefetch() {
        val clsSym = ClassSymbol("c.main", ClassQuery(name = "com.host.Main"))
        val mSym = MethodSymbol("m.run", MethodQuery(owner = TypeRef.Of(clsSym), shape = MethodShape(strings = listOf("run_anchor"))))
        val aliasSym = AliasSymbol("m.alias", mSym)
        val fSym = FieldSymbol("f.flag", FieldQuery(owner = TypeRef.OwnerOf(aliasSym), type = TypeRef.Exact("boolean")))
        val catalog = Catalog(listOf(fSym, aliasSym, mSym, clsSym))

        val classes = listOf(
            FakeClass(
                name = "com.host.Main",
                fields = listOf(FakeField("com.host.Main", "a", "boolean")),
                methods = listOf(FakeMethod("com.host.Main", "run", strings = setOf("run_anchor"))),
            ),
        )
        val oldSeed = coldResolve(LookupFakeSource(classes, "1".repeat(64)), catalog)
        val newSrc = LookupFakeSource(classes, "2".repeat(64))
        val warm = warmResolve(newSrc, catalog, oldSeed)
        val cold = coldResolve(LookupFakeSource(classes, "2".repeat(64)), catalog)

        assertSemanticallyEqual(cold, warm, "unchanged")
        assertEquals(4, warm.entries.size)
        assertTrue("全部已验证符号不应再触发字符串预取：${newSrc.prefetchedStrings}", newSrc.prefetchedStrings.isEmpty())
    }

    @Test
    fun cancellationStopsBeforeNextCandidateAndDuringClosure() {
        val classes = List(32) { FakeClass("p.C$it") }
        val catalog = Catalog(classes.map { ClassSymbol(it.name, ClassQuery(name = it.name)) })
        val seed = coldResolve(FakeSource(classes), catalog)
        var lookups = 0
        val source = LookupFakeSource(classes) { _, _ -> ++lookups > 0 }
        val resolver = SymbolResolver(source, 1).withContext(ScanContext(isCancelled = { lookups > 0 }))
        assertThrows(CancellationException::class.java) {
            resolver.tableIncrementally(catalog, seed, emptySet(), {}, { _, _ -> })
        }
        assertEquals(1, lookups)

        var visited = 0
        var closureChecks = 0
        assertThrows(CancellationException::class.java) {
            WarmStart.validate(catalog, ResolutionDependencyGraph.build(catalog), seed, source, ScanTiming.NONE,
                isSkipped = { false }, hasPin = { visited++; true },
                checkCancelled = {
                    if (visited == classes.size && ++closureChecks == 3) throw CancellationException()
                },
            ) { _, _, _ -> error("带 pin 的符号不应验证") }
        }
    }

    @Test
    fun concurrentReadersOnlySeeCompleteCatalogDiagnostics() {
        fun catalog(prefix: String) = Catalog(List(16) { ClassSymbol("$prefix.$it", ClassQuery(name = "p.Missing")) })
        val a = catalog("a")
        val b = catalog("b")
        val resolver = SymbolResolver(FakeSource(emptyList()), 1)
        val aIds = resolver.table(a).diagnostics.keys
        val bIds = b.symbols.mapTo(HashSet()) { it.id }
        assertEquals(16, aIds.size)
        val first = resolver.diagnosticsSnapshot()
        val start = CountDownLatch(1)
        val writer = CompletableFuture.runAsync {
            start.await()
            repeat(64) {
                resolver.tableIncrementally(b, null, emptySet(), {}, { _, _ -> })
                resolver.table(a)
            }
        }
        start.countDown()
        do {
            val ids = resolver.diagnosticsSnapshot().keys
            assertTrue("读到了不完整的目录诊断 $ids", ids == aIds || ids == bIds)
        } while (!writer.isDone)
        writer.get()
        assertEquals(aIds, first.keys)
        assertThrows(UnsupportedOperationException::class.java) { (first as MutableMap).clear() }
    }

    @Test
    fun removedCandidate_rescanned() {
        val clsSym = ClassSymbol("c.main", ClassQuery(name = "com.host.Main"))
        val mSym = MethodSymbol("m.run", MethodQuery(owner = TypeRef.Of(clsSym), shape = MethodShape(strings = listOf("k"))))
        val catalog = Catalog(listOf(clsSym, mSym))

        val v1 = listOf(FakeClass("com.host.Main", methods = listOf(FakeMethod("com.host.Main", "oldName", strings = setOf("k")))))
        val v2 = listOf(FakeClass("com.host.Main", methods = listOf(FakeMethod("com.host.Main", "newName", strings = setOf("k")))))
        val seed = coldResolve(LookupFakeSource(v1, "1".repeat(64)), catalog)
        val warm = warmResolve(LookupFakeSource(v2, "2".repeat(64)), catalog, seed)
        val cold = coldResolve(LookupFakeSource(v2, "2".repeat(64)), catalog)
        assertSemanticallyEqual(cold, warm, "removedCandidate")
        assertEquals("newName", (warm.entries["m.run"] as Resolved.Method).name)
    }

    @Test
    fun newCompetingCandidate_detected() {
        val clsSym = ClassSymbol("c.main", ClassQuery(name = "com.host.Main"))
        val mSym = MethodSymbol("m.run", MethodQuery(owner = TypeRef.Of(clsSym), shape = MethodShape(strings = listOf("dup"))))
        val sCls = ClassSymbol("c.str", ClassQuery(strings = listOf("cls_anchor")))
        val catalog = Catalog(listOf(clsSym, mSym, sCls))

        val v1 = listOf(
            FakeClass("com.host.Main", methods = listOf(FakeMethod("com.host.Main", "m1", strings = setOf("dup")))),
            FakeClass("com.host.StrA", methods = listOf(FakeMethod("com.host.StrA", "a", strings = setOf("cls_anchor")))),
        )
        // v2 同时在类内方法与跨类字符串锚点上新增竞争候选：Warm-Start 必须检出歧义而非误复用旧候选！
        val v2 = listOf(
            FakeClass(
                "com.host.Main",
                methods = listOf(
                    FakeMethod("com.host.Main", "m1", strings = setOf("dup")),
                    FakeMethod("com.host.Main", "m2", strings = setOf("dup")),
                ),
            ),
            FakeClass("com.host.StrA", methods = listOf(FakeMethod("com.host.StrA", "a", strings = setOf("cls_anchor")))),
            FakeClass("com.host.StrB", methods = listOf(FakeMethod("com.host.StrB", "b", strings = setOf("cls_anchor")))),
        )
        val seed = coldResolve(LookupFakeSource(v1, "1".repeat(64)), catalog)
        val warm = warmResolve(LookupFakeSource(v2, "2".repeat(64)), catalog, seed)
        val cold = coldResolve(LookupFakeSource(v2, "2".repeat(64)), catalog)
        assertSemanticallyEqual(cold, warm, "newCompetingCandidate")
        assertTrue("m.run" in warm.missing)
        assertTrue("c.str" in warm.missing)
    }

    @Test
    fun dependencyAndAliasAndCoupledAndJointAndMulti_allMatchColdResolution() {
        val c1 = ClassSymbol("c.1", ClassQuery(strings = listOf("c1")))
        val m1 = MethodSymbol("m.1", MethodQuery(owner = TypeRef.Of(c1), shape = MethodShape(strings = listOf("m1"))))
        val a1 = AliasSymbol("a.1", m1)
        val cg1 = ClassSymbol("cg.1", ClassQuery(name = "com.host.Cg1"))
        val cg2 = ClassSymbol("cg.2", ClassQuery(name = "com.host.Cg2"))
        val j1 = ClassSymbol("j.1", ClassQuery(packagePrefix = "com.joint"))
        val j2 = ClassSymbol("j.2", ClassQuery(packagePrefix = "com.joint"))
        val multi = MultiClassSymbol("multi.1", ClassQuery(strings = listOf("multi_tag")), minMatches = 1)
        val catalog = Catalog(
            symbols = listOf(c1, m1, a1, cg1, cg2, j1, j2),
            coupledGroups = listOf(CoupledGroup("grp", listOf("cg.1", "cg.2"))),
            multiSymbols = listOf(multi),
            jointGroups = listOf(
                JointGroup(
                    id = "jg1",
                    members = listOf(j1, j2),
                    constraints = listOf(JointConstraint.SubtypeOf(j2, j1), JointConstraint.DistinctTargets(j1, j2)),
                ),
            ),
        )

        val v1 = listOf(
            FakeClass("com.host.C1Old", methods = listOf(FakeMethod("com.host.C1Old", "do1", strings = setOf("c1", "m1")))),
            FakeClass("com.host.Cg1"),
            FakeClass("com.host.Cg2"),
            FakeClass("com.joint.Base"),
            FakeClass("com.joint.Sub", superName = "com.joint.Base"),
            FakeClass("com.multi.A", methods = listOf(FakeMethod("com.multi.A", "x", strings = setOf("multi_tag")))),
        )
        // v2: c.1 换类名、cg.2 被移除（触发耦合整组回滚）、joint 交换角色、multi 新增 B
        val v2 = listOf(
            FakeClass("com.host.C1New", methods = listOf(FakeMethod("com.host.C1New", "do1New", strings = setOf("c1", "m1")))),
            FakeClass("com.host.Cg1"),
            FakeClass("com.joint.NewBase"),
            FakeClass("com.joint.NewSub", superName = "com.joint.NewBase"),
            FakeClass("com.multi.A", methods = listOf(FakeMethod("com.multi.A", "x", strings = setOf("multi_tag")))),
            FakeClass("com.multi.B", methods = listOf(FakeMethod("com.multi.B", "y", strings = setOf("multi_tag")))),
        )
        val seed = coldResolve(LookupFakeSource(v1, "1".repeat(64)), catalog)
        val validation = WarmStart.validate(
            catalog, ResolutionDependencyGraph.build(catalog), seed, LookupFakeSource(v2), ScanTiming.NONE,
            isSkipped = { false }, hasPin = { false },
        ) { symbol, candidate, _ -> symbol == cg1 && candidate == seed.entries[cg1.id] }
        assertEquals(2, validation.metrics.dependencyInvalidated)
        assertEquals(1, validation.metrics.closureInvalidated)
        assertEquals(2, validation.metrics.groupInvalidated)
        assertTrue(validation.verifiedEntries.isEmpty())
        val warm = warmResolve(LookupFakeSource(v2, "2".repeat(64)), catalog, seed)
        val cold = coldResolve(LookupFakeSource(v2, "2".repeat(64)), catalog)
        assertSemanticallyEqual(cold, warm, "complexMutation")
        assertTrue("cg.1" in warm.missing && "cg.2" in warm.missing)
        assertEquals(2, warm.multiEntries["multi.1"]?.size)
        assertEquals(Resolved.Class("com.joint.NewBase"), warm.entries["j.1"])
        assertEquals(Resolved.Class("com.joint.NewSub"), warm.entries["j.2"])
    }

    @Test
    fun unknownLookupCapability_andHistoricalMissingAbsent_fallBackToColdResolution() {
        val c1 = ClassSymbol("c.1", ClassQuery(name = "com.host.One"))
        val c2 = ClassSymbol("c.2", ClassQuery(name = "com.host.Two"))
        val catalog = Catalog(listOf(c1, c2))
        val classes = listOf(FakeClass("com.host.One"), FakeClass("com.host.Two"))
        val historicalSeed = SymbolTable(
            versionCode = 12260L,
            dexSha256 = "1".repeat(64),
            entries = emptyMap(),
            missing = mapOf("c.1" to "was missing"),
            absent = listOf("c.2"),
            partial = false,
            staged = false,
        )
        // 1. 历史 missing/absent 绝不直接继承，当前版本存在则应被扫出
        val warmFromMissing = warmResolve(LookupFakeSource(classes, "2".repeat(64)), catalog, historicalSeed)
        val cold = coldResolve(LookupFakeSource(classes, "2".repeat(64)), catalog)
        assertSemanticallyEqual(cold, warmFromMissing, "historicalMissingAbsent")
        assertEquals(2, warmFromMissing.entries.size)

        // 2. 数据源返回 null 或未实现 CandidateLookup 时必须回退标准求解并保持结果完全一致
        val nullLookup = LookupFakeSource(classes, "2".repeat(64)) { _, _ -> null }
        assertSemanticallyEqual(cold, warmResolve(nullLookup, catalog, cold), "nullLookup")
        assertSemanticallyEqual(cold, warmResolve(FakeSource(classes, "2".repeat(64)), catalog, cold), "noLookupInterface")
    }

    @Test
    fun randomizedDifferentialEquivalence_10000SyntheticCatalogsZeroDiff() {
        val rng = Random(202602009L)
        repeat(10_000) { iter ->
            val clsA = ClassSymbol("c.a", ClassQuery(name = "p.A"))
            val clsB = ClassSymbol("c.b", ClassQuery(strings = listOf("b_tag")))
            val m1 = MethodSymbol("m.1", MethodQuery(owner = TypeRef.Of(clsA), shape = MethodShape(strings = listOf("m1"))))
            val m2 = MethodSymbol("m.2", MethodQuery(owner = TypeRef.Of(clsB), shape = MethodShape(strings = listOf("m2"))))
            val f1 = FieldSymbol("f.1", FieldQuery(owner = TypeRef.Of(clsA), type = TypeRef.Exact("int")))
            val al = AliasSymbol("a.m1", m1)
            val useCoupled = rng.nextBoolean()
            val catalog = Catalog(
                symbols = listOf(clsA, clsB, m1, m2, f1, al),
                coupledGroups = if (useCoupled) listOf(CoupledGroup("g", listOf("m.1", "f.1"))) else emptyList(),
            )

            fun randomClasses(): List<ClassView> {
                val out = ArrayList<ClassView>()
                if (rng.nextInt(10) > 1) {
                    val methods = ArrayList<MethodView>()
                    val m1Count = rng.nextInt(0, 3)
                    repeat(m1Count) { idx ->
                        methods += FakeMethod("p.A", "m_${rng.nextInt(4)}_$idx", strings = setOf("m1"))
                    }
                    val fields = ArrayList<FieldView>()
                    val fCount = rng.nextInt(0, 3)
                    repeat(fCount) { idx ->
                        fields += FakeField("p.A", "f_$idx", "int")
                    }
                    out += FakeClass("p.A", fields = fields, methods = methods)
                }
                val bCount = rng.nextInt(0, 3)
                repeat(bCount) { idx ->
                    val name = "p.B_${rng.nextInt(3)}_$idx"
                    val bMethods = ArrayList<MethodView>()
                    bMethods += FakeMethod(name, "init_$idx", strings = setOf("b_tag"))
                    repeat(rng.nextInt(0, 3)) { mi ->
                        bMethods += FakeMethod(name, "bm_$mi", strings = setOf("m2"))
                    }
                    out += FakeClass(name, methods = bMethods)
                }
                return out.distinctBy { it.name }
            }

            val oldClasses = randomClasses()
            val newClasses = randomClasses()
            val seed = coldResolve(LookupFakeSource(oldClasses, "1".repeat(64)), catalog)
            val priority = if (rng.nextBoolean()) setOf("m.1") else emptySet()
            val warm = warmResolve(LookupFakeSource(newClasses, "2".repeat(64)), catalog, seed, priority)
            val cold = coldResolve(LookupFakeSource(newClasses, "2".repeat(64)), catalog)
            assertSemanticallyEqual(cold, warm, "iter=$iter")
        }
    }

    @Test
    fun candidateLookupThrowsNonFatal_fallsBackToColdScanWithIdenticalResult() {
        val cSym = ClassSymbol("c.target", ClassQuery(strings = listOf("target_anchor")))
        val catalog = Catalog(listOf(cSym))
        val oldClasses = listOf(
            FakeClass("old.A", methods = listOf(FakeMethod("old.A", "m", strings = setOf("target_anchor")))),
        )
        val newClasses = listOf(
            FakeClass("new.B", methods = listOf(FakeMethod("new.B", "m", strings = setOf("target_anchor")))),
        )
        val seed = coldResolve(LookupFakeSource(oldClasses, "1".repeat(64)), catalog)

        val throwingSource = LookupFakeSource(
            classesList = newClasses,
            dexSha256 = "2".repeat(64),
            lookupBehavior = { _, _ -> throw IllegalStateException("dexkit lookup failed for stale class") },
        )
        val cold = coldResolve(FakeSource(newClasses, "2".repeat(64)), catalog)
        val warm = warmResolve(throwingSource, catalog, seed)
        assertEquals(Resolved.Class("new.B"), warm.entries["c.target"])
        assertSemanticallyEqual(cold, warm, "lookup-nonfatal-fallback")

        // 控制流异常（CancellationException / InterruptedException）仍必须严格传播
        val cancelSource = LookupFakeSource(
            classesList = newClasses,
            dexSha256 = "2".repeat(64),
            lookupBehavior = { _, _ -> throw CancellationException("lookup-cancelled") },
        )
        try {
            val _ = warmResolve(cancelSource, catalog, seed)
            fail("CandidateLookup 抛出 CancellationException 必须传播")
        } catch (_: CancellationException) {
        }

        val intSource = LookupFakeSource(
            classesList = newClasses,
            dexSha256 = "2".repeat(64),
            lookupBehavior = { _, _ -> throw InterruptedException("lookup-interrupted") },
        )
        try {
            val _ = warmResolve(intSource, catalog, seed)
            fail("CandidateLookup 抛出 InterruptedException 必须传播")
        } catch (_: InterruptedException) {
            assertTrue("中断位必须恢复", Thread.interrupted())
        }
    }
}
