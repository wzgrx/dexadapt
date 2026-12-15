package io.github.wzgrx.dexadapt.resolve

import io.github.wzgrx.dexadapt.Catalog
import io.github.wzgrx.dexadapt.ClassQuery
import io.github.wzgrx.dexadapt.ClassSymbol
import io.github.wzgrx.dexadapt.CoupledGroup
import io.github.wzgrx.dexadapt.JointConstraint
import io.github.wzgrx.dexadapt.JointGroup
import io.github.wzgrx.dexadapt.MethodQuery
import io.github.wzgrx.dexadapt.MethodShape
import io.github.wzgrx.dexadapt.MethodSymbol
import io.github.wzgrx.dexadapt.MultiClassSymbol
import io.github.wzgrx.dexadapt.Resolved
import io.github.wzgrx.dexadapt.ScanContext
import io.github.wzgrx.dexadapt.SymbolTable
import io.github.wzgrx.dexadapt.TypeRef
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.util.concurrent.CancellationException
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

class SingleSessionStagedResolutionTest {
    private data class SimpleMethod(
        override val owner: String,
        override val name: String,
        override val params: List<String> = emptyList(),
        override val returns: String = "void",
        override val flags: Int = AccessFlag.PUBLIC,
        override val strings: Set<String> = emptySet(),
        override val calls: Set<String> = emptySet(),
        override val fieldRefs: Set<String> = emptySet(),
    ) : MethodView

    private data class SimpleClass(
        override val name: String,
        override val superName: String? = "java.lang.Object",
        override val interfaces: List<String> = emptyList(),
        override val flags: Int = AccessFlag.PUBLIC,
        override val fields: List<FieldView> = emptyList(),
        override val methods: List<MethodView> = emptyList(),
    ) : ClassView

    private class CountingSource(
        private val classes: List<ClassView>,
        override val dexSha256: String = "a".repeat(64),
    ) : SymbolSource, CandidateLookup {
        private val byName = classes.associateBy { it.name }
        val stringQueries = HashMap<String, Int>()
        val prefetched = LinkedHashSet<String>()
        val candidateClassCalls = AtomicInteger(0)
        val exactPackageCalls = AtomicInteger(0)

        override fun classByName(name: String): ClassView? = byName[name]
        override fun methodsUsingString(s: String): List<MethodView> {
            stringQueries[s] = (stringQueries[s] ?: 0) + 1
            return classes.flatMap { it.methods }.filter { s in it.strings }
        }
        override fun classesUsingString(s: String): List<ClassView> {
            stringQueries[s] = (stringQueries[s] ?: 0) + 1
            return classes.filter { c -> c.methods.any { s in it.strings } }
        }
        override fun classesInPackage(packagePrefix: String): Sequence<ClassView> {
            exactPackageCalls.incrementAndGet()
            return classes.asSequence().filter { packagePrefix.isEmpty() || it.name.startsWith("$packagePrefix.") }
        }
        override fun classesInExactPackage(pkg: String): Sequence<ClassView> {
            exactPackageCalls.incrementAndGet()
            return classes.asSequence().filter { packageOf(it.name) == pkg }
        }
        override fun candidateClasses(q: ClassQuery, typeName: (TypeRef) -> String): Sequence<ClassView> {
            candidateClassCalls.incrementAndGet()
            return classes.asSequence()
        }
        override fun prefetch(plan: PrefetchPlan): Boolean {
            prefetched.addAll(plan.exactStrings)
            prefetched.addAll(plan.classExactStrings)
            return true
        }
        override fun contains(candidate: Resolved): Boolean? = when (candidate) {
            is Resolved.Class -> byName.containsKey(candidate.name)
            is Resolved.Method -> byName[candidate.owner]?.methods?.any {
                it.name == candidate.name && it.params == candidate.params && it.returns == candidate.returns
            } == true
            is Resolved.Field -> byName[candidate.owner]?.fields?.any {
                it.name == candidate.name && it.type == candidate.type
            } == true
        }
    }

    @Test
    fun sameResolverDifferentCatalog_noConfigurationLeak() {
        val s1 = ClassSymbol("c.1", ClassQuery(name = "a.One"))
        val s2 = ClassSymbol("c.2", ClassQuery(name = "a.Missing"))
        val m1 = MultiClassSymbol("multi.1", ClassQuery(strings = listOf("tag")))
        val cat1 = Catalog(
            symbols = listOf(s1, s2),
            coupledGroups = listOf(CoupledGroup("g1", listOf("c.1", "c.2"))),
            multiSymbols = listOf(m1),
        )
        // cat2 不包含 coupledGroups 或 multiSymbols，复用同一个 SymbolResolver 实例绝不能残留 cat1 配置
        val cat2 = Catalog(symbols = listOf(s1))
        val src = CountingSource(listOf(SimpleClass("a.One", methods = listOf(SimpleMethod("a.One", "x", strings = setOf("tag"))))))
        val resolver = SymbolResolver(src, versionCode = 1L)
        val t1 = resolver.table(cat1)
        assertTrue("cat1 中 c.1 因耦合组 c.2 缺失回滚", "c.1" in t1.missing)
        assertEquals(1, t1.multiEntries["multi.1"]?.size)

        val t2 = resolver.table(cat2)
        assertEquals("cat2 不受 cat1 耦合组残留污染", Resolved.Class("a.One"), t2.entries["c.1"])
        assertTrue("cat2 不应泄漏 cat1 的 multiEntries", t2.multiEntries.isEmpty())
    }

    @Test
    fun jointGroupsOutsidePriority_notEagerlySolvedBeforeStage1() {
        val pri = ClassSymbol("pri.c", ClassQuery(name = "p.Pri"))
        val j1 = ClassSymbol("j.1", ClassQuery(packagePrefix = "com.later"))
        val j2 = ClassSymbol("j.2", ClassQuery(packagePrefix = "com.later"))
        val catalog = Catalog(
            symbols = listOf(pri, j1, j2),
            jointGroups = listOf(
                JointGroup(
                    "later_jg",
                    listOf(j1, j2),
                    listOf(JointConstraint.SubtypeOf(j2, j1), JointConstraint.DistinctTargets(j1, j2)),
                ),
            ),
        )
        val src = CountingSource(
            listOf(
                SimpleClass("p.Pri"),
                SimpleClass("com.later.Base"),
                SimpleClass("com.later.Sub", superName = "com.later.Base"),
            ),
        )
        var stage1SawJointScan = -1
        val stages = ArrayList<SymbolTable>()
        val full = SymbolResolver(src, 1L).tableIncrementally(
            catalog = catalog,
            seed = null,
            priorityIds = setOf("pri.c"),
            onStage = { st ->
                stage1SawJointScan = src.candidateClassCalls.get() + src.exactPackageCalls.get()
                stages += st
            },
            onProgress = { _, _ -> },
        )
        assertEquals(1, stages.size)
        assertEquals("阶段 1 回调时不得提前触发非优先批联合求解", 0, stage1SawJointScan)
        assertEquals(Resolved.Class("p.Pri"), stages[0].entries["pri.c"])
        assertFalse("j.1" in stages[0].entries)
        assertEquals(Resolved.Class("com.later.Base"), full.entries["j.1"])
        assertEquals(Resolved.Class("com.later.Sub"), full.entries["j.2"])
    }

    @Test
    fun priorityDependency_resolvedOnce_andStageSnapshotImmutable_andProgressMonotonic() {
        val dep = ClassSymbol("c.dep", ClassQuery(strings = listOf("dep_anchor")))
        val priMethod = MethodSymbol("m.pri", MethodQuery(owner = TypeRef.Of(dep), shape = MethodShape(strings = listOf("pri_m"))))
        val laterMethod = MethodSymbol("m.later", MethodQuery(owner = TypeRef.Of(dep), shape = MethodShape(strings = listOf("later_m"))))
        val catalog = Catalog(listOf(dep, priMethod, laterMethod))
        val src = CountingSource(
            listOf(
                SimpleClass(
                    "p.Dep",
                    methods = listOf(
                        SimpleMethod("p.Dep", "init", strings = setOf("dep_anchor")),
                        SimpleMethod("p.Dep", "a", strings = setOf("pri_m")),
                        SimpleMethod("p.Dep", "b", strings = setOf("later_m")),
                    ),
                ),
            ),
        )
        val stageTables = ArrayList<SymbolTable>()
        val stageEntriesCopy = ArrayList<Map<String, Resolved>>()
        val progress = ArrayList<Pair<Int, Int>>()

        val full = SymbolResolver(src, 1L).tableIncrementally(
            catalog = catalog,
            seed = null,
            priorityIds = setOf("m.pri"),
            onStage = { st ->
                stageTables += st
                stageEntriesCopy += st.entries.toMap()
            },
            onProgress = { d, t -> progress += d to t },
        )
        // dep_anchor 仅在阶段 1 查询一次，不重复求解（必须在另行冷扫前检查计数）
        assertEquals(1, src.stringQueries["dep_anchor"])
        val cold = SymbolResolver(src, 1L).table(catalog)
        assertEquals(cold.entries, full.entries)
        assertEquals(1, stageTables.size)
        assertTrue(stageTables[0].partial && stageTables[0].staged == true)
        assertEquals("阶段表快照在最终求解完成后不得被修改", stageEntriesCopy[0], stageTables[0].entries)
        assertFalse("m.later" in stageTables[0].entries)
        // 进度严格单调不归零且终点等于 total
        assertEquals(listOf(1 to 3, 2 to 3, 3 to 3), progress)
    }

    @Test
    fun cancelBetweenStages_releasesSessionAndPropagatesCancellation() {
        val c1 = ClassSymbol("c.1", ClassQuery(name = "p.One"))
        val c2 = ClassSymbol("c.2", ClassQuery(name = "p.Two"))
        val catalog = Catalog(listOf(c1, c2))
        val src = CountingSource(listOf(SimpleClass("p.One"), SimpleClass("p.Two")))
        val cancelled = AtomicBoolean(false)
        val ctx = ScanContext(isCancelled = { cancelled.get() })
        val resolver = SymbolResolver(src, 1L).withContext(ctx)
        try {
            val _ = resolver.tableIncrementally(
                catalog = catalog,
                seed = null,
                priorityIds = setOf("c.1"),
                onStage = { cancelled.set(true) },
                onProgress = { _, _ -> },
            )
            fail("阶段间取消必须传播 CancellationException")
        } catch (_: CancellationException) {
        }
        // 会话释放后以未取消上下文重新执行可正常完成
        cancelled.set(false)
        val ok = resolver.table(catalog)
        assertEquals(2, ok.entries.size)
    }

    @Test
    fun legacyTableInStages_stage1SymbolDependsOnStage2JointGroup_matchesColdScan() {
        // 联合组 J(A, B)：A 与 B 单独按包名均存在歧义，仅联合求解可唯一确定 A=com.jg.Base, B=com.jg.Sub
        val jA = ClassSymbol("jg.a", ClassQuery(packagePrefix = "com.jg"))
        val jB = ClassSymbol("jg.b", ClassQuery(packagePrefix = "com.jg"))
        // 阶段一普通符号 X 依赖阶段二联合组成员 jA
        val symX = MethodSymbol("m.x", MethodQuery(owner = TypeRef.Of(jA), shape = MethodShape(strings = listOf("x_anchor"))))
        val jg = JointGroup(
            "jg_ab",
            listOf(jA, jB),
            listOf(JointConstraint.SubtypeOf(jB, jA), JointConstraint.DistinctTargets(jA, jB)),
        )
        val catalog = Catalog(
            symbols = listOf(symX, jA, jB),
            jointGroups = listOf(jg),
        )
        val src = CountingSource(
            listOf(
                SimpleClass("com.jg.Base", methods = listOf(SimpleMethod("com.jg.Base", "runX", strings = setOf("x_anchor")))),
                SimpleClass("com.jg.Sub", superName = "com.jg.Base"),
            ),
        )

        val cold = SymbolResolver(src, 1L).table(catalog)
        assertEquals(Resolved.Method("com.jg.Base", "runX", emptyList(), "void"), cold.entries["m.x"])

        val stagesEmitted = ArrayList<SymbolTable>()
        val stagedFull = SymbolResolver(src, 1L)
            .withJointGroups(listOf(jg))
            .tableInStages(
                stages = listOf(listOf(symX), listOf(jA, jB)),
                onStage = { stagesEmitted += it },
            )
        assertEquals("旧分阶段入口必须将依赖闭包中的联合组前置消歧，阶段一即可成功解析 m.x", cold.entries["m.x"], stagesEmitted.single().entries["m.x"])
        assertEquals("最终结果必须与完整冷扫完全等价", cold.entries, stagedFull.entries)
        assertTrue("不得出现任何遗漏或误缓存失败", stagedFull.missing.isEmpty())
    }
}
