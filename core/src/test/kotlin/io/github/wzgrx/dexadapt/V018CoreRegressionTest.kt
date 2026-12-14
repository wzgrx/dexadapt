package io.github.wzgrx.dexadapt

import io.github.wzgrx.dexadapt.audit.AuditEngine
import io.github.wzgrx.dexadapt.audit.AuditPolicy
import io.github.wzgrx.dexadapt.audit.AuditVerdict
import io.github.wzgrx.dexadapt.codegen.Accessors
import io.github.wzgrx.dexadapt.matrix.Build
import io.github.wzgrx.dexadapt.matrix.Matrix
import io.github.wzgrx.dexadapt.resolve.CallRef
import io.github.wzgrx.dexadapt.resolve.ClassView
import io.github.wzgrx.dexadapt.resolve.Confidence
import io.github.wzgrx.dexadapt.resolve.MarginReport
import io.github.wzgrx.dexadapt.resolve.MethodView
import io.github.wzgrx.dexadapt.resolve.QueryHelpers
import io.github.wzgrx.dexadapt.resolve.ResolutionFunnel
import io.github.wzgrx.dexadapt.resolve.SymbolGraph
import io.github.wzgrx.dexadapt.resolve.SymbolMargin
import io.github.wzgrx.dexadapt.resolve.SymbolResolver
import io.github.wzgrx.dexadapt.resolve.SymbolSource
import io.github.wzgrx.dexadapt.spec.Fingerprints
import io.github.wzgrx.dexadapt.spec.SpecLint
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.util.concurrent.CancellationException
import java.util.concurrent.atomic.AtomicBoolean

class V018CoreRegressionTest {
    @Test
    fun `DA-2 P0-03 cyclic TypeRef OneOf and deep chains report structured problems without StackOverflowError`() {
        val mutableOptions = arrayListOf<TypeRef>(TypeRef.Any)
        val cyclic = TypeRef.OneOf(mutableOptions)
        mutableOptions.add(cyclic)
        val sym = MethodSymbol("m.cyclic", MethodQuery(shape = MethodShape(returns = cyclic)))

        val problems = SymbolGraph.problems(listOf(sym))
        assertTrue("循环 TypeRef 必须报结构化错误而非栈溢出: $problems", problems.any { "cyclic" in it || "循环" in it })

        // 构造 600 层合法线性依赖链，迭代 DFS 与拓扑分层不得栈溢出
        val chain = ArrayList<Symbol>(600)
        var prev: ClassSymbol? = null
        for (i in 0 until 600) {
            val cur = ClassSymbol(
                "chain.c$i",
                if (prev == null) ClassQuery(name = "pkg.Root") else ClassQuery(superclass = TypeRef.Of(prev)),
            )
            chain += cur
            prev = cur
        }
        assertTrue(SymbolGraph.problems(chain).isEmpty())
        val levels = SymbolGraph.topologicalLevels(chain)
        assertEquals(600, levels.size)
        assertEquals("chain.c0", levels.first().single().id)
        assertEquals("chain.c599", levels.last().single().id)
    }

    @Test
    fun `ScanTiming propagates CE and VME while ScanContext cancels resolver cooperatively including negative nanoTime deadline`() {
        val cancelTiming = ScanTiming(emit = { throw CancellationException("stop") })
        assertThrows(CancellationException::class.java) {
            cancelTiming.record("stage", 1L, 0L)
        }
        val vmeTiming = ScanTiming(emit = { throw OutOfMemoryError("oom") })
        assertThrows(OutOfMemoryError::class.java) {
            vmeTiming.record("stage", 1L, 0L)
        }
        // 负单调时钟下的截止时间差值比较（不因负值回绕误判）
        var clock = -100L
        val ctx = ScanContext(
            timing = ScanTiming(clock = { clock }),
            runId = "run-neg",
            deadlineNanos = -50L,
        )
        ctx.checkCancelled() // -100 - (-50) = -50 < 0，未超时
        clock = -50L
        assertThrows(CancellationException::class.java) { ctx.checkCancelled() }

        // SymbolResolver.withContext 响应协作取消
        val cancelled = AtomicBoolean(true)
        val dummySource = object : SymbolSource {
            override val dexSha256 = "0".repeat(64)
            override fun methodsUsingString(s: String) = emptyList<MethodView>()
            override fun classByName(name: String): ClassView? = null
            override fun classesInPackage(packagePrefix: String) = emptySequence<ClassView>()
            override fun classesInExactPackage(pkg: String) = emptySequence<ClassView>()
            override fun candidateClasses(q: ClassQuery, typeName: (TypeRef) -> String) = emptySequence<ClassView>()
        }
        val resolver = SymbolResolver(dummySource, 1).withContext(ScanContext(isCancelled = cancelled::get))
        assertThrows(CancellationException::class.java) {
            val _ = resolver.table(Catalog(listOf(ClassSymbol("a", ClassQuery(name = "com.A")))))
        }
    }

    @Test
    fun `AuditEngine serializes field collisions with kind discriminator, enforces strict set conservation, and handles 0 matches`() {
        val f1 = FieldSymbol("f.one", FieldQuery(owner = TypeRef.Exact("a.A")))
        val f2 = FieldSymbol("f.two", FieldQuery(owner = TypeRef.Exact("a.A")))
        val mMissing = MethodSymbol("m.miss", MethodQuery(owner = TypeRef.Exact("a.A")))
        val catalog = Catalog(listOf(f1, f2, mMissing))
        val targetField = Resolved.Field("a.A", "x", "java.lang.String")
        val table = SymbolTable(
            versionCode = 10,
            dexSha256 = "a".repeat(64),
            entries = mapOf("f.one" to targetField, "f.two" to targetField),
            missing = mapOf("m.miss" to "0 matches"),
            collisions = listOf(Collision(targetField, listOf("f.one", "f.two"), sameGroup = true)),
            diagnostics = mapOf(
                "m.miss" to ResolutionFunnel("m.miss", status = "no_match", confidence = Confidence.UNRESOLVED, summary = "0 matches"),
            ),
        )
        val build = AuditEngine.evaluateBuild(catalog, table, "v10", "CN_10", "cn", "com.demo", "1.0")
        assertTrue(build.fourStateConserved)
        assertEquals("0 matches 不得归类为歧义", 0, build.ambiguous)
        assertEquals(1, build.missing)
        assertEquals(AuditVerdict.HOLD_UPGRADE, build.verdict)

        val report = AuditEngine.summarize(catalog, listOf(build))
        val json = report.toJson()
        assertTrue("应使用 kind 作为多态判别字段以兼容 Resolved.Field.type", "\"kind\"" in json)
        val roundTripped = AuditEngine.fromJson(json)
        assertEquals(1, roundTripped.totalCollisions)
        assertEquals(targetField, roundTripped.builds.single().collisions.single().target)

        // 破坏四态互斥（同 ID 同时出现在 entries 与 absent，且遗漏 f.two）必须被集合级四态守恒检出
        val brokenTable = SymbolTable(
            versionCode = 10,
            dexSha256 = "a".repeat(64),
            entries = mapOf("f.one" to targetField),
            missing = mapOf("m.miss" to "no match"),
            absent = listOf("f.one"),
        )
        val brokenBuild = AuditEngine.evaluateBuild(catalog, brokenTable, "v10", "CN_10", "cn", "com.demo", "1.0")
        assertFalse("重复归类并遗漏符号时 fourStateConserved 必须为 false", brokenBuild.fourStateConserved)
        assertEquals(AuditVerdict.HOLD_UPGRADE, brokenBuild.verdict)

        // AuditPolicy 非法范围校验
        assertThrows(IllegalArgumentException::class.java) { AuditPolicy(minCoveragePct = 101) }
        assertThrows(IllegalArgumentException::class.java) { AuditPolicy(minCoveragePct = 50, holdBelowCoveragePct = 60) }
    }

    @Test
    fun `Accessors removes bare runCatching, deduplicates derived names, escapes strings, and handles Android generics`() {
        val c1 = ClassSymbol("feed.item", ClassQuery(name = "com.demo.Item"))
        val c2 = ClassSymbol("feed.itemOrNull", ClassQuery(name = "com.demo.Item2"))
        val c3 = ClassSymbol("ids.token", ClassQuery(name = "com.demo.Token"))
        val c4 = ClassSymbol("Feed.alt", ClassQuery(name = "com.demo.Alt"))
        val mDollar = MethodSymbol("feed.pay\$ok", MethodQuery(owner = TypeRef.Of(c1), shape = MethodShape(returns = TypeRef.Exact("android.widget.ArrayAdapter"))))
        val catalog = Catalog(listOf(c1, c2, c3, c4, mDollar))
        val code = Accessors.kotlin(catalog, Accessors.Options("com.mod"))

        assertFalse("生成访问器不得含裸 runCatching", "runCatching" in code)
        assertTrue("生成访问器必须显式透传 CancellationException", "catch (e: CancellationException) { throw e }" in code)
        assertEquals("Any?", Accessors.kotlinType(TypeRef.Exact("android.widget.ArrayAdapter")))
        assertEquals("Any?", Accessors.kotlinType(TypeRef.Exact("android.util.SparseArray")))
        assertEquals("android.widget.TextView?", Accessors.kotlinType(TypeRef.Exact("android.widget.TextView")))
        assertTrue("符号 ID 中的美元符必须转义", "\"feed.pay\\\$ok\"" in code)
        assertTrue("Feed 与 feed 内部类不得重名: $code", "inner class Feed2 {" in code)
        assertTrue("itemOrNull 派生名冲突必须消歧: $code", "fun itemOrNull2" in code || "val itemOrNull2" in code)
    }

    @Test
    fun `Matrix aligns drift across package and channel, escapes summary XSS, and includes multiEntries and notApplicable`() {
        val b1 = Build("CN_100", "cn", 100L, "1.0", "com.app.a", "hash1")
        val b2 = Build("CN_100", "cn", 100L, "1.0", "com.app.a", "hash2")
        val bOtherPkg = Build("CN_200", "cn", 200L, "2.0", "com.app.b", "hash3")
        val t1 = SymbolTable(
            100L, "hash1",
            entries = mapOf("s1" to Resolved.Class("a.Old")),
            multiEntries = mapOf("m1" to listOf(Resolved.Class("a.M1"))),
            notApplicable = setOf("na1"),
        )
        val t2 = SymbolTable(
            100L, "hash2",
            entries = mapOf("s1" to Resolved.Class("a.New")),
            multiEntries = mapOf("m1" to listOf(Resolved.Class("a.M1"), Resolved.Class("a.M2"))),
            notApplicable = setOf("na1"),
        )
        val t3 = SymbolTable(200L, "hash3", entries = mapOf("s1" to Resolved.Class("b.Other")))
        val tables = linkedMapOf(b1 to t1, b2 to t2, bOtherPkg to t3)
        val margins = linkedMapOf(
            b1 to listOf(SymbolMargin("s1", listOf(SymbolMargin.Drop("params", 5)))),
            b2 to listOf(SymbolMargin("s1", listOf(SymbolMargin.Drop("strings[x]", 5)))),
        )
        val md = Matrix.renderByBuild(tables, margins)
        val html = Matrix.htmlByBuild(tables, margins)
        assertTrue("矩阵必须包含 multiEntries 行", "m1" in md && "m1" in html)
        assertTrue("HTML 热力图必须包含 notApplicable 行及不适用提示", "na1" in html && "这个构建不适用" in html)
        assertTrue("Markdown 符号总数必须计入 entries + multiEntries + notApplicable", "共 3 个符号。" in md)

        // XSS payload in build label / id must be escaped inside <summary> (Markdown) and HTML
        val xssBuild1 = Build("CN_1", "cn<script>x()</script>", 1L, "1.0", "com.x", "h1")
        val xssBuild2 = Build("CN_2", "cn<script>x()</script>", 2L, "2.0", "com.x", "h2")
        val xssTables = linkedMapOf(
            xssBuild1 to SymbolTable(1L, "h1", mapOf("s" to Resolved.Class("a.A")), missing = mapOf("miss" to "no match")),
            xssBuild2 to SymbolTable(2L, "h2", mapOf("s" to Resolved.Class("a.B"))),
        )
        val xssMd = Matrix.renderByBuild(xssTables, emptyMap())
        val xssHtml = Matrix.htmlByBuild(xssTables, emptyMap())
        assertFalse("<script>x()</script>" in xssMd)
        assertTrue("&lt;script&gt;x()&lt;/script&gt;" in xssMd)
        assertFalse("<script>x()</script>" in xssHtml)
        assertTrue("&lt;script&gt;x()&lt;/script&gt;" in xssHtml)
    }

    @Test
    fun `Fingerprints separates CONTAINS strings, maps CONST_4 to const_slash_4, and preserves comments inside strings`() {
        val src = """
            internal val sampleFingerprint = fingerprint {
                // url comment
                strings("https://example.com/a//b", "exact_token")
                opcodes(Opcode.CONST_4, Opcode.INVOKE_VIRTUAL_RANGE)
                custom { _, _ -> true }
            }
            internal val containsFp = fingerprint {
                string("partial_part", StringComparisonType.CONTAINS)
            }
        """.trimIndent()
        val imported = Fingerprints.import(src, Fingerprints.Format.REVANCED, "grp")
        assertEquals(2, imported.symbols.size)
        val first = imported.symbols[0]
        assertTrue("https://example.com/a//b" in first.query.shape.strings)
        assertTrue("const/4" in first.query.shape.opcodes)
        assertTrue("invoke-virtual/range" in first.query.shape.opcodes)

        val second = imported.symbols[1]
        assertTrue("CONTAINS 不可误入精确 strings", second.query.shape.strings.isEmpty())
        assertTrue("CONTAINS 必须映射为 stringContains", "partial_part" in second.query.shape.stringContains)
    }

    @Test
    fun `misc core P2 hardening guards Regex, HostIdentity order, CallRef, uniqueBest, SymbolMargin and SpecLint`() {
        assertThrows(IllegalArgumentException::class.java) { ValueRule.Matches("[unclosed") }

        val h1 = HostIdentity.installation("com.demo", File("/base.apk"), listOf(File("/b.apk"), File("/a.apk")), 100L)
        val h2 = HostIdentity.installation("com.demo", File("/base.apk"), listOf(File("/a.apk"), File("/b.apk")), 100L)
        assertEquals(h1, h2)

        assertNull(CallRef.parse("a.B#foo#bar()void"))
        assertNotNull(CallRef.parse("a.B#foo(int)void"))

        assertThrows(IllegalArgumentException::class.java) {
            QueryHelpers.uniqueBest(listOf("a"), minScore = Double.NaN) { 1.0 }
        }
        assertNull(QueryHelpers.uniqueBest<String?>(listOf(null, "low"), minScore = 0.0) { if (it == null) 10.0 else 1.0 })

        // SymbolMargin: opcodes is anchor; mixed anchor+shape is NOT shapeOnly; MarginReport.forBuild resolves full identity
        val mixedMargin = SymbolMargin("m", listOf(SymbolMargin.Drop("opcodes", 5), SymbolMargin.Drop("params", 5)))
        assertFalse(mixedMargin.shapeOnly)
        val bA = Build("CN_1", "cn", 1L, "1.0", "com.a", "hashA")
        val bB = Build("CN_1", "cn", 1L, "1.0", "com.a", "hashB")
        val mReport = MarginReport.ofBuilds(
            "fp",
            linkedMapOf(
                bA to listOf(SymbolMargin("s", listOf(SymbolMargin.Drop("strings[a]", 3)))),
                bB to listOf(SymbolMargin("s", listOf(SymbolMargin.Drop("params", 9)))),
            ),
        )
        assertEquals(listOf("params→9"), mReport.forBuild(bB)["s"])

        // SpecLint field with isStatic constraint is NOT an empty query
        val staticField = FieldSymbol("f.s", FieldQuery(owner = TypeRef.Exact("a.A"), isStatic = true))
        val lintIssues = SpecLint.check(Catalog(listOf(staticField)))
        assertTrue("仅含 isStatic 的字段查询不应误报只有所属类: $lintIssues", lintIssues.none { "只有所属类" in it.message })
    }
}
