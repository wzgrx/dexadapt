package io.github.wzgrx.dexadapt

import io.github.wzgrx.dexadapt.audit.AuditEngine
import io.github.wzgrx.dexadapt.audit.AuditPolicy
import io.github.wzgrx.dexadapt.audit.AuditVerdict
import io.github.wzgrx.dexadapt.resolve.AccessFlag
import io.github.wzgrx.dexadapt.resolve.DexDigest
import io.github.wzgrx.dexadapt.resolve.FakeClass
import io.github.wzgrx.dexadapt.resolve.FakeField
import io.github.wzgrx.dexadapt.resolve.FakeMethod
import io.github.wzgrx.dexadapt.resolve.FakeSource
import io.github.wzgrx.dexadapt.resolve.MethodView
import io.github.wzgrx.dexadapt.resolve.MultiSource
import io.github.wzgrx.dexadapt.resolve.SymbolResolver
import io.github.wzgrx.dexadapt.resolve.SymbolSource
import io.github.wzgrx.dexadapt.resolve.forBuild
import io.github.wzgrx.dexadapt.resolve.packageOf
import io.github.wzgrx.dexadapt.spec.Spec
import io.github.wzgrx.dexadapt.spec.SpecLint
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class V015FeaturesTest {
    private class RichMethod(
        override val owner: String,
        override val name: String,
        override val params: List<String> = emptyList(),
        override val returns: String = "void",
        override val flags: Int = 0,
        override val strings: Set<String> = emptySet(),
        override val calls: Set<String> = emptySet(),
        override val fieldRefs: Set<String> = emptySet(),
        override val fieldReads: Set<String> = fieldRefs,
        override val fieldWrites: Set<String> = fieldRefs,
    ) : MethodView

    @Test
    fun `negative exclusions eliminate webClip and magicAd style collisions declaratively`() {
        val pf = FakeClass("com.mm.web.pf")
            .method("g", listOf("java.lang.String"), returns = "boolean", strings = setOf("setClipboardData", "clipboard.write"))
        val d7 = FakeClass("com.mm.web.d7")
            .method("g", listOf("java.lang.String"), returns = "boolean", strings = setOf("setClipboardData", "handleMPPageAction action=%s"))
        val yyP0 = FakeClass("yy.p0")
            .method("Uj", emptyList(), returns = "java.lang.String", strings = setOf("MagicAdBrandServiceFeatureService"))
        val yyG2 = FakeClass("yy.g2")
            .method("Uj", emptyList(), returns = "java.lang.String", strings = setOf("MagicAdBrandServiceFeatureService"))
            .method("tag", emptyList(), returns = "java.lang.String", strings = setOf("MagicBrandServiceFeatureService"))

        val src = FakeSource(listOf(pf, d7, yyP0, yyG2))
        val resolver = SymbolResolver(src, 3220)

        val clipWrite = MethodSymbol(
            "webClip.write.route",
            MethodQuery(
                packagePrefix = "com.mm.web",
                shape = MethodShape(
                    params = listOf(type("java.lang.String")),
                    returns = type("boolean"),
                    strings = listOf("setClipboardData"),
                    excludeStrings = listOf("handleMPPageAction action=%s"),
                ),
            ),
        )
        val pageAction = MethodSymbol(
            "webClip.pageAction.route",
            MethodQuery(
                packagePrefix = "com.mm.web",
                shape = MethodShape(
                    strings = listOf("setClipboardData"),
                    stringContains = listOf("handleMPPageAction"),
                ),
            ),
        )
        val magicAdCls = ClassSymbol(
            "oa.magicAdService.cls",
            ClassQuery(
                strings = listOf("MagicAdBrandServiceFeatureService"),
                excludeMethods = listOf(
                    MethodShape(
                        params = emptyList(),
                        returns = type("java.lang.String"),
                        strings = listOf("MagicBrandServiceFeatureService"),
                    ),
                ),
            ),
        )

        val table = resolver.table(listOf(clipWrite, pageAction, magicAdCls))
        assertTrue(table.missing.toString(), table.missing.isEmpty())
        assertTrue(table.collisions.isEmpty())
        assertEquals("com.mm.web.pf", (table.entries["webClip.write.route"] as Resolved.Method).owner)
        assertEquals("com.mm.web.d7", (table.entries["webClip.pageAction.route"] as Resolved.Method).owner)
        assertEquals("yy.p0", (table.entries["oa.magicAdService.cls"] as Resolved.Class).name)
    }

    @Test
    fun `excludeCalls, excludeCallsExact, excludeSuperclasses and flexible string modes work`() {
        val baseGood = FakeClass("app.BaseGood")
        val baseBad = FakeClass("app.BaseBad")
        val cGood = FakeClass("app.Good", superName = "app.BaseGood")
            .method("run", listOf("int", "java.lang.String"), returns = "boolean", flags = AccessFlag.PUBLIC, strings = setOf("prefix_alpha_1", "token_x"), calls = setOf("app.Helper#ok(int)void"))
        val cBad = FakeClass("app.Bad", superName = "app.BaseBad")
            .method("run", listOf("int", "java.lang.String"), returns = "boolean", flags = AccessFlag.PUBLIC, strings = setOf("prefix_alpha_2", "token_y"), calls = setOf("app.Helper#ok(int)void", "app.Helper#bad(java.lang.String)void"))
        val helper = FakeClass("app.Helper")
            .method("ok", listOf("int"), returns = "void")
            .method("bad", listOf("java.lang.String"), returns = "void")

        val src = FakeSource(listOf(baseGood, baseBad, cGood, cBad, helper))
        val resolver = SymbolResolver(src, 1)

        val goodCls = ClassSymbol(
            "t.goodCls",
            ClassQuery(
                stringPrefixes = listOf("prefix_alpha_"),
                excludeSuperclasses = listOf(type("app.BaseBad")),
            ),
        )
        assertEquals(Resolved.Class("app.Good"), resolver.resolve(goodCls).getOrThrow())

        val badHelper = MethodSymbol("t.badHelper", MethodQuery(owner = type("app.Helper"), shape = MethodShape(name = "bad")))
        val goodMethod = MethodSymbol(
            "t.goodMethod",
            MethodQuery(
                packagePrefix = "app",
                shape = MethodShape(
                    anyStrings = listOf("token_x", "token_y"),
                    paramCount = 2,
                    paramsAt = mapOf(1 to type("java.lang.String")),
                    requiredModifiers = AccessFlag.PUBLIC,
                    forbiddenModifiers = AccessFlag.STATIC,
                ),
                excludeCalls = listOf(badHelper),
                noFieldRefs = true,
            ),
        )
        assertEquals("app.Good", (resolver.resolve(goodMethod).getOrThrow() as Resolved.Method).owner)

        val goodByExcludeExact = MethodSymbol(
            "t.goodMethodExact",
            MethodQuery(
                packagePrefix = "app",
                shape = MethodShape(stringContains = listOf("alpha_")),
                excludeCallsExact = listOf("app.Helper#bad(java.lang.String)void"),
            ),
        )
        assertEquals("app.Good", (resolver.resolve(goodByExcludeExact).getOrThrow() as Resolved.Method).owner)
    }

    @Test
    fun `callsExact validates exact parameter and return descriptors including subclass fallback`() {
        val base = FakeClass("api.Base")
        val sub = FakeClass("api.Sub", superName = "api.Base")
        val host = FakeClass("app.Host")
            .method("m1", calls = setOf("api.Base#f(int)void"))
            .method("m2", calls = setOf("api.Base#f(java.lang.String)void"))
            .method("m3", calls = setOf("api.Base#f(int)boolean"))
            .method("m4", calls = setOf("api.Sub#g(int)long"))
        val src = FakeSource(listOf(base, sub, host))
        val r = SymbolResolver(src, 1)

        val qIntVoid = MethodSymbol("c.m1", MethodQuery(owner = type("app.Host"), callsExact = listOf("api.Base#f(int)void")))
        val qStrVoid = MethodSymbol("c.m2", MethodQuery(owner = type("app.Host"), callsExact = listOf("api.Base#f(java.lang.String)void")))
        val qIntBool = MethodSymbol("c.m3", MethodQuery(owner = type("app.Host"), callsExact = listOf("api.Base#f(int)boolean")))
        val qSubExact = MethodSymbol("c.m4", MethodQuery(owner = type("app.Host"), callsExact = listOf("api.Base#g(int)long")))
        val qSubWrongRet = MethodSymbol("c.m4bad", MethodQuery(owner = type("app.Host"), callsExact = listOf("api.Base#g(int)void")))

        assertEquals("m1", (r.resolve(qIntVoid).getOrThrow() as Resolved.Method).name)
        assertEquals("m2", (r.resolve(qStrVoid).getOrThrow() as Resolved.Method).name)
        assertEquals("m3", (r.resolve(qIntBool).getOrThrow() as Resolved.Method).name)
        assertEquals("m4", (r.resolve(qSubExact).getOrThrow() as Resolved.Method).name)
        assertTrue(r.resolve(qSubWrongRet).isFailure)
    }

    @Test
    fun `samePackageAs works correctly in default package without dots`() {
        assertEquals("", packageOf("a"))
        assertEquals("x.y", packageOf("x.y.Z"))
        val a = FakeClass("a").method("init", strings = setOf("anchor_root"))
        val b = FakeClass("b").field("flag", "boolean")
        val other = FakeClass("p.c").field("flag", "boolean")
        val src = FakeSource(listOf(a, b, other))
        val r = SymbolResolver(src, 1)

        val symA = ClassSymbol("root.a", ClassQuery(strings = listOf("anchor_root")))
        val symB = ClassSymbol("root.b", ClassQuery(samePackageAs = TypeRef.Of(symA), fieldNames = listOf("flag")))
        assertEquals(Resolved.Class("b"), r.resolve(symB).getOrThrow())
    }

    @Test
    fun `global collision hard blocker blocks undeclared cross-group collisions while allowing AliasSymbol`() {
        val c = FakeClass("app.Target").method("go", strings = setOf("S1", "S2"))
        val src = FakeSource(listOf(c))

        val g1 = MethodSymbol("groupA.entry", MethodQuery(shape = MethodShape(strings = listOf("S1"))))
        val g2 = MethodSymbol("groupB.entry", MethodQuery(shape = MethodShape(strings = listOf("S2"))))
        val alias = AliasSymbol("groupC.alias", g1)

        // 1. 跨组隐式撞车：默认 strictCollisions = true 直接硬阻断！
        val strictTable = SymbolResolver(src, 1).table(listOf(g1, g2))
        assertTrue(strictTable.entries.isEmpty())
        assertEquals(1, strictTable.collisions.size)
        assertFalse(strictTable.collisions.single().sameGroup)
        assertEquals(setOf("groupA.entry", "groupB.entry"), strictTable.missing.keys)
        assertTrue(strictTable.missing.getValue("groupA.entry").startsWith("collision:"))
        val lintIssues = SpecLint.check(Catalog(listOf(g1, g2)), strictTable, "v1")
        assertTrue(lintIssues.any { it.level == SpecLint.Level.ERROR && "跨组未声明碰撞" in it.message })

        // 2. 显式 AliasSymbol：合法共享目标，零碰撞、零错误！
        val aliasTable = SymbolResolver(src, 1).table(listOf(g1, alias))
        assertTrue(aliasTable.missing.toString(), aliasTable.missing.isEmpty())
        assertTrue(aliasTable.collisions.isEmpty())
        assertEquals(aliasTable.entries["groupA.entry"], aliasTable.entries["groupC.alias"])
        assertTrue(SpecLint.check(Catalog(listOf(g1, alias)), aliasTable, "v1").isEmpty())

        // 3. 显式 allowCollisionWith：允许共享
        val allowed = MethodSymbol("groupD.shared", MethodQuery(shape = MethodShape(strings = listOf("S2")))).allowCollisionWith("groupA.entry")
        val allowedTable = SymbolResolver(src, 1).table(listOf(g1, allowed))
        assertTrue(allowedTable.missing.isEmpty())
        assertTrue(allowedTable.collisions.isEmpty())

        // 4. 关闭 strictCollisions 时保留 entries，但仍记录 collisions 且 SpecLint 报错
        val nonStrict = SymbolResolver(src, 1).withStrictCollisions(false).table(listOf(g1, g2))
        assertEquals(2, nonStrict.entries.size)
        assertEquals(1, nonStrict.collisions.size)
    }

    @Test
    fun `resolution funnel reports stage drops, bottleneck, near misses and ambiguity diffs`() {
        val c = FakeClass("app.Service")
            .method("m1", listOf("int"), returns = "void", strings = setOf("common", "only_m1"), calls = setOf("a.X#foo()void"))
            .method("m2", listOf("int"), returns = "void", strings = setOf("common", "only_m2"), calls = setOf("a.X#bar()void"))
            .method("m3", listOf("java.lang.String"), returns = "void", strings = setOf("other"))
        val src = FakeSource(listOf(c))
        val r = SymbolResolver(src, 1)

        // 0 命中：能看到是哪个谓词把候选降到 0，以及近邻候选
        val zeroSym = MethodSymbol(
            "diag.zero",
            MethodQuery(
                owner = type("app.Service"),
                shape = MethodShape(params = listOf(type("int")), strings = listOf("common", "missing_tag")),
            ),
        )
        val zeroErr = r.resolve(zeroSym).exceptionOrNull() as SymbolResolver.Unresolved
        val zf = zeroErr.funnel
        assertNotNull(zf)
        assertEquals("no_match", zf!!.status)
        assertEquals("strings[\"missing_tag\"]", zf.bottleneckStage)
        assertEquals(2, zf.nearMisses.size)
        assertTrue(zeroErr.message!!, zeroErr.message!!.contains("dropped_by=strings[\"missing_tag\"]"))

        // 多命中歧义：自动给出候选区分特征
        val ambSym = MethodSymbol(
            "diag.amb",
            MethodQuery(owner = type("app.Service"), shape = MethodShape(params = listOf(type("int")), strings = listOf("common"))),
        )
        val ambErr = r.resolve(ambSym).exceptionOrNull() as SymbolResolver.Unresolved
        val af = ambErr.funnel
        assertNotNull(af)
        assertEquals("ambiguous", af!!.status)
        assertEquals(2, af.ambiguityDiffs.size)
        assertTrue(af.ambiguityDiffs.any { it.distinguishingFeatures.any { f -> "only_m1" in f } })
        assertTrue(af.ambiguityDiffs.any { it.distinguishingFeatures.any { f -> "only_m2" in f } })
    }

    @Test
    fun `channel scope, version range, hierarchy search, relational TypeRefs and field read-write separation`() {
        val parent = FakeClass("app.Parent")
            .field("state", "int")
            .method("baseOp", listOf("java.lang.String"), returns = "app.Payload", strings = setOf("base_op"))
        val payload = FakeClass("app.Payload").field("code", "int")
        val child = FakeClass("app.Child", superName = "app.Parent")
        child.methods += RichMethod(
            owner = "app.Child", name = "getState", returns = "int",
            fieldRefs = setOf("app.Parent#state"), fieldReads = setOf("app.Parent#state"), fieldWrites = emptySet(),
        )
        child.methods += RichMethod(
            owner = "app.Child", name = "setState", params = listOf("int"), returns = "void",
            fieldRefs = setOf("app.Parent#state"), fieldReads = emptySet(), fieldWrites = setOf("app.Parent#state"),
        )
        val src = FakeSource(listOf(parent, payload, child))

        val childCls = ClassSymbol("h.child", ClassQuery(name = "app.Child"))
        val stateField = FieldSymbol("h.state", FieldQuery(owner = TypeRef.Of(childCls), name = "state", searchHierarchy = true))
        val baseOp = MethodSymbol("h.baseOp", MethodQuery(owner = TypeRef.Of(childCls), shape = MethodShape(strings = listOf("base_op")), searchHierarchy = true))
        val payloadCls = ClassSymbol("h.payload", ClassQuery(name = null, superclass = null, hasAncestor = TypeRef.ReturnOf(baseOp), fieldNames = listOf("code")))
        val getter = MethodSymbol("h.getter", MethodQuery(owner = TypeRef.Of(childCls), readsFields = listOf(stateField)))
        val setter = MethodSymbol("h.setter", MethodQuery(owner = TypeRef.Of(childCls), writesFields = listOf(stateField)))
        val cnOnly = ClassSymbol("h.cnOnly", ClassQuery(name = "app.MissingInPlay")).channels("cn").versionRange(min = 3200, max = 3300)

        val playResolver = SymbolResolver.forBuild(src, versionCode = 3220, build = "PLAY_3220", channel = "play")
        val table = playResolver.table(listOf(childCls, stateField, baseOp, payloadCls, getter, setter, cnOnly))
        assertTrue(table.missing.toString(), table.missing.isEmpty())
        assertEquals(listOf("h.cnOnly"), table.absent)
        assertEquals("app.Payload", (table.entries["h.payload"] as Resolved.Class).name)
        assertEquals("getState", (table.entries["h.getter"] as Resolved.Method).name)
        assertEquals("setState", (table.entries["h.setter"] as Resolved.Method).name)

        // 超过 versionRange 也自动标 absent
        val oldCnTable = SymbolResolver.forBuild(src, versionCode = 3100, build = "CN_3100", channel = "cn").table(listOf(cnOnly))
        assertEquals(listOf("h.cnOnly"), oldCnTable.absent)
        assertTrue(oldCnTable.missing.isEmpty())
    }

    @Test
    fun `spec v3 yaml and json round trip preserves all v015 fields and deterministic fingerprint`() {
        val base = ClassSymbol("s.base", ClassQuery(name = "a.Base"))
        val m = MethodSymbol(
            "s.m",
            MethodQuery(
                owner = TypeRef.Of(base),
                shape = MethodShape(
                    anyStrings = listOf("a", "b"),
                    stringPrefixes = listOf("pre_"),
                    stringContains = listOf("mid"),
                    excludeStrings = listOf("bad"),
                    excludeStringContains = listOf("debug"),
                    paramCount = 2,
                    paramsAt = mapOf(0 to type("int")),
                    requiredModifiers = AccessFlag.PUBLIC,
                    forbiddenModifiers = AccessFlag.SYNTHETIC,
                ),
                excludeCallsExact = listOf("a.Bad#x()void"),
                noFieldRefs = true,
                searchHierarchy = true,
            ),
        ).channels("cn").versionRange(min = 100, max = 999)
        val a = AliasSymbol("s.aliasM", m)
        val c = ClassSymbol(
            "s.derived",
            ClassQuery(
                superclass = TypeRef.ReturnOf(m),
                excludeSuperclasses = listOf(type("a.Forbidden")),
                excludeStrings = listOf("legacy"),
                excludeMethods = listOf(MethodShape(name = "bad")),
                excludePackagePrefixes = listOf("legacy.pkg"),
            ),
        ).allowCollisionWith("s.other")

        val catalog = Catalog(listOf(base, m, a, c))
        val spec = Spec("com.demo", catalog)
        val encoded = spec.encode()
        assertEquals("3", encoded["dexadapt"]!!.toString())
        val roundYaml = Spec.fromYaml(spec.toYaml())
        val roundJson = Spec.fromJson(spec.toJson())
        assertEquals(catalog.fingerprint(), roundYaml.catalog.fingerprint())
        assertEquals(catalog.fingerprint(), roundJson.catalog.fingerprint())
        assertTrue(roundYaml.catalog.problems().isEmpty())
    }

    @Test
    fun `audit engine enforces four state conservation, collision gate, critical gate and renders reports`() {
        val c1 = FakeClass("app.Core").method("check", strings = setOf("anti_detect"))
        val c2 = FakeClass("app.Feat").method("dup", strings = setOf("dup_a", "dup_b"))
        val src = FakeSource(listOf(c1, c2))

        val ad = MethodSymbol("antiDetect.core", MethodQuery(shape = MethodShape(strings = listOf("anti_detect"))))
        val f1 = MethodSymbol("feat.a", MethodQuery(shape = MethodShape(strings = listOf("dup_a"))))
        val f2 = MethodSymbol("feat.b", MethodQuery(shape = MethodShape(strings = listOf("dup_b"))))
        val cnOnly = ClassSymbol("cn.only", ClassQuery(name = "app.NotInPlay")).absentInChannels("play")
        val catalog = Catalog(listOf(ad, f1, f2, cnOnly))

        val table = SymbolResolver.forBuild(src, 3220, "PLAY_3220", channel = "play").table(catalog.symbols)
        val policy = AuditPolicy(minCoveragePct = 85, criticalPrefixes = listOf("antiDetect."))
        val buildReport = AuditEngine.evaluateBuild(catalog, table, "Demo 1.0", "PLAY_3220", "play", policy = policy)
        assertTrue(buildReport.fourStateConserved)
        assertEquals(1, buildReport.resolved)
        assertEquals(2, buildReport.collided)
        assertEquals(1, buildReport.absent)
        assertEquals(0, buildReport.ambiguous)
        assertEquals(AuditVerdict.HOLD_UPGRADE, buildReport.verdict)

        val summary = AuditEngine.summarize(catalog, listOf(buildReport), policy)
        assertFalse(summary.passed)
        assertEquals(1, summary.totalCollisions)
        assertTrue(summary.toMarkdown().contains("碰撞明细"))
        assertTrue(summary.toJson().contains("\"verdict\": \"HOLD_UPGRADE\""))
    }

    @Test
    fun `MultiSource combines dexSha256 across all code splits`() {
        val base1 = FakeSource(listOf(FakeClass("a.A")))
        val base2 = FakeSource(listOf(FakeClass("b.B")))
        val s1 = object : SymbolSource by base1 {
            override val dexSha256 = "1".repeat(64)
        }
        val s2 = object : SymbolSource by base2 {
            override val dexSha256 = "2".repeat(64)
        }
        val multi = MultiSource(listOf(s1, s2))
        assertEquals(DexDigest.combine(listOf("1".repeat(64), "2".repeat(64))), multi.dexSha256)
        assertNotEquals(s1.dexSha256, multi.dexSha256)
    }
}
