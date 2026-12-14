package io.github.wzgrx.dexadapt

import io.github.wzgrx.dexadapt.audit.AuditEngine
import io.github.wzgrx.dexadapt.audit.AuditPolicy
import io.github.wzgrx.dexadapt.audit.AuditVerdict
import io.github.wzgrx.dexadapt.resolve.AccessFlag
import io.github.wzgrx.dexadapt.resolve.ClassView
import io.github.wzgrx.dexadapt.resolve.FakeClass
import io.github.wzgrx.dexadapt.resolve.FakeField
import io.github.wzgrx.dexadapt.resolve.FakeSource
import io.github.wzgrx.dexadapt.resolve.FieldView
import io.github.wzgrx.dexadapt.resolve.JointSolver
import io.github.wzgrx.dexadapt.resolve.MethodView
import io.github.wzgrx.dexadapt.resolve.R8MergeDetector
import io.github.wzgrx.dexadapt.resolve.SymbolResolver
import io.github.wzgrx.dexadapt.resolve.SymbolSource
import io.github.wzgrx.dexadapt.spec.Spec
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Astra 审查修复与第二轮核心增强回归单测（`:core`）：
 * 覆盖 P1-1～P1-10、P1-S3、P2-1、P2-2、DA-2.4（`nativeSymbols` + `AuditEngine`）与 DA-2.6（`R8MergeDetector` + `deoptimizeCallers`）。
 */
class AstraHardeningCoreTest {
    private class RichMethodView(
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
        override val opcodes: List<String> = emptyList(),
    ) : MethodView

    private class RichClassView(
        override val name: String,
        override val superName: String? = "java.lang.Object",
        override val interfaces: List<String> = emptyList(),
        override val flags: Int = 0,
        override val fields: List<FieldView> = emptyList(),
        override val methods: List<MethodView> = emptyList(),
    ) : ClassView

    @Test
    fun `P1-1 耦合组回滚计算到不动点 跨组依赖级联回滚后第二组完整回滚`() {
        val src = FakeSource(
            listOf(
                FakeClass("p.B").method("mb", strings = setOf("tagB")),
                FakeClass("p.C").method("mc", strings = setOf("tagC")),
                FakeClass("p.D").method("md", strings = setOf("tagD")),
            ),
        )
        val symA = ClassSymbol("g.a", ClassQuery(strings = listOf("missingA")))
        val symB = ClassSymbol("g.b", ClassQuery(strings = listOf("tagB")))
        // C 依赖 B（samePackageAs B）
        val symC = ClassSymbol("g.c", ClassQuery(strings = listOf("tagC"), samePackageAs = TypeRef.Of(symB)))
        val symD = ClassSymbol("g.d", ClassQuery(strings = listOf("tagD")))

        val catalog = Catalog(
            symbols = listOf(symA, symB, symC, symD),
            coupledGroups = listOf(
                CoupledGroup("G1", listOf("g.a", "g.b")),
                CoupledGroup("G2", listOf("g.c", "g.d")),
            ),
        )
        val table = SymbolResolver(src, 1L).table(catalog)
        assertTrue("G1/G2 应全部回滚，不可残留 g.d: ${table.entries}", table.entries.isEmpty())
        assertTrue("g.b" in table.missing)
        assertTrue("g.c" in table.missing)
        assertTrue("g.d" in table.missing)
    }

    @Test
    fun `P1-2 单符号耦合回滚后依赖它的 MultiSymbol 同步级联移除`() {
        val src = FakeSource(
            listOf(
                FakeClass("p.B")
                    .method("m1", strings = setOf("tagB", "multi"))
                    .method("m2", strings = setOf("multi")),
            ),
        )
        val symA = ClassSymbol("g.a", ClassQuery(strings = listOf("missingA")))
        val symB = ClassSymbol("g.b", ClassQuery(strings = listOf("tagB")))
        val multiM = MultiMethodSymbol("g.multiM", MethodQuery(owner = TypeRef.Of(symB), shape = MethodShape(strings = listOf("multi"))))

        val catalog = Catalog(
            symbols = listOf(symA, symB),
            coupledGroups = listOf(CoupledGroup("G1", listOf("g.a", "g.b"))),
            multiSymbols = listOf(multiM),
        )
        val table = SymbolResolver(src, 1L).table(catalog)
        assertFalse("g.b" in table.entries)
        assertFalse("依赖已回滚类 g.b 的 MultiSymbol 不可残留", "g.multiM" in table.multiEntries)
        assertTrue("g.multiM" in table.missing)
    }

    @Test
    fun `P1-3 联合求解组自动按依赖拓扑排序 与声明顺序无关`() {
        val src = FakeSource(
            listOf(
                FakeClass("pkg1.A1")
                    .field("f1", "int")
                    .field("f2", "int")
                    .method("m", strings = setOf("aMark"), fieldRefs = setOf("pkg1.A1#f1")),
                FakeClass("pkg1.B").method("b", strings = setOf("bMark")),
                FakeClass("pkg2.A2")
                    .field("f1", "int")
                    .method("m", strings = setOf("aMark")),
            ),
        )
        val symA = ClassSymbol("j.a", ClassQuery(strings = listOf("aMark")))
        val symB = ClassSymbol("j.b", ClassQuery(strings = listOf("bMark")))
        val symF = FieldSymbol("j.f", FieldQuery(owner = TypeRef.Of(symA), type = TypeRef.Exact("int")))
        val symM = MethodSymbol("j.m", MethodQuery(owner = TypeRef.Of(symA), shape = MethodShape(strings = listOf("aMark"))))

        val g1 = JointGroup("g1", listOf(symA, symB), listOf(JointConstraint.SamePackage(symA, symB)))
        val g2 = JointGroup("g2", listOf(symF, symM), listOf(JointConstraint.UsesField(symM, symF)))

        // 刻意将依赖 g1 的 g2 声明在 g1 之前
        val tableReverse = SymbolResolver(src, 1L).table(
            Catalog(symbols = listOf(symA, symB, symF, symM), jointGroups = listOf(g2, g1)),
        )
        val tableForward = SymbolResolver(src, 1L).table(
            Catalog(symbols = listOf(symA, symB, symF, symM), jointGroups = listOf(g1, g2)),
        )
        assertEquals(Resolved.Class("pkg1.A1"), tableReverse.entries["j.a"])
        assertEquals(Resolved.Field("pkg1.A1", "f1", "int"), tableReverse.entries["j.f"])
        assertEquals(tableForward.entries, tableReverse.entries)
        assertTrue(tableReverse.missing.isEmpty())
    }

    @Test
    fun `P1-4 与 P2-2 tableInStages 保持联合求解 多匹配 置信度一致 且阶段诊断不污染最终快照`() {
        val src = FakeSource(
            listOf(
                FakeClass("pkg1.A1").method("m", strings = setOf("aMark", "multi")),
                FakeClass("pkg1.B").method("b", strings = setOf("bMark")),
                FakeClass("pkg2.A2").method("m", strings = setOf("aMark")),
            ),
        )
        val symA = ClassSymbol("s.a", ClassQuery(strings = listOf("aMark")))
        val symB = ClassSymbol("s.b", ClassQuery(strings = listOf("bMark")))
        val multiM = MultiMethodSymbol("s.ms", MethodQuery(owner = TypeRef.Of(symA), shape = MethodShape(strings = listOf("multi"))))
        val jg = JointGroup("jg", listOf(symA, symB), listOf(JointConstraint.SamePackage(symA, symB)))
        val cg = CoupledGroup("pair", listOf("s.a", "s.b"))

        val stagedResolver = SymbolResolver(src, 1L)
            .withJointGroups(listOf(jg))
            .withCoupledGroups(listOf(cg))
            .withMultiSymbols(listOf(multiM))
            .withConfidenceScores(true)

        val stageSnapshots = ArrayList<SymbolTable>()
        val stagedFinal = stagedResolver.tableInStages(
            stages = listOf(listOf(symA), listOf(symB)),
            onStage = { stageSnapshots += it },
        )

        val directFinal = SymbolResolver(src, 1L)
            .withConfidenceScores(true)
            .table(Catalog(listOf(symA, symB), coupledGroups = listOf(cg), multiSymbols = listOf(multiM), jointGroups = listOf(jg)))

        assertEquals(1, stageSnapshots.size)
        assertTrue(stageSnapshots[0].isStagedPartial)
        assertEquals(directFinal.entries, stagedFinal.entries)
        assertEquals(directFinal.multiEntries, stagedFinal.multiEntries)
        assertEquals(directFinal.confidenceScores, stagedFinal.confidenceScores)
        assertTrue(stagedFinal.missing.isEmpty())
        // 阶段 1 期间 s.a 因 s.b 未进入而临时记录 coupled_incomplete，阶段 2 全部成功后全局诊断不应残留过期失败
        assertNull(stagedResolver.lastDiagnostic("s.a"))
    }

    @Test
    fun `P1-5 提前调用 resolve 后再调用 table(catalog) 仍完整生效 coupledGroups multiSymbols 与 jointGroups`() {
        val src = FakeSource(
            listOf(
                FakeClass("pkg1.A1").method("m", strings = setOf("aMark", "multi")),
                FakeClass("pkg1.B").method("b", strings = setOf("bMark")),
                FakeClass("pkg2.A2").method("m", strings = setOf("aMark")),
            ),
        )
        val symA = ClassSymbol("c.a", ClassQuery(strings = listOf("aMark")))
        val symB = ClassSymbol("c.b", ClassQuery(strings = listOf("bMark")))
        val multiM = MultiMethodSymbol("c.ms", MethodQuery(owner = TypeRef.Of(symA), shape = MethodShape(strings = listOf("multi"))))
        val jg = JointGroup("jg", listOf(symA, symB), listOf(JointConstraint.SamePackage(symA, symB)))
        val catalog = Catalog(listOf(symA, symB), multiSymbols = listOf(multiM), jointGroups = listOf(jg))

        val resolver = SymbolResolver(src, 1L)
        // 先单独 resolve(symA)，此时无联合组导致 symA 歧义失败写入 done
        assertTrue(resolver.resolve(symA).isFailure)
        // 再调用 table(catalog) 必须自动装载联合组与多命中符号并重解成功
        val table = resolver.table(catalog)
        assertEquals(Resolved.Class("pkg1.A1"), table.entries["c.a"])
        assertEquals(1, table.multiEntries["c.ms"]?.size)
        assertTrue(table.missing.isEmpty())
    }

    @Test
    fun `P1-6 Spec withSymbols 跨符号类型替换彻底清理旧类型字段与不兼容 pin`() {
        val target = ClassSymbol("a.target", ClassQuery(strings = listOf("t")))
        val oldAlias = AliasSymbol("a.x", target).channelScope(ChannelScope(channels = setOf("cn")))
        val ns = NativeSymbol("native.app", NativeQuery(library = "libapp.so", flutterSnapshotRequired = true))
        val original = Spec(
            app = "com.example.app",
            catalog = Catalog(listOf(target, oldAlias)),
            nativeSymbols = listOf(ns),
        )

        val newCls = ClassSymbol("a.x", ClassQuery(strings = listOf("newClass")))
        val replaced = original.withSymbols(listOf(newCls))
        val replacedSym = replaced.catalog.symbols.first { it.id == "a.x" }
        assertTrue("替换后必须变为 ClassSymbol 而非残留 AliasSymbol", replacedSym is ClassSymbol)
        assertEquals(setOf("cn"), replacedSym.channelScope.channels)
        assertEquals(1, replaced.nativeSymbols.size)

        // 再把 ClassSymbol（带 class pin）替换为 MethodSymbol
        val pinnedCls = ClassSymbol("a.y", ClassQuery(strings = listOf("y"))).pin("cn_1", Pin.Class("p.Y"))
        val spec2 = Spec("com.example.app", Catalog(listOf(target, pinnedCls)))
        val newMethod = MethodSymbol("a.y", MethodQuery(owner = TypeRef.Of(target), shape = MethodShape(strings = listOf("m"))))
        val replaced2 = spec2.withSymbols(listOf(newMethod))
        val sym2 = replaced2.catalog.symbols.first { it.id == "a.y" }
        assertTrue(sym2 is MethodSymbol)
        assertTrue("跨类型替换应清理不兼容的旧 Pin", sym2.pins.isEmpty())
    }

    @Test
    fun `P1-7 TypeRef OneOf 任一候选项存在或已解析即合法`() {
        val src = FakeSource(
            listOf(
                FakeClass("com.example.NewClass")
                    .field("flag", "boolean")
                    .method("run", params = listOf("com.example.NewClass"), strings = setOf("go")),
            ),
        )
        val missingCls = ClassSymbol("s.old", ClassQuery(strings = listOf("not_found")))
        val newCls = ClassSymbol("s.new", ClassQuery(strings = listOf("go")))
        val methodByExactOneOf = MethodSymbol(
            "s.m1",
            MethodQuery(
                owner = TypeRef.OneOf(listOf(TypeRef.Exact("com.example.OldClass"), TypeRef.Exact("com.example.NewClass"))),
                shape = MethodShape(strings = listOf("go")),
            ),
        )
        val methodBySymOneOf = MethodSymbol(
            "s.m2",
            MethodQuery(
                owner = TypeRef.OneOf(listOf(TypeRef.Of(missingCls), TypeRef.Of(newCls))),
                shape = MethodShape(
                    params = listOf(TypeRef.OneOf(listOf(TypeRef.Of(missingCls), TypeRef.Exact("com.example.NewClass")))),
                    strings = listOf("go"),
                ),
            ),
        )
        val fieldByOneOf = FieldSymbol(
            "s.f1",
            FieldQuery(owner = TypeRef.OneOf(listOf(TypeRef.Exact("com.example.OldClass"), TypeRef.Exact("com.example.NewClass"))), type = TypeRef.Exact("boolean")),
        )

        val resolver = SymbolResolver(src, 1L)
        assertEquals(Resolved.Method("com.example.NewClass", "run", listOf("com.example.NewClass"), "void"), resolver.resolve(methodByExactOneOf).getOrThrow())
        assertEquals(Resolved.Method("com.example.NewClass", "run", listOf("com.example.NewClass"), "void"), resolver.resolve(methodBySymOneOf).getOrThrow())
        assertEquals(Resolved.Field("com.example.NewClass", "flag", "boolean"), resolver.resolve(fieldByOneOf).getOrThrow())
    }

    @Test
    fun `P1-8 calls 与 callsExact 联合严格与子类重绑定回退不丢合法候选`() {
        val src = FakeSource(
            listOf(
                FakeClass("p.Base").method("f", strings = setOf("baseF")),
                FakeClass("p.Child", superName = "p.Base"),
                FakeClass("p.Host")
                    // M1 严格调用 Base#f 但不满足 callsExact
                    .method("m1", calls = setOf("p.Base#f()void"), strings = setOf("cand"))
                    // M2 通过 Child#f（R8 member rebinding）调用 Base#f 且满足 callsExact
                    .method("m2", calls = setOf("p.Child#f()void", "android.util.Log#d(java.lang.String)int"), strings = setOf("cand")),
            ),
        )
        val baseF = MethodSymbol("s.baseF", MethodQuery(shape = MethodShape(strings = listOf("baseF"))))
        val target = MethodSymbol(
            "s.target",
            MethodQuery(
                shape = MethodShape(strings = listOf("cand")),
                calls = listOf(baseF),
                callsExact = listOf("android.util.Log#d"),
            ),
        )
        val res = SymbolResolver(src, 1L).resolve(target).getOrThrow()
        assertEquals(Resolved.Method("p.Host", "m2", emptyList(), "void"), res)
    }

    @Test
    fun `P1-9 纯 calledBy 候选来源覆盖声明在父类的继承方法`() {
        val src = FakeSource(
            listOf(
                FakeClass("p.Base").method("inherited", params = listOf("int"), returns = "boolean"),
                FakeClass("p.Child", superName = "p.Base"),
                FakeClass("p.Caller").method(
                    "trigger",
                    strings = setOf("triggerMark"),
                    calls = setOf("p.Child#inherited(int)boolean"),
                ),
            ),
        )
        val callerSym = MethodSymbol("s.caller", MethodQuery(shape = MethodShape(strings = listOf("triggerMark"))))
        val targetSym = MethodSymbol(
            "s.inherited",
            MethodQuery(
                calledBy = listOf(callerSym),
                shape = MethodShape(params = listOf(TypeRef.Exact("int")), returns = TypeRef.Exact("boolean")),
            ),
        )
        val resolved = SymbolResolver(src, 1L).resolve(targetSym).getOrThrow()
        assertEquals(Resolved.Method("p.Base", "inherited", listOf("int"), "boolean"), resolved)
    }

    @Test
    fun `P1-10 diagnoseClass 同时指定消失的类名与多字符串时绝不误报 resolved`() {
        val src = FakeSource(
            listOf(
                FakeClass("p.Other").method("m", strings = setOf("s1", "s2")),
            ),
        )
        val sym = ClassSymbol("s.missingByName", ClassQuery(name = "p.OldGone", strings = listOf("s1", "s2")))
        val resolver = SymbolResolver(src, 1L)
        val table = resolver.table(listOf(sym))
        assertTrue("s.missingByName" in table.missing)
        val diag = table.diagnostics["s.missingByName"]
        assertNotNull(diag)
        assertEquals("no_match", diag?.status)
        assertTrue(diag?.bottleneckStage?.startsWith("name(") == true)
    }

    @Test
    fun `P1-S3 与 P2-1 JointSolver 自环约束不可绕过且多解差分准确绑定解编号`() {
        val c1 = FakeClass("p.C1").method("selfRec", calls = setOf("p.C1#selfRec()void"), strings = setOf("m"))
            .method("nonRec", calls = setOf("p.C1#selfRec()void"), strings = setOf("m"))
        val mSelf = MethodSymbol("m.self", MethodQuery(shape = MethodShape(strings = listOf("m"))))
        val cAnchor = ClassSymbol("c.anchor", ClassQuery(name = "p.C1"))

        // 1. 自环 DistinctTargets(a, a) 在 2 候选时也必须无解（不可用不同候选互相支持）
        val selfDistinct = JointGroup(
            "self_distinct",
            listOf(mSelf, cAnchor),
            listOf(JointConstraint.DistinctTargets(mSelf, mSelf)),
        )
        val outDistinct = JointSolver.solve(
            group = selfDistinct,
            domainsProvider = { sym ->
                if (sym.id == "m.self") c1.methods.map { JointSolver.Candidate.Mtd(it) }
                else listOf(JointSolver.Candidate.Cls(c1))
            },
            isSubclass = { a, b -> a == b },
            invokes = { a, b -> b.signature in a.calls },
        )
        assertTrue(outDistinct is JointSolver.Outcome.Failed)

        // 2. 自环 PairCalls(m, m) 仅保留真正自递归方法 selfRec
        val selfCalls = JointGroup(
            "self_calls",
            listOf(mSelf, cAnchor),
            listOf(JointConstraint.PairCalls(mSelf, mSelf)),
        )
        val outCalls = JointSolver.solve(
            group = selfCalls,
            domainsProvider = { sym ->
                if (sym.id == "m.self") c1.methods.map { JointSolver.Candidate.Mtd(it) }
                else listOf(JointSolver.Candidate.Cls(c1))
            },
            isSubclass = { a, b -> a == b },
            invokes = { a, b -> b.signature in a.calls },
        )
        assertTrue(outCalls is JointSolver.Outcome.Unique)
        assertEquals(
            Resolved.Method("p.C1", "selfRec", emptyList(), "void"),
            (outCalls as JointSolver.Outcome.Unique).assignment["m.self"],
        )

        // 3. 多解差分中若某成员在两解取值相同，必须携带两个真实解编号（solution#0 与 solution#1）而非错位
        val symX = ClassSymbol("j.x", ClassQuery(strings = listOf("x")))
        val symY = ClassSymbol("j.y", ClassQuery(strings = listOf("y")))
        val multiSolGroup = JointGroup(
            "multi",
            listOf(symX, symY),
            listOf(JointConstraint.SamePackage(symX, symY)),
        )
        val outMulti = JointSolver.solve(
            group = multiSolGroup,
            domainsProvider = { s ->
                if (s.id == "j.x") listOf(JointSolver.Candidate.Cls(FakeClass("p.X")))
                else listOf(JointSolver.Candidate.Cls(FakeClass("p.Y1")), JointSolver.Candidate.Cls(FakeClass("p.Y2")))
            },
            isSubclass = { a, b -> a == b },
            invokes = { _, _ -> false },
        )
        assertTrue(outMulti is JointSolver.Outcome.Failed)
        val xDiffs = (outMulti as JointSolver.Outcome.Failed).diffsByMember["j.x"].orEmpty()
        assertEquals(1, xDiffs.size)
        assertEquals(2, xDiffs[0].distinguishingFeatures.size)
        assertTrue(xDiffs[0].distinguishingFeatures[0].startsWith("solution#0:"))
        assertTrue(xDiffs[0].distinguishingFeatures[1].startsWith("solution#1:"))
    }

    @Test
    fun `DA-2-4 Spec nativeSymbols YAML 与 JSON 往返及 AuditEngine 原生门禁裁决`() {
        val sym = ClassSymbol("feat.a", ClassQuery(strings = listOf("hello")))
        val catalog = Catalog(listOf(sym))
        val fpBefore = catalog.fingerprint()
        val nativeSym = NativeSymbol(
            id = "flutter.app",
            query = NativeQuery(
                library = "libapp.so",
                abiMode = AbiMode.ALL_PRESENT,
                expectedMachine = "AARCH64",
                flutterSnapshotRequired = true,
                requiredSnapshotStrings = listOf("vip_status"),
                flutterInstructionPatterns = mapOf("checkVip" to "FD 7B ?? A9"),
            ),
        )
        val spec = Spec(app = "com.example.flutter", catalog = catalog, nativeSymbols = listOf(nativeSym))
        assertEquals("nativeSymbols 不得污染 Catalog.fingerprint", fpBefore, spec.catalog.fingerprint())

        val yaml = spec.toYaml()
        assertTrue(yaml.contains("dexadapt: 4"))
        assertTrue(yaml.contains("nativeSymbols:"))
        val parsed = Spec.fromYaml(yaml)
        assertEquals(1, parsed.nativeSymbols.size)
        assertEquals("flutter.app", parsed.nativeSymbols[0].id)
        assertEquals(AbiMode.ALL_PRESENT, parsed.nativeSymbols[0].query.abiMode)
        assertEquals("FD 7B ?? A9", parsed.nativeSymbols[0].query.flutterInstructionPatterns["checkVip"])

        // 无 nativeSymbols 时不写出 nativeSymbols 字段且保持旧版本
        val plainYaml = Spec(app = "com.example.plain", catalog = catalog).toYaml()
        assertFalse(plainYaml.contains("nativeSymbols"))

        // AuditEngine 门禁测试：原生失败默认阻断 HOLD_UPGRADE
        val okTable = SymbolTable(100L, "deadbeef", mapOf("feat.a" to Resolved.Class("p.A")))
        val failNative = NativeVerificationResult(
            resolved = emptyMap(),
            missing = mapOf("flutter.app" to "libapp.so missing"),
        )
        val holdBuild = AuditEngine.evaluateBuild(catalog, okTable, "v1", "cn_100", "cn", nativeResult = failNative)
        assertEquals(AuditVerdict.HOLD_UPGRADE, holdBuild.verdict)
        assertEquals(1, holdBuild.nativeTotal)
        assertEquals(0, holdBuild.nativeResolved)

        val allowBuild = AuditEngine.evaluateBuild(
            catalog,
            okTable,
            "v1",
            "cn_100",
            "cn",
            policy = AuditPolicy(requireNativeOk = false),
            nativeResult = failNative,
        )
        assertEquals(AuditVerdict.SAFE_UPGRADE, allowBuild.verdict)

        val okNative = NativeVerificationResult(
            resolved = mapOf(
                "flutter.app" to NativeResolved(
                    id = "flutter.app",
                    library = "libapp.so",
                    abi = "arm64-v8a",
                    flutterSnapshotHash = "0123456789abcdef0123456789abcdef",
                    resolvedOffsets = mapOf("checkVip" to 0x123456L),
                ),
            ),
        )
        val passBuild = AuditEngine.evaluateBuild(catalog, okTable, "v1", "cn_100", "cn", nativeResult = okNative)
        assertEquals(AuditVerdict.SAFE_UPGRADE, passBuild.verdict)
        assertEquals("0x123456", passBuild.nativeOffsets["flutter.app"]?.get("checkVip"))
        val md = AuditEngine.summarize(catalog, listOf(passBuild)).toMarkdown()
        assertTrue(md.contains("## 原生与 Flutter 符号校验"))
        assertTrue(md.contains("0x123456"))
    }

    @Test
    fun `DA-2-6 R8MergeDetector 结构识别与 SymbolResolver deoptimizeCallers 采集`() {
        // 1. 显式 $r8$classId
        val explicitMerged = RichClassView(
            name = "p.MergedExplicit",
            fields = listOf(FakeField("p.MergedExplicit", R8MergeDetector.CLASS_ID_FIELD, "int", AccessFlag.PUBLIC or AccessFlag.FINAL)),
        )
        assertTrue(R8MergeDetector.isHorizontallyMerged(explicitMerged))

        // 2. 二次混淆无 $r8$classId 名称：public final int + <init>(int) + packed-switch
        val obfMerged = RichClassView(
            name = "p.MergedObf",
            fields = listOf(FakeField("p.MergedObf", "a", "int", AccessFlag.PUBLIC or AccessFlag.FINAL)),
            methods = listOf(
                RichMethodView("p.MergedObf", "<init>", params = listOf("int"), fieldWrites = setOf("p.MergedObf#a")),
                RichMethodView("p.MergedObf", "run", opcodes = listOf("iget", "packed-switch", "return-void"), fieldReads = setOf("p.MergedObf#a")),
            ),
        )
        assertTrue(R8MergeDetector.isHorizontallyMerged(obfMerged))

        // 3. 普通类（无 switch）不应误判
        val normalCls = RichClassView(
            name = "p.Normal",
            fields = listOf(FakeField("p.Normal", "a", "int", AccessFlag.PUBLIC or AccessFlag.FINAL)),
            methods = listOf(
                RichMethodView("p.Normal", "<init>", params = listOf("int"), fieldWrites = setOf("p.Normal#a")),
                RichMethodView("p.Normal", "run", opcodes = listOf("return-void")),
            ),
        )
        assertFalse(R8MergeDetector.isHorizontallyMerged(normalCls))

        // 4. 歧义命中合并类时漏斗自动附带 r8MergedHint 提示，且 withInlineCallers 采集调用者签名
        val shortMethod = RichMethodView(
            owner = "p.Target",
            name = "isVip",
            returns = "boolean",
            flags = AccessFlag.FINAL,
            strings = setOf("vip_tag"),
            opcodes = listOf("const/4", "return"),
        )
        val targetClass = RichClassView("p.Target", methods = listOf(shortMethod))
        val mergedA = RichClassView(
            name = "p.M1",
            fields = listOf(FakeField("p.M1", R8MergeDetector.CLASS_ID_FIELD, "int", AccessFlag.PUBLIC or AccessFlag.FINAL)),
            methods = listOf(RichMethodView("p.M1", "go", strings = setOf("dup"))),
        )
        val mergedB = RichClassView(
            name = "p.M2",
            methods = listOf(RichMethodView("p.M2", "go", strings = setOf("dup"))),
        )
        val customSource = object : SymbolSource {
            private val all = listOf(targetClass, mergedA, mergedB)
            override val dexSha256 = "custom"
            override fun classByName(name: String): ClassView? = all.firstOrNull { it.name == name }
            override fun methodsUsingString(s: String): List<MethodView> = all.flatMap { it.methods }.filter { s in it.strings }
            override fun classesInPackage(packagePrefix: String): Sequence<ClassView> = all.asSequence()
            override fun classesInExactPackage(pkg: String): Sequence<ClassView> = all.asSequence()
            override fun candidateClasses(q: ClassQuery, typeName: (TypeRef) -> String): Sequence<ClassView> = all.asSequence()
            override fun callerSignaturesOf(calleeSignature: String, limit: Int): List<String> =
                if (calleeSignature == shortMethod.signature) listOf("p.Entry#check()void") else emptyList()
        }

        val dupSym = ClassSymbol("s.dup", ClassQuery(strings = listOf("dup")))
        val vipSym = MethodSymbol("s.vip", MethodQuery(shape = MethodShape(strings = listOf("vip_tag"))))
        val table = SymbolResolver(customSource, 1L).withInlineCallers(true).table(listOf(dupSym, vipSym))

        val dupDiag = table.diagnostics["s.dup"]
        assertNotNull(dupDiag)
        assertTrue(dupDiag?.r8MergedHint == true)
        assertTrue(dupDiag?.compactSummary()?.contains("mergedClassHint") == true)
        assertEquals(listOf("p.Entry#check()void"), table.deoptimizeCallers["s.vip"])
    }
}
