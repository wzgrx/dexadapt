package io.github.wzgrx.dexadapt

import io.github.wzgrx.dexadapt.audit.AuditEngine
import io.github.wzgrx.dexadapt.audit.AuditVerdict
import io.github.wzgrx.dexadapt.codegen.Accessors
import io.github.wzgrx.dexadapt.io.AtomicFiles
import io.github.wzgrx.dexadapt.matrix.Build
import io.github.wzgrx.dexadapt.resolve.AccessFlag
import io.github.wzgrx.dexadapt.resolve.CallRef
import io.github.wzgrx.dexadapt.resolve.ClassView
import io.github.wzgrx.dexadapt.resolve.FakeClass
import io.github.wzgrx.dexadapt.resolve.FakeField
import io.github.wzgrx.dexadapt.resolve.FakeMethod
import io.github.wzgrx.dexadapt.resolve.FakeSource
import io.github.wzgrx.dexadapt.resolve.FieldRef
import io.github.wzgrx.dexadapt.resolve.FieldView
import io.github.wzgrx.dexadapt.resolve.MarginReport
import io.github.wzgrx.dexadapt.resolve.MethodInstruction
import io.github.wzgrx.dexadapt.resolve.MethodView
import io.github.wzgrx.dexadapt.resolve.QueryHelpers
import io.github.wzgrx.dexadapt.resolve.SymbolMargin
import io.github.wzgrx.dexadapt.resolve.SymbolResolver
import io.github.wzgrx.dexadapt.resolve.SymbolSource
import io.github.wzgrx.dexadapt.resolve.forBuild
import io.github.wzgrx.dexadapt.spec.Fingerprints
import io.github.wzgrx.dexadapt.spec.Spec
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.util.concurrent.CancellationException

/**
 * DexAdapt v0.17.0 核心引擎综合单测：覆盖跨平台 AtomicFiles、官方引擎指纹、SymbolTable 增量字段、
 * P0 正确性止血（碰撞传递级联/VM Error 透传/R8 rebinding 对称/漏斗 Top-3/Spec v3&v4/Accessors）与全部新原语。
 */
class V017CoreEngineTest {
    @get:Rule
    val temp = TemporaryFolder()

    private class RichField(
        override val owner: String,
        override val name: String,
        override val type: String,
        override val flags: Int = 0,
        override val annotations: List<String> = emptyList(),
        override val constantValue: String? = null,
    ) : FieldView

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
        override val opcodes: List<String> = emptyList(),
        override val instructions: List<MethodInstruction> = emptyList(),
        override val numbers: Set<Long> = emptySet(),
        override val annotations: List<String> = emptyList(),
    ) : MethodView

    // ---- 1. AtomicFiles 跨平台与只读目标/符号链接安全 ----

    @Test
    fun `AtomicFiles 支持重复覆盖、fsync、Windows 只读目标并拒绝符号链接`() {
        val target = File(temp.root, "sub/data.json")
        AtomicFiles.writeText(target, """{"v":1}""", fsync = true)
        assertEquals("""{"v":1}""", target.readText())

        // 只读目标安全覆盖（兼容 Windows 只读文件）
        val _ = target.setReadOnly()
        AtomicFiles.writeBytes(target, """{"v":2}""".toByteArray(), fsync = false)
        assertEquals("""{"v":2}""", target.readText())

        // 无残留 .tmp 文件
        val parentFiles = target.parentFile.listFiles().orEmpty().map { it.name }
        assertEquals(listOf("data.json"), parentFiles)

        // moveReplace 替换既有文件
        val src = File(temp.root, "sub/staged.bin")
        src.writeBytes(byteArrayOf(1, 2, 3))
        AtomicFiles.moveReplace(src, target)
        assertFalse(src.exists())
        assertEquals(listOf<Byte>(1, 2, 3), target.readBytes().toList())

        // 若系统允许创建符号链接，验证严格拒绝写入符号链接目标
        val link = target.parentFile.toPath().resolve("link.json")
        val linkCreated = try {
            val _ = Files.createSymbolicLink(link, target.toPath())
            true
        } catch (_: Exception) {
            false
        }
        if (linkCreated) {
            assertThrows(IOException::class.java) {
                AtomicFiles.writeText(link, "blocked")
            }
        }
    }

    // ---- 2. DexAdaptEngine 与 Catalog 零破坏指纹体系 ----

    @Test
    fun `DexAdaptEngine 与 Catalog runtimeFingerprint 和 engineFingerprint 语义正确且零破坏`() {
        assertTrue(DexAdaptEngine.RESOLVER_EPOCH >= 17)
        assertTrue(DexAdaptEngine.BREAKING_EPOCH >= 1)
        assertTrue(DexAdaptEngine.RECALL_EPOCH >= 1)
        val digest = DexAdaptEngine.resolverDigest()
        assertTrue("digest=$digest", digest.matches(Regex("[0-9a-f]{16}")))

        val plain = Catalog(listOf(ClassSymbol("a.c", ClassQuery(strings = listOf("hello")))))
        val withBuildOverrides = Catalog(
            listOf(
                ClassSymbol("a.c", ClassQuery(strings = listOf("hello")))
                    .pin("CN_100", Pin.Class("p.A"))
                    .absentIn("PLAY_100"),
            ),
        )
        // 旧 fingerprint 依然随 pins/absentIn 变化（100% 向后兼容）
        assertNotEquals(plain.fingerprint(), withBuildOverrides.fingerprint())
        // runtimeFingerprint 剥离 pins/absentIn，增删已知版本钉子绝不击穿手机缓存
        assertEquals(plain.runtimeFingerprint(), withBuildOverrides.runtimeFingerprint())
        assertEquals(plain.fingerprint(), plain.runtimeFingerprint())

        // engineFingerprint 自动混入官方 resolverDigest 与可选 DexKit 版本
        val engBase = plain.engineFingerprint()
        val engWithOverrides = withBuildOverrides.engineFingerprint()
        val engWithKit = plain.engineFingerprint("2.3.1")
        assertEquals(engBase, engWithOverrides)
        assertNotEquals(plain.fingerprint(), engBase)
        assertNotEquals(engBase, engWithKit)
        assertTrue(DexAdaptEngine.engineStamp("2.3.1").contains(digest))
    }

    // ---- 3. SymbolTable 增量扩展与 isStagedPartial ----

    @Test
    fun `SymbolTable 新增可选字段默认不污染旧 JSON 且支持完整序列化往返`() {
        val minimal = SymbolTable(1, "0".repeat(64), mapOf("a.cls" to Resolved.Class("p.A")))
        val minJson = minimal.toJson()
        assertFalse("staged" in minJson)
        assertFalse("notApplicable" in minJson)
        assertFalse("dexProofs" in minJson)
        assertFalse("multiEntries" in minJson)
        assertFalse("confidenceScores" in minJson)
        assertFalse("engineEpoch" in minJson)
        assertFalse(minimal.isStagedPartial)

        // 旧表 partial=true 且 staged=null -> isStagedPartial 为 true
        val legacyPartial = minimal.copy(partial = true)
        assertTrue(legacyPartial.isStagedPartial)
        // 显式 staged=false 覆盖 partial 误用 -> isStagedPartial 为 false
        val fullWithOptionalMiss = minimal.copy(partial = true, staged = false)
        assertFalse(fullWithOptionalMiss.isStagedPartial)

        val rich = SymbolTable(
            versionCode = 2,
            dexSha256 = "1".repeat(64),
            entries = mapOf("a.cls" to Resolved.Class("p.A")),
            staged = true,
            notApplicable = setOf("play.only"),
            dexProofs = mapOf("a.cls" to DexProof("classes2.dex", "a".repeat(64))),
            multiEntries = mapOf("ad.hooks" to listOf(Resolved.Method("p.A", "m1", emptyList(), "void"))),
            confidenceScores = mapOf("a.cls" to 0.92),
            engineEpoch = DexAdaptEngine.RESOLVER_EPOCH,
        )
        assertTrue(rich.isStagedPartial)
        assertEquals(rich, SymbolTable.fromJson(rich.toJson()))
    }

    // ---- 4. P0: 碰撞 BFS 传递级联阻断 + AuditEngine 统计归类 ----

    @Test
    fun `碰撞触发 BFS 传递级联阻断下游方法和字段且 AuditEngine 精确归入 collided`() {
        val target = FakeClass("app.Shared")
            .field("flag", "boolean")
            .method("run", returns = "void", strings = setOf("S1", "S2"), fieldRefs = setOf("app.Shared#flag"))
            .method("caller", calls = setOf("app.Shared#run()void"))
        val src = FakeSource(listOf(target))

        val clsA = ClassSymbol("gA.cls", ClassQuery(strings = listOf("S1")))
        val clsB = ClassSymbol("gB.cls", ClassQuery(strings = listOf("S2")))
        // 下游多跳依赖 clsA：方法、字段、再下游调用方法、别名
        val fieldOnA = FieldSymbol("gA.flag", FieldQuery(owner = TypeRef.Of(clsA), type = type("boolean")))
        val methodOnA = MethodSymbol("gA.run", MethodQuery(owner = TypeRef.Of(clsA), usesFields = listOf(fieldOnA)))
        val downstreamCaller = MethodSymbol("gA.caller", MethodQuery(owner = TypeRef.Of(clsA), calls = listOf(methodOnA)))
        val aliasOfA = AliasSymbol("gA.alias", clsA)

        val catalog = Catalog(listOf(clsA, clsB, fieldOnA, methodOnA, downstreamCaller, aliasOfA))
        val table = SymbolResolver(src, 1).table(catalog.symbols)

        // 全部 6 个符号（主碰撞 2 + 传递级联 4）都不应残留在 entries
        assertTrue("entries 仍有污染残留: ${table.entries}", table.entries.isEmpty())
        assertEquals(setOf("gA.cls", "gB.cls", "gA.flag", "gA.run", "gA.caller", "gA.alias"), table.missing.keys)
        assertEquals("collision_cascade", table.diagnostics["gA.run"]?.status)
        assertEquals("collision_cascade", table.diagnostics["gA.caller"]?.status)
        assertEquals("collision_cascade", table.diagnostics["gA.flag"]?.status)

        val report = AuditEngine.evaluateBuild(catalog, table, "Demo", "CN_1", "cn")
        assertTrue(report.fourStateConserved)
        assertEquals(6, report.collided)
        assertEquals(0, report.missing)
        assertEquals(AuditVerdict.HOLD_UPGRADE, report.verdict)
    }

    // ---- 5. P0: 严禁吞噬 VirtualMachineError / CancellationException ----

    @Test
    fun `SymbolResolver 严禁吞噬 VirtualMachineError 与 CancellationException`() {
        val oomSource = object : SymbolSource by FakeSource(emptyList()) {
            override fun classByName(name: String): ClassView? = throw OutOfMemoryError("simulated OOM")
        }
        val cancelSource = object : SymbolSource by FakeSource(emptyList()) {
            override fun classByName(name: String): ClassView? = throw CancellationException("cancelled")
        }
        val sym = ClassSymbol("x.c", ClassQuery(name = "a.B"))

        assertThrows(OutOfMemoryError::class.java) {
            val _ = SymbolResolver(oomSource, 1).resolve(sym)
        }
        assertThrows(CancellationException::class.java) {
            val _ = SymbolResolver(cancelSource, 1).resolve(sym)
        }
    }

    // ---- 6. P0: calls / excludeCalls 对称支持 R8 member rebinding ----

    @Test
    fun `calls 与 excludeCalls 对称支持 R8 member rebinding 子类重绑定`() {
        val base = FakeClass("api.Base").method("act", listOf("int"), "void")
        val sub = FakeClass("api.Sub", superName = "api.Base")
        val host = FakeClass("app.Host")
            .method("good", strings = setOf("tag"), calls = setOf("api.Sub#act(int)void"))
            .method("bad", strings = setOf("tag"), calls = setOf("api.Sub#act(int)void", "api.Sub#forbid()void"))
        val baseWithForbid = FakeClass("api.Base")
            .method("act", listOf("int"), "void")
            .method("forbid", emptyList(), "void")
        val src = FakeSource(listOf(baseWithForbid, sub, host))
        val _ = base

        val baseCls = ClassSymbol("t.base", ClassQuery(name = "api.Base"))
        val actM = MethodSymbol("t.act", MethodQuery(owner = TypeRef.Of(baseCls), shape = MethodShape(name = "act")))
        val forbidM = MethodSymbol("t.forbid", MethodQuery(owner = TypeRef.Of(baseCls), shape = MethodShape(name = "forbid")))
        val targetM = MethodSymbol(
            "t.target",
            MethodQuery(
                owner = type("app.Host"),
                shape = MethodShape(strings = listOf("tag")),
                calls = listOf(actM),
                excludeCalls = listOf(forbidM),
            ),
        )
        val got = SymbolResolver(src, 1).resolve(targetM).getOrThrow() as Resolved.Method
        assertEquals("good", got.name)
    }

    // ---- 7. P0: diagnoseClass 复用候选不枚举整包、diagnoseMethod 补前缀/子串入口、nearMisses Top-3 排序、isAbsentInBuild ----

    @Test
    fun `diagnoseClass 复用候选不枚举整包且 nearMisses 按剩余谓词通过率排序`() {
        val pkgEnumerated = booleanArrayOf(false)
        val c1 = FakeClass("pkg.Best").field("f1", "int").field("f2", "boolean").method("m", strings = setOf("seed"))
        val c2 = FakeClass("pkg.Worst").method("m", strings = setOf("seed"))
        val baseSrc = FakeSource(listOf(c1, c2))
        val guardedSrc = object : SymbolSource by baseSrc {
            override fun classesInPackage(packagePrefix: String): Sequence<ClassView> {
                pkgEnumerated[0] = true
                return baseSrc.classesInPackage(packagePrefix)
            }
        }
        val sym = ClassSymbol(
            "d.cls",
            ClassQuery(
                packagePrefix = "pkg",
                strings = listOf("seed", "missing_tag"),
                fieldNames = listOf("f1", "f2"),
            ),
        )
        val err = SymbolResolver(guardedSrc, 1).resolve(sym).exceptionOrNull() as SymbolResolver.Unresolved
        assertFalse("零命中诊断不应退化为全包枚举", pkgEnumerated[0])
        val funnel = checkNotNull(err.funnel)
        assertEquals("strings[\"missing_tag\"]", funnel.bottleneckStage)
        assertEquals(2, funnel.nearMisses.size)
        // pkg.Best 满足了后续 f1/f2 两个谓词，必须排在 pkg.Worst 之前
        assertEquals("pkg.Best", funnel.nearMisses[0].candidate)
        assertEquals(listOf("strings[\"missing_tag\"]"), funnel.nearMisses[0].failedPredicates)
        assertEquals("pkg.Worst", funnel.nearMisses[1].candidate)
        assertTrue(funnel.nearMisses[1].failedPredicates.containsAll(listOf("strings[\"missing_tag\"]", "fieldName(f1)", "fieldName(f2)")))

        // diagnoseMethod 补齐 stringPrefixes 入口
        val mSrc = FakeSource(listOf(FakeClass("pkg.M").method("go", strings = setOf("pre_hello"))))
        val mSym = MethodSymbol("d.m", MethodQuery(shape = MethodShape(stringPrefixes = listOf("pre_"), paramCount = 3)))
        val mf = SymbolResolver(mSrc, 1).diagnose(mSym)
        assertEquals(1, mf.stages.first().remaining)
        assertEquals("paramCount=3", mf.bottleneckStage)

        // isAbsentInBuild 统一 helper
        val scoped = ClassSymbol("s.cn", ClassQuery(name = "a.A")).channels("cn").versionRange(min = 100, max = 200).absentIn("CN_150")
        assertTrue(SymbolResolver.isAbsentInBuild(scoped, buildId = "CN_150", channel = "cn", versionCode = 150))
        assertTrue(SymbolResolver.isAbsentInBuild(scoped, buildId = "PLAY_120", channel = "play", versionCode = 120))
        assertTrue(SymbolResolver.isAbsentInBuild(scoped, buildId = "CN_99", channel = "cn", versionCode = 99))
        assertFalse(SymbolResolver.isAbsentInBuild(scoped, buildId = "CN_120", channel = "cn", versionCode = 120))
    }

    // ---- 8. P0: Spec v3 遗漏修复、Spec v4 序列化往返、apps 多包名与 Accessors 修复 ----

    @Test
    fun `Spec 修复 v3 判定遗漏并支持 v4 全量往返与 apps 多包名`() {
        val baseM = MethodSymbol("g.m", MethodQuery(owner = type("a.A"), shape = MethodShape(name = "m")))
        val clsWithExcludeMethodV3 = ClassSymbol("g.c1", ClassQuery(excludeMethods = listOf(MethodShape(anyStrings = listOf("x", "y")))))
        assertEquals("3", Spec("com.app", Catalog(listOf(clsWithExcludeMethodV3))).encode()["dexadapt"].toString())

        val clsWithAncestorV3 = ClassSymbol("g.c2", ClassQuery(hasAncestor = TypeRef.ReturnOf(baseM)))
        assertEquals("3", Spec("com.app", Catalog(listOf(baseM, clsWithAncestorV3))).encode()["dexadapt"].toString())

        val clsWithExcludeSuperV3 = ClassSymbol("g.c3", ClassQuery(excludeSuperclasses = listOf(TypeRef.ReturnOf(baseM))))
        assertEquals("3", Spec("com.app", Catalog(listOf(baseM, clsWithExcludeSuperV3))).encode()["dexadapt"].toString())

        // v4 全量往返（含 apps、新 TypeRef、InstructionStep、usesResources、internal、coupled、multi、joint）
        val anchor = ClassSymbol("v4.anchor", ClassQuery(strings = listOf("s"), stringEndsWith = listOf("_end"), mergedClassHint = true)).internal()
        val m1 = MethodSymbol(
            "v4.m1",
            MethodQuery(
                owner = TypeRef.HierarchyOf(anchor),
                shape = MethodShape(
                    params = listOf(TypeRef.OneOf(listOf(TypeRef.Of(anchor), type("int"))), TypeRef.SubtypeOf(type("java.lang.CharSequence"))),
                    returns = TypeRef.OuterOf(anchor),
                    minOpcodes = 3,
                    maxOpcodes = 50,
                    includeSynthetic = true,
                    usesResources = listOf("id/feed_btn"),
                    instructionSteps = listOf(
                        InstructionStep(opcode = "const-string", string = "step1"),
                        InstructionStep(opcode = "invoke-", callExact = "a.B#c", maxGap = 2),
                    ),
                ),
            ),
        )
        val f1 = FieldSymbol("v4.f1", FieldQuery(owner = TypeRef.Of(anchor), readIn = listOf(m1), annotations = listOf("SerializedName"), constantValue = "42"))
        val multi = MultiMethodSymbol("v4.multi", MethodQuery(owner = TypeRef.Of(anchor)), minMatches = 1, maxMatches = 4)
        val coupled = CoupledGroup("v4.pair", listOf(m1.id, f1.id))
        val joint = JointGroup("v4.joint", listOf(anchor, m1), listOf(JointConstraint.MemberOf(anchor, m1, searchHierarchy = true)))

        val cat = Catalog(listOf(anchor, m1, f1), coupledGroups = listOf(coupled), multiSymbols = listOf(multi), jointGroups = listOf(joint))
        val spec = Spec("com.demo.cn", cat, apps = listOf("com.demo.cn", "com.demo.play"))
        assertEquals("4", spec.encode()["dexadapt"].toString())
        assertEquals(listOf("com.demo.cn", "com.demo.play"), spec.allApps)

        val roundYaml = Spec.fromYaml(spec.toYaml())
        val roundJson = Spec.fromJson(spec.toJson())
        assertEquals(cat.fingerprint(), roundYaml.catalog.fingerprint())
        assertEquals(cat.fingerprint(), roundJson.catalog.fingerprint())
        assertEquals(listOf("com.demo.cn", "com.demo.play"), roundYaml.apps)
        assertEquals(1, roundYaml.catalog.multiSymbols.size)
        assertEquals(1, roundYaml.catalog.coupledGroups.size)
        assertEquals(1, roundYaml.catalog.jointGroups.size)
        assertTrue(roundYaml.catalog.symbols.first { it.id == "v4.anchor" }.internal)
    }

    @Test
    fun `Accessors 静态方法无多余 receiver 且方法别名保留类型化签名、字段别名补 setXxx`() {
        val group = object : SymbolGroup("acc") {
            val hidden = anchorCls("hidden", ClassQuery(name = "a.Hidden"))
            val box = cls("box", ClassQuery(name = "a.Box"))
            val staticCalc = method(
                "calc",
                MethodQuery(owner = TypeRef.Of(box), shape = MethodShape(params = listOf(type("int")), returns = type("java.lang.String"), isStatic = true)),
            )
            val calcAlias = alias("calcAlias", staticCalc)
            val score = field("score", FieldQuery(owner = TypeRef.Of(box), type = type("int")))
            val scoreAlias = alias("scoreAlias", score)
        }
        // 默认选项保持旧版生成签名（静态方法保留 receiver: Any?）以零破坏兼容存量下游访问器
        val legacyCode = Accessors.kotlin(Catalog(group), Accessors.Options("demo.gen"))
        assertFalse(legacyCode.contains("val hidden:"))
        assertTrue(legacyCode, legacyCode.contains("fun calc(receiver: Any?, a0: Int): String? = call(\"acc.calc\", receiver, arrayOf<Any?>(a0)) as String?"))
        assertTrue(legacyCode, legacyCode.contains("fun calcAlias(receiver: Any?, a0: Int): String? = call(\"acc.calc\", receiver, arrayOf<Any?>(a0)) as String?"))
        assertTrue(legacyCode, legacyCode.contains("fun setScoreAlias(target: Any?, value: Int) = f(\"acc.score\").set(target, value)"))

        // 显式开启 omitStaticReceiver 与 explicitExceptionCatch 时省略静态方法 receiver 并输出 try/catch
        val code = Accessors.kotlin(
            Catalog(group),
            Accessors.Options("demo.gen", omitStaticReceiver = true, explicitExceptionCatch = true),
        )
        // 内部锚点不暴露为访问器属性
        assertFalse(code.contains("val hidden:"))
        // 静态方法不含 receiver
        assertTrue(code, code.contains("fun calc(a0: Int): String? = call(\"acc.calc\", null, arrayOf<Any?>(a0)) as String?"))
        // 方法别名保留静态与类型化签名
        assertTrue(code, code.contains("fun calcAlias(a0: Int): String? = call(\"acc.calc\", null, arrayOf<Any?>(a0)) as String?"))
        // 字段别名补齐 setScoreAlias
        assertTrue(code, code.contains("fun setScoreAlias(target: Any?, value: Int) = f(\"acc.score\").set(target, value)"))
        assertTrue(code, code.contains("try { c(\"acc.box\") } catch (e: CancellationException) { throw e } catch (_: Exception) { null }"))
        assertFalse("生成代码不应再包含裸 runCatching", legacyCode.contains("runCatching"))
    }

    // ---- 9. 高价值新原语：CallRef/FieldRef、继承链、TypeRef 扩展、InstructionStep、资源、字段查询 ----

    @Test
    fun `CallRef、FieldRef、SymbolSource 继承链防环与 TypeRef 新扩展生效`() {
        val cr = checkNotNull(CallRef.parse("a.B#foo(int,java.lang.String)boolean"))
        assertEquals("a.B", cr.owner)
        assertEquals("foo", cr.name)
        assertEquals(listOf("int", "java.lang.String"), cr.params)
        assertEquals("boolean", cr.returns)
        assertEquals("a.B#foo(int,java.lang.String)boolean", cr.signature)
        assertNull(CallRef.parse("invalid"))

        val fr = checkNotNull(FieldRef.parse("a.B#count"))
        assertEquals("a.B", fr.owner)
        assertEquals("count", fr.name)
        assertNull(FieldRef.parse("nohash"))

        // 带环继承链防无限循环
        val cycA = FakeClass("cyc.A", superName = "cyc.B")
        val cycB = FakeClass("cyc.B", superName = "cyc.A")
        val cycSrc = FakeSource(listOf(cycA, cycB))
        assertEquals(2, cycSrc.hierarchy("cyc.A").size)
        assertFalse(cycSrc.hasAncestor("cyc.A", "cyc.Missing"))

        // TypeRef.OneOf / SubtypeOf / OuterOf / HierarchyOf
        val grand = FakeClass("h.Grand").field("secret", "int").method("baseWork", returns = "void")
        val parent = FakeClass("h.Parent", superName = "h.Grand")
        val outer = FakeClass("h.Outer", superName = "h.Parent")
            .method("handle", listOf("int", "h.ChildImpl"), returns = "h.Outer")
        val inner = FakeClass("h.Outer\$StateMachine\$1").method("invokeSuspend", strings = setOf("coro_anchor"))
        val childBase = FakeClass("h.ChildBase")
        val childImpl = FakeClass("h.ChildImpl", superName = "h.ChildBase")
        val enumCls = FakeClass("h.MyEnum")
        val src = FakeSource(listOf(grand, parent, outer, inner, childBase, childImpl, enumCls))

        val innerSym = ClassSymbol("t.inner", ClassQuery(strings = listOf("coro_anchor")))
        val enumSym = ClassSymbol("t.enum", ClassQuery(name = "h.MyEnum"))
        val outerCls = ClassSymbol("t.outer", ClassQuery(name = "h.Outer"))
        val handleM = MethodSymbol(
            "t.handle",
            MethodQuery(
                owner = TypeRef.OuterOf(innerSym),
                shape = MethodShape(
                    params = listOf(TypeRef.OneOf(listOf(TypeRef.Of(enumSym), type("int"))), TypeRef.SubtypeOf(type("h.ChildBase"))),
                    returns = TypeRef.OuterOf(innerSym),
                ),
            ),
        )
        val secretField = FieldSymbol("t.secret", FieldQuery(owner = TypeRef.HierarchyOf(outerCls), name = "secret"))
        val baseWorkM = MethodSymbol("t.baseWork", MethodQuery(owner = TypeRef.HierarchyOf(outerCls), shape = MethodShape(name = "baseWork")))

        val r = SymbolResolver(src, 1)
        assertEquals("handle", (r.resolve(handleM).getOrThrow() as Resolved.Method).name)
        assertEquals(Resolved.Field("h.Grand", "secret", "int"), r.resolve(secretField).getOrThrow())
        assertEquals("h.Grand", (r.resolve(baseWorkM).getOrThrow() as Resolved.Method).owner)
        assertEquals("baseWork", src.resolve(CallRef("h.Outer", "baseWork", emptyList(), "void"))?.name)
        assertEquals("secret", src.resolve(FieldRef("h.Outer", "secret"))?.name)
    }

    @Test
    fun `InstructionStep 精确匹配顺序与 maxGap 窗口、usesResources 与 FieldQuery 新谓词`() {
        val cls = FakeClass("ui.Feed")
        cls.fields += RichField("ui.Feed", "adTag", "java.lang.String", AccessFlag.PUBLIC or AccessFlag.STATIC, annotations = listOf("com.google.gson.SerializedName value=ad_tag"), constantValue = "AD_V1")
        cls.fields += RichField("ui.Feed", "otherTag", "java.lang.String", AccessFlag.PUBLIC or AccessFlag.STATIC)

        val insnsGood = listOf(
            MethodInstruction(0, "const-string", string = "ad_slot"),
            MethodInstruction(1, "const/16", number = 0x7f0a1234L),
            MethodInstruction(2, "invoke-virtual", call = "android.view.View#findViewById(int)android.view.View"),
            MethodInstruction(3, "sget-object", field = "ui.Feed#adTag", fieldAccess = FieldAccess.READ),
        )
        val insnsTooFar = listOf(
            MethodInstruction(0, "const-string", string = "ad_slot"),
            MethodInstruction(1, "move-object"),
            MethodInstruction(2, "move-object"),
            MethodInstruction(3, "const/16", number = 0x7f0a1234L),
            MethodInstruction(4, "invoke-virtual", call = "android.view.View#findViewById(int)android.view.View"),
        )
        cls.methods += RichMethod(
            owner = "ui.Feed", name = "bindGood",
            strings = setOf("ad_slot"),
            numbers = setOf(0x7f0a1234L),
            calls = setOf("android.view.View#findViewById(int)android.view.View"),
            fieldRefs = setOf("ui.Feed#adTag"),
            fieldReads = setOf("ui.Feed#adTag"),
            fieldWrites = emptySet(),
            opcodes = insnsGood.map { it.opcode },
            instructions = insnsGood,
        )
        cls.methods += RichMethod(
            owner = "ui.Feed", name = "bindTooFar",
            strings = setOf("ad_slot"),
            numbers = setOf(0x7f0a1234L),
            calls = setOf("android.view.View#findViewById(int)android.view.View"),
            opcodes = insnsTooFar.map { it.opcode },
            instructions = insnsTooFar,
        )
        cls.methods += RichMethod(
            owner = "ui.Feed", name = "synHelper",
            flags = AccessFlag.SYNTHETIC,
            strings = setOf("syn_only"),
            opcodes = listOf("const-string", "return-void"),
        )
        val baseSrc = FakeSource(listOf(cls))
        val resSrc = object : SymbolSource by baseSrc {
            override fun resourceId(type: String, name: String): Int? =
                if (type == "id" && name == "feed_ad_tag") 0x7f0a1234 else null
        }

        val feedCls = ClassSymbol("u.feed", ClassQuery(name = "ui.Feed", minMethods = 3, maxMethods = 3, minFields = 2, maxFields = 2))
        val adTagField = FieldSymbol("u.adTag", FieldQuery(owner = TypeRef.Of(feedCls), annotations = listOf("ad_tag"), constantValue = "AD_V1"))
        val bindGood = MethodSymbol(
            "u.bindGood",
            MethodQuery(
                owner = TypeRef.Of(feedCls),
                shape = MethodShape(
                    usesResources = listOf("id/feed_ad_tag"),
                    minOpcodes = 4,
                    maxOpcodes = 10,
                    instructionSteps = listOf(
                        InstructionStep(opcode = "const-string", string = "ad_slot"),
                        InstructionStep(number = 0x7f0a1234L, maxGap = 0), // 紧邻 MatchAfterImmediately
                        InstructionStep(opcode = "invoke-", callExact = "android.view.View#findViewById", maxGap = 1),
                        InstructionStep(fieldSymbol = adTagField, fieldAccess = FieldAccess.READ, maxGap = 0),
                    ),
                ),
            ),
        )
        val fieldByRead = FieldSymbol("u.adTagRead", FieldQuery(owner = TypeRef.Of(feedCls), readIn = listOf(bindGood)))
        val synRejected = MethodSymbol("u.synOff", MethodQuery(owner = TypeRef.Of(feedCls), shape = MethodShape(strings = listOf("syn_only"), includeSynthetic = false)))
        val synAllowed = MethodSymbol("u.synOn", MethodQuery(owner = TypeRef.Of(feedCls), shape = MethodShape(strings = listOf("syn_only"), includeSynthetic = true)))

        val r = SymbolResolver(resSrc, 1)
        assertEquals("bindGood", (r.resolve(bindGood).getOrThrow() as Resolved.Method).name)
        assertEquals("adTag", (r.resolve(fieldByRead).getOrThrow() as Resolved.Field).name)
        assertTrue(r.resolve(synRejected).isFailure)
        assertEquals("synHelper", (r.resolve(synAllowed).getOrThrow() as Resolved.Method).name)
    }

    // ---- 10. 内部锚点、自由 ID 组、耦合原子组、多命中、mergedClassHint ----

    @Test
    fun `内部锚点自动裁剪、自由 ID 组、耦合原子组整组回滚、多命中与 mergedClassHint 全部生效`() {
        val merged = FakeClass("r8.Merged")
            .field("\$r8\$classId", "int")
            .method("invoke", strings = setOf("m_a", "m_b"))
        val anti = FakeClass("sec.Anti")
            .method("check1", listOf("int"), "boolean", strings = setOf("root_check"))
            .method("check2", listOf("java.lang.String"), "boolean", strings = setOf("root_check"))
        val src = FakeSource(listOf(merged, anti))

        val grp = object : SymbolGroup("raw", rawId = true) {
            val innerAnchor = anchorCls("_antiOwner", ClassQuery(strings = listOf("root_check")))
            val m1 = cls("merged.a", ClassQuery(strings = listOf("m_a"), mergedClassHint = true))
            val m2 = cls("merged.b", ClassQuery(strings = listOf("m_b"), mergedClassHint = true))
            val pairOk = coupled("pair_fail") {
                val ok = method("pair.ok", MethodQuery(owner = TypeRef.Of(innerAnchor), shape = MethodShape(name = "check1")))
                val miss = method("pair.miss", MethodQuery(owner = TypeRef.Of(innerAnchor), shape = MethodShape(name = "not_exist")))
                val _ = ok to miss
            }
            val allChecks = multiMethod("sec.allChecks", MethodQuery(owner = TypeRef.Of(innerAnchor), shape = MethodShape(strings = listOf("root_check"))), minMatches = 2, maxMatches = 4)
            val tooFewChecks = multiMethod("sec.tooFew", MethodQuery(owner = TypeRef.Of(innerAnchor), shape = MethodShape(strings = listOf("root_check"))), minMatches = 3, maxMatches = 4)
        }
        val catalog = Catalog(grp)
        assertEquals("merged.a", grp.m1.id)
        val table = SymbolResolver(src, 1).table(catalog)

        // 内部锚点 _antiOwner 已从表输出中完全裁剪
        assertFalse("_antiOwner" in table.entries)
        assertFalse("_antiOwner" in table.missing)
        // 双方声明 mergedClassHint 豁免 R8 合并类碰撞
        assertEquals(Resolved.Class("r8.Merged"), table.entries["merged.a"])
        assertEquals(Resolved.Class("r8.Merged"), table.entries["merged.b"])
        assertTrue(table.collisions.isEmpty())
        // 耦合原子组 pair_fail 因 pair.miss 失败，pair.ok 必须整组回滚！
        assertFalse("pair.ok" in table.entries)
        assertTrue(table.missing.getValue("pair.ok").contains("coupled group"))
        // 多命中符号成功落入 multiEntries，越界则进 missing
        assertEquals(2, table.multiEntries["sec.allChecks"]?.size)
        assertTrue("sec.tooFew" in table.missing)
    }

    // ---- 11. JointGroup 联合求解（AC-3 + 有界回溯）----

    @Test
    fun `JointGroup 联合求解 AC-3 与回溯对唯一解命中并对多解严格拒挂`() {
        // 两个形状一模一样的类 A1/A2 与两个形状一模一样的类 B1/B2，但只有 (A1, B1) 满足 A1 持有 B1 字段且位于同包
        val a1 = FakeClass("p1.A1").field("ref", "p1.B1").method("x", strings = setOf("tagA"))
        val a2 = FakeClass("p2.A2").field("ref", "java.lang.Object").method("x", strings = setOf("tagA"))
        val b1 = FakeClass("p1.B1").method("y", strings = setOf("tagB"))
        val b2 = FakeClass("p2.B2").method("y", strings = setOf("tagB"))
        val src = FakeSource(listOf(a1, a2, b1, b2))

        val symA = ClassSymbol("j.a", ClassQuery(strings = listOf("tagA")))
        val symB = ClassSymbol("j.b", ClassQuery(strings = listOf("tagB")))
        val jg = JointGroup(
            id = "j.pair",
            members = listOf(symA, symB),
            constraints = listOf(
                JointConstraint.PairFieldOf(symA, symB),
                JointConstraint.SamePackage(symA, symB),
            ),
        )
        val table = SymbolResolver(src, 1).withJointGroups(listOf(jg)).table(listOf(symA, symB))
        assertTrue(table.missing.toString(), table.missing.isEmpty())
        assertEquals(Resolved.Class("p1.A1"), table.entries["j.a"])
        assertEquals(Resolved.Class("p1.B1"), table.entries["j.b"])

        // 多解情形：a2 也持有 b2 且同包 -> 2 组解 -> 严格拒绝！
        val a2Amb = FakeClass("p2.A2").field("ref", "p2.B2").method("x", strings = setOf("tagA"))
        val ambSrc = FakeSource(listOf(a1, a2Amb, b1, b2))
        val ambTable = SymbolResolver(ambSrc, 1).withJointGroups(listOf(jg)).table(listOf(symA, symB))
        assertTrue(ambTable.entries.isEmpty())
        assertEquals(setOf("j.a", "j.b"), ambTable.missing.keys)
        assertEquals("ambiguous", ambTable.diagnostics["j.a"]?.status)
    }

    // ---- 12. DAG 并行求解、类方法串反查、量化置信分、uniqueBest、MarginReport 按 Build、Fingerprints ----

    @Test
    fun `DAG 拓扑并行求解与单线程结果一致，且 classCandidatePool 反查方法字符串不扫全包`() {
        val fullScanCalled = booleanArrayOf(false)
        val classes = (1..12).map { i ->
            FakeClass("pkg.C$i").method("m", strings = setOf("s_$i"))
        }
        val base = FakeSource(classes)
        val tracked = object : SymbolSource by base {
            override fun candidateClasses(q: ClassQuery, typeName: (TypeRef) -> String): Sequence<ClassView> {
                fullScanCalled[0] = true
                return base.candidateClasses(q, typeName)
            }
        }
        // 类本身无顶层字符串，靠 methods[0].strings 反查，绝不触发 candidateClasses 全扫！
        val symbols = (1..12).map { i ->
            ClassSymbol("p.c$i", ClassQuery(methods = listOf(MethodShape(strings = listOf("s_$i")))))
        }
        val serial = SymbolResolver(tracked, 1).withConfidenceScores(true).withEngineEpoch(true).table(symbols)
        assertFalse("应通过 methods 字符串反查类，不该退化全类扫描", fullScanCalled[0])
        val parallel = SymbolResolver(tracked, 1).withParallelism(4).withConfidenceScores(true).withEngineEpoch(true).table(symbols)
        assertEquals(serial, parallel)
        assertEquals(12, parallel.entries.size)
        assertTrue((parallel.confidenceScores["p.c1"] ?: 0.0) >= 0.75)
        assertEquals(DexAdaptEngine.RESOLVER_EPOCH, parallel.engineEpoch)

        // QueryHelpers.uniqueBest：唯一最高分命中、平分 fail-closed
        assertEquals("b", QueryHelpers.uniqueBest(listOf("a", "b", "c")) { if (it == "b") 10.0 else 1.0 })
        assertNull(QueryHelpers.uniqueBest(listOf("a", "b")) { 5.0 })

        // MarginReport 按 Build 维度区分同 versionCode 的 CN 与 Play 渠道
        val bCn = Build("CN_900", "cn", 900L, "9.0.0", "com.demo.app")
        val bPlay = Build("PLAY_900", "play", 900L, "9.0.0", "com.demo.app")
        val mCn = listOf(SymbolMargin("a.x", listOf(SymbolMargin.Drop("type", 3))))
        val mPlay = listOf(SymbolMargin("a.y", listOf(SymbolMargin.Drop("params", 4))))
        val mr = MarginReport.ofBuilds("fp1234", mapOf(bCn to mCn, bPlay to mPlay))
        assertEquals(setOf("CN_900", "PLAY_900"), mr.builds.keys)
        assertEquals(setOf("a.x"), mr.forBuild(bCn).keys)
        assertEquals(setOf("a.y"), mr.forBuild(bPlay).keys)
        assertEquals(mr, MarginReport.fromJson(mr.toJson()))

        // Fingerprints: Morphe 保留 instructionSteps 顺序与距离，QAuxiliary 映射 anyStrings
        val morpheSrc = """
            val adFingerprint = Fingerprint(
                returnType = "V",
                filters = listOf(
                    string("ad_start"),
                    literal(0x1234L, location = MatchAfterImmediately()),
                    methodCall(definingClass = "Landroid/view/View;", name = "setVisibility", location = MatchAfterWithin(3)),
                ),
            )
        """.trimIndent()
        val importedMorphe = Fingerprints.import(morpheSrc, Fingerprints.Format.MORPHE, "mp")
        val steps = importedMorphe.symbols.single().query.shape.instructionSteps
        assertEquals(3, steps.size)
        assertEquals("ad_start", steps[0].string)
        assertNull(steps[0].maxGap)
        assertEquals(0x1234L, steps[1].number)
        assertEquals(0, steps[1].maxGap)
        assertEquals("android.view.View#setVisibility", steps[2].callExact)
        assertEquals(3, steps[2].maxGap)
    }
}
