package io.github.wzgrx.dexadapt.cli

import com.android.tools.smali.dexlib2.AccessFlags
import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.Opcodes
import com.android.tools.smali.dexlib2.builder.MutableMethodImplementation
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction10x
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction21c
import com.android.tools.smali.dexlib2.immutable.ImmutableClassDef
import com.android.tools.smali.dexlib2.immutable.ImmutableMethod
import com.android.tools.smali.dexlib2.immutable.ImmutableMethodImplementation
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableStringReference
import com.android.tools.smali.dexlib2.writer.io.MemoryDataStore
import com.android.tools.smali.dexlib2.writer.pool.DexPool
import io.github.wzgrx.dexadapt.AliasSymbol
import io.github.wzgrx.dexadapt.Resolved
import io.github.wzgrx.dexadapt.SymbolTable
import io.github.wzgrx.dexadapt.dexlib.ClassInfo
import io.github.wzgrx.dexadapt.dexlib.DexIndex
import io.github.wzgrx.dexadapt.dexlib.MethodInfo
import io.github.wzgrx.dexadapt.isStagedPartial
import io.github.wzgrx.dexadapt.libs.LibraryDb
import io.github.wzgrx.dexadapt.libs.LibraryScanner
import io.github.wzgrx.dexadapt.resolve.DexDigest
import io.github.wzgrx.dexadapt.resolve.SymbolResolver
import io.github.wzgrx.dexadapt.resolve.forBuild
import io.github.wzgrx.dexadapt.runtime.DiagnosticSummary
import io.github.wzgrx.dexadapt.spec.Spec
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.io.File
import java.io.PrintStream
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/**
 * DA-11 全持久化格式跨版本兼容矩阵回归测试（四态校验：旧数据可读 / 有效语义 / 可用于当前运行 / 拒绝未知版本或魔数）：
 * 1. `Spec` v1 / v2 / v3 / v4 与非法/高版本拒绝；
 * 2. `SymbolTable` JSON 旧版缺字段、历史 `partial` 回退、未知条目 `kind` 隔离与损坏拒绝；
 * 3. `IndexCache` v3 / v4 旧记录自动拒绝并淘汰重建、v5 完整/轻量读取及错误魔数/未来版本清理；
 * 4. `LibraryDb` FORMAT 2 与 FORMAT 3（64+ 版本变长位图）兼容读取、扫描可用性与未知格式拒绝；
 * 5. `MachineEnvelope` 与 CLI/MCP 线协议向后兼容及未知 `schemaVersion` 拒绝。
 */
class FormatCompatibilityMatrixTest {
    @get:Rule
    val temp = TemporaryFolder()

    private var oldCacheDir: String? = null

    @Before
    fun setup() {
        oldCacheDir = System.getProperty("dexadapt.cache.dir")
        System.setProperty("dexadapt.cache.dir", File(temp.root, "compat-cache").path)
    }

    @After
    fun cleanup() {
        if (oldCacheDir == null) System.clearProperty("dexadapt.cache.dir")
        else System.setProperty("dexadapt.cache.dir", oldCacheDir)
    }

    @Test
    fun `Spec v1 v2 v3 v4 四态兼容矩阵与未知版本拒绝`() {
        val index = buildSpecTestIndex()

        // 1. Spec v1 历史夹具：可读、语义有效、可直接解析、往返保持 v1
        val specV1Yaml = """
            dexadapt: 1
            app: com.demo.compat
            symbols:
              - id: feed.card
                class: { strings: [compat_card_anchor] }
              - id: feed.bind
                method: { owner: ${'$'}feed.card, params: [java.lang.String], returns: void }
        """.trimIndent()
        val v1 = Spec.fromYaml(specV1Yaml)
        assertEquals(1L, v1.encode()["dexadapt"]?.jsonPrimitive?.longOrNull)
        val v1Table = SymbolResolver(index, 100L).table(v1.catalog)
        assertEquals(Resolved.Class("com.demo.compat.Card"), v1Table.entries["feed.card"])
        assertEquals(Resolved.Method("com.demo.compat.Card", "bind", listOf("java.lang.String"), "void"), v1Table.entries["feed.bind"])

        // 2. Spec v2 历史夹具：method.variants；且 dexadapt: 1 夹带 variants 必须明确拒绝
        val specV2Yaml = """
            dexadapt: 2
            app: com.demo.compat
            symbols:
              - id: feed.card
                class: { strings: [compat_card_anchor] }
              - id: feed.bind
                method:
                  owner: ${'$'}feed.card
                  variants:
                    - params: [java.lang.String]
                      returns: void
                      builds: [CN_100]
                    - params: [java.lang.String, int]
                      returns: void
                      builds: [CN_200]
        """.trimIndent()
        val v2 = Spec.fromYaml(specV2Yaml)
        assertEquals(2L, v2.encode()["dexadapt"]?.jsonPrimitive?.longOrNull)
        val v2Table = SymbolResolver.forBuild(index, 100L, build = "CN_100", channel = null).table(v2.catalog)
        assertEquals(Resolved.Method("com.demo.compat.Card", "bind", listOf("java.lang.String"), "void"), v2Table.entries["feed.bind"])

        assertThrows("dexadapt: 1 携带 method.variants 必须拒绝", IllegalArgumentException::class.java) {
            Spec.fromYaml(specV2Yaml.replace("dexadapt: 2", "dexadapt: 1"))
        }

        // 3. Spec v3 历史夹具：AliasSymbol + ChannelScope + allowCollisionWith
        val specV3Yaml = """
            dexadapt: 3
            app: com.demo.compat
            symbols:
              - id: feed.card
                class: { strings: [compat_card_anchor] }
              - id: feed.cardAlias
                alias: ${'$'}feed.card
              - id: feed.cnOnly
                class: { strings: [compat_card_anchor] }
                channels: [cn]
                allowCollisionWith: [feed.card]
        """.trimIndent()
        val v3 = Spec.fromYaml(specV3Yaml)
        assertEquals(3L, v3.encode()["dexadapt"]?.jsonPrimitive?.longOrNull)
        assertTrue(v3.catalog.symbols.any { it is AliasSymbol && it.id == "feed.cardAlias" })
        val v3Global = SymbolResolver.forBuild(index, 100L, build = null, channel = "global").table(v3.catalog)
        assertEquals(Resolved.Class("com.demo.compat.Card"), v3Global.entries["feed.cardAlias"])
        assertTrue("global 渠道下 cnOnly 应落入 notApplicable 或 absent", "feed.cnOnly" in v3Global.notApplicable || "feed.cnOnly" in v3Global.absent)

        // 4. Spec v4 当前夹具：apps + multiSymbols + coupledGroups + jointGroups + nativeSymbols + internal
        val specV4Yaml = """
            dexadapt: 4
            app: com.demo.compat
            apps: [com.demo.compat, com.demo.compat.lite]
            symbols:
              - id: feed.anchor
                class: { strings: [compat_anchor_only] }
                internal: true
              - id: feed.card
                class: { name: com.demo.compat.Card, samePackageAs: ${'$'}feed.anchor }
              - id: feed.bind
                method:
                  owner: ${'$'}feed.card
                  params: [oneOf(java.lang.String|java.lang.CharSequence)]
                  returns: void
            multiSymbols:
              - id: feed.allCards
                class: { packagePrefix: com.demo.compat }
                minMatches: 1
            coupledGroups:
              - name: feed.atomic
                symbols: [feed.card, feed.bind]
            jointGroups:
              - id: feed.pair
                members: [${'$'}feed.card, ${'$'}feed.bind]
                constraints:
                  - kind: memberOf
                    owner: ${'$'}feed.card
                    method: ${'$'}feed.bind
            nativeSymbols:
              - id: native.demo
                native: { library: libdemo.so, exportedSymbols: [JNI_OnLoad] }
        """.trimIndent()
        val v4 = Spec.fromYaml(specV4Yaml)
        assertEquals(4L, v4.encode()["dexadapt"]?.jsonPrimitive?.longOrNull)
        assertEquals(listOf("com.demo.compat", "com.demo.compat.lite"), v4.allApps)
        assertEquals(1, v4.nativeSymbols.size)
        val v4Table = SymbolResolver(index, 100L).table(v4.catalog)
        assertEquals(Resolved.Class("com.demo.compat.Card"), v4Table.entries["feed.card"])
        assertEquals(2, v4Table.multiEntries["feed.allCards"]?.size)
        assertFalse("internal 锚点不应落入公开 entries", "feed.anchor" in v4Table.entries)

        // 5. 拒绝未知高版本与非法版本字段
        assertThrows(IllegalArgumentException::class.java) {
            Spec.fromYaml("dexadapt: 99\nsymbols: []\n")
        }
        assertThrows(IllegalStateException::class.java) {
            Spec.fromYaml("dexadapt: \"future\"\nsymbols: []\n")
        }
    }

    @Test
    fun `SymbolTable 旧版最小 JSON、partial 回退、未来未知 kind 隔离与损坏输入拒绝`() {
        // 1. 历史最小字段集（v0.10 风格：无 staged/notApplicable/multiEntries/dexProofs/collisions/diagnostics）
        val legacyMinimalJson = """
            {
              "versionCode": 900100,
              "dexSha256": "${"a".repeat(64)}",
              "entries": {
                "feed.card": { "kind": "class", "name": "com.demo.a" }
              }
            }
        """.trimIndent()
        val legacy = SymbolTable.fromJson(legacyMinimalJson)
        assertEquals(900100L, legacy.versionCode)
        assertEquals(Resolved.Class("com.demo.a"), legacy.entries["feed.card"])
        assertFalse(legacy.isStagedPartial)
        assertTrue(legacy.notApplicable.isEmpty())
        assertTrue(legacy.multiEntries.isEmpty())

        // 2. 历史 partial=true（缺 staged）回退为分阶段半成品；新版 staged=false 覆盖 partial=true
        val legacyPartial = SymbolTable.fromJson(
            """{"versionCode":1,"dexSha256":"${"b".repeat(64)}","entries":{},"partial":true}""",
        )
        assertTrue(legacyPartial.isStagedPartial)
        val modernComplete = SymbolTable.fromJson(
            """{"versionCode":1,"dexSha256":"${"b".repeat(64)}","entries":{},"partial":true,"staged":false}""",
        )
        assertFalse(modernComplete.isStagedPartial)

        // 3. 含未知未来顶层字段与未知条目 kind：健康条目可读可用，未知条目安全隔离到 missing
        val forwardJson = """
            {
              "versionCode": 900200,
              "dexSha256": "${"c".repeat(64)}",
              "futureTopField": { "v": 2 },
              "entries": {
                "ok.cls": { "kind": "class", "name": "com.demo.Ok" },
                "future.entry": { "kind": "native_future_v9", "vaddr": "0x1000" }
              },
              "guesses": {
                "bad.guess": { "at": { "kind": "unknown_kind" }, "how": "heuristic" }
              }
            }
        """.trimIndent()
        val forward = SymbolTable.fromJson(forwardJson)
        assertEquals(Resolved.Class("com.demo.Ok"), forward.entries["ok.cls"])
        assertFalse("future.entry" in forward.entries)
        assertTrue("未知 kind 条目应隔离到 missing", "future.entry" in forward.missing)
        assertTrue("损坏 guess 应被剔除隔离", forward.guesses.isEmpty())

        // 4. 损坏 JSON / 缺少必填字段明确拒绝
        assertThrows(SerializationException::class.java) {
            SymbolTable.fromJson("""{"versionCode": 1}""")
        }
        assertThrows(SerializationException::class.java) {
            SymbolTable.fromJson("""{not-valid-json""")
        }
        assertThrows(IllegalArgumentException::class.java) {
            SymbolTable.fromJson("""not-an-object""")
        }
    }

    @Test
    fun `IndexCache v3 v4 安全拒绝并淘汰重建、v5 全量与轻量加载及畸形魔数清理`() {
        val cacheDir = File(temp.root, "compat-cache").apply { val _ = mkdirs() }
        val apk = buildTinyApk("cache-compat.apk")
        val digest = DexDigest.of(apk)

        // 1. 预置历史 v3 / v4 缓存文件与伪造的错误魔数 v5 缓存文件
        val legacyV3 = File(cacheDir, "v3-$digest.dxi").apply { writeBytes(fakeCacheRecord(magic = 0x44584149, format = 3, digest = digest)) }
        val legacyV4 = File(cacheDir, "v4-$digest.dxi").apply { writeBytes(fakeCacheRecord(magic = 0x44584149, format = 4, digest = digest)) }
        val badV5 = File(cacheDir, "v5-$digest.dxi").apply { writeBytes(fakeCacheRecord(magic = 0xDEADBEEF.toInt(), format = 99, digest = digest)) }
        assertTrue(legacyV3.isFile && legacyV4.isFile && badV5.isFile)

        // 2. DexIndex.load 安全拒绝错误魔数/未来格式 v5，解析 APK 重建合法 v5 并自动淘汰 v3/v4 文件
        val loaded = DexIndex.load(apk, cache = true)
        assertFalse(loaded.isMetadataOnly)
        assertNotNull(loaded.classByName("com.demo.cache.Target"))
        assertFalse("旧 v3 缓存文件必须被自动淘汰", legacyV3.exists())
        assertFalse("旧 v4 缓存文件必须被自动淘汰", legacyV4.exists())
        assertTrue("重建后的合法 v5 缓存文件必须存在", badV5.isFile)
        val rebuiltBytes = badV5.readBytes()
        assertEquals('D'.code.toByte(), rebuiltBytes[0])
        assertEquals('X'.code.toByte(), rebuiltBytes[1])
        assertEquals('A'.code.toByte(), rebuiltBytes[2])
        assertEquals('I'.code.toByte(), rebuiltBytes[3])

        // 3. 命中合法 v5 缓存：全量加载与 Section 1 轻量元数据加载均可用
        val fromCacheFull = DexIndex.load(apk, cache = true)
        assertFalse(fromCacheFull.isMetadataOnly)
        assertEquals(loaded.classes.keys, fromCacheFull.classes.keys)

        val fromCacheMeta = DexIndex.loadMetadataOnly(apk, cache = true)
        assertTrue("v5 轻量元数据缓存命中必须返回 isMetadataOnly=true", fromCacheMeta.isMetadataOnly)
        assertEquals(loaded.classes.keys, fromCacheMeta.classes.keys)
    }

    @Test
    fun `LibraryDb FORMAT 2 与 FORMAT 3 兼容读取、扫描可用性与未知格式拒绝`() {
        // 1. FORMAT 2 历史夹具（64 位掩码，无 classVersionBits / classShapes / vw）
        val format2Json = """
            {
              "format": 2,
              "libraries": [
                {
                  "id": "com.squareup.okhttp3:okhttp",
                  "name": "OkHttp",
                  "versions": ["4.11.0", "4.12.0"],
                  "classes": ["okhttp3.OkHttpClient"],
                  "classVersions": [3],
                  "features": [
                    { "s": "okhttp/4.x connection pool error", "v": 3, "c": [0] },
                    { "s": "okhttp/4.12 http2 ping frame", "v": 2, "c": [0] }
                  ]
                }
              ]
            }
        """.trimIndent()
        val dbV2 = LibraryDb.fromJson(format2Json)
        assertEquals(LibraryDb.FORMAT_V2, dbV2.format)
        val okhttpV2 = requireNotNull(dbV2.library("com.squareup.okhttp3:okhttp"))
        assertTrue(okhttpV2.classHasVersion(0, 1))
        assertEquals(2, okhttpV2.features("4.12.0").size)

        val scanIndex = DexIndex.of(
            listOf(
                ClassInfo("a.b.c", "java.lang.Object", emptyList(), 1).apply {
                    methods += MethodInfo(
                        owner = "a.b.c",
                        name = "init",
                        params = emptyList(),
                        returns = "void",
                        flags = 1,
                        strings = setOf("okhttp/4.x connection pool error", "okhttp/4.12 http2 ping frame"),
                        calls = emptySet(),
                        fieldRefs = emptySet(),
                    )
                },
            ),
        )
        val detectedV2 = LibraryScanner(dbV2, minHits = 2).scan(scanIndex)
        assertEquals(1, detectedV2.size)
        assertEquals(listOf("4.12.0"), detectedV2.single().versions)

        // 2. FORMAT 3 夹具（70 个版本 > 64，触发 multi-word BitSet + classShapes，含 GZIP 磁盘往返）
        val versions70 = (0 until 70).map { idx ->
            val cls = ClassInfo("com.lib.Client", "java.lang.Object", listOf("java.io.Closeable"), 1).apply {
                methods += MethodInfo(
                    owner = "com.lib.Client",
                    name = "run",
                    params = emptyList(),
                    returns = "void",
                    flags = 1,
                    strings = buildSet {
                        add("lib/shared distinctive feature string")
                        if (idx == 69) add("lib/v69 exclusive distinctive marker")
                    },
                    calls = emptySet(),
                    fieldRefs = emptySet(),
                )
            }
            "1.0.$idx" to listOf(cls)
        }
        val builtLib = LibraryDb.build("com.lib:demo", "DemoLib", versions70)
        val dbV3 = LibraryDb(format = LibraryDb.FORMAT, libraries = listOf(builtLib))
        val gzFile = File(temp.root, "libdb-v3.json.gz")
        dbV3.write(gzFile)
        val reloadedV3 = LibraryDb.read(gzFile)
        assertEquals(LibraryDb.FORMAT, reloadedV3.format)
        val libV3 = requireNotNull(reloadedV3.library("com.lib:demo"))
        assertTrue("FORMAT 3 必须正确支持第 69 个版本（> 64）", libV3.classHasVersion(0, 69))
        assertEquals(1, libV3.classShapes.size)
        val scanV3Index = DexIndex.of(
            listOf(
                ClassInfo("x.y.Z", "java.lang.Object", listOf("java.io.Closeable"), 1).apply {
                    methods += MethodInfo(
                        owner = "x.y.Z",
                        name = "go",
                        params = emptyList(),
                        returns = "void",
                        flags = 1,
                        strings = setOf("lib/shared distinctive feature string", "lib/v69 exclusive distinctive marker"),
                        calls = emptySet(),
                        fieldRefs = emptySet(),
                    )
                },
            ),
        )
        val detectedV3 = LibraryScanner(reloadedV3, minHits = 2).scan(scanV3Index)
        assertEquals(1, detectedV3.size)
        assertEquals(listOf("1.0.69"), detectedV3.single().versions)

        // 3. 拒绝未知版本 FORMAT 1 与 FORMAT 99
        assertThrows(IllegalArgumentException::class.java) {
            LibraryDb.fromJson("""{"format": 1, "libraries": []}""")
        }
        assertThrows(IllegalArgumentException::class.java) {
            LibraryDb.fromJson("""{"format": 99, "libraries": []}""")
        }
    }

    @Test
    fun `MachineEnvelope 与 MCP 线协议向后兼容及未知 schemaVersion 拒绝`() {
        // 1. 合法 v1 含未来增量扩展字段：可读、忽略未知字段、语义完整
        val v1WithFutureField = """
            {
              "schemaVersion": 1,
              "completed": true,
              "supported": true,
              "errorKind": "NONE",
              "partial": false,
              "warnings": [
                { "level": "INFO", "code": "COMPAT_OK", "message": "schema v1 fixture" }
              ],
              "result": { "packageName": "com.demo.compat" },
              "futureAdditiveField": "ignored-safely"
            }
        """.trimIndent()
        val env = MachineEnvelope.fromJson(v1WithFutureField)
        assertEquals(1, env.schemaVersion)
        assertTrue(env.completed && env.supported)
        assertEquals(ErrorKind.NONE, env.errorKind)
        assertEquals(1, env.warnings.size)
        assertEquals("com.demo.compat", env.result?.jsonObject?.get("packageName")?.jsonPrimitive?.content)

        // 2. 拒绝未知 schemaVersion（0 与 99）
        assertThrows(IllegalArgumentException::class.java) {
            MachineEnvelope.fromJson("""{"schemaVersion":0,"completed":true,"supported":true,"errorKind":"NONE"}""")
        }
        assertThrows(IllegalArgumentException::class.java) {
            MachineEnvelope.fromJson("""{"schemaVersion":99,"completed":true,"supported":true,"errorKind":"NONE"}""")
        }

        // 3. MCP 历史消费端字段（tool/exitCode/status/output/outputTruncated/data）与新信封字段并存
        val buf = ByteArrayOutputStream()
        val req = """{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"inspect","arguments":{"apk":"/unused.apk","json":true}}}"""
        Mcp.serveForTest(req.byteInputStream(Charsets.UTF_8), PrintStream(buf, true, Charsets.UTF_8)) { _, _, _ ->
            0 to """{"packageName":"com.demo.compat","versionCode":1}"""
        }
        val structured = requireNotNull(
            Json.parseToJsonElement(buf.toString(Charsets.UTF_8).trim()).jsonObject["result"]
                ?.jsonObject?.get("structuredContent")?.jsonObject,
        )
        // 旧版字段 100% 保留
        assertEquals("inspect", structured["tool"]?.jsonPrimitive?.content)
        assertEquals(0, structured["exitCode"]?.jsonPrimitive?.intOrNull)
        assertEquals("completed", structured["status"]?.jsonPrimitive?.content)
        assertEquals(false, structured["outputTruncated"]?.jsonPrimitive?.booleanOrNull)
        assertEquals("com.demo.compat", structured["data"]?.jsonObject?.get("packageName")?.jsonPrimitive?.content)
        // 新版统一信封字段完整附带
        assertEquals(1, structured["schemaVersion"]?.jsonPrimitive?.intOrNull)
        assertEquals("NONE", structured["errorKind"]?.jsonPrimitive?.content)
        assertNotNull(structured["envelope"]?.jsonObject)
    }

    @Test
    fun `DiagnosticSummary 兼容读取（缺省历史字段、未知扩展字段容错）与未知高版本拒绝`() {
        val minimalJson = """{"formatVersion":1,"runId":"compat-diag-1","stage":"COMPLETED","recoveryOutcome":"HEALTHY"}"""
        val decodedMin = DiagnosticSummary.fromJson(minimalJson)
        assertEquals("compat-diag-1", decodedMin.runId)
        assertEquals(DiagnosticSummary.Stage.COMPLETED, decodedMin.stage)
        assertEquals(DiagnosticSummary.RecoveryOutcome.HEALTHY, decodedMin.recoveryOutcome)
        assertTrue(decodedMin.redacted)

        val extendedJson = """{"formatVersion":1,"runId":"compat-diag-2","stage":"DEGRADED","recoveryOutcome":"DEGRADED","futureHint":"ok"}"""
        val decodedExt = DiagnosticSummary.fromJson(extendedJson)
        assertEquals("compat-diag-2", decodedExt.runId)

        val futureVersionJson = """{"formatVersion":99,"runId":"compat-diag-future"}"""
        assertThrows(IllegalArgumentException::class.java) { DiagnosticSummary.fromJson(futureVersionJson) }
        assertEquals(null, DiagnosticSummary.parseIfSupported(futureVersionJson))
    }

    private fun buildSpecTestIndex(): DexIndex {
        val card = ClassInfo("com.demo.compat.Card", "java.lang.Object", emptyList(), 1).apply {
            methods += MethodInfo(
                owner = "com.demo.compat.Card",
                name = "bind",
                params = listOf("java.lang.String"),
                returns = "void",
                flags = 1,
                strings = setOf("compat_card_anchor"),
                calls = emptySet(),
                fieldRefs = emptySet(),
            )
        }
        val anchor = ClassInfo("com.demo.compat.Anchor", "java.lang.Object", emptyList(), 1).apply {
            methods += MethodInfo(
                owner = "com.demo.compat.Anchor",
                name = "init",
                params = emptyList(),
                returns = "void",
                flags = 1,
                strings = setOf("compat_anchor_only"),
                calls = emptySet(),
                fieldRefs = emptySet(),
            )
        }
        return DexIndex.of(listOf(card, anchor))
    }

    private fun fakeCacheRecord(magic: Int, format: Int, digest: String): ByteArray {
        val out = ByteArrayOutputStream()
        DataOutputStream(out).use { dos ->
            dos.writeInt(magic)
            dos.writeInt(format)
            dos.writeUTF(digest)
            dos.write(ByteArray(96))
        }
        return out.toByteArray()
    }

    private fun buildTinyApk(fileName: String): File {
        val pool = DexPool(Opcodes.getDefault())
        val impl = MutableMethodImplementation(2).apply {
            addInstruction(BuilderInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("cache_compat_anchor")))
            addInstruction(BuilderInstruction10x(Opcode.RETURN_VOID))
        }
        val m = ImmutableMethod(
            "Lcom/demo/cache/Target;",
            "go",
            emptyList(),
            "V",
            AccessFlags.PUBLIC.value,
            null,
            null,
            ImmutableMethodImplementation.of(impl),
        )
        pool.internClass(
            ImmutableClassDef(
                "Lcom/demo/cache/Target;",
                AccessFlags.PUBLIC.value,
                "Ljava/lang/Object;",
                emptyList(),
                null,
                null,
                emptyList(),
                listOf(m),
            ),
        )
        val store = MemoryDataStore()
        pool.writeTo(store)
        val dexBytes = store.data.copyOf(store.size)
        val apk = File(temp.root, fileName)
        ZipOutputStream(apk.outputStream().buffered()).use { z ->
            z.putNextEntry(ZipEntry("classes.dex"))
            z.write(dexBytes)
            z.closeEntry()
        }
        return apk
    }
}
