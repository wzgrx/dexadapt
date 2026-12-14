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
import io.github.wzgrx.dexadapt.Catalog
import io.github.wzgrx.dexadapt.ClassQuery
import io.github.wzgrx.dexadapt.ClassSymbol
import io.github.wzgrx.dexadapt.MethodQuery
import io.github.wzgrx.dexadapt.MethodShape
import io.github.wzgrx.dexadapt.MethodSymbol
import io.github.wzgrx.dexadapt.TypeRef
import io.github.wzgrx.dexadapt.spec.Spec
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.PrintStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.file.NoSuchFileException
import java.util.concurrent.CancellationException
import java.util.concurrent.TimeoutException
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/**
 * DA-10 跨入口（CLI / MCP）统一机器可读输出契约回归测试：
 * - 用 `dexlib2` 动态构造真实小型 APK 与 Spec，实测同一输入经 CLI 与 MCP 输出语义完全等价；
 * - 校验默认 `--json` 100% 保持原格式零破坏，`--envelope` 输出标准 [MachineEnvelope]；
 * - 校验 MCP `structuredContent` 100% 保留既有字段并附加标准信封与全部 [ErrorKind] 稳定错误分类。
 */
class CrossEntryContractTest {
    @get:Rule
    val temp = TemporaryFolder()

    private var oldCache: String? = null

    @Before
    fun setup() {
        oldCache = System.getProperty("dexadapt.cache.dir")
        System.setProperty("dexadapt.cache.dir", "off")
    }

    @After
    fun cleanup() {
        if (oldCache == null) System.clearProperty("dexadapt.cache.dir")
        else System.setProperty("dexadapt.cache.dir", oldCache)
    }

    @Test
    fun `CLI 与 MCP 对同一 APK 和 Spec 在 inspect、probe、diagnose、audit、align-dex 上输出语义一致`() {
        val dexBytes = buildContractDex()
        val apk = buildTestApk("contract.apk", "com.demo.contract", 202601, "2.6.1", dexBytes)
        val rawDex = File(temp.root, "dump.dex").apply { writeBytes(dexBytes) }
        val alignedCli = File(temp.root, "dump-cli.dex")
        val alignedMcp = File(temp.root, "dump-mcp.dex")

        val owner = ClassSymbol("feed.owner", ClassQuery(strings = listOf("feed_card_anchor")))
        val render = MethodSymbol(
            "feed.render",
            MethodQuery(owner = TypeRef.Of(owner), shape = MethodShape(strings = listOf("render_feed_item"))),
        )
        val okSpecFile = temp.newFile("ok-spec.yaml").apply {
            writeText(Spec("com.demo.contract", Catalog(listOf(owner, render))).toYaml())
        }

        // 1. inspect：CLI --json（零破坏原格式）vs CLI --envelope vs MCP
        val (inspectCode, inspectRaw) = captureCli(listOf("inspect", apk.path, "--json"))
        assertEquals(0, inspectCode)
        val inspectRawObj = Json.parseToJsonElement(inspectRaw).jsonObject
        assertEquals("com.demo.contract", inspectRawObj["packageName"]?.jsonPrimitive?.content)
        assertFalse("默认 --json 不应包裹 schemaVersion 信封", inspectRawObj.containsKey("schemaVersion"))

        val (inspectEnvCode, inspectEnvText) = captureCli(listOf("inspect", apk.path, "--json", "--envelope"))
        assertEquals(0, inspectEnvCode)
        val inspectEnv = MachineEnvelope.fromJson(inspectEnvText)
        assertEquals(MachineEnvelope.SCHEMA_VERSION, inspectEnv.schemaVersion)
        assertTrue(inspectEnv.completed)
        assertTrue(inspectEnv.supported)
        assertEquals(ErrorKind.NONE, inspectEnv.errorKind)
        assertFalse(inspectEnv.partial)
        assertEquals(inspectRawObj, inspectEnv.result?.jsonObject)

        val inspectMcp = invokeMcpInProcess(
            "inspect",
            buildJsonObject {
                put("apk", apk.path)
                put("json", true)
            },
        )
        assertEquals(false, inspectMcp["isError"]?.jsonPrimitive?.booleanOrNull)
        val inspectStructured = requireNotNull(inspectMcp["structuredContent"]?.jsonObject)
        assertLegacyStructuredFields(inspectStructured, expectedTool = "inspect", expectedExitCode = 0)
        assertEnvelopeFields(inspectStructured, expectedCompleted = true, expectedSupported = true, expectedErrorKind = ErrorKind.NONE)
        assertEquals(inspectRawObj, inspectStructured["data"]?.jsonObject)
        assertEquals(inspectRawObj, inspectStructured["envelope"]?.jsonObject?.get("result")?.jsonObject)

        // 2. probe：CLI --json / --envelope vs MCP
        val (probeCode, probeRaw) = captureCli(listOf("probe", "--spec", okSpecFile.path, "--apk", apk.path, "--json"))
        assertEquals(0, probeCode)
        val probeRawObj = Json.parseToJsonElement(probeRaw).jsonObject
        val (probeEnvCode, probeEnvText) = captureCli(listOf("probe", "--spec", okSpecFile.path, "--apk", apk.path, "--envelope"))
        assertEquals(0, probeEnvCode)
        val probeEnv = MachineEnvelope.fromJson(probeEnvText)
        assertEquals(ErrorKind.NONE, probeEnv.errorKind)
        assertEquals(probeRawObj.getValue("symbols"), requireNotNull(probeEnv.result?.jsonObject).getValue("symbols"))

        val probeMcp = invokeMcpInProcess(
            "probe",
            buildJsonObject {
                put("spec", okSpecFile.path)
                put("apk", apk.path)
                put("json", true)
            },
        )
        val probeStructured = requireNotNull(probeMcp["structuredContent"]?.jsonObject)
        assertLegacyStructuredFields(probeStructured, expectedTool = "probe", expectedExitCode = 0)
        assertEnvelopeFields(probeStructured, expectedCompleted = true, expectedSupported = true, expectedErrorKind = ErrorKind.NONE, expectedPartial = false)
        val probeMcpData = requireNotNull(probeStructured["data"]?.jsonObject)
        assertEquals(probeRawObj.getValue("dexSha256"), probeMcpData.getValue("dexSha256"))
        assertEquals(probeRawObj.getValue("symbols"), probeMcpData.getValue("symbols"))

        // 3. audit：CLI --json / --envelope vs MCP
        val auditOutCli = temp.newFolder("audit-cli")
        val auditOutMcp = temp.newFolder("audit-mcp")
        val (auditCode, auditRaw) = captureCli(
            listOf("audit", "--spec", okSpecFile.path, "--apk", apk.path, "--out", auditOutCli.path, "--json"),
        )
        assertEquals(0, auditCode)
        val auditRawObj = Json.parseToJsonElement(auditRaw).jsonObject
        val (auditEnvCode, auditEnvText) = captureCli(
            listOf("audit", "--spec", okSpecFile.path, "--apk", apk.path, "--envelope"),
        )
        assertEquals(0, auditEnvCode)
        val auditEnv = MachineEnvelope.fromJson(auditEnvText)
        assertEquals(ErrorKind.NONE, auditEnv.errorKind)
        val auditEnvResult = requireNotNull(auditEnv.result?.jsonObject)
        assertEquals(auditRawObj.getValue("passed"), auditEnvResult.getValue("passed"))
        assertEquals(auditRawObj.getValue("catalogFingerprint"), auditEnvResult.getValue("catalogFingerprint"))

        val auditMcp = invokeMcpInProcess(
            "audit",
            buildJsonObject {
                put("spec", okSpecFile.path)
                put("apk", buildJsonArray { add(JsonPrimitive(apk.path)) })
                put("out", auditOutMcp.path)
                put("json", true)
            },
        )
        val auditStructured = requireNotNull(auditMcp["structuredContent"]?.jsonObject)
        assertLegacyStructuredFields(auditStructured, expectedTool = "audit", expectedExitCode = 0)
        assertEnvelopeFields(auditStructured, expectedCompleted = true, expectedSupported = true, expectedErrorKind = ErrorKind.NONE, expectedPartial = false)
        assertTrue(auditStructured.containsKey("outputDirectory"))
        assertTrue(auditStructured.containsKey("reportPath"))
        val auditMcpData = requireNotNull(auditStructured["data"]?.jsonObject)
        assertEquals(auditRawObj.getValue("passed"), auditMcpData.getValue("passed"))
        assertEquals(auditRawObj.getValue("catalogFingerprint"), auditMcpData.getValue("catalogFingerprint"))

        // 4. diagnose（存在缺失符号 -> 退出码 3，验证 RESOLUTION_FAILED 与 partial 标记一致）
        val missingSym = ClassSymbol("feed.absent_sym", ClassQuery(strings = listOf("nonexistent_string_xyz")))
        val partialSpecFile = temp.newFile("partial-spec.yaml").apply {
            writeText(Spec("com.demo.contract", Catalog(listOf(owner, missingSym))).toYaml())
        }
        val (diagCode, diagEnvText) = captureCli(
            listOf("diagnose", "--spec", partialSpecFile.path, "--apk", apk.path, "--id", "feed.owner", "--id", "feed.absent_sym", "--envelope"),
        )
        assertEquals(3, diagCode)
        val diagEnv = MachineEnvelope.fromJson(diagEnvText)
        assertTrue("退出码 3 属于解析未达标但命令执行完成", diagEnv.completed)
        assertTrue(diagEnv.supported)
        assertEquals(ErrorKind.RESOLUTION_FAILED, diagEnv.errorKind)
        assertTrue("部分命中且部分缺失应标记 partial=true", diagEnv.partial)
        assertEquals(2, diagEnv.result?.jsonArray?.size)

        val diagMcp = invokeMcpInProcess(
            "diagnose",
            buildJsonObject {
                put("spec", partialSpecFile.path)
                put("apk", apk.path)
                put("id", buildJsonArray { add(JsonPrimitive("feed.owner")); add(JsonPrimitive("feed.absent_sym")) })
                put("json", true)
            },
        )
        assertEquals(true, diagMcp["isError"]?.jsonPrimitive?.booleanOrNull)
        val diagStructured = requireNotNull(diagMcp["structuredContent"]?.jsonObject)
        assertLegacyStructuredFields(diagStructured, expectedTool = "diagnose", expectedExitCode = 3)
        assertEnvelopeFields(diagStructured, expectedCompleted = true, expectedSupported = true, expectedErrorKind = ErrorKind.RESOLUTION_FAILED)
        assertEquals(true, diagStructured["partial"]?.jsonPrimitive?.booleanOrNull)
        val stripElapsed: (Any?) -> String = { el ->
            el.toString().replace(Regex("\"elapsedMicros\":\\d+"), "\"elapsedMicros\":0")
        }
        assertEquals(stripElapsed(diagEnv.result), stripElapsed(diagStructured["data"]))

        // 5. align-dex / align_dex：CLI --envelope vs MCP（校验文件输出型工具同时保留 outputFile 与 outputDirectory）
        val (alignCode, alignEnvText) = captureCli(
            listOf("align-dex", rawDex.path, "--out", alignedCli.path, "--envelope"),
        )
        assertEquals(0, alignCode)
        val alignEnv = MachineEnvelope.fromJson(alignEnvText)
        assertEquals(ErrorKind.NONE, alignEnv.errorKind)

        val alignMcp = invokeMcpInProcess(
            "align_dex",
            buildJsonObject {
                put("input", rawDex.path)
                put("out", alignedMcp.path)
                put("json", true)
            },
        )
        val alignStructured = requireNotNull(alignMcp["structuredContent"]?.jsonObject)
        assertLegacyStructuredFields(alignStructured, expectedTool = "align_dex", expectedExitCode = 0)
        assertEquals(alignedMcp.absolutePath, alignStructured["outputFile"]?.jsonPrimitive?.content)
        assertEquals(alignedMcp.absolutePath, alignStructured["outputDirectory"]?.jsonPrimitive?.content)
        assertEquals(
            requireNotNull(alignEnv.result?.jsonObject).getValue("alignedSize"),
            requireNotNull(alignStructured["data"]?.jsonObject).getValue("alignedSize"),
        )
        assertTrue("CLI 与 MCP 对齐产出的 DEX 字节流必须完全一致", alignedCli.readBytes().contentEquals(alignedMcp.readBytes()))
    }

    @Test
    fun `CLI --envelope 覆盖未知命令、缺参、文件缺失与格式异常退出路径`() {
        // 1. 未知命令
        val (unknownCode, unknownOut) = captureCli(listOf("no-such-cmd", "--envelope"))
        assertEquals(1, unknownCode)
        val unknownEnv = MachineEnvelope.fromJson(unknownOut)
        assertFalse(unknownEnv.completed)
        assertTrue(unknownEnv.supported)
        assertEquals(ErrorKind.INVALID_ARGUMENT, unknownEnv.errorKind)
        assertTrue(unknownEnv.warnings.any { it.level == WarningLevel.ERROR && it.code == "INVALID_ARGUMENT" })

        // 2. 缺少必需参数
        val (missingArgCode, missingArgOut) = captureCli(listOf("probe", "--envelope"))
        assertEquals(2, missingArgCode)
        val missingArgEnv = MachineEnvelope.fromJson(missingArgOut)
        assertFalse(missingArgEnv.completed)
        assertEquals(ErrorKind.INVALID_ARGUMENT, missingArgEnv.errorKind)

        // 3. 文件不存在
        val nonexistentApk = File(temp.root, "missing-host.apk")
        val (notFoundCode, notFoundOut) = captureCli(listOf("inspect", nonexistentApk.path, "--envelope"))
        assertEquals(2, notFoundCode)
        val notFoundEnv = MachineEnvelope.fromJson(notFoundOut)
        assertFalse(notFoundEnv.completed)
        assertEquals(ErrorKind.INPUT_NOT_FOUND, notFoundEnv.errorKind)

        // 4. 不支持的 DEX 041 格式
        val dex041 = ByteArray(112)
        "dex\n041\u0000".toByteArray(Charsets.US_ASCII).copyInto(dex041)
        val dex041File = File(temp.root, "v041.dex").apply { writeBytes(dex041) }
        val (unsupCode, unsupOut) = captureCli(listOf("align-dex", dex041File.path, "--envelope"))
        assertEquals(2, unsupCode)
        val unsupEnv = MachineEnvelope.fromJson(unsupOut)
        assertFalse(unsupEnv.completed)
        assertFalse(unsupEnv.supported)
        assertEquals(ErrorKind.UNSUPPORTED_FORMAT, unsupEnv.errorKind)

        // 5. 损坏的非 ZIP 安装包
        val corruptApk = File(temp.root, "corrupt.apk").apply { writeText("not a zip archive") }
        val (corruptCode, corruptOut) = captureCli(listOf("inspect", corruptApk.path, "--envelope"))
        assertEquals(2, corruptCode)
        val corruptEnv = MachineEnvelope.fromJson(corruptOut)
        assertFalse(corruptEnv.completed)
        assertFalse(corruptEnv.supported)
        assertEquals(ErrorKind.UNSUPPORTED_FORMAT, corruptEnv.errorKind)
    }

    @Test
    fun `CLI 与 MCP 在全败、部分命中及 audit 扩展门禁警告上完全等价`() {
        val dexBytes = buildContractDex()
        val apk = buildTestApk("parity-fail.apk", "com.demo.contract", 202602, "2.6.2", dexBytes)
        val owner = ClassSymbol("feed.owner", ClassQuery(strings = listOf("feed_card_anchor")))
        val missingA = ClassSymbol("feed.miss_a", ClassQuery(strings = listOf("never_found_a")))
        val missingB = ClassSymbol("feed.miss_b", ClassQuery(strings = listOf("never_found_b")))

        val allMissSpec = temp.newFile("all-miss.yaml").apply {
            writeText(Spec("com.demo.contract", Catalog(listOf(missingA, missingB))).toYaml())
        }
        val partialSpec = temp.newFile("partial-probe.yaml").apply {
            writeText(Spec("com.demo.contract", Catalog(listOf(owner, missingA))).toYaml())
        }
        val okSpec = temp.newFile("ok-gate.yaml").apply {
            writeText(Spec("com.demo.contract", Catalog(listOf(owner))).toYaml())
        }

        // 1. diagnose 全部未命中 -> CLI 与 MCP 均须 partial=false
        val (diagMissCode, diagMissText) = captureCli(
            listOf("diagnose", "--spec", allMissSpec.path, "--apk", apk.path, "--envelope"),
        )
        assertEquals(3, diagMissCode)
        val diagMissCli = MachineEnvelope.fromJson(diagMissText)
        assertFalse("0 命中全败时 diagnose CLI 不应为 partial", diagMissCli.partial)
        val diagMissMcp = invokeMcpInProcess(
            "diagnose",
            buildJsonObject {
                put("spec", allMissSpec.path)
                put("apk", apk.path)
                put("json", true)
            },
        )
        val diagMissMcpStructured = requireNotNull(diagMissMcp["structuredContent"]?.jsonObject)
        assertEnvelopeFields(
            diagMissMcpStructured,
            expectedCompleted = true,
            expectedSupported = true,
            expectedErrorKind = ErrorKind.RESOLUTION_FAILED,
            expectedPartial = false,
        )

        // 2. probe 全部未命中 -> CLI 与 MCP 均须 partial=false
        val (probeMissCode, probeMissText) = captureCli(
            listOf("probe", "--spec", allMissSpec.path, "--apk", apk.path, "--envelope"),
        )
        assertEquals(3, probeMissCode)
        val probeMissCli = MachineEnvelope.fromJson(probeMissText)
        assertFalse("0 命中全败时 probe CLI 不应为 partial", probeMissCli.partial)
        val probeMissMcp = invokeMcpInProcess(
            "probe",
            buildJsonObject {
                put("spec", allMissSpec.path)
                put("apk", apk.path)
                put("json", true)
            },
        )
        val probeMissMcpStructured = requireNotNull(probeMissMcp["structuredContent"]?.jsonObject)
        assertEnvelopeFields(
            probeMissMcpStructured,
            expectedCompleted = true,
            expectedSupported = true,
            expectedErrorKind = ErrorKind.RESOLUTION_FAILED,
            expectedPartial = false,
        )

        // 3. probe 部分命中 -> CLI 与 MCP 均须 partial=true
        val (probePartCode, probePartText) = captureCli(
            listOf("probe", "--spec", partialSpec.path, "--apk", apk.path, "--envelope"),
        )
        assertEquals(3, probePartCode)
        val probePartCli = MachineEnvelope.fromJson(probePartText)
        assertTrue("部分命中时 probe CLI 应为 partial=true", probePartCli.partial)
        val probePartMcp = invokeMcpInProcess(
            "probe",
            buildJsonObject {
                put("spec", partialSpec.path)
                put("apk", apk.path)
                put("json", true)
            },
        )
        val probePartMcpStructured = requireNotNull(probePartMcp["structuredContent"]?.jsonObject)
        assertEnvelopeFields(
            probePartMcpStructured,
            expectedCompleted = true,
            expectedSupported = true,
            expectedErrorKind = ErrorKind.RESOLUTION_FAILED,
            expectedPartial = true,
        )

        // 4. audit 扩展门禁失败（真实生成的异包基线报告触发 extraGateFailures）-> CLI 与 MCP 均须透传 AUDIT_GATE_FAILED 警告
        val otherApk = buildTestApk("other-app.apk", "com.other.app", 1, "1.0", dexBytes)
        val otherSpec = temp.newFile("other-app-spec.yaml").apply {
            writeText(Spec("com.other.app", Catalog(listOf(owner))).toYaml())
        }
        val otherOut = temp.newFolder("other-baseline-out")
        val (otherCode, _) = captureCli(
            listOf("audit", "--spec", otherSpec.path, "--apk", otherApk.path, "--out", otherOut.path),
        )
        assertEquals(0, otherCode)
        val foreignBaseline = File(otherOut, "audit-report.json")
        assertTrue("应成功产出异包基线报告", foreignBaseline.isFile)
        val (auditGateCode, auditGateText) = captureCli(
            listOf("audit", "--spec", okSpec.path, "--apk", apk.path, "--baseline", foreignBaseline.path, "--envelope"),
        )
        assertEquals(3, auditGateCode)
        val auditGateCli = MachineEnvelope.fromJson(auditGateText)
        assertTrue(
            "CLI audit 扩展门禁失败必须产出 AUDIT_GATE_FAILED 警告",
            auditGateCli.warnings.any { it.code == "AUDIT_GATE_FAILED" && it.level == WarningLevel.ERROR },
        )

        val auditGateMcpOut = temp.newFolder("audit-gate-mcp")
        val auditGateMcp = invokeMcpInProcess(
            "audit",
            buildJsonObject {
                put("spec", okSpec.path)
                put("apk", buildJsonArray { add(JsonPrimitive(apk.path)) })
                put("baseline", foreignBaseline.path)
                put("out", auditGateMcpOut.path)
                put("json", true)
            },
        )
        val auditGateMcpStructured = requireNotNull(auditGateMcp["structuredContent"]?.jsonObject)
        assertEnvelopeFields(
            auditGateMcpStructured,
            expectedCompleted = true,
            expectedSupported = true,
            expectedErrorKind = ErrorKind.RESOLUTION_FAILED,
            expectedPartial = auditGateCli.partial,
        )
        val mcpWarnings = MachineEnvelope.fromJson(auditGateMcpStructured.getValue("envelope").toString()).warnings
        assertEquals("MCP 与 CLI 的 audit 扩展门禁 warnings 必须完全一致", auditGateCli.warnings, mcpWarnings)
    }

    @Test
    fun `MachineEnvelope 完整覆盖全部 ErrorKind 分类、MCP 错误载荷与高版本拒绝`() {
        // 1. 退出码工厂映射
        val okEnv = MachineEnvelope.fromExitCode(0, result = buildJsonObject { put("ok", true) })
        assertEquals(ErrorKind.NONE, okEnv.errorKind)
        assertTrue(okEnv.completed && okEnv.supported)

        val argEnv = MachineEnvelope.fromExitCode(1, errorMessage = "缺少 --spec")
        assertEquals(ErrorKind.INVALID_ARGUMENT, argEnv.errorKind)
        assertFalse(argEnv.completed)
        assertTrue(argEnv.supported)

        val resEnv = MachineEnvelope.fromExitCode(3, errorMessage = "符号缺失")
        assertEquals(ErrorKind.RESOLUTION_FAILED, resEnv.errorKind)
        assertTrue(resEnv.completed)

        val notFoundEnv = MachineEnvelope.fromExitCode(2, errorMessage = "基线报告文件不存在：/nope.json")
        assertEquals(ErrorKind.INPUT_NOT_FOUND, notFoundEnv.errorKind)

        val unsupportedEnv = MachineEnvelope.fromExitCode(2, errorMessage = "不支持的 DEX 041 容器格式")
        assertEquals(ErrorKind.UNSUPPORTED_FORMAT, unsupportedEnv.errorKind)
        assertFalse(unsupportedEnv.supported)

        val cancelEnv = MachineEnvelope.fromExitCode(130, errorMessage = "SIGINT")
        assertEquals(ErrorKind.CANCELLED, cancelEnv.errorKind)

        val timeoutEnv = MachineEnvelope.fromExitCode(124, errorMessage = "命令超时")
        assertEquals(ErrorKind.TIMEOUT, timeoutEnv.errorKind)

        val internalEnv = MachineEnvelope.fromExitCode(137, errorMessage = "SIGKILL")
        assertEquals(ErrorKind.INTERNAL_ERROR, internalEnv.errorKind)

        // 2. 异常分类工厂
        assertEquals(ErrorKind.CANCELLED, MachineEnvelope.fromThrowable(CancellationException("stop")).errorKind)
        assertEquals(ErrorKind.TIMEOUT, MachineEnvelope.fromThrowable(TimeoutException("deadline")).errorKind)
        assertEquals(ErrorKind.INPUT_NOT_FOUND, MachineEnvelope.fromThrowable(NoSuchFileException("/missing")).errorKind)
        val unsupThrow = MachineEnvelope.fromThrowable(UnsupportedOperationException("bad format"))
        assertEquals(ErrorKind.UNSUPPORTED_FORMAT, unsupThrow.errorKind)
        assertFalse(unsupThrow.supported)
        assertEquals(ErrorKind.INVALID_ARGUMENT, MachineEnvelope.fromThrowable(IllegalArgumentException("参数非法")).errorKind)
        assertEquals(ErrorKind.INVALID_ARGUMENT, MachineEnvelope.fromThrowable(IllegalArgumentException("参数格式不正确")).errorKind)
        assertEquals(ErrorKind.INTERNAL_ERROR, MachineEnvelope.fromThrowable(IllegalStateException("internal invariant broken")).errorKind)
        assertEquals(ErrorKind.INTERNAL_ERROR, MachineEnvelope.fromThrowable(RuntimeException("cache entry 041 missing")).errorKind)
        assertEquals(ErrorKind.INTERNAL_ERROR, MachineEnvelope.fromThrowable(RuntimeException("unexpected")).errorKind)

        // 3. wrapMachineEnvelope 往返与高版本拒绝
        val wrapped = wrapMachineEnvelope("""{"hello":"world"}""", exitCode = 0)
        val roundTripped = MachineEnvelope.fromJson(wrapped)
        assertEquals("world", roundTripped.result?.jsonObject?.get("hello")?.jsonPrimitive?.content)
        assertThrows(IllegalArgumentException::class.java) {
            MachineEnvelope.fromJson("""{"schemaVersion":99,"completed":true,"supported":true,"errorKind":"NONE","partial":false,"warnings":[],"result":null}""")
        }

        // 4. MCP JSON-RPC 错误分支携带稳定 errorKind 与 envelope，同时 tools/list 声明新 schema 字段
        val buffer = ByteArrayOutputStream()
        val requests = listOf(
            """{"jsonrpc":"2.0","id":1,"method":"tools/list"}""",
            """{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"inspect","arguments":{}}}""",
            """{"jsonrpc":"2.0","id":3,"method":"unknown/method"}""",
            """{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"inspect","arguments":{"apk":"/missing.apk"}}}""",
        ).joinToString("\n")
        Mcp.serveForTest(requests.byteInputStream(Charsets.UTF_8), PrintStream(buffer, true, Charsets.UTF_8)) { _, _, _ ->
            2 to "文件不存在：/missing.apk"
        }
        val replies = buffer.toString(Charsets.UTF_8)
            .lines()
            .filter { it.isNotBlank() }
            .map { Json.parseToJsonElement(it).jsonObject }
            .associateBy { requireNotNull(it["id"]?.jsonPrimitive?.content) }

        val tools = requireNotNull(replies.getValue("1")["result"]?.jsonObject?.get("tools")?.jsonArray)
        val inspectProps = requireNotNull(
            tools.first { it.jsonObject["name"]?.jsonPrimitive?.content == "inspect" }
                .jsonObject["outputSchema"]?.jsonObject?.get("properties")?.jsonObject,
        )
        for (field in listOf("schemaVersion", "completed", "supported", "errorKind", "partial", "warnings", "envelope")) {
            assertTrue("outputSchema 必须声明 $field", inspectProps.containsKey(field))
        }

        val badParamErr = requireNotNull(replies.getValue("2")["error"]?.jsonObject)
        assertEquals(-32602, badParamErr["code"]?.jsonPrimitive?.intOrNull)
        assertEquals("INVALID_ARGUMENT", badParamErr["data"]?.jsonObject?.get("errorKind")?.jsonPrimitive?.content)

        val unknownMethodErr = requireNotNull(replies.getValue("3")["error"]?.jsonObject)
        assertEquals(-32601, unknownMethodErr["code"]?.jsonPrimitive?.intOrNull)
        assertEquals("UNSUPPORTED_FORMAT", unknownMethodErr["data"]?.jsonObject?.get("errorKind")?.jsonPrimitive?.content)
        assertEquals(false, unknownMethodErr["data"]?.jsonObject?.get("supported")?.jsonPrimitive?.booleanOrNull)

        val exit2Structured = requireNotNull(replies.getValue("4")["result"]?.jsonObject?.get("structuredContent")?.jsonObject)
        assertEquals("INPUT_NOT_FOUND", exit2Structured["errorKind"]?.jsonPrimitive?.content)
        assertEquals(false, exit2Structured["completed"]?.jsonPrimitive?.booleanOrNull)
        assertNull(exit2Structured["data"])
    }

    @Test
    fun `P1-R03 全入口 --envelope 闭环：help、probe --out 双通道与 CancellationException 信封`() {
        val dexBytes = buildContractDex()
        val apk = buildTestApk("r03-envelope.apk", "com.demo.contract", 202603, "2.6.3", dexBytes)
        val owner = ClassSymbol("feed.owner", ClassQuery(strings = listOf("feed_card_anchor")))
        val missing = ClassSymbol("feed.missing", ClassQuery(strings = listOf("missing_anchor_r03")))
        val partialSpec = temp.newFile("r03-partial.yaml").apply {
            writeText(Spec("com.demo.contract", Catalog(listOf(owner, missing))).toYaml())
        }

        // 1. help --envelope 与 --help --envelope 均输出标准 MachineEnvelope；无 --envelope 保持纯文本
        for (cmd in listOf(listOf("help", "--envelope"), listOf("--help", "--envelope"), listOf("-h", "--envelope"))) {
            val (code, out) = captureCli(cmd)
            assertEquals(0, code)
            val env = MachineEnvelope.fromJson(out)
            assertTrue(env.completed)
            assertTrue(env.supported)
            assertEquals(ErrorKind.NONE, env.errorKind)
            val usage = env.result?.jsonObject?.get("usage")?.jsonPrimitive?.content.orEmpty()
            assertTrue("help 信封 result.usage 必须包含命令帮助文本", usage.contains("dexadapt <命令>"))
        }
        val (plainHelpCode, plainHelpOut) = captureCli(listOf("help"))
        assertEquals(0, plainHelpCode)
        assertTrue(plainHelpOut.contains("dexadapt <命令>"))
        assertFalse(plainHelpOut.trimStart().startsWith("{"))

        // 2. probe --envelope --out <file>（不带 --json 与带 --json）：写文件的同时 stdout 仍输出标准 MachineEnvelope
        val probeOutText = File(temp.root, "probe-r03.txt")
        val (pTxtCode, pTxtStdout) = captureCli(
            listOf("probe", "--spec", partialSpec.path, "--apk", apk.path, "--out", probeOutText.path, "--envelope"),
        )
        assertEquals(3, pTxtCode)
        assertTrue("probe --envelope --out 必须写入文件", probeOutText.isFile && probeOutText.readText().contains("DEX:"))
        assertTrue("probe --envelope --out stdout 不得为空", pTxtStdout.isNotBlank())
        val pTxtEnv = MachineEnvelope.fromJson(pTxtStdout)
        assertTrue(pTxtEnv.completed)
        assertEquals(ErrorKind.RESOLUTION_FAILED, pTxtEnv.errorKind)
        assertTrue("部分命中时 probe --envelope --out 应标记 partial=true", pTxtEnv.partial)
        assertEquals(probeOutText.absolutePath, pTxtEnv.result?.jsonObject?.get("outputPath")?.jsonPrimitive?.content)
        assertEquals(2, pTxtEnv.result?.jsonObject?.get("symbols")?.jsonArray?.size)

        val probeOutJson = File(temp.root, "probe-r03.json")
        val (pJsonCode, pJsonStdout) = captureCli(
            listOf("probe", "--spec", partialSpec.path, "--apk", apk.path, "--json", "--out", probeOutJson.path, "--envelope"),
        )
        assertEquals(3, pJsonCode)
        assertTrue("probe --json --envelope --out 文件应为 JSON", probeOutJson.readText().trimStart().startsWith("{"))
        val pJsonEnv = MachineEnvelope.fromJson(pJsonStdout)
        assertTrue(pJsonEnv.partial)
        assertEquals(probeOutJson.absolutePath, pJsonEnv.result?.jsonObject?.get("outputPath")?.jsonPrimitive?.content)

        // 非 --envelope 模式下 probe --out 仍保持仅写文件、空 stdout 向后兼容
        val probeLegacyOut = File(temp.root, "probe-legacy.txt")
        val (pLegacyCode, pLegacyStdout) = captureCli(
            listOf("probe", "--spec", partialSpec.path, "--apk", apk.path, "--out", probeLegacyOut.path),
        )
        assertEquals(3, pLegacyCode)
        assertTrue(probeLegacyOut.isFile)
        assertTrue(pLegacyStdout.isBlank())

        // 3. CancellationException 在 --envelope 下输出 CANCELLED 信封且返回 130；非信封保持原样抛出；VirtualMachineError 永不吞噬
        val (cancelCode, cancelOut) = captureCliWithDispatcher(listOf("probe", "--envelope")) { _, _ ->
            throw CancellationException("用户取消任务")
        }
        assertEquals(130, cancelCode)
        val cancelEnv = MachineEnvelope.fromJson(cancelOut)
        assertFalse(cancelEnv.completed)
        assertTrue(cancelEnv.supported)
        assertEquals(ErrorKind.CANCELLED, cancelEnv.errorKind)
        assertTrue(cancelEnv.warnings.any { it.level == WarningLevel.ERROR && it.code == "CANCELLED" })

        assertThrows(CancellationException::class.java) {
            val _ = runWithDispatcher(listOf("probe")) { _, _ -> throw CancellationException("非信封取消") }
        }
        assertThrows(OutOfMemoryError::class.java) {
            val _ = runWithDispatcher(listOf("probe", "--envelope")) { _, _ -> throw OutOfMemoryError("fatal vm error") }
        }
    }

    @Test
    fun `P1-R04 MCP 在默认模式、json=false、probe+out、历史残留报告与截断场景下与 CLI 契约严格对齐`() {
        val dexBytes = buildContractDex()
        val apk = buildTestApk("r04-mcp.apk", "com.demo.contract", 202604, "2.6.4", dexBytes)
        val owner = ClassSymbol("feed.owner", ClassQuery(strings = listOf("feed_card_anchor")))
        val missing = ClassSymbol("feed.missing", ClassQuery(strings = listOf("missing_anchor_r04")))
        val partialSpec = temp.newFile("r04-partial.yaml").apply {
            writeText(Spec("com.demo.contract", Catalog(listOf(owner, missing))).toYaml())
        }
        val okSpec = temp.newFile("r04-ok.yaml").apply {
            writeText(Spec("com.demo.contract", Catalog(listOf(owner))).toYaml())
        }

        val (cliProbeCode, cliProbeText) = captureCli(
            listOf("probe", "--spec", partialSpec.path, "--apk", apk.path, "--envelope"),
        )
        assertEquals(3, cliProbeCode)
        val cliProbeEnv = MachineEnvelope.fromJson(cliProbeText)
        assertTrue(cliProbeEnv.partial)
        assertTrue("CLI probe 部分命中不应附加冗余 RESOLUTION_FAILED 警告", cliProbeEnv.warnings.isEmpty())

        // 1. MCP probe 省略 json 与显式 json=false：均必须 partial=true 且 warnings 与 CLI 一致
        for (extraArgs in listOf(
            buildJsonObject { put("spec", partialSpec.path); put("apk", apk.path) },
            buildJsonObject { put("spec", partialSpec.path); put("apk", apk.path); put("json", false) },
        )) {
            val res = invokeMcpInProcess("probe", extraArgs)
            assertEquals(true, res["isError"]?.jsonPrimitive?.booleanOrNull)
            val structured = requireNotNull(res["structuredContent"]?.jsonObject)
            assertEnvelopeFields(
                structured,
                expectedCompleted = true,
                expectedSupported = true,
                expectedErrorKind = ErrorKind.RESOLUTION_FAILED,
                expectedPartial = true,
            )
            assertEquals("MCP probe warnings 必须与 CLI 一致（无多余 RESOLUTION_FAILED）", 0, structured["warnings"]?.jsonArray?.size)
            assertNotNull(structured["data"]?.jsonObject)
        }

        // 2. MCP probe + out（不带 json 与带 json=true）：均须写文件且契约 partial=true / warnings 与 CLI 等价
        val mcpProbeOutTxt = File(temp.root, "mcp-probe-out.txt")
        val mcpProbeOutRes = invokeMcpInProcess(
            "probe",
            buildJsonObject {
                put("spec", partialSpec.path)
                put("apk", apk.path)
                put("out", mcpProbeOutTxt.path)
            },
        )
        assertTrue(mcpProbeOutTxt.isFile)
        assertTrue(mcpProbeOutTxt.readText().contains("DEX:"))
        val mcpProbeOutStructured = requireNotNull(mcpProbeOutRes["structuredContent"]?.jsonObject)
        assertEnvelopeFields(
            mcpProbeOutStructured,
            expectedCompleted = true,
            expectedSupported = true,
            expectedErrorKind = ErrorKind.RESOLUTION_FAILED,
            expectedPartial = true,
        )
        assertEquals(0, mcpProbeOutStructured["warnings"]?.jsonArray?.size)
        assertEquals(mcpProbeOutTxt.absolutePath, mcpProbeOutStructured["outputFile"]?.jsonPrimitive?.content)

        // 3. MCP diagnose 省略 json / json=false 同样精确对齐 partial=true 与 warnings
        val diagDefault = invokeMcpInProcess(
            "diagnose",
            buildJsonObject {
                put("spec", partialSpec.path)
                put("apk", apk.path)
                put("id", buildJsonArray { add(JsonPrimitive("feed.owner")); add(JsonPrimitive("feed.missing")) })
                put("json", false)
            },
        )
        val diagDefaultStructured = requireNotNull(diagDefault["structuredContent"]?.jsonObject)
        assertEnvelopeFields(
            diagDefaultStructured,
            expectedCompleted = true,
            expectedSupported = true,
            expectedErrorKind = ErrorKind.RESOLUTION_FAILED,
            expectedPartial = true,
        )
        assertEquals(0, diagDefaultStructured["warnings"]?.jsonArray?.size)

        // 4. MCP audit 绝不误读旧残留 audit-report.md 中的历史门禁告警
        val staleAuditDir = temp.newFolder("stale-audit-out")
        val staleReport = File(staleAuditDir, "audit-report.md").apply {
            writeText("# 旧审计报告\n\n## 扩展门禁未通过项\n\n- STALE_HISTORICAL_GATE_WARNING\n", Charsets.UTF_8)
        }
        val missingApk = File(temp.root, "does-not-exist-r04.apk")
        val failedAudit = invokeMcpInProcess(
            "audit",
            buildJsonObject {
                put("spec", okSpec.path)
                put("apk", buildJsonArray { add(JsonPrimitive(missingApk.path)) })
                put("out", staleAuditDir.path)
            },
        )
        val failedAuditStructured = requireNotNull(failedAudit["structuredContent"]?.jsonObject)
        assertFalse("旧残留报告文件应被清理而非沿用", staleReport.isFile)
        assertNull("本次 audit 未生成报告时不应返回旧 reportPath", failedAuditStructured["reportPath"])
        assertFalse(
            "历史告警绝不得混入当前 warnings",
            failedAuditStructured["warnings"].toString().contains("STALE_HISTORICAL_GATE_WARNING"),
        )

        // 5. MCP 输出超限截断场景（模拟 >1 MiB 输出且 exitCode=3）：标注 outputTruncated/partial/OUTPUT_TRUNCATED 且不伪造截断 JSON 告警
        val oversized = "{".repeat(1_048_600)
        val truncReq = buildJsonObject {
            put("jsonrpc", "2.0")
            put("id", 9)
            put("method", "tools/call")
            put(
                "params",
                buildJsonObject {
                    put("name", "probe")
                    put("arguments", buildJsonObject { put("spec", partialSpec.path); put("apk", apk.path) })
                },
            )
        }.toString()
        val truncBuf = ByteArrayOutputStream()
        Mcp.serveForTest(truncReq.byteInputStream(Charsets.UTF_8), PrintStream(truncBuf, true, Charsets.UTF_8)) { _, _, _ ->
            3 to oversized
        }
        val truncLine = truncBuf.toString(Charsets.UTF_8).lines().first { it.isNotBlank() }
        val truncStructured = requireNotNull(
            Json.parseToJsonElement(truncLine).jsonObject["result"]?.jsonObject?.get("structuredContent")?.jsonObject,
        )
        assertEquals(true, truncStructured["outputTruncated"]?.jsonPrimitive?.booleanOrNull)
        assertEnvelopeFields(
            truncStructured,
            expectedCompleted = true,
            expectedSupported = true,
            expectedErrorKind = ErrorKind.RESOLUTION_FAILED,
            expectedPartial = true,
        )
        val truncWarnings = MachineEnvelope.fromJson(truncStructured.getValue("envelope").toString()).warnings
        assertTrue(truncWarnings.any { it.code == "OUTPUT_TRUNCATED" && it.level == WarningLevel.WARN })
        assertFalse(truncWarnings.any { it.code == "RESOLUTION_FAILED" })
    }

    private fun captureCliWithDispatcher(
        args: List<String>,
        dispatcher: (List<String>, Boolean) -> Int,
    ): Pair<Int, String> {
        val oldOut = System.out
        val buf = ByteArrayOutputStream()
        val code = try {
            System.setOut(PrintStream(buf, true, Charsets.UTF_8))
            runWithDispatcher(args, dispatcher)
        } finally {
            System.setOut(oldOut)
        }
        return code to buf.toString(Charsets.UTF_8)
    }

    private fun assertLegacyStructuredFields(structured: JsonObject, expectedTool: String, expectedExitCode: Int) {
        assertEquals(expectedTool, structured["tool"]?.jsonPrimitive?.content)
        assertEquals(expectedExitCode, structured["exitCode"]?.jsonPrimitive?.intOrNull)
        assertEquals(if (expectedExitCode == 0) "completed" else "failed", structured["status"]?.jsonPrimitive?.content)
        assertNotNull(structured["output"])
        assertNotNull(structured["outputTruncated"])
    }

    private fun assertEnvelopeFields(
        structured: JsonObject,
        expectedCompleted: Boolean,
        expectedSupported: Boolean,
        expectedErrorKind: ErrorKind,
        expectedPartial: Boolean? = null,
    ) {
        assertEquals(MachineEnvelope.SCHEMA_VERSION, structured["schemaVersion"]?.jsonPrimitive?.intOrNull)
        assertEquals(expectedCompleted, structured["completed"]?.jsonPrimitive?.booleanOrNull)
        assertEquals(expectedSupported, structured["supported"]?.jsonPrimitive?.booleanOrNull)
        assertEquals(expectedErrorKind.name, structured["errorKind"]?.jsonPrimitive?.content)
        if (expectedPartial != null) {
            assertEquals(expectedPartial, structured["partial"]?.jsonPrimitive?.booleanOrNull)
        }
        val warningsArr = requireNotNull(structured["warnings"]?.jsonArray)
        val envObj = requireNotNull(structured["envelope"]?.jsonObject)
        val parsed = MachineEnvelope.fromJson(envObj.toString())
        assertEquals(expectedErrorKind, parsed.errorKind)
        assertEquals(expectedCompleted, parsed.completed)
        assertEquals(expectedSupported, parsed.supported)
        assertEquals(structured["partial"]?.jsonPrimitive?.booleanOrNull, parsed.partial)
        assertEquals(warningsArr.size, parsed.warnings.size)
    }

    private fun invokeMcpInProcess(toolName: String, arguments: JsonObject): JsonObject {
        val req = buildJsonObject {
            put("jsonrpc", "2.0")
            put("id", 1)
            put("method", "tools/call")
            put(
                "params",
                buildJsonObject {
                    put("name", toolName)
                    put("arguments", arguments)
                },
            )
        }.toString()
        val buf = ByteArrayOutputStream()
        Mcp.serveForTest(req.byteInputStream(Charsets.UTF_8), PrintStream(buf, true, Charsets.UTF_8)) { argv, _, _ ->
            captureCli(argv)
        }
        val replyLine = buf.toString(Charsets.UTF_8).lines().first { it.isNotBlank() }
        return requireNotNull(Json.parseToJsonElement(replyLine).jsonObject["result"]?.jsonObject)
    }

    private fun captureCli(args: List<String>): Pair<Int, String> {
        val oldOut = System.out
        val buf = ByteArrayOutputStream()
        val code = try {
            System.setOut(PrintStream(buf, true, Charsets.UTF_8))
            run(args)
        } finally {
            System.setOut(oldOut)
        }
        return code to buf.toString(Charsets.UTF_8)
    }

    private fun buildContractDex(): ByteArray {
        val pool = DexPool(Opcodes.getDefault())
        val impl = MutableMethodImplementation(2).apply {
            addInstruction(BuilderInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("feed_card_anchor")))
            addInstruction(BuilderInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("render_feed_item")))
            addInstruction(BuilderInstruction10x(Opcode.RETURN_VOID))
        }
        val m = ImmutableMethod(
            "Lcom/demo/contract/FeedCard;",
            "render",
            emptyList(),
            "V",
            AccessFlags.PUBLIC.value,
            null,
            null,
            ImmutableMethodImplementation.of(impl),
        )
        pool.internClass(
            ImmutableClassDef(
                "Lcom/demo/contract/FeedCard;",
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
        return store.data.copyOf(store.size)
    }

    private fun buildTestApk(
        fileName: String,
        pkg: String,
        versionCode: Int,
        versionName: String,
        dexBytes: ByteArray,
    ): File {
        val out = File(temp.root, fileName)
        ZipOutputStream(out.outputStream().buffered()).use { z ->
            z.putNextEntry(ZipEntry("AndroidManifest.xml"))
            z.write(minimalManifestXml(pkg, versionCode, versionName))
            z.closeEntry()
            z.putNextEntry(ZipEntry("classes.dex"))
            z.write(dexBytes)
            z.closeEntry()
        }
        return out
    }

    private fun minimalManifestXml(pkg: String, versionCode: Int, versionName: String): ByteArray {
        val strings = listOf("manifest", "package", pkg, "versionCode", "versionName", versionName)
        val strData = ByteArrayOutputStream()
        val offsets = IntArray(strings.size)
        strings.forEachIndexed { idx, s ->
            offsets[idx] = strData.size()
            val utf8 = s.toByteArray(Charsets.UTF_8)
            strData.write(s.length); strData.write(utf8.size); strData.write(utf8); strData.write(0)
        }
        while (strData.size() % 4 != 0) strData.write(0)
        val stringsStart = 28 + strings.size * 4
        val poolSize = stringsStart + strData.size()
        val pool = ByteArray(poolSize)
        ByteBuffer.wrap(pool).order(ByteOrder.LITTLE_ENDIAN).apply {
            putShort(0, 0x0001); putShort(2, 28); putInt(4, poolSize)
            putInt(8, strings.size); putInt(16, 1 shl 8); putInt(20, stringsStart)
            offsets.forEachIndexed { i, off -> putInt(28 + i * 4, off) }
        }
        System.arraycopy(strData.toByteArray(), 0, pool, stringsStart, strData.size())
        val startElem = ByteArray(16 + 20 + 60)
        ByteBuffer.wrap(startElem).order(ByteOrder.LITTLE_ENDIAN).apply {
            putShort(0, 0x0102); putShort(2, 16); putInt(4, startElem.size)
            putInt(8, 1); putInt(12, -1); putInt(16, -1); putInt(20, 0)
            putShort(24, 20); putShort(26, 20); putShort(28, 3)
            fun attr(i: Int, n: Int, r: Int, t: Int, d: Int) {
                val p = 36 + i * 20
                putInt(p, -1); putInt(p + 4, n); putInt(p + 8, r); putShort(p + 12, 8); put(p + 15, t.toByte()); putInt(p + 16, d)
            }
            attr(0, 1, 2, 0x03, 2); attr(1, 3, -1, 0x10, versionCode); attr(2, 4, 5, 0x03, 5)
        }
        val endElem = ByteArray(24)
        ByteBuffer.wrap(endElem).order(ByteOrder.LITTLE_ENDIAN).apply {
            putShort(0, 0x0103); putShort(2, 16); putInt(4, 24); putInt(8, 1); putInt(12, -1); putInt(16, -1); putInt(20, 0)
        }
        val out = ByteArray(8 + pool.size + startElem.size + endElem.size)
        ByteBuffer.wrap(out).order(ByteOrder.LITTLE_ENDIAN).apply {
            putShort(0, 0x0003); putShort(2, 8); putInt(4, out.size)
        }
        System.arraycopy(pool, 0, out, 8, pool.size)
        System.arraycopy(startElem, 0, out, 8 + pool.size, startElem.size)
        System.arraycopy(endElem, 0, out, 8 + pool.size + startElem.size, endElem.size)
        return out
    }
}
