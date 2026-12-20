package io.github.wzgrx.dexadapt.cli

import com.android.tools.smali.dexlib2.AccessFlags
import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.Opcodes
import com.android.tools.smali.dexlib2.builder.MutableMethodImplementation
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction10x
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction21c
import com.android.tools.smali.dexlib2.immutable.ImmutableClassDef
import com.android.tools.smali.dexlib2.immutable.ImmutableMethod
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableStringReference
import com.android.tools.smali.dexlib2.writer.io.MemoryDataStore
import com.android.tools.smali.dexlib2.writer.pool.DexPool
import io.github.wzgrx.dexadapt.Catalog
import io.github.wzgrx.dexadapt.ClassQuery
import io.github.wzgrx.dexadapt.ClassSymbol
import io.github.wzgrx.dexadapt.NativeQuery
import io.github.wzgrx.dexadapt.NativeSymbol
import io.github.wzgrx.dexadapt.apk.Elf
import io.github.wzgrx.dexadapt.spec.Spec
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.After
import org.junit.Assert.assertEquals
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
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/**
 * DA-2.4 与 DA-2.6 CLI / MCP 贯通回归单测（`:cli`）：
 * - `cli audit` 校验 Spec 顶层 `nativeSymbols:` 及 `--allow-native-miss` 与 MCP 参数透传；
 * - `cli native-inspect` 支持 `--dart-pp-offset` / `--blutter-pp` / `--blutter-query` 扫描 ARM64 `X27 (PP)` 加载指令。
 */
class AstraHardeningCliTest {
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
    fun `DA-2-4 cli audit 校验 Spec nativeSymbols 并支持 allow-native-miss 与 MCP 参数映射`() {
        val apk = buildTinyApk("audit_native.apk", 101)
        val spec = Spec(
            app = "com.demo.nativeaudit",
            catalog = Catalog(listOf(ClassSymbol("core.a", ClassQuery(strings = listOf("anchor_native_test"))))),
            nativeSymbols = listOf(
                NativeSymbol(
                    id = "native.missing_lib",
                    query = NativeQuery(library = "libmissing_demo.so", exportedSymbols = listOf("foo")),
                ),
            ),
        )
        val specFile = temp.newFile("native-audit.yaml").apply { writeText(spec.toYaml()) }

        // 默认 requireNativeOk=true：原生库缺失必须阻断返回 3
        val codeHold = run(listOf("audit", "--spec", specFile.path, "--apk", apk.path, "--json"))
        assertEquals(3, codeHold)

        // 开启 --allow-native-miss 后放行返回 0
        val codeAllow = run(listOf("audit", "--spec", specFile.path, "--apk", apk.path, "--allow-native-miss", "--json"))
        assertEquals(0, codeAllow)

        // MCP audit 工具透传 allow_native_miss -> --allow-native-miss
        val seenArgv = ArrayList<List<String>>()
        val buf = ByteArrayOutputStream()
        val req = """{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"audit","arguments":{"spec":"${specFile.path.replace("\\", "\\\\")}","apk":["${apk.path.replace("\\", "\\\\")}"],"allow_native_miss":true}}}"""
        Mcp.serveForTest(req.byteInputStream(), PrintStream(buf, true, Charsets.UTF_8)) { argv, _, _ ->
            seenArgv += argv
            0 to "{}"
        }
        assertEquals(1, seenArgv.size)
        assertTrue("--allow-native-miss" in seenArgv.single())
    }

    @Test
    fun `DA-2-6 cli native-inspect 支持 dart-pp-offset 与 blutter-pp 扫描 ARM64 X27 加载指令`() {
        val elfFile = temp.newFile("libapp.so").apply { writeBytes(buildDartPoolAarch64Elf()) }
        val ppFile = temp.newFile("pp.txt").apply {
            writeText(
                """
                [pp+0x10] String: "vip_status"
                [pp+0x2018] String: "ad_block_flag"
                """.trimIndent() + "\n",
            )
        }

        val report = NativeInspect.inspect(
            target = elfFile,
            blutterPpFile = ppFile,
            blutterQueries = listOf("vip_status", "ad_block_flag"),
        )
        assertEquals(1, report.libraries.size)
        val loads = report.libraries.single().dartObjectPoolLoads
        assertEquals(2, loads.size)
        assertEquals("0x10", loads[0].poolOffset)
        assertTrue(loads[0].label?.contains("vip_status") == true)
        assertEquals(listOf("0x1000"), loads[0].instructionVaddrs)

        assertEquals("0x2018", loads[1].poolOffset)
        assertTrue(loads[1].label?.contains("ad_block_flag") == true)
        assertEquals(listOf("0x1008"), loads[1].instructionVaddrs)

        // 验证 CLI JSON 输出与 MCP native_inspect 参数映射
        val oldOut = System.out
        val outBuf = ByteArrayOutputStream()
        val code = try {
            System.setOut(PrintStream(outBuf, true, Charsets.UTF_8))
            run(listOf("native-inspect", elfFile.path, "--dart-pp-offset", "0x10", "--blutter-pp", ppFile.path, "--json"))
        } finally {
            System.setOut(oldOut)
        }
        assertEquals(0, code)
        val parsed = Json.parseToJsonElement(outBuf.toString(Charsets.UTF_8)).jsonObject
        val firstLib = parsed["libraries"]?.jsonArray?.first()?.jsonObject
        val poolLoads = firstLib?.get("dartObjectPoolLoads")?.jsonArray
        assertEquals(1, poolLoads?.size)
        assertEquals("0x10", poolLoads?.first()?.jsonObject?.get("poolOffset")?.jsonPrimitive?.content)

        val seenArgv = ArrayList<List<String>>()
        val mcpBuf = ByteArrayOutputStream()
        val mcpReq = """{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"native_inspect","arguments":{"apk":"/tmp/libapp.so","dart_pp_offset":["0x10"],"blutter_pp":"/tmp/pp.txt","blutter_query":["vip"]}}}"""
        Mcp.serveForTest(mcpReq.byteInputStream(), PrintStream(mcpBuf, true, Charsets.UTF_8)) { argv, _, _ ->
            seenArgv += argv
            0 to "{}"
        }
        assertTrue("--dart-pp-offset" in seenArgv.single())
        assertTrue("--blutter-pp" in seenArgv.single())
        assertTrue("--blutter-query" in seenArgv.single())
    }

    @Test
    fun `原生探查只在请求时添加分支和入口并兼容 MCP 数组`() {
        val bytes = buildDartPoolAarch64Elf()
        val b = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        val _ = b.putInt(0x1010, 0xA9BF7BFD.toInt())
        val _ = b.putInt(0x1014, 0x97ffffff.toInt())
        val _ = b.putInt(0x1018, 0x17fffffe)
        val file = temp.newFile("libbranch.so").apply { writeBytes(bytes) }
        fun inspect(vararg options: String): String {
            val out = ByteArrayOutputStream()
            val old = System.out
            try {
                System.setOut(PrintStream(out, true, Charsets.UTF_8))
                assertEquals(0, run(listOf("native-inspect", file.path) + options))
            } finally {
                System.setOut(old)
            }
            return out.toString(Charsets.UTF_8)
        }

        val oldJson = inspect("--json")
        assertTrue("branchXrefs" !in oldJson && "functionEntries" !in oldJson)
        val json = inspect("--json", "--branch-to", "0x1010,2000", "--func-entry", "1014,0X1018", "--func-entry", "1014,2000")
        val lib = Json.parseToJsonElement(json).jsonObject.getValue("libraries").jsonArray.single().jsonObject
        val branches = lib.getValue("branchXrefs").jsonArray
        assertEquals(listOf("0x1014", "0x1018"), branches.map { it.jsonObject.getValue("callerVaddr").jsonPrimitive.content })
        assertEquals(listOf("true", "false"), branches.map { it.jsonObject.getValue("isLink").jsonPrimitive.content })
        val entries = lib.getValue("functionEntries").jsonObject
        assertEquals(3, entries.size)
        assertEquals("0x1010", entries.getValue("0x1014").jsonPrimitive.content)
        assertEquals("null", entries.getValue("0x2000").toString())
        val text = inspect("--branch-to", "1010", "--func-entry", "1018")
        assertTrue("0x1014  BL  0x1010" in text && "0x1018 -> 0x1010" in text)
        assertThrows(IllegalArgumentException::class.java) {
            NativeInspect.run(Opts(listOf(file.path, "--branch-to", "0x1000,invalid")))
        }

        val request = """{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"native_inspect","arguments":{"apk":"libbranch.so","branch_to":["1010"],"func_entry":["1014","1018"]}}}"""
        val seen = ArrayList<String>()
        Mcp.serveForTest(request.byteInputStream(), PrintStream(ByteArrayOutputStream())) { argv, _, _ ->
            seen.addAll(argv)
            0 to "{}"
        }
        val options = Opts(seen.drop(1))
        assertEquals(listOf("1010"), options.all("branch-to"))
        assertEquals(listOf("1014", "1018"), options.all("func-entry"))
    }

    /** 构造含 2 条 Dart X27(PP) ObjectPool 加载指令的极简 AArch64 ELF：0x1000 直址 LDR X0,[X27,#0x10]；0x1004/0x1008 大偏移 ADD+LDR 0x2018。 */
    private fun buildDartPoolAarch64Elf(): ByteArray {
        val out = ByteArray(0x2000)
        val b = ByteBuffer.wrap(out).order(ByteOrder.LITTLE_ENDIAN)
        out[0] = 0x7f; out[1] = 'E'.code.toByte(); out[2] = 'L'.code.toByte(); out[3] = 'F'.code.toByte()
        out[4] = 2; out[5] = 1; out[6] = 1
        b.putShort(16, 3)
        b.putShort(18, Elf.EM_AARCH64.toShort())
        b.putInt(20, 1)
        b.putLong(32, 64L)
        b.putShort(52, 64)
        b.putShort(54, 56)
        b.putShort(56, 1)
        // PT_LOAD RX @ 0x1000..0x2000
        b.putInt(64, 1)
        b.putInt(68, Elf.PF_R or Elf.PF_X)
        b.putLong(72, 0x1000L)
        b.putLong(80, 0x1000L)
        b.putLong(88, 0x1000L)
        b.putLong(96, 0x1000L)
        b.putLong(104, 0x1000L)
        b.putLong(112, 0x1000L)

        // 0x1000: LDR X0, [X27, #0x10] -> imm12 = 2 -> 0xF9400360 | (2 << 10) | 0
        b.putInt(0x1000, 0xF9400360.toInt() or (2 shl 10))
        // 0x1004: ADD X16, X27, #2, LSL #12 (+0x2000) -> 0x91400360 | (2 << 10) | 16
        b.putInt(0x1004, 0x91400360.toInt() or (2 shl 10) or 16)
        // 0x1008: LDR X1, [X16, #0x18] -> imm12 = 3, Rn = 16, Rt = 1 -> 0xF9400000 | (3 << 10) | (16 << 5) | 1
        b.putInt(0x1008, 0xF9400000.toInt() or (3 shl 10) or (16 shl 5) or 1)
        // 0x100C: RET
        b.putInt(0x100C, 0xD65F03C0.toInt())
        return out
    }

    private fun buildTinyApk(name: String, versionCode: Int): File {
        val impl = MutableMethodImplementation(2).apply {
            addInstruction(BuilderInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("anchor_native_test")))
            addInstruction(BuilderInstruction10x(Opcode.RETURN_VOID))
        }
        val cls = ImmutableClassDef(
            "Lcom/demo/Anchor;",
            AccessFlags.PUBLIC.value,
            "Ljava/lang/Object;",
            null,
            null,
            null,
            null,
            listOf(ImmutableMethod("Lcom/demo/Anchor;", "go", emptyList(), "V", AccessFlags.PUBLIC.value, null, null, impl)),
        )
        val pool = DexPool(Opcodes.getDefault()).apply { internClass(cls) }
        val store = MemoryDataStore().also { pool.writeTo(it) }
        val dex = store.data.copyOf(store.size)
        val apk = File(temp.root, name)
        ZipOutputStream(apk.outputStream()).use { z ->
            z.putNextEntry(ZipEntry("AndroidManifest.xml"))
            z.write(minimalManifestBytes("com.demo.nativeaudit", versionCode, "1.0.$versionCode"))
            z.closeEntry()
            z.putNextEntry(ZipEntry("classes.dex"))
            z.write(dex)
            z.closeEntry()
        }
        return apk
    }

    /** 构造可被 BinaryXml 正常解析的极简二进制 AndroidManifest.xml。 */
    private fun minimalManifestBytes(pkg: String, versionCode: Int, versionName: String): ByteArray {
        val strings = listOf("manifest", "package", "versionCode", "versionName", pkg, versionName)
        val spBody = ByteArrayOutputStream()
        val offsets = IntArray(strings.size)
        for (i in strings.indices) {
            offsets[i] = spBody.size()
            val s = strings[i]
            spBody.write(s.length and 0xff); spBody.write((s.length ushr 8) and 0xff)
            for (ch in s) {
                spBody.write(ch.code and 0xff); spBody.write((ch.code ushr 8) and 0xff)
            }
            spBody.write(0); spBody.write(0)
        }
        while (spBody.size() % 4 != 0) spBody.write(0)
        val strData = spBody.toByteArray()
        val spHeader = 28
        val spOffStart = spHeader
        val stringsStart = spOffStart + strings.size * 4
        val spSize = stringsStart + strData.size
        val spChunk = ByteArray(spSize)
        val spBuf = ByteBuffer.wrap(spChunk).order(ByteOrder.LITTLE_ENDIAN)
        spBuf.putShort(0, 0x0001)
        spBuf.putShort(2, spHeader.toShort())
        spBuf.putInt(4, spSize)
        spBuf.putInt(8, strings.size)
        spBuf.putInt(12, 0)
        spBuf.putInt(16, 0)
        spBuf.putInt(20, stringsStart)
        spBuf.putInt(24, 0)
        for (i in offsets.indices) spBuf.putInt(spOffStart + i * 4, offsets[i])
        System.arraycopy(strData, 0, spChunk, stringsStart, strData.size)

        // StartElement "manifest" with 3 attrs: package, versionCode, versionName
        val startSize = 36 + 3 * 20
        val startChunk = ByteArray(startSize)
        val sb = ByteBuffer.wrap(startChunk).order(ByteOrder.LITTLE_ENDIAN)
        sb.putShort(0, 0x0102); sb.putShort(2, 16); sb.putInt(4, startSize)
        sb.putInt(8, 1); sb.putInt(12, -1)
        sb.putInt(16, -1); sb.putInt(20, 0) // ns=-1, name="manifest"
        sb.putShort(24, 20); sb.putShort(26, 20); sb.putShort(28, 3)
        sb.putShort(30, 0); sb.putShort(32, 0); sb.putShort(34, 0)
        fun putAttr(idx: Int, nameIdx: Int, rawStrIdx: Int, type: Int, data: Int) {
            val p = 36 + idx * 20
            sb.putInt(p, -1); sb.putInt(p + 4, nameIdx); sb.putInt(p + 8, rawStrIdx)
            sb.putShort(p + 12, 8); sb.put(p + 14, 0); sb.put(p + 15, type.toByte()); sb.putInt(p + 16, data)
        }
        putAttr(0, 1, 4, 0x03, 4) // package = pkg
        putAttr(1, 2, -1, 0x10, versionCode) // versionCode = int
        putAttr(2, 3, 5, 0x03, 5) // versionName = versionName

        // EndElement "manifest"
        val endChunk = ByteArray(24)
        val eb = ByteBuffer.wrap(endChunk).order(ByteOrder.LITTLE_ENDIAN)
        eb.putShort(0, 0x0103); eb.putShort(2, 16); eb.putInt(4, 24)
        eb.putInt(8, 1); eb.putInt(12, -1); eb.putInt(16, -1); eb.putInt(20, 0)

        val total = 8 + spChunk.size + startChunk.size + endChunk.size
        val out = ByteArray(total)
        val ob = ByteBuffer.wrap(out).order(ByteOrder.LITTLE_ENDIAN)
        ob.putShort(0, 0x0003); ob.putShort(2, 8); ob.putInt(4, total)
        System.arraycopy(spChunk, 0, out, 8, spChunk.size)
        System.arraycopy(startChunk, 0, out, 8 + spChunk.size, startChunk.size)
        System.arraycopy(endChunk, 0, out, 8 + spChunk.size + startChunk.size, endChunk.size)
        return out
    }
}
