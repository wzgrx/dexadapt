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
import io.github.wzgrx.dexadapt.CoupledGroup
import io.github.wzgrx.dexadapt.MultiClassSymbol
import io.github.wzgrx.dexadapt.Resolved
import io.github.wzgrx.dexadapt.SymbolTable
import io.github.wzgrx.dexadapt.TableSignature
import io.github.wzgrx.dexadapt.resolve.MarginReport
import io.github.wzgrx.dexadapt.runtime.SharedTables
import io.github.wzgrx.dexadapt.spec.Spec
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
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
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.PrintStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.zip.Adler32
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class V018CliRegressionTest {
    @get:Rule
    val temp = TemporaryFolder()

    @Test
    fun `DA-2 P0-01 P1-01 P1-02 DexDumpAlign preserves unverified non-zero tail, recomputes bad SHA-1, and rejects 041 or 999`() {
        val validDex = buildMinimalDex()
        // 1. 构造含过期较小 header.file_size 但后半段含非零有效载荷的 DEX：绝不可截断数据！
        val staleHeader = validDex.copyOf()
        val smaller = validDex.size - 64
        ByteBuffer.wrap(staleHeader).order(ByteOrder.LITTLE_ENDIAN).putInt(32, smaller)
        val (preserved, resPreserved) = DexDumpAlign.alignBytes(staleHeader)
        assertEquals("过期 file_size 且后半段含非零未验签数据时绝不可截断", validDex.size, preserved.size)
        assertEquals(0, resPreserved.trimmedBytes)
        assertTrue(resPreserved.checksumUpdated)

        // 2. 尾部全零填充时安全裁剪
        val zeroPadded = validDex + ByteArray(8)
        val (trimmedZero, resZero) = DexDumpAlign.alignBytes(zeroPadded)
        assertEquals(validDex.size, trimmedZero.size)
        assertEquals(8, resZero.trimmedBytes)

        // 3. DA-2 P1-01：篡改 SHA-1 但重算 Adler-32，alignBytes 仍必须检测到 SHA-1 失效并修复
        val badSha = validDex.copyOf()
        badSha[12] = (badSha[12].toInt() xor 0xFF).toByte()
        val adler = Adler32().apply { update(badSha, 12, badSha.size - 12) }.value.toInt()
        ByteBuffer.wrap(badSha).order(ByteOrder.LITTLE_ENDIAN).putInt(8, adler)
        val (_, resSha) = DexDumpAlign.alignBytes(badSha)
        assertTrue("仅 Adler-32 匹配而 SHA-1 错误时必须重算校验和", resSha.checksumUpdated)

        // 4. DA-2 P1-02：明确拒绝 DEX 041 容器与非法版本号 999
        val dex041 = validDex.copyOf()
        dex041[4] = '0'.code.toByte(); dex041[5] = '4'.code.toByte(); dex041[6] = '1'.code.toByte()
        assertThrows(IllegalArgumentException::class.java) { DexDumpAlign.alignBytes(dex041) }

        val dex999 = validDex.copyOf()
        dex999[4] = '9'.code.toByte(); dex999[5] = '9'.code.toByte(); dex999[6] = '9'.code.toByte()
        assertNull(DexDumpAlign.dexVersion(dex999))
        assertThrows(IllegalArgumentException::class.java) { DexDumpAlign.alignBytes(dex999) }
    }

    @Test
    fun `DA-2 P0-02 Opts rejects missing value for non-boolean flags instead of overwriting input`() {
        assertThrows(IllegalStateException::class.java) { Opts(listOf("in.dex", "--out")) }
        assertThrows(IllegalStateException::class.java) { Opts(listOf("in.dex", "--out", "--json")) }
        assertThrows(IllegalArgumentException::class.java) { Opts(listOf("in.dex", "--out=")) }
        val ok = Opts(listOf("in.dex", "--out", "out.dex", "--json", "--trim-to-header"))
        assertEquals("out.dex", ok.get("out"))
        assertTrue(ok.flag("json"))
        assertTrue(ok.flag("trim-to-header"))
    }

    @Test
    fun `P1-19 P1-20 parityDiffs covers multiEntries and notApplicable, sign rejects staged, decompile blocks traversal`() {
        val t1 = SymbolTable(
            versionCode = 1,
            dexSha256 = "a".repeat(64),
            entries = emptyMap(),
            multiEntries = mapOf("m1" to listOf(Resolved.Class("A"))),
            notApplicable = setOf("na1"),
        )
        val t2 = SymbolTable(
            versionCode = 1,
            dexSha256 = "a".repeat(64),
            entries = emptyMap(),
            multiEntries = mapOf("m1" to listOf(Resolved.Class("B"))),
            notApplicable = emptySet(),
        )
        assertEquals(listOf("m1", "na1"), parityDiffs(t1, t2))

        // sign 拒绝 isStagedPartial 表
        val keyPair = TableSignature.generate()
        val keyFile = temp.newFile("sign.key").apply { writeText(keyPair.privateKey) }
        val stagedTable = SymbolTable(
            versionCode = 1,
            dexSha256 = "a".repeat(64),
            entries = mapOf("s" to Resolved.Class("A")),
            generator = SharedTables.GENERATOR,
            catalog = "fp",
            staged = true,
        )
        val stagedFile = temp.newFile("staged.json").apply { writeText(stagedTable.toJson()) }
        assertThrows(IllegalArgumentException::class.java) {
            run(listOf("sign", "--key", keyFile.path, stagedFile.path))
        }

        // decompile 路径清洗防止路径穿越与 Windows 非法字符
        val outDir = temp.newFolder("decomp")
        val target = safeDecompileTarget(outDir, "../../etc/passwd:evil*name")
        assertTrue(target.canonicalPath.startsWith(outDir.canonicalPath))
        assertFalse(target.name.contains(':'))
        assertFalse(target.name.contains('*'))
    }

    @Test
    fun `IncrementalMargins includes arsc and coupledGroups in cache identity and MatrixCache normalizes separators`() {
        val k1 = IncrementalMargins.key("eng", "pkg", "CN_1", "dex", "arsc1")
        val k2 = IncrementalMargins.key("eng", "pkg", "CN_1", "dex", "arsc2")
        assertNotEquals("ARSC 变化必须触发不同缓存键", k1, k2)

        val a = ClassSymbol("a", ClassQuery(name = "com.A"))
        val b = ClassSymbol("b", ClassQuery(name = "com.B"))
        val specNoGroup = Spec("com.demo", Catalog(listOf(a, b)))
        val specWithGroup = Spec("com.demo", Catalog(listOf(a, b), coupledGroups = listOf(CoupledGroup("g1", listOf("a", "b")))))
        assertNotEquals(IncrementalMargins.fingerprints(specNoGroup)["a"], IncrementalMargins.fingerprints(specWithGroup)["a"])

        val sub = File(temp.root, "a/b/c.class")
        assertEquals("a/b/c.class", MatrixCache.normalizedRelPath(temp.root, sub))
    }

    @Test
    fun `Mcp registers align_dex, handles non-object JSON and worker Error cleanly, formats argfile, and keeps outputDirectory compat with outputFile`() {
        assertTrue("align_dex" in Mcp.toolNames)
        val argfile = Mcp.formatClasspathArgfile("""C:\Program Files\a.jar;C:\dir with "quote"\b.jar""")
        assertTrue(argfile.startsWith("-cp\n\""))
        assertTrue("""\\""" in argfile)
        assertTrue("""\"""" in argfile)

        val buffer = ByteArrayOutputStream()
        val input = listOf(
            """[1, 2, 3]""",
            """{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"audit","arguments":{"spec":"s.yaml","apk":"not-an-array"}}}""",
            """{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"probe","arguments":{"spec":"s.yaml","apk":"a.apk","out":"/tmp/probe.json"}}}""",
            """{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"inspect","arguments":{"apk":"boom.apk"}}}""",
            """{"jsonrpc":"2.0","id":4,"method":"tools/list","params":{}}""",
        ).joinToString("\n")
        Mcp.serveForTest(input.byteInputStream(Charsets.UTF_8), PrintStream(buffer, true, Charsets.UTF_8)) { argv, _, _ ->
            if ("boom.apk" in argv) throw AssertionError("simulated worker linkage/assertion error")
            0 to "{}"
        }
        val replies = buffer.toString(Charsets.UTF_8).lines().filter { it.isNotBlank() }.map { Json.parseToJsonElement(it).jsonObject }
        val firstErrCode = replies[0]["error"]?.jsonObject?.get("code")?.jsonPrimitive?.content
        assertEquals("-32600", firstErrCode)
        val byId = replies.drop(1).associateBy { requireNotNull(it["id"]?.jsonPrimitive?.content) }
        assertEquals("-32602", byId.getValue("1")["error"]?.jsonObject?.get("code")?.jsonPrimitive?.content)
        val probeStructured = requireNotNull(byId.getValue("2")["result"]?.jsonObject?.get("structuredContent")?.jsonObject)
        assertTrue("文件输出工具必须提供新字段 outputFile", probeStructured.containsKey("outputFile"))
        assertTrue("P0-05 文件输出工具必须向后兼容保留 outputDirectory", probeStructured.containsKey("outputDirectory"))
        assertEquals(
            probeStructured["outputFile"]?.jsonPrimitive?.content,
            probeStructured["outputDirectory"]?.jsonPrimitive?.content,
        )
        assertEquals("-32603", byId.getValue("3")["error"]?.jsonObject?.get("code")?.jsonPrimitive?.content)

        // P0-05：验证 tools/list outputSchema 对文件输出型工具同时声明 outputFile 与已弃用的 outputDirectory
        val toolsList = requireNotNull(byId.getValue("4")["result"]?.jsonObject?.get("tools")?.jsonArray)
        val toolsByName = toolsList.associateBy { requireNotNull(it.jsonObject["name"]?.jsonPrimitive?.content) }
        for (fileTool in listOf("resolve", "align_dex", "probe", "export")) {
            val props = requireNotNull(
                toolsByName.getValue(fileTool).jsonObject["outputSchema"]?.jsonObject?.get("properties")?.jsonObject,
            )
            assertTrue("$fileTool schema 必须声明 outputFile", props.containsKey("outputFile"))
            assertTrue("$fileTool schema 必须兼容声明 outputDirectory", props.containsKey("outputDirectory"))
            assertEquals(true, props["outputDirectory"]?.jsonObject?.get("deprecated")?.jsonPrimitive?.booleanOrNull)
        }
        val auditProps = requireNotNull(
            toolsByName.getValue("audit").jsonObject["outputSchema"]?.jsonObject?.get("properties")?.jsonObject,
        )
        assertTrue("目录输出工具应声明 outputDirectory", auditProps.containsKey("outputDirectory"))
        assertFalse("目录输出工具不应声明 outputFile", auditProps.containsKey("outputFile"))
    }

    @Test
    fun `Audit rejects invalid numeric gate options and NativeInspect rejects orphaned blutter-query or duplicate patterns`() {
        val specFile = temp.newFile("s.yaml").apply {
            writeText(Spec("com.demo", Catalog(listOf(ClassSymbol("a", ClassQuery(name = "com.A"))))).toYaml())
        }
        val dummyApk = temp.newFile("dummy.apk")
        assertThrows(IllegalStateException::class.java) {
            run(listOf("audit", "--spec", specFile.path, "--apk", dummyApk.path, "--max-shape-only", "abc"))
        }
        assertThrows(IllegalArgumentException::class.java) {
            run(listOf("audit", "--spec", specFile.path, "--apk", dummyApk.path, "--max-drift-pct", "NaN"))
        }
        assertThrows(IllegalArgumentException::class.java) {
            NativeInspect.inspect(dummyApk, blutterQueries = listOf("vip"))
        }
        assertThrows(IllegalArgumentException::class.java) {
            run(listOf("native-inspect", dummyApk.path, "--pattern", "dup=AA BB", "--pattern", "dup=CC DD"))
        }
        // NameTable exports multiNames and notApplicable; Report escapes pipe and newline
        val nt = NameTable.of(
            SymbolTable(
                1, "a".repeat(64),
                entries = mapOf("s" to Resolved.Class("A")),
                multiEntries = mapOf("m" to listOf(Resolved.Class("M1"))),
                notApplicable = setOf("na"),
            ),
        )
        assertEquals(mapOf("m" to listOf("M1")), nt.multiNames)
        assertEquals(listOf("na"), nt.notApplicable)
        assertEquals("a\\|b c &lt;tag&gt;", Report.mdCell("a|b\nc <tag>"))
    }

    private fun buildMinimalDex(): ByteArray {
        val pool = DexPool(Opcodes.getDefault())
        val impl = MutableMethodImplementation(1).apply { addInstruction(BuilderInstruction10x(Opcode.RETURN_VOID)) }
        val m = ImmutableMethod("Lcom/demo/Min;", "noop", emptyList(), "V", AccessFlags.PUBLIC.value, null, null, ImmutableMethodImplementation.of(impl))
        pool.internClass(ImmutableClassDef("Lcom/demo/Min;", AccessFlags.PUBLIC.value, "Ljava/lang/Object;", emptyList(), null, null, emptyList(), listOf(m)))
        val store = MemoryDataStore()
        pool.writeTo(store)
        return store.data.copyOf(store.size)
    }

    @Test
    fun `P0-03 DexDumpAlign and NameTable retain exact v0_17 JVM descriptors and Kotlin default bridges`() {
        val validDex = buildMinimalDex()
        val rawFile = temp.newFile("legacy-compat.dex").apply { writeBytes(validDex) }
        val outFile = File(temp.root, "legacy-compat-out.dex")

        // 1. DexDumpAlign.alignBytes(ByteArray, Boolean) 与 alignBytes$default(..., ByteArray, Boolean, int, Object)
        val alignBytesLegacy = DexDumpAlign::class.java.getDeclaredMethod(
            "alignBytes",
            ByteArray::class.java,
            Boolean::class.javaPrimitiveType,
        )
        @Suppress("UNCHECKED_CAST")
        val r1 = alignBytesLegacy.invoke(DexDumpAlign, validDex, true) as Pair<ByteArray, DexDumpAlign.AlignResult>
        assertEquals(validDex.size, r1.first.size)

        val alignBytesDefault = DexDumpAlign::class.java.getDeclaredMethod(
            "alignBytes\$default",
            DexDumpAlign::class.java,
            ByteArray::class.java,
            Boolean::class.javaPrimitiveType,
            Int::class.javaPrimitiveType,
            Any::class.java,
        )
        @Suppress("UNCHECKED_CAST")
        val r2 = alignBytesDefault.invoke(null, DexDumpAlign, validDex, false, 0b10, null) as Pair<ByteArray, DexDumpAlign.AlignResult>
        assertEquals(validDex.size, r2.first.size)

        // 2. DexDumpAlign.alignFile(File, File, Boolean) 与 alignFile$default(..., File, File, Boolean, int, Object)
        val alignFileLegacy = DexDumpAlign::class.java.getDeclaredMethod(
            "alignFile",
            File::class.java,
            File::class.java,
            Boolean::class.javaPrimitiveType,
        )
        val f1 = alignFileLegacy.invoke(DexDumpAlign, rawFile, outFile, true) as DexDumpAlign.AlignResult
        assertEquals(validDex.size, f1.alignedSize)
        assertTrue(outFile.isFile)

        val alignFileDefault = DexDumpAlign::class.java.getDeclaredMethod(
            "alignFile\$default",
            DexDumpAlign::class.java,
            File::class.java,
            File::class.java,
            Boolean::class.javaPrimitiveType,
            Int::class.javaPrimitiveType,
            Any::class.java,
        )
        val f2 = alignFileDefault.invoke(null, DexDumpAlign, rawFile, null, false, 0b110, null) as DexDumpAlign.AlignResult
        assertEquals(validDex.size, f2.alignedSize)

        // 3. NameTable 兼容 v0.17.0 四参构造器
        val nameTableLegacy = NameTable::class.java.getDeclaredConstructor(
            Long::class.javaPrimitiveType,
            String::class.java,
            Map::class.java,
            List::class.java,
        )
        val nt = nameTableLegacy.newInstance(1L, "a".repeat(64), mapOf("s" to "A"), emptyList<String>())
        assertEquals(1L, nt.versionCode)
        assertTrue(nt.multiNames.isEmpty())
    }

    @Test
    fun `P1-03 repair reports non-zero exit and unresolved multiSymbols when only multiSymbols are missing`() {
        val oldApk = buildTestApk(
            fileName = "repair-old.apk",
            pkg = "com.demo.multi",
            versionCode = 10,
            versionName = "1.0",
            dexBytes = buildDexWithClasses("anchor_single" to "Lcom/demo/Single;", "anchor_multi" to "Lcom/demo/MultiA;"),
        )
        val newApk = buildTestApk(
            fileName = "repair-new.apk",
            pkg = "com.demo.multi",
            versionCode = 11,
            versionName = "1.1",
            // 新版单目标仍在，仅多目标锚点消失
            dexBytes = buildDexWithClasses("anchor_single" to "Lcom/demo/Single;"),
        )
        val spec = Spec(
            app = "com.demo.multi",
            catalog = Catalog(
                symbols = listOf(ClassSymbol("single.ok", ClassQuery(strings = listOf("anchor_single")))),
                multiSymbols = listOf(MultiClassSymbol("multi.broken", ClassQuery(strings = listOf("anchor_multi")), minMatches = 1)),
            ),
        )
        val specFile = temp.newFile("multi-repair.yaml").apply { writeText(spec.toYaml()) }
        val outDir = temp.newFolder("multi-repair-out")

        val code = run(
            listOf(
                "repair",
                "--spec", specFile.path,
                "--old", oldApk.path,
                "--new", newApk.path,
                "--out", outDir.path,
                "--json",
            ),
        )
        assertEquals("仅多目标符号缺失时全量 repair 必须返回非零状态码 3", 3, code)
        val repairJsonObj = Json.parseToJsonElement(File(outDir, "repair.json").readText(Charsets.UTF_8)).jsonObject
        assertEquals(1, repairJsonObj["broken"]?.jsonPrimitive?.intOrNull)
        assertEquals(0, repairJsonObj["fixed"]?.jsonPrimitive?.intOrNull)
        val fixes = requireNotNull(repairJsonObj["fixes"]?.jsonArray)
        assertEquals(1, fixes.size)
        assertEquals("multi.broken", fixes[0].jsonObject["id"]?.jsonPrimitive?.content)
        val md = File(outDir, "repair.md").readText(Charsets.UTF_8)
        assertFalse("多目标缺失时绝不可误报都能解析", md.contains("都能解析"))
        assertTrue("repair.md 必须列出缺失的多目标符号 id", md.contains("multi.broken"))
    }

    @Test
    fun `P1-04 matrix preserves distinct builds and margin-by-build keys for same-DEX different-ARSC APKs`() {
        val sharedDex = buildDexWithClasses("anchor_same_dex" to "Lcom/demo/Shared;")
        val apkA = buildTestApk(
            fileName = "same-dex-arsc-a.apk",
            pkg = "com.demo.arsc",
            versionCode = 100,
            versionName = "1.0.0",
            dexBytes = sharedDex,
            arscBytes = "arsc-variant-A-payload".toByteArray(Charsets.UTF_8),
        )
        val apkB = buildTestApk(
            fileName = "same-dex-arsc-b.apk",
            pkg = "com.demo.arsc",
            versionCode = 100,
            versionName = "1.0.0",
            dexBytes = sharedDex,
            arscBytes = "arsc-variant-B-payload".toByteArray(Charsets.UTF_8),
        )
        val spec = Spec(
            app = "com.demo.arsc",
            catalog = Catalog(
                symbols = listOf(ClassSymbol("cls.shared", ClassQuery(strings = listOf("anchor_same_dex")))),
            ),
        )
        val specFile = temp.newFile("arsc-matrix.yaml").apply { writeText(spec.toYaml()) }
        val outDir = temp.newFolder("arsc-matrix-out")

        val code = run(
            listOf(
                "matrix",
                "--spec", specFile.path,
                "--apk", apkA.path,
                "--apk", apkB.path,
                "--out", outDir.path,
            ),
        )
        assertEquals(0, code)

        val manifestArr = Json.parseToJsonElement(File(outDir, "manifest.json").readText(Charsets.UTF_8)).jsonArray
        assertEquals("两个同 DEX 异 ARSC 变体必须各自生成 manifest 行", 2, manifestArr.size)
        val m0 = manifestArr[0].jsonObject
        val m1 = manifestArr[1].jsonObject
        assertEquals("两者 DEX 身份应相同", m0["codeIdentity"], m1["codeIdentity"])
        assertNotEquals("两者 ARSC 身份必须不同", m0["arscIdentity"], m1["arscIdentity"])
        val vk0 = requireNotNull(m0["variantKey"]?.jsonPrimitive?.content)
        val vk1 = requireNotNull(m1["variantKey"]?.jsonPrimitive?.content)
        assertNotEquals("两者 variantKey 必须不同", vk0, vk1)

        // margin-by-build.json 必须按包含 ARSC 身份的 variantKey 保留两份独立结果，绝不互相覆盖
        val byBuildObj = Json.parseToJsonElement(File(outDir, "margin-by-build.json").readText(Charsets.UTF_8)).jsonObject
        assertEquals("margin-by-build.json 必须保留全部 2 份 ARSC 变体结果", setOf(vk0, vk1), byBuildObj.keys)

        // margin.json 的 buildMeta 同样必须保留两个变体（证明内存 margins/tables 未被同 Build 键覆盖）
        val marginReport = MarginReport.fromJson(File(outDir, "margin.json").readText(Charsets.UTF_8))
        assertEquals("margin.json buildMeta 必须保留 2 份同 DEX 异 ARSC 构建", 2, marginReport.buildMeta.size)
        val metaCodeIds = marginReport.buildMeta.values.map { it.codeIdentity }.toSet()
        assertEquals("两份构建的 codeIdentity 应因 arscIdentity 而区分", 2, metaCodeIds.size)
        assertNotNull(File(outDir, "matrix.md").takeIf { it.isFile })
    }

    private fun buildDexWithClasses(vararg stringToDescriptor: Pair<String, String>): ByteArray {
        val pool = DexPool(Opcodes.getDefault())
        for ((anchor, desc) in stringToDescriptor) {
            val impl = MutableMethodImplementation(2).apply {
                addInstruction(BuilderInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference(anchor)))
                addInstruction(BuilderInstruction10x(Opcode.RETURN_VOID))
            }
            val m = ImmutableMethod(desc, "run", emptyList(), "V", AccessFlags.PUBLIC.value, null, null, ImmutableMethodImplementation.of(impl))
            pool.internClass(ImmutableClassDef(desc, AccessFlags.PUBLIC.value, "Ljava/lang/Object;", emptyList(), null, null, emptyList(), listOf(m)))
        }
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
        arscBytes: ByteArray? = null,
    ): File {
        val out = File(temp.root, fileName)
        ZipOutputStream(out.outputStream().buffered()).use { z ->
            z.putNextEntry(ZipEntry("AndroidManifest.xml"))
            z.write(minimalManifestXml(pkg, versionCode, versionName))
            z.closeEntry()
            z.putNextEntry(ZipEntry("classes.dex"))
            z.write(dexBytes)
            z.closeEntry()
            if (arscBytes != null) {
                z.putNextEntry(ZipEntry("resources.arsc"))
                z.write(arscBytes)
                z.closeEntry()
            }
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
