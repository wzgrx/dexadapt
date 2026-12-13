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
import io.github.wzgrx.dexadapt.Resolved
import io.github.wzgrx.dexadapt.SymbolTable
import io.github.wzgrx.dexadapt.TypeRef
import io.github.wzgrx.dexadapt.absentInChannels
import io.github.wzgrx.dexadapt.apk.Elf
import io.github.wzgrx.dexadapt.resolve.SymbolMargin
import io.github.wzgrx.dexadapt.spec.Spec
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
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
import java.security.MessageDigest
import java.util.zip.Adler32
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class V017CliTest {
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
    fun `mcp exposes diagnose and native_inspect and maps native_inspect to hyphenated command`() {
        assertTrue("diagnose" in Mcp.toolNames)
        assertTrue("native_inspect" in Mcp.toolNames)

        val seenArgv = ArrayList<List<String>>()
        val buffer = ByteArrayOutputStream()
        val input = """{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"native_inspect","arguments":{"apk":"/tmp/a.apk","lib":"libapp.so","json":true}}}"""
        Mcp.serveForTest(input.byteInputStream(), PrintStream(buffer, true, Charsets.UTF_8)) { argv, _, _ ->
            seenArgv += argv
            0 to "{}"
        }
        assertEquals(1, seenArgv.size)
        assertEquals("native-inspect", seenArgv.single().first())
        assertTrue("--lib" in seenArgv.single())
        assertTrue("--json" in seenArgv.single())
    }

    @Test
    fun `diagnose outputs structured resolution funnel for missing and ambiguous symbols`() {
        val apk = synthApk("diag.apk", 100, includeCnOnly = false)
        val spec = Spec(
            app = "com.demo.app",
            catalog = Catalog(
                listOf(
                    ClassSymbol("guard", ClassQuery(strings = listOf("guard_anchor"))),
                    ClassSymbol("missing_cls", ClassQuery(strings = listOf("never_present_token"))),
                    ClassSymbol("ambig_cls", ClassQuery(methods = listOf(MethodShape(returns = TypeRef.Exact("void"))))),
                ),
            ),
        )
        val specFile = temp.newFile("diag.yaml").apply { writeText(spec.toYaml()) }
        val (code, stdout) = captureStdout {
            run(listOf("diagnose", "--spec", specFile.path, "--apk", apk.path, "--json"))
        }
        assertEquals(3, code)
        val arr = Json.parseToJsonElement(stdout).jsonArray
        assertEquals(2, arr.size)
        val ids = arr.map { it.jsonObject["symbolId"]!!.jsonPrimitive.content }.toSet()
        assertEquals(setOf("missing_cls", "ambig_cls"), ids)
        val missingObj = arr.first { it.jsonObject["symbolId"]!!.jsonPrimitive.content == "missing_cls" }.jsonObject
        val funnelObj = missingObj["funnel"]!!.jsonObject
        assertEquals("no_match", funnelObj["status"]!!.jsonPrimitive.content)
    }

    @Test
    fun `native inspect handles standalone aarch64 elf with demangle aob xref and jni table`() {
        val elfBytes = buildSyntheticAarch64Elf()
        val soFile = temp.newFile("libdemo.so").apply { writeBytes(elfBytes) }
        val (code, stdout) = captureStdout {
            run(
                listOf(
                    "native-inspect",
                    soFile.path,
                    "--pattern",
                    "probe=FD 7B ?? A9",
                    "--xref",
                    "secret_anchor",
                    "--json",
                ),
            )
        }
        assertEquals(0, code)
        val root = Json.parseToJsonElement(stdout).jsonObject
        val libs = root["libraries"]!!.jsonArray
        assertEquals(1, libs.size)
        val lib = libs[0].jsonObject
        assertEquals("AARCH64", lib["machine"]!!.jsonPrimitive.content)
        assertTrue(lib["exportedCount"]!!.jsonPrimitive.content.toInt() >= 1)
        val exportedNames = lib["exportedSample"]!!.jsonArray.map { it.jsonObject["demangled"]!!.jsonPrimitive.content }
        assertTrue(exportedNames.any { it.contains("Demo::init") })
        val patterns = lib["patterns"]!!.jsonObject["probe"]!!.jsonArray
        assertEquals(1, patterns.size)
        val xrefs = lib["stringXrefs"]!!.jsonArray
        assertEquals(1, xrefs.size)
        assertEquals("secret_anchor", xrefs[0].jsonObject["text"]!!.jsonPrimitive.content)
        val jni = lib["registerNatives"]!!.jsonArray
        assertEquals(1, jni.size)
        assertEquals("nativeCheck", jni[0].jsonObject["name"]!!.jsonPrimitive.content)
        assertEquals("(I)Z", jni[0].jsonObject["signature"]!!.jsonPrimitive.content)
    }

    @Test
    fun `align dex pads unaligned memory dump to 4 bytes and fixes header checksums`() {
        val rawDex = buildMinimalDexBytes()
        // 场景 1：模拟内存 Dump 末尾多出 3 字节脏尾，header file_size 指向真实末尾，应裁剪并保持 4 字节对齐
        val withTail = rawDex + byteArrayOf(0x11, 0x22, 0x33)
        val inFile1 = temp.newFile("dump_tail.dex").apply { writeBytes(withTail) }
        val outFile1 = File(temp.root, "aligned_tail.dex")
        val (code1, stdout1) = captureStdout {
            run(listOf("align-dex", inFile1.path, "--out", outFile1.path, "--json"))
        }
        assertEquals(0, code1)
        val obj1 = Json.parseToJsonElement(stdout1).jsonObject
        assertEquals(3, obj1["trimmedBytes"]!!.jsonPrimitive.content.toInt())
        assertEquals(rawDex.size, outFile1.readBytes().size)

        // 场景 2：header file_size 与实际字节均为非 4 字节对齐长度，应补零填充至 4 字节边界并更新校验和
        val unaligned = rawDex + byteArrayOf(0x11, 0x22, 0x33)
        ByteBuffer.wrap(unaligned).order(ByteOrder.LITTLE_ENDIAN).putInt(32, unaligned.size)
        val inFile = temp.newFile("dump_pad.dex").apply { writeBytes(unaligned) }
        val outFile = File(temp.root, "aligned_pad.dex")

        val (code, stdout) = captureStdout {
            run(listOf("align-dex", inFile.path, "--out", outFile.path, "--json"))
        }
        assertEquals(0, code)
        val obj = Json.parseToJsonElement(stdout).jsonObject
        assertTrue(obj["checksumUpdated"]!!.jsonPrimitive.content.toBoolean())
        assertEquals(1, obj["paddedBytes"]!!.jsonPrimitive.content.toInt())

        val aligned = outFile.readBytes()
        assertEquals(0, aligned.size % 4)
        val buf = ByteBuffer.wrap(aligned).order(ByteOrder.LITTLE_ENDIAN)
        assertEquals(aligned.size, buf.getInt(32))
        val expectedSha1 = MessageDigest.getInstance("SHA-1").apply { update(aligned, 32, aligned.size - 32) }.digest()
        assertArrayEquals(expectedSha1, aligned.copyOfRange(12, 32))
        val expectedAdler = Adler32().apply { update(aligned, 12, aligned.size - 12) }.value.toInt()
        assertEquals(expectedAdler, buf.getInt(8))

        // 幂等验证：再次运行不应再改动
        val (_, second) = DexDumpAlign.alignBytes(aligned)
        assertEquals(0, second.paddedBytes)
        assertEquals(0, second.trimmedBytes)
        assertFalse(second.checksumUpdated)
    }

    @Test
    fun `channel flag works across resolve probe lint and incremental matrix respects channel scope`() {
        val cnApk = synthApk("cn.apk", 200, includeCnOnly = true)
        val playApk = synthApk("play.apk", 200, includeCnOnly = false)
        val spec = Spec(
            app = "com.demo.app",
            catalog = Catalog(
                listOf(
                    ClassSymbol("guard", ClassQuery(strings = listOf("guard_anchor"))),
                    ClassSymbol(
                        "cn_only",
                        ClassQuery(strings = listOf("cn_only_anchor")),
                    ).absentInChannels("play"),
                ),
            ),
        )
        val specFile = temp.newFile("channel.yaml").apply { writeText(spec.toYaml()) }

        // resolve --channel play：cn_only 因 ChannelScope 标记为 notApplicable，退出码应为 0
        assertEquals(0, run(listOf("resolve", "--spec", specFile.path, "--apk", playApk.path, "--channel", "play")))
        // lint --channel play：不应误报缺失
        assertEquals(0, run(listOf("lint", "--spec", specFile.path, "--apk", playApk.path, "--channel", "play")))
        // probe --channel play：退出码应为 0
        assertEquals(0, run(listOf("probe", "--spec", specFile.path, "--apk", playApk.path, "--channel", "play", "--json")))

        // matrix --incremental：同 versionCode 双渠道（cn / play）应正确复用缓存并识别 ChannelScope
        val outDir = temp.newFolder("matrix-out")
        val args = listOf(
            "matrix",
            "--spec", specFile.path,
            "--apk", cnApk.path,
            "--apk", playApk.path,
            "--channel", "${cnApk.path}=cn",
            "--channel", "${playApk.path}=play",
            "--incremental",
            "--out", outDir.path,
        )
        assertEquals(0, run(args))
        assertTrue(File(outDir, "margin.json").isFile)
        // 二次增量运行应全量命中缓存且安全覆写
        assertEquals(0, run(args))
        val manifestText = File(outDir, "manifest.json").readText()
        assertTrue("reused" in manifestText)
    }

    @Test
    fun `audit gates enforce max-shape-only and baseline drift thresholds`() {
        val apk1 = synthApk("v1.apk", 100, includeCnOnly = true)
        val apk2 = synthApk("v2.apk", 101, includeCnOnly = false)
        val guard = ClassSymbol("guard", ClassQuery(strings = listOf("guard_anchor")))
        val spec = Spec(
            app = "com.demo.app",
            catalog = Catalog(
                listOf(
                    guard,
                    MethodSymbol(
                        "shape_only_m",
                        MethodQuery(
                            owner = TypeRef.Of(guard),
                            shape = MethodShape(params = emptyList(), returns = TypeRef.Exact("void")),
                        ),
                    ),
                    ClassSymbol("cn_feat", ClassQuery(strings = listOf("cn_only_anchor"))),
                ),
            ),
        )
        val specFile = temp.newFile("audit.yaml").apply { writeText(spec.toYaml()) }
        val baseOut = temp.newFolder("audit-base")

        // 基线在 v1 上全部 100% 命中
        val baseCode = run(listOf("audit", "--spec", specFile.path, "--apk", apk1.path, "--min-coverage", "100", "--out", baseOut.path))
        assertEquals(0, baseCode)
        val baseReport = File(baseOut, "audit-report.json")
        assertTrue(baseReport.isFile)

        // --max-shape-only 0 应拦截纯形状方法（shape_only_m 仅有 owner+params+returns）
        val shapeFail = run(
            listOf(
                "audit", "--spec", specFile.path, "--apk", apk1.path,
                "--min-coverage", "50", "--max-shape-only", "0",
            ),
        )
        assertEquals(3, shapeFail)

        // 相对基线（100%）在 v2 上命中率跌至 66.7%，超过 --max-drift-pct 10 必须拦截
        val driftFail = run(
            listOf(
                "audit", "--spec", specFile.path, "--apk", apk2.path,
                "--min-coverage", "50",
                "--baseline", baseReport.path,
                "--max-drift-pct", "10",
            ),
        )
        assertEquals(3, driftFail)
    }

    @Test
    fun `matrix cache and incremental margins overwrite cleanly via atomic files`() {
        val cacheDir = temp.newFolder("cache-test")
        val key = MatrixCache.hash("com.demo.app:CN_100:abc12345")
        val table1 = SymbolTable(100, "abc12345", mapOf("a" to Resolved.Class("com.demo.A")))
        val table2 = SymbolTable(100, "abc12345", mapOf("a" to Resolved.Class("com.demo.B")))
        val margins = listOf(SymbolMargin("a", emptyList()))
        MatrixCache.write(cacheDir, key, table1, margins)
        MatrixCache.write(cacheDir, key, table2, margins)
        val readBack = MatrixCache.read(cacheDir, key)
        assertNotNull(readBack)
        assertEquals(Resolved.Class("com.demo.B"), readBack!!.first.entries["a"])

        val snapKey = IncrementalMargins.key("dexlib", "com.demo.app", "CN_100", "abc12345")
        val snap1 = IncrementalMargins.Snapshot("spec1", table1.toJson(), emptyMap(), mapOf("a" to "fp1"))
        val snap2 = IncrementalMargins.Snapshot("spec2", table2.toJson(), emptyMap(), mapOf("a" to "fp2"))
        IncrementalMargins.write(cacheDir, snapKey, snap1)
        IncrementalMargins.write(cacheDir, snapKey, snap2)
        val loaded = IncrementalMargins.read(cacheDir, snapKey)
        assertNotNull(loaded)
        assertEquals("spec2", loaded!!.spec)
    }

    private fun captureStdout(block: () -> Int): Pair<Int, String> {
        val prev = System.out
        val baos = ByteArrayOutputStream()
        val ps = PrintStream(baos, true, Charsets.UTF_8)
        System.setOut(ps)
        return try {
            val code = block()
            ps.flush()
            code to baos.toString(Charsets.UTF_8)
        } finally {
            System.setOut(prev)
        }
    }

    private fun buildMinimalDexBytes(): ByteArray {
        val pool = DexPool(Opcodes.getDefault())
        val impl = MutableMethodImplementation(1).apply {
            addInstruction(BuilderInstruction10x(Opcode.RETURN_VOID))
        }
        val m = ImmutableMethod("Lcom/demo/Min;", "noop", emptyList(), "V", AccessFlags.PUBLIC.value, null, null, ImmutableMethodImplementation.of(impl))
        pool.internClass(ImmutableClassDef("Lcom/demo/Min;", AccessFlags.PUBLIC.value, "Ljava/lang/Object;", emptyList(), null, null, emptyList(), listOf(m)))
        val store = MemoryDataStore()
        pool.writeTo(store)
        return store.data.copyOf(store.size)
    }

    private fun manifestXml(pkg: String, versionCode: Int, versionName: String): ByteArray {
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

    private fun synthApk(name: String, versionCode: Int, includeCnOnly: Boolean): File {
        fun methodWithStrings(owner: String, mName: String, vararg ss: String): ImmutableMethod {
            val impl = MutableMethodImplementation(2).apply {
                for (s in ss) addInstruction(BuilderInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference(s)))
                addInstruction(BuilderInstruction10x(Opcode.RETURN_VOID))
            }
            return ImmutableMethod(owner, mName, emptyList(), "V", AccessFlags.PUBLIC.value, null, null, ImmutableMethodImplementation.of(impl))
        }
        val guardMethods = listOf(
            methodWithStrings("Lcom/demo/Guard;", "check", "guard_anchor"),
            ImmutableMethod(
                "Lcom/demo/Guard;", "checkInt",
                listOf(com.android.tools.smali.dexlib2.immutable.ImmutableMethodParameter("I", null, null)),
                "V", AccessFlags.PUBLIC.value, null, null,
                ImmutableMethodImplementation.of(
                    MutableMethodImplementation(2).apply { addInstruction(BuilderInstruction10x(Opcode.RETURN_VOID)) },
                ),
            ),
        )
        val classes = mutableListOf(
            ImmutableClassDef(
                "Lcom/demo/Guard;", AccessFlags.PUBLIC.value, "Ljava/lang/Object;", emptyList(), null, null, emptyList(),
                guardMethods,
            ),
            ImmutableClassDef(
                "Lcom/demo/Other;", AccessFlags.PUBLIC.value, "Ljava/lang/Object;", emptyList(), null, null, emptyList(),
                listOf(methodWithStrings("Lcom/demo/Other;", "run", "other_anchor")),
            ),
        )
        if (includeCnOnly) {
            classes += ImmutableClassDef(
                "Lcom/demo/CnOnly;", AccessFlags.PUBLIC.value, "Ljava/lang/Object;", emptyList(), null, null, emptyList(),
                listOf(methodWithStrings("Lcom/demo/CnOnly;", "cn", "cn_only_anchor")),
            )
        }
        val pool = DexPool(Opcodes.getDefault())
        classes.forEach(pool::internClass)
        val store = MemoryDataStore()
        pool.writeTo(store)
        val dex = store.data.copyOf(store.size)
        val apk = File(temp.root, name)
        ZipOutputStream(apk.outputStream()).use { z ->
            z.putNextEntry(ZipEntry("AndroidManifest.xml")); z.write(manifestXml("com.demo.app", versionCode, "1.0.$versionCode")); z.closeEntry()
            z.putNextEntry(ZipEntry("classes.dex")); z.write(dex); z.closeEntry()
        }
        return apk
    }

    /** 构造极简 64 位 AArch64 ELF，含导出符号、.rodata 字符串、ADRP+ADD 交叉引用、AOB 模式与 JNINativeMethod 表。 */
    private fun buildSyntheticAarch64Elf(): ByteArray {
        val total = 0x5000
        val out = ByteArray(total)
        val b = ByteBuffer.wrap(out).order(ByteOrder.LITTLE_ENDIAN)

        // ELF64 Header
        out[0] = 0x7f; out[1] = 'E'.code.toByte(); out[2] = 'L'.code.toByte(); out[3] = 'F'.code.toByte()
        out[4] = 2; out[5] = 1; out[6] = 1
        b.putShort(16, 3) // ET_DYN
        b.putShort(18, Elf.EM_AARCH64.toShort())
        b.putInt(20, 1)
        b.putLong(32, 64L) // e_phoff
        b.putShort(52, 64) // e_ehsize
        b.putShort(54, 56) // e_phentsize
        b.putShort(56, 4)  // e_phnum (PT_LOAD RX, PT_LOAD R rodata, PT_LOAD RW data, PT_DYNAMIC)

        // Program Header 0: PT_LOAD RX @ 0x1000..0x2000
        fun putPhdr(idx: Int, type: Int, flags: Int, off: Long, va: Long, size: Long) {
            val p = 64 + idx * 56
            b.putInt(p, type); b.putInt(p + 4, flags)
            b.putLong(p + 8, off); b.putLong(p + 16, va); b.putLong(p + 24, va)
            b.putLong(p + 32, size); b.putLong(p + 40, size); b.putLong(p + 48, 0x1000)
        }
        putPhdr(0, 1, Elf.PF_R or Elf.PF_X, 0x1000L, 0x1000L, 0x1000L)
        putPhdr(1, 1, Elf.PF_R, 0x2000L, 0x2000L, 0x1000L)
        putPhdr(2, 1, Elf.PF_R or Elf.PF_W, 0x3000L, 0x3000L, 0x1000L)
        putPhdr(3, 2, Elf.PF_R or Elf.PF_W, 0x3200L, 0x3200L, 0x200L)

        // 代码段 0x1000:
        // 0x1000: FD 7B BF A9 (STP X29, X30, [SP, #-16]!) — 匹配 AOB "FD 7B ?? A9"
        out[0x1000] = 0xFD.toByte(); out[0x1001] = 0x7B; out[0x1002] = 0xBF.toByte(); out[0x1003] = 0xA9.toByte()
        // 0x1004: ADRP X0, +0x1000 (从页 0x1000 到页 0x2000 => imm21 = 1 => immlo=1, immhi=0)
        b.putInt(0x1004, 0xB0000000.toInt())
        // 0x1008: ADD X0, X0, #0x40 (目标 0x2040 处的 "secret_anchor")
        b.putInt(0x1008, 0x91000000.toInt() or (0x40 shl 10))
        // 0x100C: RET (D65F03C0)
        b.putInt(0x100C, 0xD65F03C0.toInt())

        // 只读段 0x2000 (PF_R):
        // 0x2000: dynstr
        val dynstr = "\u0000_ZN4Demo4initEv\u0000".toByteArray(Charsets.UTF_8)
        System.arraycopy(dynstr, 0, out, 0x2000, dynstr.size)
        // 0x2040: "secret_anchor\0"
        val secret = "secret_anchor\u0000".toByteArray(Charsets.UTF_8)
        System.arraycopy(secret, 0, out, 0x2040, secret.size)
        // 0x2080: "nativeCheck\0", 0x20A0: "(I)Z\0"
        val jniName = "nativeCheck\u0000".toByteArray(Charsets.UTF_8)
        System.arraycopy(jniName, 0, out, 0x2080, jniName.size)
        val jniSig = "(I)Z\u0000".toByteArray(Charsets.UTF_8)
        System.arraycopy(jniSig, 0, out, 0x20A0, jniSig.size)

        // 0x2200: dynsym (2 entries: STN_UNDEF + _ZN4Demo4initEv)
        val sym1 = 0x2200 + 24
        b.putInt(sym1, 1) // st_name -> "_ZN4Demo4initEv"
        out[sym1 + 4] = ((1 shl 4) or 2).toByte() // STB_GLOBAL | STT_FUNC
        b.putShort(sym1 + 6, 1) // defined (shndx != 0)
        b.putLong(sym1 + 8, 0x1000L) // st_value
        b.putLong(sym1 + 16, 16L) // st_size

        // 0x2300: SysV DT_HASH (nbucket=1, nchain=2)
        b.putInt(0x2300, 1)
        b.putInt(0x2304, 2)

        // 可写数据段 0x3000 (PF_R | PF_W):
        // 0x3100: JNINativeMethod { namePtr=0x2080, sigPtr=0x20A0, fnPtr=0x1000 }
        b.putLong(0x3100, 0x2080L)
        b.putLong(0x3108, 0x20A0L)
        b.putLong(0x3110, 0x1000L)

        // 0x3200: PT_DYNAMIC
        fun putDyn(idx: Int, tag: Long, value: Long) {
            val p = 0x3200 + idx * 16
            b.putLong(p, tag); b.putLong(p + 8, value)
        }
        putDyn(0, 5L, 0x2000L) // DT_STRTAB
        putDyn(1, 10L, dynstr.size.toLong()) // DT_STRSZ
        putDyn(2, 6L, 0x2200L) // DT_SYMTAB
        putDyn(3, 11L, 24L) // DT_SYMENT
        putDyn(4, 4L, 0x2300L) // DT_HASH
        putDyn(5, 0L, 0L) // DT_NULL

        return out
    }
}
