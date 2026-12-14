package io.github.wzgrx.dexadapt.jadx

import io.github.wzgrx.dexadapt.ClassQuery
import io.github.wzgrx.dexadapt.ClassSymbol
import io.github.wzgrx.dexadapt.FieldAccess
import io.github.wzgrx.dexadapt.FieldQuery
import io.github.wzgrx.dexadapt.FieldSymbol
import io.github.wzgrx.dexadapt.InstructionStep
import io.github.wzgrx.dexadapt.MethodQuery
import io.github.wzgrx.dexadapt.MethodShape
import io.github.wzgrx.dexadapt.MethodSymbol
import io.github.wzgrx.dexadapt.dexlib.ClassInfo
import io.github.wzgrx.dexadapt.dexlib.DexIndex
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.util.concurrent.Callable
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/**
 * `DexAdaptJadxPlugin` 回归测试：
 * - 多行注释逐行加前缀防止代码/YAML 逃逸（DA-3 P0-05）；
 * - Kotlin 关键字与纯下划线属性名转义及 `Long.MIN_VALUE` 安全渲染（P1-23 / DA-3 P1-16）；
 * - 畸形方法描述符立即报错绝不死循环（P1-23）；
 * - 混合 APK + 独立 DEX 输入完整保留 DEX（DA-3 P1-12）；
 * - v0.17 DSL 字段完整性、缓存文件指纹失效与并发在途加载合并（DA-3 P1-10/P1-11 / P2-38）。
 */
class DexAdaptJadxPluginTest {
    @get:Rule
    val temp = TemporaryFolder()

    @Test
    fun `多行注释在 Kotlin DSL 与 YAML 中逐行加前缀绝不逃逸进正文`() {
        val multiWhy = "静态常量值 line1\nval injected = evil()\r\nfoo: bar"
        val multiHint = "提示第一行\nRuntime.getRuntime().exec(\"calc\")"
        val query = DexAdaptJadxPlugin.GeneratedQuery(
            ok = true,
            why = multiWhy,
            yaml = "${DexAdaptJadxPlugin.renderComment(multiWhy, "# ")}\nsymbols: []",
            kotlinDsl = "${DexAdaptJadxPlugin.renderComment(multiWhy, "// ")}\nobject Demo : SymbolGroup(\"demo\") {}",
            splitHint = multiHint,
        )

        val dslOut = query.render(DexAdaptJadxPlugin.ExportFormat.KOTLIN_DSL)
        val dslLines = dslOut.lines()
        assertTrue(dslLines.filter { "injected" in it || "Runtime.getRuntime" in it || "foo: bar" in it }.all { it.startsWith("// ") })

        val yamlOut = query.render(DexAdaptJadxPlugin.ExportFormat.YAML)
        val yamlLines = yamlOut.lines()
        assertTrue(yamlLines.filter { "injected" in it || "Runtime.getRuntime" in it || "foo: bar" in it }.all { it.startsWith("# ") })
    }

    @Test
    fun `Kotlin 关键字与纯下划线属性名安全改写且 Long_MIN_VALUE 正确输出`() {
        val used = ArrayList<String>()
        for (kw in listOf("in", "is", "when", "object", "fun", "val", "do", "if")) {
            val id = DexAdaptJadxPlugin.sanitizeKotlinIdentifier(kw, used)
            assertFalse("关键字 $kw 必须被改写", id == kw)
            assertEquals("${kw}_", id)
            used += id
        }
        assertEquals("sym", DexAdaptJadxPlugin.sanitizeKotlinIdentifier("_", emptyList()))
        assertEquals("sym", DexAdaptJadxPlugin.sanitizeKotlinIdentifier("___", emptyList()))

        val kwMethod = MethodSymbol(
            "jadx.when",
            MethodQuery(
                shape = MethodShape(
                    numbers = listOf(Long.MIN_VALUE, 42L),
                    minOpcodes = 5,
                    maxOpcodes = 30,
                    requiredModifiers = 1,
                    instructionSteps = listOf(
                        InstructionStep(opcode = "const-wide", number = Long.MIN_VALUE, fieldAccess = FieldAccess.READ, maxGap = 2),
                    ),
                ),
            ),
        )
        val clsSym = ClassSymbol(
            "jadx.__",
            ClassQuery(
                stringEndsWith = listOf("_suffix"),
                minMethods = 2,
                maxFields = 10,
                mergedClassHint = true,
            ),
        )
        val fldSym = FieldSymbol(
            "jadx.object",
            FieldQuery(
                owner = io.github.wzgrx.dexadapt.TypeRef.Of(clsSym),
                searchHierarchy = true,
                requiredModifiers = 8,
            ),
        )
        val dsl = DexAdaptJadxPlugin.renderKotlinDsl(listOf(clsSym, kwMethod, fldSym))
        assertTrue(dsl.contains("val sym = cls("))
        assertTrue(dsl.contains("val when_ = method("))
        assertTrue(dsl.contains("val object_ = field("))
        assertTrue(dsl.contains("numbers = listOf(Long.MIN_VALUE, 42L)"))
        assertFalse("不得输出越界负字面量", dsl.contains("-9223372036854775808L"))
        assertTrue(dsl.contains("minOpcodes = 5"))
        assertTrue(dsl.contains("maxOpcodes = 30"))
        assertTrue(dsl.contains("stringEndsWith = listOf(\"_suffix\")"))
        assertTrue(dsl.contains("mergedClassHint = true"))
        assertTrue(dsl.contains("searchHierarchy = true"))
        assertTrue(dsl.contains("InstructionStep(opcode = \"const-wide\", number = Long.MIN_VALUE, fieldAccess = FieldAccess.READ, maxGap = 2)"))
    }

    @Test
    fun `畸形方法描述符立即抛出 IllegalArgumentException 绝不死循环`() {
        for (bad in listOf(
            "a.b.C.m(Ljava/lang/String)V",
            "no_parens",
            "(I)V",
            "a.b.C.m([)V",
            "a.b.C.m(I)",
            "a.b.C.m(I",
            ".m()V",
        )) {
            assertThrows("应拒绝畸形方法标识：$bad", IllegalArgumentException::class.java) {
                DexAdaptJadxPlugin.method(bad)
            }
        }
    }

    @Test
    fun `混合输入同时保留 base APK、split APK 与独立 DEX 文件`() {
        val base = temp.newFile("base.apk")
        ZipOutputStream(base.outputStream()).use { z ->
            z.putNextEntry(ZipEntry("AndroidManifest.xml")); z.write(byteArrayOf(1)); z.closeEntry()
            z.putNextEntry(ZipEntry("classes.dex")); z.write(byteArrayOf(2)); z.closeEntry()
        }
        val extraDex = temp.newFile("dynamic.dex").apply { writeBytes(byteArrayOf(0x64, 0x65, 0x78)) }

        val mixed = DexAdaptJadxPlugin.inspectInputFiles(listOf(extraDex, base))
        assertEquals(listOf(base, extraDex), mixed.codeInputs)
        assertTrue(mixed.isSplitSetup)
        assertTrue(mixed.hint?.contains("独立 DEX") == true)
    }

    @Test
    fun `并发加载合并在途任务且文件变更或会话切换自动使缓存失效`() {
        val plugin = DexAdaptJadxPlugin()
        val f = temp.newFile("sample.dex").apply { writeBytes(byteArrayOf(1, 2, 3, 4)) }
        val loadCount = AtomicInteger(0)
        val started = CountDownLatch(1)
        val release = CountDownLatch(1)
        val pool = Executors.newFixedThreadPool(2)
        try {
            val loader: (List<java.io.File>) -> io.github.wzgrx.dexadapt.resolve.SymbolSource = {
                val n = loadCount.incrementAndGet()
                started.countDown()
                release.await()
                DexIndex.of(listOf(ClassInfo("com.demo.Ver$n", null, emptyList(), 1)))
            }
            val f1 = pool.submit(Callable { plugin.loadSource(listOf(f), sessionId = 1, loader = loader) })
            assertTrue(started.await(5, java.util.concurrent.TimeUnit.SECONDS))
            val f2 = pool.submit(Callable { plugin.loadSource(listOf(f), sessionId = 1, loader = loader) })
            Thread.sleep(50)
            release.countDown()
            val s1 = f1.get()
            val s2 = f2.get()
            assertSame("并发同输入必须合并为单次加载", s1, s2)
            assertEquals(1, loadCount.get())

            // 文件内容长度变化后必须失效并重新加载
            f.writeBytes(byteArrayOf(1, 2, 3, 4, 5, 6, 7, 8))
            val s3 = plugin.loadSource(listOf(f), sessionId = 1) {
                loadCount.incrementAndGet()
                DexIndex.of(listOf(ClassInfo("com.demo.Updated", null, emptyList(), 1)))
            }
            assertEquals(2, loadCount.get())
            assertTrue(s3.classByName("com.demo.Updated") != null)

            // 请求序号校验：发起新请求后旧序号判定为过期
            val oldSeq = plugin.nextRequestSeq()
            val newSeq = plugin.nextRequestSeq()
            assertFalse(plugin.isLatestRequest(oldSeq))
            assertTrue(plugin.isLatestRequest(newSeq))
        } finally {
            pool.shutdownNow()
        }
    }
}
