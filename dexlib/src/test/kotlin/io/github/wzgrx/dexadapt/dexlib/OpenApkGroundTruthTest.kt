package io.github.wzgrx.dexadapt.dexlib

import com.android.tools.smali.dexlib2.DexFileFactory
import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile
import com.android.tools.smali.dexlib2.util.DexUtil
import io.github.wzgrx.dexadapt.Catalog
import io.github.wzgrx.dexadapt.ClassQuery
import io.github.wzgrx.dexadapt.ClassSymbol
import io.github.wzgrx.dexadapt.MethodQuery
import io.github.wzgrx.dexadapt.MethodShape
import io.github.wzgrx.dexadapt.MethodSymbol
import io.github.wzgrx.dexadapt.Resolved
import io.github.wzgrx.dexadapt.apk.ApkLiteInspector
import io.github.wzgrx.dexadapt.apk.ApkSet
import io.github.wzgrx.dexadapt.apk.ArscTable
import io.github.wzgrx.dexadapt.apk.withArsc
import io.github.wzgrx.dexadapt.resolve.MultiSource
import io.github.wzgrx.dexadapt.resolve.R8MergeDetector
import io.github.wzgrx.dexadapt.resolve.SymbolResolver
import io.github.wzgrx.dexadapt.resolve.SymbolSource
import io.github.wzgrx.dexadapt.resolve.forBuild
import io.github.wzgrx.dexadapt.runtime.HostCodeIdentity
import io.github.wzgrx.dexadapt.runtime.StagedAdaptation
import io.github.wzgrx.dexadapt.runtime.UpgradeCoordinator
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.io.IOException
import java.util.zip.ZipEntry
import java.util.zip.ZipException
import java.util.zip.ZipOutputStream
import javax.tools.ToolProvider

/**
 * DA-01 开放 APK 夹具与独立真值校验套件（`GroundTruth == Dexlib`），覆盖全部 4 类代表性 APK 与畸形输入。
 * 端到端走真实生产链路：[ApkSet.open] → [ApkLiteInspector.readManifestSummary] → [ArscTable.fromApkSet] → [SymbolSource.withArsc]。
 */
class OpenApkGroundTruthTest {
    private lateinit var tempDir: File
    private var oldCacheDir: String? = null

    @Before
    fun setup() {
        tempDir = kotlin.io.path.createTempDirectory("open-apk-truth-").toFile()
        oldCacheDir = System.getProperty("dexadapt.cache.dir")
        System.setProperty("dexadapt.cache.dir", File(tempDir, "cache").path)
    }

    @After
    fun teardown() {
        if (oldCacheDir == null) System.clearProperty("dexadapt.cache.dir")
        else System.setProperty("dexadapt.cache.dir", oldCacheDir)
        val _ = tempDir.deleteRecursively()
    }

    private data class ProductionPipelineResult(
        val apkSet: ApkSet,
        val packageName: String,
        val versionCode: Long,
        val arsc: ArscTable?,
        val source: SymbolSource,
    )

    /** 通过真实生产 APK/Manifest/ARSC 解析链路构造 [SymbolSource]，严禁向被测源注入任何真值数据。 */
    private fun openProductionPipeline(truth: OpenApkFixtures.GroundTruth): ProductionPipelineResult {
        val apkSet = if (truth.apkFiles.size == 1) {
            ApkSet.open(truth.apkFiles.single(), workDir = File(tempDir, "apkset-work"))
        } else {
            ApkSet.open(truth.apkFiles.first().parentFile, workDir = File(tempDir, "apkset-work"))
        }
        val manifest = ApkLiteInspector.readManifestSummary(apkSet.base)
        assertNotNull("${truth.name} 必须能从真实二进制 AndroidManifest.xml 解析出清单摘要", manifest)
        val safeManifest = checkNotNull(manifest)
        assertEquals("${truth.name} 真实解析出的包名应与独立真值一致", truth.packageName, safeManifest.packageName)
        assertEquals("${truth.name} 真实解析出的 versionCode 应与独立真值一致", truth.versionCode, safeManifest.versionCode)

        val codeApks = ApkLiteInspector.codeApks(apkSet.files)
        assertTrue("${truth.name} 应至少包含 1 个代码 APK", codeApks.isNotEmpty())
        val loaded = codeApks.map { DexIndex.load(it, cache = false) }
        val baseSource: SymbolSource = if (loaded.size == 1) loaded.single() else MultiSource(loaded)

        val arsc = ArscTable.fromApkSet(apkSet)
        val source = if (arsc != null) baseSource.withArsc(arsc) else baseSource
        return ProductionPipelineResult(
            apkSet = apkSet,
            packageName = safeManifest.packageName,
            versionCode = safeManifest.versionCode,
            arsc = arsc,
            source = source,
        )
    }

    private fun assertMatchesGroundTruth(truth: OpenApkFixtures.GroundTruth) {
        val pipeline = openProductionPipeline(truth)
        if (truth.resourceIds.isNotEmpty()) {
            val arsc = checkNotNull(pipeline.arsc) { "${truth.name} 预期存在真实 resources.arsc 但解析为 null" }
            for ((typeAndName, expectedId) in truth.resourceIds) {
                assertEquals(
                    "${truth.name} 真实解析出的资源 ${typeAndName.first}/${typeAndName.second} ID 应匹配真值",
                    expectedId,
                    arsc.idOf(typeAndName.first, typeAndName.second),
                )
            }
        }
        val resolver = SymbolResolver.forBuild(pipeline.source, pipeline.versionCode, build = null, channel = truth.channel)
        val table = resolver.table(truth.catalog)
        assertEquals("${truth.name} 符号表版本号应来自真实清单解析", truth.versionCode, table.versionCode)
        assertEquals("${truth.name} 符号表 DEX 摘要应来自真实数据源", pipeline.source.dexSha256, table.dexSha256)
        assertEquals("${truth.name} 不应有缺失符号：${table.missing}", emptyMap<String, String>(), table.missing)
        assertEquals("${truth.name} 缺席符号集应严格匹配独立真值", truth.expectedAbsent, table.absent.toSet())
        assertEquals("${truth.name} 解析结果应与独立真值 100% 一致", truth.expectedResolved, table.entries)

        // 通过真实生产组表交付链路（StagedAdaptation.run）验证 packageName / catalog / dexSha256 端到端传递（严禁测试侧 .copy 覆写）
        val identity = HostCodeIdentity(
            packageName = pipeline.packageName,
            versionCode = pipeline.versionCode,
            dexSha256 = pipeline.source.dexSha256,
        )
        val delivered = StagedAdaptation.run(
            request = UpgradeCoordinator.Request(
                identity = identity,
                catalog = truth.catalog.fingerprint(),
                enabled = emptySet(),
                trigger = UpgradeCoordinator.Trigger.HOST_FIRST_OPEN,
            ),
            source = pipeline.source,
            catalog = truth.catalog,
            checkpoint = UpgradeCoordinator.Checkpoint { },
            onPartial = { },
            channel = truth.channel,
            generator = "dexlib",
        )
        assertEquals("${truth.name} 生产交付组表包名应由真实清单身份自动传递", truth.packageName, delivered.packageName)
        assertEquals("${truth.name} 生产交付组表版本号应匹配真实清单", truth.versionCode, delivered.versionCode)
        assertTrue("${truth.name} 生产交付组表必须通过 HostCodeIdentity 身份核验", identity.matches(delivered))
        assertEquals("${truth.name} 生产交付组表不应有缺失符号：${delivered.missing}", emptyMap<String, String>(), delivered.missing)
        assertEquals("${truth.name} 生产交付组表缺席符号集应一致", truth.expectedAbsent, delivered.absent.toSet())
        assertEquals("${truth.name} 生产交付组表解析结果应与独立真值一致", truth.expectedResolved, delivered.entries)
    }

    @Test
    fun `夹具 1：基础 Java-Kotlin 混编应用（重载、桥接、构造器、泛型字段与注解）与独立真值完全一致`() {
        val truth = OpenApkFixtures.buildBasicJavaKotlinHybrid(tempDir)
        assertMatchesGroundTruth(truth)
    }

    @Test
    fun `夹具 2：多 DEX 与多版本（v1 到 v2 类改名、跨 DEX 迁移与新增参数）漂移与独立真值一致`() {
        val mv = OpenApkFixtures.buildMultiDexMultiVersion(tempDir)
        assertMatchesGroundTruth(mv.v1)
        assertMatchesGroundTruth(mv.v2)

        val idx1 = DexIndex.load(mv.v1.apkFiles.single(), cache = false)
        val idx2 = DexIndex.load(mv.v2.apkFiles.single(), cache = false)
        assertNotEquals("v1 与 v2 的多 DEX 复合摘要必须区分", idx1.dexSha256, idx2.dexSha256)
        assertNotEquals(mv.v1.expectedResolved["mv.controller"], mv.v2.expectedResolved["mv.controller"])
        assertNotEquals(mv.v1.expectedResolved["mv.bind"], mv.v2.expectedResolved["mv.bind"])
    }

    @Test
    fun `夹具 3：同 versionCode 多渠道与 Split APK（含真实 resources_arsc 合并与冲突优先）校验`() {
        val split = OpenApkFixtures.buildMultiChannelAndSplitApk(tempDir)
        assertEquals("CN 与 Play 夹具必须使用相同 versionCode 以验证渠道隔离", split.cn.versionCode, split.play.versionCode)
        assertMatchesGroundTruth(split.cn)
        assertMatchesGroundTruth(split.play)

        val cnPipe = openProductionPipeline(split.cn)
        val playPipe = openProductionPipeline(split.play)
        assertNotEquals("同 versionCode 不同渠道的复合 DEX 摘要必须严格隔离", cnPipe.source.dexSha256, playPipe.source.dexSha256)

        // 验证 Split 资源合并与 base.apk 优先冲突解决
        val cnArsc = checkNotNull(cnPipe.arsc)
        assertEquals("冲突资源 id/feed_card_container 必须由 base.apk 胜出（0x7f010001）", 0x7f010001, cnArsc.idOf("id", "feed_card_container"))
        assertEquals("split_feature.apk 独有资源 string/split_feature_banner 必须合并生效", 0x7f020001, cnArsc.idOf("string", "split_feature_banner"))

        // 反向验证 1：查询不存在的资源名必须解析失败（杜绝真值伪造假绿）
        val missingResSym = MethodSymbol(
            id = "split.missingRes",
            query = MethodQuery(
                shape = MethodShape(
                    strings = listOf("split.feature.card"),
                    usesResources = listOf("id/nonexistent_resource_name"),
                ),
            ),
        )
        val missTable = SymbolResolver.forBuild(cnPipe.source, cnPipe.versionCode, build = null, channel = "cn")
            .table(Catalog(listOf(missingResSym)))
        assertTrue("不存在的资源名必须进入 missing 集合", missTable.missing.containsKey("split.missingRes"))

        // 反向验证 2：resources.arsc 中资源 ID 与字节码字面量不匹配时必须解析失败
        val wrongArsc = OpenApkFixtures.buildSimpleArsc(
            packageName = "com.open.split",
            types = listOf("id"),
            keys = listOf("feed_card_container"),
            entriesByTypeId = mapOf(1 to listOf(0x0099 to 0)),
        )
        val wrongTable = ArscTable.parse(wrongArsc)
        assertEquals(0x7f010099, wrongTable.idOf("id", "feed_card_container"))
        val wrongSource = DexIndex.load(split.cn.apkFiles[1], cache = false).withArsc(wrongTable)
        val mismatchSym = MethodSymbol(
            id = "split.mismatchRes",
            query = MethodQuery(
                shape = MethodShape(
                    strings = listOf("split.feature.card"),
                    usesResources = listOf("id/feed_card_container"),
                ),
            ),
        )
        val mismatchResult = SymbolResolver(wrongSource, cnPipe.versionCode).table(Catalog(listOf(mismatchSym)))
        assertTrue("ARSC 资源 ID 映射错误时必须解析失败", mismatchResult.missing.containsKey("split.mismatchRes"))
    }

    @Test
    fun `夹具 4：R8 合并类与协程 DebugMetadata 识别，以及畸形输入稳定错误分类`() {
        val r8Truth = OpenApkFixtures.buildR8AndCoroutinesFixture(tempDir)
        assertMatchesGroundTruth(r8Truth)

        val idx = DexIndex.load(r8Truth.apkFiles.single(), cache = false)
        val mergedCls = checkNotNull(idx.classByName("com.open.r8.FeedAction\$\$ExternalSyntheticLambda0"))
        assertTrue("应精准识别显式 \$r8\$classId 字段", R8MergeDetector.hasClassIdField(mergedCls))
        assertTrue("应精准判定为 R8 水平合并类", R8MergeDetector.isHorizontallyMerged(mergedCls))

        val malformed = OpenApkFixtures.buildMalformedInputs(tempDir)
        assertMalformedDexException("truncatedDex") { DexIndex.load(malformed.truncatedDex, cache = false) }
        assertMalformedDexException("badMagicDex") { DexIndex.load(malformed.badMagicDex, cache = false) }
        assertMalformedDexException("oversizedHeaderDex") { DexIndex.load(malformed.oversizedHeaderDex, cache = false) }
        assertThrows(ZipException::class.java) { DexIndex.load(malformed.corruptZipApk, cache = false) }
    }

    private fun assertMalformedDexException(label: String, action: () -> Unit) {
        val thrown = assertThrows(Throwable::class.java) { action() }
        val expected = thrown is DexFileFactory.UnsupportedFileTypeException ||
            thrown is DexBackedDexFile.NotADexFile ||
            thrown is DexUtil.InvalidFile ||
            thrown is IllegalArgumentException ||
            thrown is IOException
        assertTrue(
            "$label 应抛出明确的格式/IO 异常而非内部崩溃异常，实际：${thrown.javaClass.name}: ${thrown.message}",
            expected,
        )
    }

    @Test
    fun `存在本机 javac 与 Android SDK d8 时编译真实 Java 源码为 APK 并校验 GroundTruth == Dexlib`() {
        val compiler = ToolProvider.getSystemJavaCompiler()
        val requireD8 = System.getenv("DEXADAPT_REQUIRE_D8").equals("true", ignoreCase = true)
        if (requireD8) {
            assertNotNull("DEXADAPT_REQUIRE_D8=true 时强制要求本机 JDK javac 可用", compiler)
        }
        assumeTrue("当前 JDK 未包含 javac 编译器，跳过真实 javac+d8 编译验证", compiler != null)

        val d8Jar = findSdkD8Jar()
        if (requireD8) {
            assertNotNull("DEXADAPT_REQUIRE_D8=true 时强制要求 Android SDK build-tools/lib/d8.jar 可用", d8Jar)
        }
        assumeTrue("当前环境未检测到 Android SDK build-tools/lib/d8.jar，跳过真实 d8 编译验证", d8Jar != null)

        val safeCompiler = checkNotNull(compiler)
        val safeD8Jar = checkNotNull(d8Jar)
        val work = File(tempDir, "javac-d8").apply { mkdirs() }
        val srcDir = File(work, "src/com/open/real").apply { mkdirs() }
        val classesDir = File(work, "classes").apply { mkdirs() }
        val dexDir = File(work, "dex").apply { mkdirs() }
        val javaFile = File(srcDir, "RealProbe.java")
        javaFile.writeText(
            """
            package com.open.real;
            public class RealProbe {
                public String compute(int level) {
                    return "real.javac.d8.anchor:" + (level + 1337);
                }
            }
            """.trimIndent(),
            Charsets.UTF_8,
        )
        val rc = safeCompiler.run(null, null, null, "--release", "17", "-d", classesDir.absolutePath, javaFile.absolutePath)
        assertEquals("javac 编译失败", 0, rc)

        val javaBin = ProcessHandle.current().info().command().orElse("java")
        val proc = ProcessBuilder(
            javaBin,
            "-cp",
            safeD8Jar.absolutePath,
            "com.android.tools.r8.D8",
            "--min-api",
            "26",
            "--output",
            dexDir.absolutePath,
            File(classesDir, "com/open/real/RealProbe.class").absolutePath,
        ).redirectErrorStream(true).start()
        val d8Out = proc.inputStream.bufferedReader().readText()
        assertEquals("d8 转换失败：$d8Out", 0, proc.waitFor())

        val dexFile = File(dexDir, "classes.dex")
        assertTrue("d8 应产出 classes.dex", dexFile.isFile)
        val apk = File(work, "real-javac.apk")
        ZipOutputStream(apk.outputStream()).use { z ->
            z.putNextEntry(ZipEntry("AndroidManifest.xml"))
            z.write(OpenApkFixtures.buildManifestXml("com.open.real", 500, "5.0.0"))
            z.closeEntry()
            z.putNextEntry(ZipEntry("classes.dex"))
            z.write(dexFile.readBytes())
            z.closeEntry()
        }

        val manifest = checkNotNull(ApkLiteInspector.readManifestSummary(apk))
        assertEquals("com.open.real", manifest.packageName)
        assertEquals(500L, manifest.versionCode)

        val cls = ClassSymbol("real.probe", ClassQuery(strings = listOf("real.javac.d8.anchor:")))
        val m = MethodSymbol(
            "real.compute",
            MethodQuery(
                shape = MethodShape(
                    strings = listOf("real.javac.d8.anchor:"),
                    numbers = listOf(1337L),
                ),
            ),
        )
        val catalog = Catalog(listOf(cls, m))
        val idx = DexIndex.load(apk, cache = false)
        val table = SymbolResolver(idx, manifest.versionCode).table(catalog)
        assertEquals(emptyMap<String, String>(), table.missing)
        assertEquals(500L, table.versionCode)
        assertEquals(Resolved.Class("com.open.real.RealProbe"), table.entries["real.probe"])
        assertEquals(Resolved.Method("com.open.real.RealProbe", "compute", listOf("int"), "java.lang.String"), table.entries["real.compute"])

        // 直接调用生产交付组表链路 StagedAdaptation.run 验证 packageName 端到端传递（零 .copy 覆写）
        val identity = HostCodeIdentity(
            packageName = manifest.packageName,
            versionCode = manifest.versionCode,
            dexSha256 = idx.dexSha256,
        )
        val delivered = StagedAdaptation.run(
            request = UpgradeCoordinator.Request(
                identity = identity,
                catalog = catalog.fingerprint(),
                enabled = emptySet(),
                trigger = UpgradeCoordinator.Trigger.HOST_FIRST_OPEN,
            ),
            source = idx,
            catalog = catalog,
            checkpoint = UpgradeCoordinator.Checkpoint { },
            onPartial = { },
            generator = "dexlib",
        )
        assertEquals(emptyMap<String, String>(), delivered.missing)
        assertEquals("com.open.real", delivered.packageName)
        assertTrue(identity.matches(delivered))
        assertEquals(Resolved.Class("com.open.real.RealProbe"), delivered.entries["real.probe"])
        assertEquals(Resolved.Method("com.open.real.RealProbe", "compute", listOf("int"), "java.lang.String"), delivered.entries["real.compute"])
    }

    private fun findSdkD8Jar(): File? {
        val userHome = System.getProperty("user.home")
        val roots = buildList {
            System.getenv("ANDROID_HOME")?.takeIf { it.isNotBlank() }?.let { add(File(it)) }
            System.getenv("ANDROID_SDK_ROOT")?.takeIf { it.isNotBlank() }?.let { add(File(it)) }
            System.getenv("LOCALAPPDATA")?.takeIf { it.isNotBlank() }?.let { add(File(it, "Android/Sdk")) }
            if (!userHome.isNullOrBlank()) {
                add(File(userHome, "Android/Sdk"))
                add(File(userHome, "Library/Android/sdk"))
            }
        }
        val versionComparator = Comparator<File> { a, b ->
            val pa = a.name.split('.', '-').map { it.toIntOrNull() ?: -1 }
            val pb = b.name.split('.', '-').map { it.toIntOrNull() ?: -1 }
            val maxLen = maxOf(pa.size, pb.size)
            for (i in 0 until maxLen) {
                val va = pa.getOrElse(i) { 0 }
                val vb = pb.getOrElse(i) { 0 }
                if (va != vb) return@Comparator va.compareTo(vb)
            }
            a.name.compareTo(b.name)
        }
        for (sdk in roots) {
            val bt = File(sdk, "build-tools")
            if (!bt.isDirectory) continue
            val jar = bt.listFiles().orEmpty()
                .filter { it.isDirectory }
                .sortedWith(versionComparator.reversed())
                .map { File(it, "lib/d8.jar") }
                .firstOrNull { it.isFile }
            if (jar != null) return jar
        }
        return null
    }
}
