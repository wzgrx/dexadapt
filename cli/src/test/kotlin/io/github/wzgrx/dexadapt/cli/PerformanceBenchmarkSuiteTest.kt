package io.github.wzgrx.dexadapt.cli

import com.android.tools.smali.dexlib2.AccessFlags
import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.Opcodes
import com.android.tools.smali.dexlib2.builder.MutableMethodImplementation
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction10x
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction21c
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction22c
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction35c
import com.android.tools.smali.dexlib2.immutable.ImmutableClassDef
import com.android.tools.smali.dexlib2.immutable.ImmutableField
import com.android.tools.smali.dexlib2.immutable.ImmutableMethod
import com.android.tools.smali.dexlib2.immutable.ImmutableMethodImplementation
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableFieldReference
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableMethodReference
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableStringReference
import com.android.tools.smali.dexlib2.writer.io.MemoryDataStore
import com.android.tools.smali.dexlib2.writer.pool.DexPool
import io.github.wzgrx.dexadapt.Catalog
import io.github.wzgrx.dexadapt.ClassQuery
import io.github.wzgrx.dexadapt.ClassSymbol
import io.github.wzgrx.dexadapt.FieldQuery
import io.github.wzgrx.dexadapt.FieldSymbol
import io.github.wzgrx.dexadapt.MethodQuery
import io.github.wzgrx.dexadapt.MethodShape
import io.github.wzgrx.dexadapt.MethodSymbol
import io.github.wzgrx.dexadapt.Symbol
import io.github.wzgrx.dexadapt.SymbolTable
import io.github.wzgrx.dexadapt.TypeRef
import io.github.wzgrx.dexadapt.dexlib.DexIndex
import io.github.wzgrx.dexadapt.io.AtomicFiles
import io.github.wzgrx.dexadapt.resolve.SymbolGraph
import io.github.wzgrx.dexadapt.resolve.SymbolResolver
import io.github.wzgrx.dexadapt.spec.Spec
import io.github.wzgrx.dexadapt.type
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlin.math.ceil

/**
 * DA-07 正式性能基准测试套件：
 * - 确定性合成 XS / S / M / L 四档真实 DEX + APK + 多层 DAG Spec 数据集；
 * - 覆盖序列化/反序列化、目录/引擎指纹、依赖图拓扑与环检测、IndexCache v5 全量 vs 轻量元数据加载、
 *   SymbolResolver 串行 vs 4 线程并行、全量 vs 增量解析共六大核心维度；
 * - 输出含 P50 / P95（微秒/毫秒）与峰值内存提示的结构化 JSON 报告至 `build/reports/benchmarks/dexadapt-benchmark.json`。
 */
class PerformanceBenchmarkSuiteTest {
    companion object {
        private val PRETTY_JSON = Json { prettyPrint = true; prettyPrintIndent = "  "; encodeDefaults = true }
    }
    @get:Rule
    val temp = TemporaryFolder()

    private var oldCacheDir: String? = null

    @Before
    fun setup() {
        oldCacheDir = System.getProperty("dexadapt.cache.dir")
        System.setProperty("dexadapt.cache.dir", File(temp.root, "bench-cache").path)
    }

    @After
    fun cleanup() {
        if (oldCacheDir == null) System.clearProperty("dexadapt.cache.dir")
        else System.setProperty("dexadapt.cache.dir", oldCacheDir)
    }

    @Serializable
    internal data class TierSpec(
        val name: String,
        val classCount: Int,
        val symbolCount: Int,
        val apkBytes: Long,
    )

    @Serializable
    internal data class BenchmarkMetric(
        val tier: String,
        val name: String,
        val iterations: Int,
        val p50Micros: Double,
        val p95Micros: Double,
        val p50Millis: Double,
        val p95Millis: Double,
        val minMicros: Double,
        val maxMicros: Double,
        val peakHeapUsedBytes: Long,
    )

    @Serializable
    internal data class BenchmarkReport(
        val schemaVersion: Int = 1,
        val generatedAtEpochMs: Long,
        val jvmVersion: String,
        val availableProcessors: Int,
        val maxHeapBytes: Long,
        val tiers: List<TierSpec>,
        val metrics: List<BenchmarkMetric>,
    )

    private data class TierConfig(
        val name: String,
        val classCount: Int,
        val groupCount: Int,
        val fastIterations: Int,
        val heavyIterations: Int,
    )

    private data class SyntheticDataset(
        val tier: TierSpec,
        val apk: File,
        val catalog: Catalog,
        val spec: Spec,
    )

    @Test
    fun `运行 XS S M L 四档核心性能基准并写出结构化 JSON 报告`() {
        val configs = listOf(
            TierConfig("XS", classCount = 16, groupCount = 3, fastIterations = 7, heavyIterations = 5),
            TierConfig("S", classCount = 64, groupCount = 10, fastIterations = 7, heavyIterations = 5),
            TierConfig("M", classCount = 180, groupCount = 20, fastIterations = 6, heavyIterations = 5),
            TierConfig("L", classCount = 420, groupCount = 40, fastIterations = 5, heavyIterations = 5),
        )
        val tierSpecs = ArrayList<TierSpec>(configs.size)
        val metrics = ArrayList<BenchmarkMetric>(configs.size * 11)

        for (cfg in configs) {
            val dataset = buildDataset(cfg)
            tierSpecs += dataset.tier

            // 预热写入 IndexCache v5，确保后续缓存基准真实测量 v5 全量 vs Section 1 轻量元数据读取
            val warmedIndex = DexIndex.load(dataset.apk, cache = true)
            assertFalse("首次全量加载不应为 metadataOnly", warmedIndex.isMetadataOnly)
            assertEquals(cfg.classCount, warmedIndex.classes.size)

            val baselineTable = SymbolResolver(warmedIndex, 1L).withParallelism(1).table(dataset.catalog)
            assertTrue("合成数据集应 100% 命中：missing=${baselineTable.missing}", baselineTable.missing.isEmpty())
            assertEquals(dataset.catalog.symbols.size, baselineTable.entries.size)

            // 1. SymbolTable / Spec 序列化与反序列化
            metrics += measure(cfg.name, "symboltable_serde", cfg.fastIterations) {
                val encoded = baselineTable.toJson()
                val decoded = SymbolTable.fromJson(encoded)
                assertEquals(baselineTable.entries.size, decoded.entries.size)
            }
            metrics += measure(cfg.name, "spec_serde", cfg.fastIterations) {
                val jsonText = dataset.spec.toJson()
                val fromJson = Spec.fromJson(jsonText)
                val yamlText = fromJson.toYaml()
                val fromYaml = Spec.fromYaml(yamlText)
                assertEquals(dataset.catalog.symbols.size, fromYaml.catalog.symbols.size)
            }

            // 2. Catalog.fingerprint() / Catalog.engineFingerprint() 指纹计算
            metrics += measure(cfg.name, "catalog_fingerprint", cfg.fastIterations) {
                val fp = dataset.catalog.fingerprint()
                assertEquals(16, fp.length)
            }
            metrics += measure(cfg.name, "catalog_engine_fingerprint", cfg.fastIterations) {
                val efp = dataset.catalog.engineFingerprint()
                assertEquals(16, efp.length)
            }

            // 3. SymbolGraph 拓扑排序与环检测
            metrics += measure(cfg.name, "symbol_graph_topo_and_cycle", cfg.fastIterations) {
                val levels = SymbolGraph.topologicalLevels(dataset.catalog.symbols)
                val problems = SymbolGraph.problems(dataset.catalog.symbols)
                assertEquals(3, levels.size)
                assertTrue(problems.isEmpty())
            }

            // 4. IndexCache v5 完整加载 vs DexIndex.loadMetadataOnly()
            metrics += measure(cfg.name, "index_cache_v5_full", cfg.heavyIterations) {
                val loaded = DexIndex.load(dataset.apk, cache = true)
                assertFalse(loaded.isMetadataOnly)
                assertEquals(cfg.classCount, loaded.classes.size)
            }
            metrics += measure(cfg.name, "index_cache_v5_metadata_only", cfg.heavyIterations) {
                val meta = DexIndex.loadMetadataOnly(dataset.apk, cache = true)
                assertTrue("命中 v5 缓存时应返回 metadataOnly=true", meta.isMetadataOnly)
                assertEquals(cfg.classCount, meta.classes.size)
            }

            // 5. SymbolResolver 串行（1 线程）vs 并行（4 线程）
            var parallelResult: SymbolTable? = null
            metrics += measure(cfg.name, "resolver_serial_1t", cfg.heavyIterations) {
                val t = SymbolResolver(warmedIndex, 1L).withParallelism(1).table(dataset.catalog)
                assertEquals(baselineTable.entries.size, t.entries.size)
            }
            metrics += measure(cfg.name, "resolver_parallel_4t", cfg.heavyIterations) {
                val t = SymbolResolver(warmedIndex, 1L).withParallelism(4).table(dataset.catalog)
                parallelResult = t
                assertEquals(baselineTable.entries.size, t.entries.size)
            }
            assertEquals("并行与串行解析结果必须完全一致", baselineTable.entries, parallelResult?.entries)

            // 6. 全量解析 vs 增量解析（复用约 90% 已验证条目，仅重算末组约 10% 符号）
            val recomputeGroups = maxOf(1, cfg.groupCount / 10)
            val skipIds = (0 until recomputeGroups).flatMap { g ->
                listOf("bench.cls_$g", "bench.mtd_$g", "bench.fld_$g")
            }.toSet()
            val verifiedEntries = baselineTable.entries.filterKeys { it !in skipIds }
            var incrementalResult: SymbolTable? = null

            metrics += measure(cfg.name, "resolver_full", cfg.heavyIterations) {
                val t = SymbolResolver(warmedIndex, 1L).table(dataset.catalog)
                assertEquals(baselineTable.entries.size, t.entries.size)
            }
            metrics += measure(cfg.name, "resolver_incremental", cfg.heavyIterations) {
                val t = SymbolResolver(warmedIndex, 1L).tableWithVerifiedEntries(dataset.catalog, verifiedEntries)
                incrementalResult = t
                assertEquals(baselineTable.entries.size, t.entries.size)
            }
            assertEquals("增量与全量解析结果必须完全一致", baselineTable.entries, incrementalResult?.entries)
        }

        val rt = Runtime.getRuntime()
        val report = BenchmarkReport(
            schemaVersion = 1,
            generatedAtEpochMs = System.currentTimeMillis(),
            jvmVersion = System.getProperty("java.version") ?: "unknown",
            availableProcessors = rt.availableProcessors(),
            maxHeapBytes = rt.maxMemory(),
            tiers = tierSpecs,
            metrics = metrics,
        )

        val reportJson = PRETTY_JSON.encodeToString(BenchmarkReport.serializer(), report)
        val reportFile = resolveReportFile()
        AtomicFiles.writeText(reportFile, reportJson + "\n")

        assertTrue("基准报告文件必须存在：${reportFile.path}", reportFile.isFile)
        val parsed = Json.decodeFromString(BenchmarkReport.serializer(), reportFile.readText(Charsets.UTF_8))
        assertEquals(listOf("XS", "S", "M", "L"), parsed.tiers.map { it.name })
        assertEquals(4 * 11, parsed.metrics.size)
        val expectedNames = setOf(
            "symboltable_serde",
            "spec_serde",
            "catalog_fingerprint",
            "catalog_engine_fingerprint",
            "symbol_graph_topo_and_cycle",
            "index_cache_v5_full",
            "index_cache_v5_metadata_only",
            "resolver_serial_1t",
            "resolver_parallel_4t",
            "resolver_full",
            "resolver_incremental",
        )
        for (tier in listOf("XS", "S", "M", "L")) {
            val tierMetrics = parsed.metrics.filter { it.tier == tier }
            assertEquals(expectedNames, tierMetrics.map { it.name }.toSet())
            for (m in tierMetrics) {
                assertTrue("${m.tier}/${m.name} 迭代次数必须 >= 5", m.iterations >= 5)
                assertTrue("${m.tier}/${m.name} p50Micros 必须 >= 0", m.p50Micros >= 0.0)
                assertTrue("${m.tier}/${m.name} p95Micros 必须 >= p50Micros", m.p95Micros >= m.p50Micros)
                assertTrue("${m.tier}/${m.name} maxMicros 必须 >= p95Micros", m.maxMicros >= m.p95Micros)
                assertTrue("${m.tier}/${m.name} peakHeapUsedBytes 必须 > 0", m.peakHeapUsedBytes > 0L)
            }
        }
    }

    private fun resolveReportFile(): File {
        val preferred = File("build/reports/benchmarks/dexadapt-benchmark.json")
        val parent = preferred.absoluteFile.parentFile
        return if (parent != null && (parent.isDirectory || parent.mkdirs())) {
            preferred
        } else {
            File(temp.root, "dexadapt-benchmark.json")
        }
    }

    private fun measure(tier: String, name: String, iterations: Int, block: () -> Unit): BenchmarkMetric {
        // 1 次预热，消除类加载与冷路径抖动
        block()
        val rt = Runtime.getRuntime()
        val samplesNanos = LongArray(iterations)
        var peakUsed = 0L
        for (i in 0 until iterations) {
            val start = System.nanoTime()
            block()
            samplesNanos[i] = (System.nanoTime() - start).coerceAtLeast(0L)
            val used = (rt.totalMemory() - rt.freeMemory()).coerceAtLeast(1L)
            if (used > peakUsed) peakUsed = used
        }
        samplesNanos.sort()
        val p50Ns = percentile(samplesNanos, 0.50)
        val p95Ns = percentile(samplesNanos, 0.95)
        val minNs = samplesNanos.first()
        val maxNs = samplesNanos.last()
        return BenchmarkMetric(
            tier = tier,
            name = name,
            iterations = iterations,
            p50Micros = round2(p50Ns / 1_000.0),
            p95Micros = round2(p95Ns / 1_000.0),
            p50Millis = round3(p50Ns / 1_000_000.0),
            p95Millis = round3(p95Ns / 1_000_000.0),
            minMicros = round2(minNs / 1_000.0),
            maxMicros = round2(maxNs / 1_000.0),
            peakHeapUsedBytes = peakUsed,
        )
    }

    private fun percentile(sorted: LongArray, p: Double): Long {
        val idx = (ceil(p * sorted.size).toInt() - 1).coerceIn(0, sorted.lastIndex)
        return sorted[idx]
    }

    private fun round2(v: Double): Double = kotlin.math.round(v * 100.0) / 100.0
    private fun round3(v: Double): Double = kotlin.math.round(v * 1000.0) / 1000.0

    private fun buildDataset(cfg: TierConfig): SyntheticDataset {
        val pool = DexPool(Opcodes.getDefault())
        val helperRef = ImmutableMethodReference("Ljava/lang/String;", "length", emptyList(), "I")
        for (i in 0 until cfg.classCount) {
            val pkgBucket = i % 8
            val desc = "Lcom/bench/${cfg.name.lowercase()}/p$pkgBucket/C$i;"
            val fldRef = ImmutableFieldReference(desc, "f$i", "Ljava/lang/String;")
            val field = ImmutableField(
                desc,
                "f$i",
                "Ljava/lang/String;",
                AccessFlags.PUBLIC.value,
                null,
                null,
                null,
            )
            val m1Impl = MutableMethodImplementation(3).apply {
                addInstruction(BuilderInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("bench_${cfg.name}_cls_$i")))
                addInstruction(BuilderInstruction22c(Opcode.IGET_OBJECT, 1, 2, fldRef))
                addInstruction(BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 1, 0, 0, 0, 0, helperRef))
                addInstruction(BuilderInstruction10x(Opcode.RETURN_VOID))
            }
            val m2Impl = MutableMethodImplementation(2).apply {
                addInstruction(BuilderInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("bench_${cfg.name}_aux_$i")))
                addInstruction(BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 0, 0, 0, 0, 0, helperRef))
                addInstruction(BuilderInstruction10x(Opcode.RETURN_VOID))
            }
            val methods = listOf(
                ImmutableMethod(desc, "m$i", emptyList(), "V", AccessFlags.PUBLIC.value, null, null, ImmutableMethodImplementation.of(m1Impl)),
                ImmutableMethod(desc, "aux$i", emptyList(), "V", AccessFlags.PUBLIC.value, null, null, ImmutableMethodImplementation.of(m2Impl)),
            )
            pool.internClass(
                ImmutableClassDef(
                    desc,
                    AccessFlags.PUBLIC.value,
                    "Ljava/lang/Object;",
                    emptyList(),
                    "Bench$i.kt",
                    null,
                    listOf(field),
                    methods,
                ),
            )
        }
        val store = MemoryDataStore()
        pool.writeTo(store)
        val dexBytes = store.data.copyOf(store.size)
        val apk = File(temp.root, "bench-${cfg.name.lowercase()}.apk")
        ZipOutputStream(apk.outputStream().buffered()).use { z ->
            z.putNextEntry(ZipEntry("AndroidManifest.xml"))
            z.write(minimalManifestXml("com.bench.${cfg.name.lowercase()}", 1000 + cfg.classCount, "1.0.${cfg.classCount}"))
            z.closeEntry()
            z.putNextEntry(ZipEntry("classes.dex"))
            z.write(dexBytes)
            z.closeEntry()
        }

        val symbols = ArrayList<Symbol>(cfg.groupCount * 3)
        for (g in 0 until cfg.groupCount) {
            val cSym = ClassSymbol(
                "bench.cls_$g",
                ClassQuery(strings = listOf("bench_${cfg.name}_cls_$g")),
            )
            val mSym = MethodSymbol(
                "bench.mtd_$g",
                MethodQuery(
                    owner = TypeRef.Of(cSym),
                    shape = MethodShape(strings = listOf("bench_${cfg.name}_cls_$g"), returns = type("void")),
                ),
            )
            val fSym = FieldSymbol(
                "bench.fld_$g",
                FieldQuery(
                    owner = TypeRef.Of(cSym),
                    type = type("java.lang.String"),
                    readIn = listOf(mSym),
                ),
            )
            symbols += cSym
            symbols += mSym
            symbols += fSym
        }
        val catalog = Catalog(symbols)
        val spec = Spec("com.bench.${cfg.name.lowercase()}", catalog)
        return SyntheticDataset(
            tier = TierSpec(cfg.name, cfg.classCount, symbols.size, apk.length()),
            apk = apk,
            catalog = catalog,
            spec = spec,
        )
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
