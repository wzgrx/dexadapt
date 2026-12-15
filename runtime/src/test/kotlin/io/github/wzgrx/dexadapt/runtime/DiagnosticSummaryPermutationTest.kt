package io.github.wzgrx.dexadapt.runtime

import io.github.wzgrx.dexadapt.Contract
import io.github.wzgrx.dexadapt.ScanTiming
import io.github.wzgrx.dexadapt.SymbolTable
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import kotlin.random.Random

class DiagnosticSummaryPermutationTest {
    private val localChoice = AdaptPolicy.Choice(
        table = SymbolTable(versionCode = 100L, dexSha256 = "a".repeat(64), entries = emptyMap(), packageName = "com.host.a", catalog = "cat-1"),
        source = AdaptPolicy.Source.LOCAL,
        needsAdaptation = false,
    )
    private val noneChoice = AdaptPolicy.Choice(
        table = null,
        source = AdaptPolicy.Source.NONE,
        needsAdaptation = true,
    )

    @Test
    fun explicitSource_alwaysWinsOverAuto() {
        val a = DiagnosticSummary.builder("s1").source("CUSTOM").withChoice(localChoice).build()
        val b = DiagnosticSummary.builder("s1").withChoice(localChoice).source("CUSTOM").build()
        assertEquals("CUSTOM", a.source)
        assertEquals(a, b)
    }

    @Test
    fun explicitEmptyReason_isRespected() {
        val a = DiagnosticSummary.builder("s2").cacheMissReason("").withChoice(noneChoice, missReason = "auto-miss").build()
        val b = DiagnosticSummary.builder("s2").withChoice(noneChoice, missReason = "auto-miss").cacheMissReason("").build()
        assertEquals("", a.cacheMissReason)
        assertEquals(a, b)
    }

    @Test
    fun explicitZeroElapsed_isRespected() {
        val samples = listOf(ScanTiming.Sample("scan", 55_000_000L))
        val a = DiagnosticSummary.builder("s3").elapsedMs(0L).withScanTimingSamples(samples).build()
        val b = DiagnosticSummary.builder("s3").withScanTimingSamples(samples).elapsedMs(0L).build()
        assertEquals(0L, a.elapsedMs)
        assertEquals(a, b)
    }

    @Test
    fun explicitMemory_alwaysWins() {
        val zeroMem = DiagnosticSummary.MemorySummary(0L, 0L, 0L)
        val a = DiagnosticSummary.builder("s4").memorySummary(zeroMem).captureMemory().build()
        val b = DiagnosticSummary.builder("s4").captureMemory().memorySummary(zeroMem).build()
        assertEquals(zeroMem, a.memorySummary)
        assertEquals(a, b)
    }

    @Test
    fun equalPriorityReasons_areDeterministic() {
        val rolledBack = BindingTransaction.Result(applied = false, failed = listOf("install:f1"))
        val monitor = ContractMonitor(
            contracts = mapOf("feat.z" to Contract(minCalls = 1, mainThread = true)),
            tableKey = "pkg:100",
            classOf = { null },
        )
        monitor.record("feat.z", null, emptyList(), "bad", onMainThread = false)
        // 两者均为 DEGRADED 优先级，绑定来源优先级高于契约来源，顺序无关
        val a = DiagnosticSummary.builder("eq")
            .withBindingResult(rolledBack)
            .withContractMonitor(monitor, listOf("feat.z"))
            .build()
        val b = DiagnosticSummary.builder("eq")
            .withContractMonitor(monitor, listOf("feat.z"))
            .withBindingResult(rolledBack)
            .build()
        assertEquals(a.degradedReason, b.degradedReason)
        assertTrue(a.degradedReason.contains("热绑定失败"))
    }

    @Test
    fun sameTimingSamplesDifferentBatches_sameResult() {
        val samples = List(10) { ScanTiming.Sample("p1", 600_000L) } // 10 * 0.6ms = 6ms
        val singleBatch = DiagnosticSummary.builder("t1").withScanTimingSamples(samples).build()
        val splitBatchBuilder = DiagnosticSummary.builder("t1")
        for (s in samples) {
            val _ = splitBatchBuilder.withScanTimingSamples(listOf(s))
        }
        val splitBatch = splitBatchBuilder.build()
        assertEquals(6L, singleBatch.timingPhasesMs["p1"])
        assertEquals(6L, splitBatch.timingPhasesMs["p1"])
        assertEquals(6L, singleBatch.elapsedMs)
        assertEquals(singleBatch, splitBatch)
    }

    @Test
    fun nanosOverflow_saturates() {
        val samples = listOf(
            ScanTiming.Sample("huge", Long.MAX_VALUE - 10L),
            ScanTiming.Sample("huge", 1_000_000L),
        )
        val built = DiagnosticSummary.builder("ov").withScanTimingSamples(samples).build()
        assertEquals(Long.MAX_VALUE / 1_000_000L, built.timingPhasesMs["huge"])
        assertEquals(Long.MAX_VALUE / 1_000_000L, built.elapsedMs)
    }

    @Test
    fun phaseCapacitySelection_isDeterministic() {
        val allSamples = (1..90).map { i ->
            ScanTiming.Sample("phase_${i.toString().padStart(3, '0')}", i.toLong() * 1_000_000L)
        }
        val forward = DiagnosticSummary.builder("cap").withScanTimingSamples(allSamples).build()
        val reversed = DiagnosticSummary.builder("cap").withScanTimingSamples(allSamples.reversed()).build()
        val shuffled = DiagnosticSummary.builder("cap").withScanTimingSamples(allSamples.shuffled(Random(42))).build()
        assertEquals(64, forward.timingPhasesMs.size)
        assertEquals(forward.timingPhasesMs, reversed.timingPhasesMs)
        assertEquals(forward.timingPhasesMs, shuffled.timingPhasesMs)
        // 最高耗时的 phase_090 必被保留，最低耗时的 phase_001 必被淘汰
        assertTrue("phase_090" in forward.timingPhasesMs)
        assertTrue("phase_001" !in forward.timingPhasesMs)
    }

    @Test
    fun repeatedBuild_returnsEquivalentSnapshot() {
        val b = DiagnosticSummary.builder("rep")
            .withChoice(localChoice, missReason = "m1")
            .withScanTimingSamples(listOf(ScanTiming.Sample("scan", 12_000_000L)))
        val first = b.build()
        val second = b.build()
        assertEquals(first, second)
    }

    @Test
    fun randomPermutations_10000RunsProduceIdenticalSummary() {
        val rng = Random(202602019L)
        var clock = 1_000_000L
        val trace = RecoveryTrace(clock = { clock })
        clock += 20_000_000L
        trace.mark(RecoveryTrace.Step.IDENTITY_VERIFIED)
        clock += 30_000_000L
        trace.mark(RecoveryTrace.Step.TABLE_DELIVERED)

        val monitor = ContractMonitor(
            contracts = mapOf("c.b" to Contract(minCalls = 1, mainThread = true), "c.a" to Contract(minCalls = 1, mainThread = true)),
            tableKey = "pkg:100",
            classOf = { null },
        )
        monitor.record("c.b", null, emptyList(), "x", onMainThread = false)
        monitor.record("c.a", null, emptyList(), "x", onMainThread = false)

        val fixedMem = DiagnosticSummary.MemorySummary(100L, 1000L, 900L)
        val rolledBack = BindingTransaction.Result(applied = false, failed = listOf("install:f1"))

        val ops = listOf<DiagnosticSummary.Builder.() -> DiagnosticSummary.Builder>(
            { source("EXPLICIT_SRC") },
            { withChoice(localChoice, missReason = "miss-local") },
            { withChoice(noneChoice, missReason = "miss-none") },
            { cacheMissReason("explicit-miss") },
            { elapsedMs(42L) },
            { withRecoveryTrace(trace) },
            { withScanTimingSamples(listOf(ScanTiming.Sample("p_b", 2_500_000L), ScanTiming.Sample("p_a", 1_500_000L))) },
            { withScanTimingSamples(listOf(ScanTiming.Sample("p_a", 1_500_000L))) },
            { memorySummary(fixedMem) },
            { withContractMonitor(monitor, listOf("c.b", "c.a")) },
            { withBindingResult(rolledBack) },
            { withBootInfo("CONSERVATIVE", 1, 0) },
            { hostInfo("com.explicit.pkg", 999L, "fp-explicit") },
        )

        fun runOrder(order: List<Int>): DiagnosticSummary {
            val builder = DiagnosticSummary.builder("fixed-run")
            for (idx in order) {
                val _ = ops[idx](builder)
            }
            return builder.build()
        }

        val baseline = runOrder(ops.indices.toList())
        repeat(10_000) {
            val perm = ops.indices.shuffled(rng)
            val candidate = runOrder(perm)
            assertEquals("随机排列 #$it ($perm) 与基线不一致", baseline, candidate)
        }
    }
}
