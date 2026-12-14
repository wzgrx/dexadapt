package io.github.wzgrx.dexadapt.resolve

import kotlinx.serialization.json.Json
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ResolutionFunnelTest {
    @Test
    fun `json round-trip and compactSummary render stages, near misses, ambiguity diffs and r8 hint`() {
        val funnel = ResolutionFunnel(
            symbolId = "feed.render",
            status = "no_match",
            confidence = Confidence.UNRESOLVED,
            stages = listOf(
                FunnelStage("owner", remaining = 12, dropped = 108),
                FunnelStage("strings", remaining = 0, dropped = 12),
            ),
            nearMisses = listOf(
                CandidateDiff("a.b#c()V", failedPredicates = listOf("params")),
            ),
            ambiguityDiffs = listOf(
                CandidateDiff("a.b#m1()V", distinguishingFeatures = listOf("string:alpha")),
                CandidateDiff("a.b#m2()V", distinguishingFeatures = listOf("string:beta")),
            ),
            elapsedMicros = 321L,
            summary = "no match",
            r8Merged = true,
            r8MergedHint = true,
        )
        val json = Json { encodeDefaults = true }
        val encoded = json.encodeToString(ResolutionFunnel.serializer(), funnel)
        val decoded = json.decodeFromString(ResolutionFunnel.serializer(), encoded)
        assertEquals(funnel, decoded)
        assertEquals("strings", decoded.bottleneckStage)

        val summary = decoded.compactSummary()
        assertTrue("owner=12" in summary)
        assertTrue("strings=0" in summary)
        assertTrue("dropped_by=strings" in summary)
        assertTrue("a.b#c()V" in summary)
        assertTrue("a.b#m1()V" in summary)
        assertTrue("R8 水平合并" in summary)
    }
}
