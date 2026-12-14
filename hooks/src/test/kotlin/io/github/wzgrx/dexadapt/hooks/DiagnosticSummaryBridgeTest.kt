package io.github.wzgrx.dexadapt.hooks

import io.github.wzgrx.dexadapt.runtime.DiagnosticSummary
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/**
 * DA-08 `:hooks` 桥接单测：验证 [BootGuard] 与 [BlackBoxFlightRecorder] 无缝汇聚至 [DiagnosticSummary]。
 */
class DiagnosticSummaryBridgeTest {
    @get:Rule
    val temp = TemporaryFolder()

    @Test
    fun `BootGuard 熔断状态与 BlackBoxFlightRecorder 脱敏面包屑完整进入诊断摘要`() {
        val dir = temp.newFolder("diag-hooks")
        // 连续两次冷启未 markHealthy 触发 BOOT_GUARD_TRIPPED
        val g1 = BootGuard(dir, "com.example.host", generation = 7L, maxStrikes = 2)
        assertEquals(BootMode.NORMAL, g1.selectBootMode())
        val g2 = BootGuard(dir, "com.example.host", generation = 7L, maxStrikes = 2)
        assertEquals(BootMode.CONSERVATIVE, g2.selectBootMode())
        val g3 = BootGuard(dir, "com.example.host", generation = 7L, maxStrikes = 2)
        val trippedMode = g3.selectBootMode()
        assertEquals(BootMode.BOOT_GUARD_TRIPPED, trippedMode)

        val recorder = BlackBoxFlightRecorder(dir, "com.example.host")
        recorder.record(
            level = BlackBoxFlightRecorder.Level.WARN,
            category = "hook",
            featureId = "feed.clean",
            symbolId = "feed.bind",
            message = "hook fallback Bearer secret_jwt_999",
        )

        val summary = DiagnosticSummary.builder("run-boot-tripped")
            .withBootGuard(g3, trippedMode)
            .withFlightRecorder(recorder, maxBreadcrumbs = 8)
            .build()

        assertEquals(DiagnosticSummary.RecoveryOutcome.BOOT_GUARD_TRIPPED, summary.recoveryOutcome)
        assertEquals("BOOT_GUARD_TRIPPED", summary.bootMode)
        assertEquals(2, summary.bootStrikes)
        assertEquals(1, summary.recentBreadcrumbs.size)
        assertEquals("feed.clean", summary.recentBreadcrumbs.first().feature)
        val json = summary.toJson()
        assertFalse(json.contains("secret_jwt_999"))
        assertTrue(json.contains("BOOT_GUARD_TRIPPED"))

        // 省略 selectedMode 时仍须依据自定义 maxStrikes=2 正确推断为 BOOT_GUARD_TRIPPED（而非误用默认阈值 3）
        val inferredSummary = DiagnosticSummary.builder("run-boot-inferred")
            .withBootGuard(g3)
            .build()
        assertEquals(DiagnosticSummary.RecoveryOutcome.BOOT_GUARD_TRIPPED, inferredSummary.recoveryOutcome)
        assertEquals("BOOT_GUARD_TRIPPED", inferredSummary.bootMode)
        assertEquals(2, inferredSummary.bootStrikes)

        // 即使新建未调用 selectBootMode 的实例读取已有状态文件，也应依据其实例阈值推断
        val gFresh = BootGuard(dir, "com.example.host", generation = 7L, maxStrikes = 2)
        val freshSummary = DiagnosticSummary.builder("run-boot-fresh-inferred")
            .withBootGuard(gFresh)
            .build()
        assertEquals(DiagnosticSummary.RecoveryOutcome.BOOT_GUARD_TRIPPED, freshSummary.recoveryOutcome)
        assertEquals("BOOT_GUARD_TRIPPED", freshSummary.bootMode)
    }
}
