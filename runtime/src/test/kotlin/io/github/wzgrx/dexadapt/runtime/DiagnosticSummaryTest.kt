package io.github.wzgrx.dexadapt.runtime

import io.github.wzgrx.dexadapt.Contract
import io.github.wzgrx.dexadapt.ScanTiming
import io.github.wzgrx.dexadapt.SymbolTable
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * DA-08 运行时结构化诊断摘要单元测试：验证多源关联、脱敏导出、格式版本兼容与指标聚合。
 */
class DiagnosticSummaryTest {
    @Test
    fun `汇总 RecoveryTrace、ScanTiming、ContractMonitor 与 BindingTransaction 并可脱敏导出 JSON`() {
        var nowNanos = 1_000_000_000L
        val trace = RecoveryTrace(clock = { nowNanos })
        nowNanos += 15_000_000L
        trace.mark(RecoveryTrace.Step.IDENTITY_VERIFIED)
        nowNanos += 40_000_000L
        trace.mark(RecoveryTrace.Step.TABLE_DELIVERED)
        nowNanos += 20_000_000L
        trace.mark(RecoveryTrace.Step.HOST_BOUND)

        val timingSamples = listOf(
            ScanTiming.Sample(phase = "dex_index", elapsedNanos = 32_000_000L),
            ScanTiming.Sample(phase = "resolve", elapsedNanos = 18_000_000L),
        )

        val monitor = ContractMonitor(
            contracts = mapOf(
                "feat.ok" to Contract(minCalls = 1),
                "feat.bad" to Contract(minCalls = 1, mainThread = true),
            ),
            tableKey = "pkg:100",
            classOf = { null },
        )
        monitor.record("feat.ok", null, emptyList(), "ok", onMainThread = true)
        monitor.record("feat.bad", null, emptyList(), "bad", onMainThread = false)

        val table = SymbolTable(
            versionCode = 100L,
            entries = emptyMap(),
            packageName = "com.example.host",
            dexSha256 = "abcd",
            catalog = "cat-1",
        )
        val choice = AdaptPolicy.Choice(table = table, source = AdaptPolicy.Source.LOCAL, needsAdaptation = false)

        val summary = DiagnosticSummary.builder(runId = "run-secret-01")
            .withChoice(choice, missReason = "token=mySecretToken123 path=C:\\Users\\Alice\\apk\\app.apk user=alice@example.com")
            .withRecoveryTrace(trace)
            .withScanTimingSamples(timingSamples)
            .withContractMonitor(monitor, listOf("feat.ok", "feat.bad"))
            .captureMemory()
            .build()

        assertEquals(DiagnosticSummary.CURRENT_FORMAT_VERSION, summary.formatVersion)
        assertEquals("run-secret-01", summary.runId)
        assertEquals("LOCAL", summary.source)
        assertEquals(DiagnosticSummary.Stage.DEGRADED, summary.stage)
        assertEquals(DiagnosticSummary.RecoveryOutcome.DEGRADED, summary.recoveryOutcome)
        assertEquals("com.example.host", summary.hostPackage)
        assertEquals(100L, summary.hostVersionCode)
        assertEquals(75L, summary.elapsedMs)
        assertEquals(32L, summary.timingPhasesMs["dex_index"])
        assertEquals("PASSED", summary.contractVerdicts["feat.ok"])
        assertTrue(summary.contractVerdicts["feat.bad"].orEmpty().startsWith("VIOLATED"))
        assertTrue(summary.memorySummary.maxHeapBytes > 0L)
        assertTrue(summary.actionableHint.isNotBlank())

        // 脱敏核验：不得包含原始 token、用户名路径或邮箱
        val json = summary.toJson(pretty = true)
        assertFalse(json.contains("mySecretToken123"))
        assertFalse(json.contains("Alice"))
        assertFalse(json.contains("alice@example.com"))
        assertTrue(json.contains("<redacted>"))
        assertTrue(json.contains("<user-dir>"))
        assertTrue(json.contains("<email>"))

        // 往返反序列化核验
        val parsed = DiagnosticSummary.fromJson(json)
        assertEquals(summary, parsed)
    }

    @Test
    fun `回滚失败准确映射为 ROLLBACK_FAILED 并生成可操作建议`() {
        val rollbackFailedResult = BindingTransaction.Result(
            applied = false,
            failed = listOf("install:f2", "restore-table:IllegalStateException"),
        )
        val summary = DiagnosticSummary.builder("run-rb-fail")
            .withBindingResult(rollbackFailedResult)
            .build()

        assertEquals(DiagnosticSummary.Stage.FAILED, summary.stage)
        assertEquals(DiagnosticSummary.RecoveryOutcome.ROLLBACK_FAILED, summary.recoveryOutcome)
        assertTrue(summary.degradedReason.contains("回滚失败"))
        assertTrue(summary.actionableHint.contains("重启宿主"))
    }

    @Test
    fun `支持四态格式版本校验并拒绝未知高版本`() {
        val validJson = DiagnosticSummary.builder("run-v1")
            .recoveryOutcome(DiagnosticSummary.RecoveryOutcome.HEALTHY)
            .build()
            .toJson()
        assertNotNull(DiagnosticSummary.parseIfSupported(validJson))

        val futureJson = validJson.replace("\"formatVersion\":1", "\"formatVersion\":99")
        assertNull(DiagnosticSummary.parseIfSupported(futureJson))

        val invalidVersionJson = validJson.replace("\"formatVersion\":1", "\"formatVersion\":0")
        assertNull(DiagnosticSummary.parseIfSupported(invalidVersionJson))
    }

    @Test
    fun `聚合统计正确计算健康率、重复恢复次数与未知原因占比`() {
        val s1 = DiagnosticSummary.builder("r1")
            .hostInfo("pkg.a", 10L, "c1")
            .recoveryOutcome(DiagnosticSummary.RecoveryOutcome.HEALTHY)
            .withScanTimingSamples(listOf(ScanTiming.Sample("index", 10_000_000L)))
            .build()
        val s2 = DiagnosticSummary.builder("r2")
            .hostInfo("pkg.a", 10L, "c1")
            .recoveryOutcome(DiagnosticSummary.RecoveryOutcome.RECOVERED)
            .withScanTimingSamples(listOf(ScanTiming.Sample("index", 20_000_000L)))
            .build()
        val s3 = DiagnosticSummary.builder("r3")
            .hostInfo("pkg.a", 10L, "c1")
            .recoveryOutcome(DiagnosticSummary.RecoveryOutcome.RECOVERED)
            .build()
        val s4 = DiagnosticSummary.builder("r4")
            .hostInfo("pkg.a", 10L, "c1")
            .recoveryOutcome(DiagnosticSummary.RecoveryOutcome.DEGRADED)
            .build()

        val metrics = DiagnosticSummary.aggregate(listOf(s1, s2, s3, s4))
        assertEquals(4, metrics.totalRuns)
        assertEquals(0.25, metrics.healthyRatio, 1e-6)
        assertEquals(0.50, metrics.recoveredRatio, 1e-6)
        assertEquals(1, metrics.repeatedRecoveryCount)
        assertEquals(1, metrics.degradedCount)
        assertEquals(0.25, metrics.unknownReasonRatio, 1e-6)
        assertEquals(30L, metrics.phaseTotalMs["index"])
    }

    @Test
    fun `toJson 始终强制脱敏并覆盖复合认证头、多 Cookie、含空格用户路径与控制字符`() {
        val rawSecretText = buildString {
            append("\u001B[31m\u0000\u0007")
            append("Authorization: Bearer eyJhbGciOi.secretJwt123 ")
            append("Proxy-Authorization: Basic dXNlcjpwYXNzMTIz ")
            append("Cookie: sid=cookieSecretA; csrf=cookieSecretB; auth=cookieSecretC ")
            append("win=C:\\Users\\John Doe\\Documents\\app.apk ")
            append("mac=/Users/Jane Smith/Library/app.apk ")
            append("linux=/home/dev user/work/app.dex ")
            append("mail=sec.ops@example.org\u007F\u0085")
        }

        // 即使直接构造 redacted = false，toJson() 仍必须强制脱敏
        val unredacted = DiagnosticSummary(
            runId = "run-force-redact",
            cacheMissReason = rawSecretText,
            degradedReason = "Authorization: Basic YWRtaW46c2VjcmV0 Set-Cookie: session=rawSess99; HttpOnly",
            actionableHint = "Basic dXNlcjpwYXNzOTk5",
            redacted = false,
        )
        val exported = unredacted.toJson(pretty = false)
        for (leak in listOf(
            "secretJwt123",
            "dXNlcjpwYXNzMTIz",
            "cookieSecretA",
            "cookieSecretB",
            "cookieSecretC",
            "John Doe",
            "Jane Smith",
            "dev user",
            "sec.ops@example.org",
            "YWRtaW46c2VjcmV0",
            "rawSess99",
            "dXNlcjpwYXNzOTk5",
            "\u0000",
            "\u0007",
            "\u001B",
            "\u007F",
            "\u0085",
        )) {
            assertFalse("导出 JSON 不得泄露敏感内容或控制字符：$leak\n$exported", exported.contains(leak))
        }
        assertTrue(exported.contains("\"redacted\":true"))
        assertTrue(exported.contains("<redacted>"))
        assertTrue(exported.contains("<user-dir>"))
        assertTrue(exported.contains("<email>"))

        // 外部反序列化篡改 redacted=false 或带未脱敏文本的 redacted=true，再次导出也必须强制脱敏
        val tamperedFalseJson = """
            {"formatVersion":1,"runId":"run-tampered-false","cacheMissReason":"Authorization: Bearer leakedFromWire999\u0000\u0007\u001B[31m","redacted":false}
        """.trimIndent()
        val reExportedFalse = DiagnosticSummary.fromJson(tamperedFalseJson).toJson()
        assertFalse(reExportedFalse.contains("leakedFromWire999"))
        assertTrue(reExportedFalse.contains("\"redacted\":true"))
        val decodedFalse = DiagnosticSummary.fromJson(reExportedFalse)
        assertTrue(decodedFalse.cacheMissReason.none { it.isISOControl() })

        val tamperedTrueJson = """
            {"formatVersion":1,"runId":"run-tampered-true","cacheMissReason":"Authorization: Digest username=\"alice\", realm=\"app\", response=\"sensitiveValue\" Cookie: sid=\"cookieSecret\"; csrf=anotherSecret\u0000\u007F\u0085","redacted":true}
        """.trimIndent()
        val reExportedTrue = DiagnosticSummary.fromJson(tamperedTrueJson).toJson()
        for (leak in listOf("alice", "sensitiveValue", "cookieSecret", "anotherSecret")) {
            assertFalse("redacted=true 篡改输入再次导出不得泄露：$leak\n$reExportedTrue", reExportedTrue.contains(leak))
        }
        val decodedTrue = DiagnosticSummary.fromJson(reExportedTrue)
        assertTrue(decodedTrue.redacted)
        assertTrue(decodedTrue.cacheMissReason.none { it.isISOControl() })

        // P1-R01 专项反例：Digest/AWS4 多参数认证头、带引号 Cookie 多值串、字符串末尾无尾随斜杠的含空格用户路径
        val digestRedacted = DiagnosticSummary.redactText(
            """Authorization: Digest username="alice", realm="example", response="sensitiveValue" Proxy-Authorization: Digest username="bob", response="proxySecret"""",
        )
        for (leak in listOf("alice", "example", "sensitiveValue", "bob", "proxySecret")) {
            assertFalse("Digest 多参数认证头不得泄露 $leak：$digestRedacted", digestRedacted.contains(leak))
        }
        val awsRedacted = DiagnosticSummary.redactText(
            "Authorization: AWS4-HMAC-SHA256 Credential=AKIASECRET/2026, SignedHeaders=host;x-amz-date, Signature=deadbeef999",
        )
        for (leak in listOf("AKIASECRET", "deadbeef999")) {
            assertFalse("AWS4 多参数认证头不得泄露 $leak：$awsRedacted", awsRedacted.contains(leak))
        }
        val quotedCookieRedacted = DiagnosticSummary.redactText(
            """Cookie: sid="cookieSecret"; csrf=anotherSecret Set-Cookie: session="setCookieVal"; HttpOnly""",
        )
        for (leak in listOf("cookieSecret", "anotherSecret", "setCookieVal")) {
            assertFalse("带引号 Cookie 多值串不得泄露 $leak：$quotedCookieRedacted", quotedCookieRedacted.contains(leak))
        }
        for (tailPath in listOf("/home/Jane Smith", "/Users/Jane Smith", """C:\Users\Jane Smith""")) {
            val redactedPath = DiagnosticSummary.redactText("dir=$tailPath")
            assertFalse("末尾含空格路径不得泄露 Jane：$redactedPath", redactedPath.contains("Jane"))
            assertFalse("末尾含空格路径不得泄露 Smith：$redactedPath", redactedPath.contains("Smith"))
            assertEquals("dir=<user-dir>", redactedPath)
        }
    }

    @Test
    fun `Builder 严重度合并与调用顺序无关且高严重度终态与原因永不被覆盖`() {
        val rollbackFailed = BindingTransaction.Result(
            applied = false,
            failed = listOf("install:f1", "restore-table:IllegalStateException"),
        )
        val rolledBack = BindingTransaction.Result(
            applied = false,
            failed = listOf("install:f2"),
        )
        val applied = BindingTransaction.Result(applied = true, failed = emptyList())
        val monitor = ContractMonitor(
            contracts = mapOf("feat.bad" to Contract(minCalls = 1, mainThread = true)),
            tableKey = "pkg:200",
            classOf = { null },
        )
        monitor.record("feat.bad", null, emptyList(), "bad", onMainThread = false)
        val healthyChoice = AdaptPolicy.Choice(
            table = SymbolTable(versionCode = 200L, entries = emptyMap(), packageName = "com.example.host", dexSha256 = "abcd"),
            source = AdaptPolicy.Source.LOCAL,
            needsAdaptation = false,
        )

        // 场景 1：回滚失败 vs 契约违反（两种顺序必须完全等价）
        val s1a = DiagnosticSummary.builder("s1")
            .withBindingResult(rollbackFailed)
            .withContractMonitor(monitor, listOf("feat.bad"))
            .build()
        val s1b = DiagnosticSummary.builder("s1")
            .withContractMonitor(monitor, listOf("feat.bad"))
            .withBindingResult(rollbackFailed)
            .build()
        assertEquals(DiagnosticSummary.Stage.FAILED, s1a.stage)
        assertEquals(DiagnosticSummary.RecoveryOutcome.ROLLBACK_FAILED, s1a.recoveryOutcome)
        assertTrue(s1a.degradedReason.contains("回滚失败"))
        assertEquals(s1a.stage, s1b.stage)
        assertEquals(s1a.recoveryOutcome, s1b.recoveryOutcome)
        assertEquals(s1a.degradedReason, s1b.degradedReason)

        // 场景 2：回滚失败 vs 冷启熔断（两种顺序必须完全等价）
        val s2a = DiagnosticSummary.builder("s2")
            .withBindingResult(rollbackFailed)
            .withBootInfo("BOOT_GUARD_TRIPPED", 3, 0)
            .build()
        val s2b = DiagnosticSummary.builder("s2")
            .withBootInfo("BOOT_GUARD_TRIPPED", 3, 0)
            .withBindingResult(rollbackFailed)
            .build()
        assertEquals(DiagnosticSummary.Stage.FAILED, s2a.stage)
        assertEquals(DiagnosticSummary.RecoveryOutcome.ROLLBACK_FAILED, s2a.recoveryOutcome)
        assertTrue(s2a.degradedReason.contains("回滚失败"))
        assertEquals(s2a.stage, s2b.stage)
        assertEquals(s2a.recoveryOutcome, s2b.recoveryOutcome)
        assertEquals(s2a.degradedReason, s2b.degradedReason)

        // 场景 3：回滚失败 vs 普通回滚 vs 成功应用 vs 健康选表（均不可降级）
        val s3a = DiagnosticSummary.builder("s3")
            .withBindingResult(rollbackFailed)
            .withBindingResult(rolledBack)
            .withBindingResult(applied)
            .withChoice(healthyChoice)
            .build()
        val s3b = DiagnosticSummary.builder("s3")
            .withChoice(healthyChoice)
            .withBindingResult(applied)
            .withBindingResult(rolledBack)
            .withBindingResult(rollbackFailed)
            .build()
        assertEquals(DiagnosticSummary.Stage.FAILED, s3a.stage)
        assertEquals(DiagnosticSummary.RecoveryOutcome.ROLLBACK_FAILED, s3a.recoveryOutcome)
        assertEquals(s3a.stage, s3b.stage)
        assertEquals(s3a.recoveryOutcome, s3b.recoveryOutcome)
        assertEquals(s3a.degradedReason, s3b.degradedReason)

        // 场景 4：冷启熔断 vs 契约违反（熔断优先级高于普通降级）
        val s4a = DiagnosticSummary.builder("s4")
            .withBootInfo("BOOT_GUARD_TRIPPED", 2, 1)
            .withContractMonitor(monitor, listOf("feat.bad"))
            .build()
        val s4b = DiagnosticSummary.builder("s4")
            .withContractMonitor(monitor, listOf("feat.bad"))
            .withBootInfo("BOOT_GUARD_TRIPPED", 2, 1)
            .build()
        assertEquals(DiagnosticSummary.Stage.DEGRADED, s4a.stage)
        assertEquals(DiagnosticSummary.RecoveryOutcome.BOOT_GUARD_TRIPPED, s4a.recoveryOutcome)
        assertTrue(s4a.degradedReason.contains("熔断"))
        assertEquals(s4a.stage, s4b.stage)
        assertEquals(s4a.recoveryOutcome, s4b.recoveryOutcome)
        assertEquals(s4a.degradedReason, s4b.degradedReason)

        // 场景 5：面包屑采集期有界窗口（超过 32 条仅保留最近 32 条）
        val crumbs = (1..80).map { DiagnosticSummary.BreadcrumbEntry("f$it", "detail-$it", it.toLong()) }
        val bounded = DiagnosticSummary.builder("s5").withBreadcrumbs(crumbs).build()
        assertEquals(32, bounded.recentBreadcrumbs.size)
        assertEquals("f49", bounded.recentBreadcrumbs.first().feature)
        assertEquals("f80", bounded.recentBreadcrumbs.last().feature)

        // 场景 6（P1-R02）：显式 degradedReason + recoveryOutcome 与 withBootInfo 的全部 6 种乱序组合完全等价
        val rollbackOps = listOf<DiagnosticSummary.Builder.() -> DiagnosticSummary.Builder>(
            { degradedReason("热绑定回滚失败") },
            { recoveryOutcome(DiagnosticSummary.RecoveryOutcome.ROLLBACK_FAILED) },
            { withBootInfo("BOOT_GUARD_TRIPPED", 3, 0) },
        )
        val permutations = listOf(
            listOf(0, 1, 2),
            listOf(0, 2, 1),
            listOf(1, 0, 2),
            listOf(1, 2, 0),
            listOf(2, 0, 1),
            listOf(2, 1, 0),
        )
        for (perm in permutations) {
            val b = DiagnosticSummary.builder("perm-$perm")
            for (idx in perm) {
                val _ = rollbackOps[idx](b)
            }
            val built = b.build()
            assertEquals("排列 $perm 终态必须为 ROLLBACK_FAILED", DiagnosticSummary.RecoveryOutcome.ROLLBACK_FAILED, built.recoveryOutcome)
            assertEquals("排列 $perm 原因必须保持显式高严重度原因", "热绑定回滚失败", built.degradedReason)
        }

        // 场景 7（P1-R02）：显式较低严重度（DEGRADED）遇更高严重度自动采集（ROLLBACK_FAILED）仍可升级，且与顺序无关
        val upgradeA = DiagnosticSummary.builder("upg-a")
            .degradedReason("普通降级")
            .recoveryOutcome(DiagnosticSummary.RecoveryOutcome.DEGRADED)
            .withBindingResult(rollbackFailed)
            .build()
        val upgradeB = DiagnosticSummary.builder("upg-b")
            .withBindingResult(rollbackFailed)
            .degradedReason("普通降级")
            .recoveryOutcome(DiagnosticSummary.RecoveryOutcome.DEGRADED)
            .build()
        assertEquals(DiagnosticSummary.RecoveryOutcome.ROLLBACK_FAILED, upgradeA.recoveryOutcome)
        assertTrue(upgradeA.degradedReason.contains("回滚失败"))
        assertEquals(upgradeA.recoveryOutcome, upgradeB.recoveryOutcome)
        assertEquals(upgradeA.degradedReason, upgradeB.degradedReason)

        // 场景 8（P1-R02）：仅调用 degradedReason 不调 recoveryOutcome 时，不被 CONSERVATIVE 自动覆盖，但可被 ROLLBACK_FAILED 升级
        val keepExplicit = DiagnosticSummary.builder("exp-only-a")
            .degradedReason("人工指定降级原因")
            .withBootInfo("CONSERVATIVE", 1, 0)
            .build()
        assertEquals("人工指定降级原因", keepExplicit.degradedReason)
        val upgradedExplicit = DiagnosticSummary.builder("exp-only-b")
            .degradedReason("人工指定降级原因")
            .withBindingResult(rollbackFailed)
            .build()
        assertEquals(DiagnosticSummary.RecoveryOutcome.ROLLBACK_FAILED, upgradedExplicit.recoveryOutcome)
        assertTrue(upgradedExplicit.degradedReason.contains("回滚失败"))
    }
}
