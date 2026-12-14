package io.github.wzgrx.dexadapt.audit

import io.github.wzgrx.dexadapt.Catalog
import io.github.wzgrx.dexadapt.Collision
import io.github.wzgrx.dexadapt.NativeVerificationResult
import io.github.wzgrx.dexadapt.SymbolTable
import io.github.wzgrx.dexadapt.resolve.Confidence
import io.github.wzgrx.dexadapt.resolve.ResolutionFunnel
import io.github.wzgrx.dexadapt.spec.SpecLint
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.util.Locale

/** 发布前离线多版本门禁裁决结果。 */
@Serializable
enum class AuditVerdict {
    /** 全部关键域 100% 命中、0 歧义、0 未声明碰撞、签名一致且覆盖率达标。 */
    SAFE_UPGRADE,
    /** 关键域 100% 命中、0 歧义、0 未声明碰撞，但整体覆盖率低于安全阈值，可降级运行。 */
    PARTIAL_DEGRADE,
    /** 关键域缺失、存在歧义或未声明碰撞、拆分包签名不一致或覆盖率过低，阻断发布。 */
    HOLD_UPGRADE,
}

/** 审计门禁策略配置。 */
@Serializable
data class AuditPolicy(
    /** 判定为 SAFE_UPGRADE 所需的最低有效覆盖率（0–100）。 */
    val minCoveragePct: Int = 85,
    /** 判定为 PARTIAL_DEGRADE 的底线覆盖率，低于此值直接 HOLD_UPGRADE。 */
    val holdBelowCoveragePct: Int = 50,
    /** 允许的最大歧义符号数（默认 0）。 */
    val maxAmbiguous: Int = 0,
    /** 是否允许未声明碰撞（默认 false：任何未声明碰撞直接阻断）。 */
    val allowCollisions: Boolean = false,
    /** 必须 100% 命中的关键域符号 ID 前缀（如 `antiDetect.`、`core.`）。 */
    val criticalPrefixes: List<String> = emptyList(),
    /** 是否要求声明的 `nativeSymbols` 100% 校验通过（默认 true；失败时裁决为 `HOLD_UPGRADE`）。 */
    val requireNativeOk: Boolean = true,
) {
    init {
        require(minCoveragePct in 0..100) { "minCoveragePct 必须在 0..100 之间: $minCoveragePct" }
        require(holdBelowCoveragePct in 0..minCoveragePct) { "holdBelowCoveragePct 必须在 0..$minCoveragePct 之间: $holdBelowCoveragePct" }
        require(maxAmbiguous >= 0) { "maxAmbiguous 不能为负数: $maxAmbiguous" }
    }
}

/** 单个构建/APK 的离线审计结果（含四态守恒统计、碰撞明细与缺失漏斗）。 */
@Serializable
data class BuildAuditReport(
    val label: String,
    val buildId: String,
    val channel: String,
    val packageName: String,
    val versionCode: Long,
    val versionName: String,
    val dexSha256: String,
    val total: Int,
    val resolved: Int,
    /** 0 命中 / 依赖阻断的纯缺失数（不含歧义和碰撞）。 */
    val missing: Int,
    /** 多候选歧义数。 */
    val ambiguous: Int,
    /** 因未声明目标碰撞（含传递级联碰撞）被阻断的符号数。 */
    val collided: Int,
    /** 因 `absentIn` 或 `ChannelScope` 在本构建不适用的符号数。 */
    val absent: Int,
    /** 有效符号命中率：`resolved * 100.0 / (total - absent)`。 */
    val coveragePct: Double,
    /** 四态守恒断言：`resolved + missing + ambiguous + collided + absent == total`。 */
    val fourStateConserved: Boolean,
    val verdict: AuditVerdict,
    val verdictReason: String,
    val collisions: List<Collision> = emptyList(),
    val criticalMisses: List<String> = emptyList(),
    val missingFunnels: List<ResolutionFunnel> = emptyList(),
    val splitSignaturesConsistent: Boolean = true,
    val splitSignatureErrors: List<String> = emptyList(),
    val flutterSnapshotHash: String? = null,
    val elapsedMs: Long = 0,
    /** 参与核验的原生与 Flutter 符号总数（为 0 时未配置原生符号校验）。 */
    val nativeTotal: Int = 0,
    /** 通过校验的原生符号数。 */
    val nativeResolved: Int = 0,
    /** 校验失败的原生符号 ID → 失败原因。 */
    val nativeMissing: Map<String, String> = emptyMap(),
    /** 校验通过的原生符号锚定偏移映射：符号 ID → (模式名 → 十六进制虚拟地址)。 */
    val nativeOffsets: Map<String, Map<String, String>> = emptyMap(),
) {
    val applicable: Int get() = (total - absent).coerceAtLeast(0)
    val passed: Boolean get() = verdict == AuditVerdict.SAFE_UPGRADE
}

/** 多版本批量回归预检总报告。 */
@Serializable
data class AuditReport(
    val catalogFingerprint: String,
    val policy: AuditPolicy,
    val builds: List<BuildAuditReport>,
    val passed: Boolean,
    val totalCollisions: Int,
    val minCoveragePctObserved: Double,
) {
    fun toJson(): String = AuditEngine.toJson(this)
    fun toMarkdown(): String = AuditEngine.toMarkdown(this)
}

/**
 * 通用离线多版本回归审计引擎（纯 JVM，桌面 `dexadapt audit` CLI、CI 回归与手机端 Pre-Flight 均可复用）。
 */
object AuditEngine {
    private val json = Json { prettyPrint = true; prettyPrintIndent = "  "; encodeDefaults = true; classDiscriminator = "kind" }
    private val reader = Json { ignoreUnknownKeys = true; classDiscriminator = "kind" }
    private val legacyReader = Json { ignoreUnknownKeys = true }
    private val AMBIGUOUS_PREFIX = Regex("^(\\d+) matches\\b")

    /** 读取审计报告 JSON（优先使用 `kind` 多态判别字段，兼容旧版默认 `type` 判别字段的基线报告）。 */
    fun fromJson(text: String): AuditReport = try {
        reader.decodeFromString(AuditReport.serializer(), text)
    } catch (e: java.util.concurrent.CancellationException) {
        throw e
    } catch (primary: Exception) {
        try {
            legacyReader.decodeFromString(AuditReport.serializer(), text)
        } catch (e: java.util.concurrent.CancellationException) {
            throw e
        } catch (_: Exception) {
            throw primary
        }
    }

    fun evaluateBuild(
        catalog: Catalog,
        table: SymbolTable,
        label: String,
        buildId: String,
        channel: String,
        packageName: String = table.packageName,
        versionName: String = table.versionCode.toString(),
        policy: AuditPolicy = AuditPolicy(),
        splitSignaturesConsistent: Boolean = true,
        splitSignatureErrors: List<String> = emptyList(),
        flutterSnapshotHash: String? = null,
        elapsedMs: Long = 0,
        nativeResult: NativeVerificationResult? = null,
    ): BuildAuditReport {
        val publicSymbols = catalog.publicSymbols
        val total = publicSymbols.size + catalog.multiSymbols.size
        val byId = catalog.symbols.associateBy { it.id }

        // 结合 table.collisions 与 entries 二次核查（兼容 strictCollisions = false 生成的表）
        val collisions = ArrayList(table.collisions)
        val existingTargets = collisions.mapTo(HashSet()) { it.target }
        for ((target, ids) in table.entries.entries.groupBy({ it.value }, { it.key })) {
            if (ids.size < 2 || target in existingTargets) continue
            val undeclared = SpecLint.undeclaredCollisions(ids, byId)
            if (undeclared.isEmpty()) continue
            val sameGroup = undeclared.groupBy { it.substringBefore('.') }.values.any { it.size > 1 }
            collisions += Collision(target, undeclared.sorted(), sameGroup)
        }

        var missingCount = 0
        var ambiguousCount = 0
        var collidedCount = 0
        val funnels = ArrayList<ResolutionFunnel>()

        for ((id, reason) in table.missing.entries.sortedBy { it.key }) {
            val diag = table.diagnostics[id]
            val kind = when {
                isCollisionReason(diag, reason) -> "collision"
                diag != null && diag.status in KNOWN_DIAG_STATUSES -> if (diag.status == "ambiguous") "ambiguous" else "no_match"
                isAmbiguousReasonText(reason) -> "ambiguous"
                else -> "no_match"
            }
            when (kind) {
                "collision" -> collidedCount++
                "ambiguous" -> ambiguousCount++
                else -> missingCount++
            }
            funnels += diag ?: ResolutionFunnel(
                symbolId = id,
                status = kind,
                confidence = Confidence.UNRESOLVED,
                summary = reason,
            )
        }

        val expectedSingleIds = publicSymbols.mapTo(HashSet(publicSymbols.size)) { it.id }
        val expectedMultiIds = catalog.multiSymbols.mapTo(HashSet(catalog.multiSymbols.size)) { it.id }
        val expectedAllIds = HashSet<String>(expectedSingleIds.size + expectedMultiIds.size).apply {
            addAll(expectedSingleIds)
            addAll(expectedMultiIds)
        }

        val resolvedCount = table.entries.size + table.multiEntries.size
        val absentSet = LinkedHashSet<String>(table.absent.size + table.notApplicable.size)
        absentSet.addAll(table.absent)
        absentSet.addAll(table.notApplicable)
        val absentCount = absentSet.size

        // 严格集合级四态守恒：校验单/多目标归属、四集合两两互斥且并集恰好覆盖目录声明集合
        val singleValid = table.entries.keys.all { it in expectedSingleIds }
        val multiValid = table.multiEntries.keys.all { it in expectedMultiIds }
        val missingValid = table.missing.keys.all { it in expectedAllIds }
        val absentValid = absentSet.all { it in expectedAllIds }
        val union = HashSet<String>(expectedAllIds.size)
        var disjoint = true
        for (id in table.entries.keys) if (!union.add(id)) disjoint = false
        for (id in table.multiEntries.keys) if (!union.add(id)) disjoint = false
        for (id in table.missing.keys) if (!union.add(id)) disjoint = false
        for (id in absentSet) if (!union.add(id)) disjoint = false
        val conserved = singleValid && multiValid && missingValid && absentValid && disjoint &&
            union.size == expectedAllIds.size &&
            resolvedCount + missingCount + ambiguousCount + collidedCount + absentCount == total

        val applicable = (total - absentCount).coerceAtLeast(0)
        val coverage = if (applicable == 0) 100.0 else (resolvedCount * 10000.0 / applicable).toLong() / 100.0

        val criticalMisses = if (policy.criticalPrefixes.isEmpty()) emptyList() else {
            val singleMisses = publicSymbols
                .filter { sym -> policy.criticalPrefixes.any { sym.id.startsWith(it) } }
                .filter { sym -> sym.id !in absentSet && sym.id !in table.entries }
                .map { it.id }
            val multiMisses = catalog.multiSymbols
                .filter { sym -> policy.criticalPrefixes.any { sym.id.startsWith(it) } }
                .filter { sym -> sym.id !in absentSet && sym.id !in table.multiEntries }
                .map { it.id }
            (singleMisses + multiMisses).sorted()
        }

        val nativeTotal = nativeResult?.let { it.resolved.size + it.missing.size } ?: 0
        val nativeResolved = nativeResult?.resolved?.size ?: 0
        val nativeMissing = nativeResult?.missing?.toSortedMap() ?: emptyMap()
        val nativeOffsets = if (nativeResult == null || nativeResult.resolved.isEmpty()) {
            emptyMap()
        } else {
            val out = sortedMapOf<String, Map<String, String>>()
            for ((id, res) in nativeResult.resolved.entries.sortedBy { it.key }) {
                if (res.resolvedOffsets.isNotEmpty()) {
                    val hexMap = sortedMapOf<String, String>()
                    for ((k, v) in res.resolvedOffsets) {
                        hexMap[k] = "0x${java.lang.Long.toHexString(v)}"
                    }
                    out[id] = hexMap
                }
            }
            out
        }
        val effectiveFlutterHash = flutterSnapshotHash
            ?: nativeResult?.resolved?.values?.firstNotNullOfOrNull { it.flutterSnapshotHash }

        val reasons = ArrayList<String>()
        if (!conserved) reasons += "四态不守恒($resolvedCount+$missingCount+$ambiguousCount+$collidedCount+$absentCount!=$total)"
        if (!splitSignaturesConsistent) reasons += "拆分包签名不一致(${splitSignatureErrors.size})"
        if (criticalMisses.isNotEmpty()) reasons += "关键域缺失 ${criticalMisses.size} 个(${criticalMisses.take(5).joinToString()})"
        if (!policy.allowCollisions && (collisions.isNotEmpty() || collidedCount > 0)) reasons += "未声明碰撞 ${collisions.size} 组（受阻符号 $collidedCount 个）"
        if (ambiguousCount > policy.maxAmbiguous) reasons += "歧义符号 $ambiguousCount > ${policy.maxAmbiguous}"
        if (policy.requireNativeOk && nativeResult != null && !nativeResult.ok) {
            reasons += "原生符号校验失败 ${nativeResult.missing.size} 项(${nativeResult.missing.keys.sorted().take(5).joinToString()})"
        }

        val verdict = when {
            reasons.isNotEmpty() || coverage < policy.holdBelowCoveragePct -> AuditVerdict.HOLD_UPGRADE
            coverage >= policy.minCoveragePct -> AuditVerdict.SAFE_UPGRADE
            else -> AuditVerdict.PARTIAL_DEGRADE
        }
        val ambiguousSummary = if (ambiguousCount == 0) "0 歧义" else "$ambiguousCount 歧义（策略允许 <=${policy.maxAmbiguous}）"
        val collisionSummary = if (collisions.isEmpty() && collidedCount == 0) {
            "0 未声明碰撞"
        } else {
            "未声明碰撞 ${collisions.size} 组/受阻 $collidedCount 个（策略允许）"
        }
        val verdictReason = when (verdict) {
            AuditVerdict.SAFE_UPGRADE ->
                "通过：命中 $resolvedCount/$applicable（${formatPct(coverage)}%），$ambiguousSummary，$collisionSummary"
            AuditVerdict.PARTIAL_DEGRADE ->
                "部分降级：关键域通过（$ambiguousSummary，$collisionSummary），但覆盖率 ${formatPct(coverage)}% < ${policy.minCoveragePct}%"
            AuditVerdict.HOLD_UPGRADE ->
                "阻断：" + (reasons.ifEmpty { listOf("覆盖率 ${formatPct(coverage)}% < ${policy.holdBelowCoveragePct}%") }).joinToString("；")
        }

        return BuildAuditReport(
            label = label,
            buildId = buildId,
            channel = channel,
            packageName = packageName,
            versionCode = table.versionCode,
            versionName = versionName,
            dexSha256 = table.dexSha256,
            total = total,
            resolved = resolvedCount,
            missing = missingCount,
            ambiguous = ambiguousCount,
            collided = collidedCount,
            absent = absentCount,
            coveragePct = coverage,
            fourStateConserved = conserved,
            verdict = verdict,
            verdictReason = verdictReason,
            collisions = collisions,
            criticalMisses = criticalMisses,
            missingFunnels = funnels,
            splitSignaturesConsistent = splitSignaturesConsistent,
            splitSignatureErrors = splitSignatureErrors,
            flutterSnapshotHash = effectiveFlutterHash,
            elapsedMs = elapsedMs,
            nativeTotal = nativeTotal,
            nativeResolved = nativeResolved,
            nativeMissing = nativeMissing,
            nativeOffsets = nativeOffsets,
        )
    }

    private val KNOWN_DIAG_STATUSES = setOf("ambiguous", "no_match", "blocked", "coupled_incomplete", "error", "resolved")

    private fun isAmbiguousReasonText(reason: String): Boolean {
        val m = AMBIGUOUS_PREFIX.find(reason) ?: return false
        val count = m.groupValues[1].toIntOrNull() ?: return false
        return count > 1
    }

    /** 统一识别直接碰撞与依赖传递级联碰撞（修复别名/下游方法级联碰撞被误归为普通 missing 的问题）。 */
    private fun isCollisionReason(diag: ResolutionFunnel?, reason: String): Boolean =
        diag?.status == "collision" ||
            diag?.status == "collision_cascade" ||
            reason.startsWith("collision:") ||
            reason.startsWith("collision cascade") ||
            ": collision:" in reason ||
            "collision cascade" in reason

    fun summarize(catalog: Catalog, builds: List<BuildAuditReport>, policy: AuditPolicy = AuditPolicy()): AuditReport {
        val totalCollisions = builds.sumOf { it.collisions.size }
        val minCoverage = builds.minOfOrNull { it.coveragePct } ?: 100.0
        val passed = builds.isNotEmpty() && builds.all { it.verdict == AuditVerdict.SAFE_UPGRADE }
        return AuditReport(
            catalogFingerprint = catalog.fingerprint(),
            policy = policy,
            builds = builds,
            passed = passed,
            totalCollisions = totalCollisions,
            minCoveragePctObserved = minCoverage,
        )
    }

    fun toJson(report: AuditReport): String = json.encodeToString(AuditReport.serializer(), report)

    fun toMarkdown(report: AuditReport): String = buildString {
        appendLine("# DexAdapt 离线多版本审计报告")
        appendLine()
        appendLine("- 目录指纹：`${report.catalogFingerprint}`")
        appendLine("- 总结论：**${if (report.passed) "PASS" else "FAIL"}**（构建数 ${report.builds.size}，总碰撞 ${report.totalCollisions}，最低覆盖率 ${formatPct(report.minCoveragePctObserved)}%）")
        appendLine("- 门禁阈值：最低覆盖率 `${report.policy.minCoveragePct}%`，最大歧义 `${report.policy.maxAmbiguous}`，允许碰撞 `${report.policy.allowCollisions}`" +
            if (report.policy.criticalPrefixes.isNotEmpty()) "，关键域 `${report.policy.criticalPrefixes.joinToString()}`" else "")
        appendLine()
        appendLine("## 构建总览")
        appendLine()
        appendLine("| 构建 | 渠道 | 命中/有效 | 覆盖率 | 缺失 | 歧义 | 碰撞 | 不适用 | 四态守恒 | 结论 | 耗时 |")
        appendLine("|---|---|---:|---:|---:|---:|---:|---:|---|---|---:|")
        for (b in report.builds) {
            appendLine(
                "| `${cell(b.buildId)}` (${cell(b.label)}) | ${cell(b.channel)} | ${b.resolved}/${b.applicable} | ${formatPct(b.coveragePct)}% | " +
                    "${b.missing} | ${b.ambiguous} | ${b.collided} | ${b.absent} | ${if (b.fourStateConserved) "✓" else "✗"} | " +
                    "**${b.verdict}** | ${b.elapsedMs}ms |",
            )
        }
        appendLine()

        val withCollisions = report.builds.filter { it.collisions.isNotEmpty() }
        if (withCollisions.isNotEmpty()) {
            appendLine("## 碰撞明细")
            appendLine()
            for (b in withCollisions) {
                appendLine("### ${cell(b.buildId)}（${b.collisions.size} 组）")
                appendLine()
                for (c in b.collisions) {
                    val ids = cell(c.symbolIds.joinToString(" ↔ "))
                    appendLine("- ${if (c.sameGroup) "[同组]" else "[跨组]"} `$ids` → `${cell(c.target.toString())}`")
                }
                appendLine()
            }
        }

        val withFunnels = report.builds.filter { it.missingFunnels.isNotEmpty() }
        if (withFunnels.isNotEmpty()) {
            appendLine("## 缺失与歧义诊断漏斗")
            appendLine()
            for (b in withFunnels) {
                appendLine("### ${cell(b.buildId)}（${b.missingFunnels.size} 项）")
                appendLine()
                appendLine("| 符号 | 状态 | 漏斗 / 原因 |")
                appendLine("|---|---|---|")
                for (f in b.missingFunnels) {
                    val detail = cell(f.compactSummary().ifEmpty { f.summary })
                    appendLine("| `${cell(f.symbolId)}` | `${cell(f.status)}` | $detail |")
                }
                appendLine()
            }
        }

        val withFlutter = report.builds.filter { it.flutterSnapshotHash != null }
        if (withFlutter.isNotEmpty()) {
            appendLine("## Flutter `libapp.so` AOT 快照指纹")
            appendLine()
            for (b in withFlutter) {
                appendLine("- `${b.buildId}`: `${b.flutterSnapshotHash}`")
            }
            appendLine()
        }

        val withNative = report.builds.filter { it.nativeTotal > 0 }
        if (withNative.isNotEmpty()) {
            appendLine("## 原生与 Flutter 符号校验")
            appendLine()
            appendLine("| 构建 | 命中/总数 | 失败项 | 锚定偏移 |")
            appendLine("|---|---:|---|---|")
            for (b in withNative) {
                val missText = if (b.nativeMissing.isEmpty()) "0" else cell(b.nativeMissing.entries.joinToString("; ") { "${it.key}: ${it.value}" })
                val offText = if (b.nativeOffsets.isEmpty()) "-" else cell(
                    b.nativeOffsets.entries.joinToString("; ") { (id, m) ->
                        "$id{" + m.entries.joinToString(", ") { "${it.key}=${it.value}" } + "}"
                    },
                )
                appendLine("| `${cell(b.buildId)}` | ${b.nativeResolved}/${b.nativeTotal} | $missText | $offText |")
            }
            appendLine()
        }
    }

    private fun cell(text: String): String =
        text.replace("\r\n", " ").replace('\r', ' ').replace('\n', ' ').replace("|", "\\|")

    private fun formatPct(v: Double): String = String.format(Locale.US, "%.1f", v)
}
