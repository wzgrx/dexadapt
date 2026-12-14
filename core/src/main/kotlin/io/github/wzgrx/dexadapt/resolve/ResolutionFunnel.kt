package io.github.wzgrx.dexadapt.resolve

import kotlinx.serialization.Serializable

/**
 * 过滤漏斗的单个谓词阶段：记录该谓词生效后的剩余候选数与本步剔除数。
 */
@Serializable
data class FunnelStage(
    val predicate: String,
    val remaining: Int,
    val dropped: Int,
) {
    override fun toString() = if (dropped > 0) "$predicate=$remaining(-$dropped)" else "$predicate=$remaining"
}

/**
 * 0 命中时的近邻候选（记录它在哪些谓词上落选）或多命中时的歧义候选（记录它与其他候选的区分特征）。
 */
@Serializable
data class CandidateDiff(
    val candidate: String,
    val failedPredicates: List<String> = emptyList(),
    val distinguishingFeatures: List<String> = emptyList(),
)

/** 符号解析置信度分级。 */
@Serializable
enum class Confidence {
    /** 具备强锚点（字符串、注解、源文件名、非混淆名、数字常量、指令流或固定 API 调用）。 */
    ANCHORED,
    /** 通过强关系依赖推导（owner/calls/calledBy/usesFields/fieldOf/instantiatedIn/declares）。 */
    RELATIONAL,
    /** 仅靠纯结构形状（参数/返回/父类/修饰符），版本漂移风险较高。 */
    STRUCTURAL_ONLY,
    /** 命中构建级手工钉死（Pin）。 */
    PINNED,
    /** 显式别名（AliasSymbol），继承目标符号的解析结果。 */
    ALIAS,
    /** 未解析、缺失、歧义、碰撞或耦合回滚。 */
    UNRESOLVED,
}

/**
 * 结构化解析漏斗诊断：彻底替代冷冰冰的 `"no match"`，同时服务 0 命中排障、多命中消歧与 `dexadapt audit` 报告。
 */
@Serializable
data class ResolutionFunnel(
    val symbolId: String,
    /** `resolved` / `no_match` / `ambiguous` / `collision` / `collision_cascade` / `coupled_incomplete` / `absent` / `blocked` / `error` */
    val status: String,
    val confidence: Confidence,
    /** 逐谓词候选收敛轨迹（如 `pool=120 -> packagePrefix=42 -> strings["foo"]=0`）。 */
    val stages: List<FunnelStage> = emptyList(),
    /** 0 命中时最后一个非空阶段的 Top-K 近似候选及其落选原因。 */
    val nearMisses: List<CandidateDiff> = emptyList(),
    /** 多命中时各歧义候选之间的区分性特征（独有字符串、调用、修饰符、所属类等）。 */
    val ambiguityDiffs: List<CandidateDiff> = emptyList(),
    val elapsedMicros: Long = 0,
    val summary: String = "",
    // ---- v0.17.0 量化置信分与 R8 合并标记（默认 null/false 不破坏旧 JSON） ----
    /** 0.0–1.0 量化置信分；null 表示未计算。 */
    val score: Double? = null,
    /** 目标类是否包含 R8 水平类合并特征字段（`$r8$classId`）。 */
    val r8Merged: Boolean = false,
    /** 诊断命中/歧义/碰撞候选疑似 R8 水平合并类时的分支锚定提示标志。 */
    val r8MergedHint: Boolean = false,
) {
    /** 把候选降到 0 的瓶颈谓词名称（仅 0 命中时非空）。 */
    val bottleneckStage: String?
        get() = stages.firstOrNull { it.remaining == 0 && it.dropped > 0 }?.predicate
            ?: stages.firstOrNull { it.remaining == 0 }?.predicate

    /** 紧凑的单行漏斗摘要，嵌入异常消息与日志。 */
    fun compactSummary(): String = buildString {
        if (stages.isNotEmpty()) {
            append("funnel: ")
            append(stages.joinToString(" -> ") { "${it.predicate}=${it.remaining}" })
        }
        bottleneckStage?.let { append("; dropped_by=").append(it) }
        if (nearMisses.isNotEmpty()) {
            append("; near_misses=[")
            append(nearMisses.take(3).joinToString("; ") { nm ->
                if (nm.failedPredicates.isEmpty()) nm.candidate
                else "${nm.candidate} (failed: ${nm.failedPredicates.joinToString(",")})"
            })
            append(']')
        }
        if (ambiguityDiffs.isNotEmpty()) {
            append("; diffs=[")
            append(ambiguityDiffs.take(4).joinToString("; ") { ad ->
                if (ad.distinguishingFeatures.isEmpty()) ad.candidate
                else "${ad.candidate} {${ad.distinguishingFeatures.joinToString(", ")}}"
            })
            append(']')
        }
        if (isEmpty() && summary.isNotEmpty()) append(summary)
        if (r8MergedHint) {
            if (isNotEmpty()) append("; ")
            append("目标类疑似被 R8 水平合并（含 \$r8\$classId），建议开启 mergedClassHint = true 并结合 instructionSteps 按分支锚定")
        }
    }
}
