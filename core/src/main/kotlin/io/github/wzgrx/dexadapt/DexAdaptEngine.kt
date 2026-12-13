package io.github.wzgrx.dexadapt

/**
 * DexAdapt 官方引擎版本与解析器指纹标识。
 *
 * 将“引擎语义纪元”与“构建期自动生成的解析器源码摘要”沉入底座，下游模块通过
 * [Catalog.engineFingerprint] 或 [resolverDigest] 即可自动感知解析器核心修复与匹配能力演进，
 * 彻底消除跨仓手写相对路径 `RESOLVER_SOURCES` 的脆弱耦合与静默陈旧表故障。
 */
object DexAdaptEngine {
    /** 当前 DexAdapt 构建版本号。 */
    const val VERSION: String = DexAdaptBuildInfo.VERSION

    /** 主解析器语义纪元（v0.17.0 对应 17）。 */
    const val RESOLVER_EPOCH: Int = 17

    /**
     * 安全/防误匹配破坏性修复纪元：
     * 当该值递增时，所有已缓存的本机表与共享表都应强制重扫以消除潜在误命中。
     */
    const val BREAKING_EPOCH: Int = 1

    /**
     * 召回增强纪元：
     * 当仅该值递增时，已 100% 命中且契约通过的旧表可继续安全复用；仅存在缺失或分阶段部分表需后台补扫。
     */
    const val RECALL_EPOCH: Int = 1

    /** 构建期对规范化解析器核心源码计算出的 16 位小写十六进制稳定摘要。 */
    fun resolverDigest(): String = DexAdaptBuildInfo.RESOLVER_DIGEST

    /** 构建当前引擎的规范化标识片段，用于混入 [Catalog.engineFingerprint]。 */
    fun engineStamp(dexkitVersion: String = ""): String = buildString {
        append("epoch=").append(RESOLVER_EPOCH).append('.').append(BREAKING_EPOCH).append('.').append(RECALL_EPOCH)
        append("\nresolver=").append(resolverDigest())
        val kit = dexkitVersion.trim()
        if (kit.isNotEmpty()) {
            append("\ndexkit=").append(kit)
        }
    }
}
