package io.github.wzgrx.dexadapt.dexkit

import org.luckypray.dexkit.DexKitBridge
import java.util.concurrent.CancellationException

/**
 * DexKit 2.3.1 原生引擎调优配置。
 *
 * 在 [DexKitScan] 与 [RecyclableScan] 打开每个 [DexKitBridge] 后自动应用线程数与并发查询上限，
 * 并在 [DexKitSource] 中约束类视图缓存大小，避免 20 万+类大包撑爆 Java 堆。
 */
data class DexKitConfig(
    /** 原生 C++ 扫描线程数（默认随设备核数限制在 2..4 之间，平衡吞吐与功耗）。 */
    val threadNum: Int = Runtime.getRuntime().availableProcessors().coerceIn(2, 4),
    /** 允许同时执行的原生并发查询数（配合 `SymbolResolver.withParallelism` 拓扑层并行求解）。 */
    val maxConcurrentQueries: Int = 2,
    /** 是否打开桥后立即预热全量原生缓存（桌面端或超大批次扫描可选开启，手机端默认 false 控内存）。 */
    val initFullCache: Boolean = false,
    /** [DexKitSource] 内部类视图缓存最大条目数（有界防 OOM）。 */
    val classCacheMaxEntries: Int = 2048,
) {
    init {
        require(threadNum >= 1) { "DexKitConfig.threadNum 必须 >= 1: $threadNum" }
        require(maxConcurrentQueries >= 1) { "DexKitConfig.maxConcurrentQueries 必须 >= 1: $maxConcurrentQueries" }
        require(classCacheMaxEntries >= 64) { "DexKitConfig.classCacheMaxEntries 必须 >= 64: $classCacheMaxEntries" }
    }

    internal fun applyTo(bridge: DexKitBridge) {
        try {
            bridge.setThreadNum(threadNum)
            bridge.setMaxConcurrentQueries(maxConcurrentQueries)
            if (initFullCache) {
                bridge.initFullCache()
            }
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            // 部分精简实现或受限环境不支持调优参数时安全回退默认配置
        }
    }
}
