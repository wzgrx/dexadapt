package io.github.wzgrx.dexadapt.runtime

import io.github.wzgrx.dexadapt.SymbolTable

/**
 * 跨版本 Warm-Start 历史候选符号表提供器（DA20-09）：
 * 调用方在实例构造时绑定所属目标、渠道与本地存储范围；返回同目标、同包、同目录指纹范围内最近的完整历史表，
 * 仅作为候选提示参与当前版本等价性重新验证，绝不绕过当前版本完整性检验。
 */
fun interface WarmSeedProvider {
    fun findNearest(
        packageName: String,
        versionCode: Long,
        catalogFingerprint: String,
    ): SymbolTable?
}
