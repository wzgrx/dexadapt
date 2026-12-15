package io.github.wzgrx.dexadapt.resolve

import io.github.wzgrx.dexadapt.Resolved

/**
 * 可选数据源快速候选存在性查询能力（DA20-09）：
 * - 返回 `true`：当前数据源可确认该候选存在；
 * - 返回 `false`：当前数据源可确认该候选不存在；
 * - 返回 `null`：当前数据源缺少可靠的存在性判断能力，解析器必须回退至标准完整求解；
 * - 若实现抛出非致命异常（[Exception] / [LinkageError]），解析器将其安全降级为 `null` 并回退完整求解；
 *   控制流与致命错误（[java.util.concurrent.CancellationException] / [InterruptedException] / [VirtualMachineError]）原样传播。
 */
interface CandidateLookup {
    fun contains(candidate: Resolved): Boolean?
}
