package io.github.wzgrx.dexadapt.common

import java.util.concurrent.CancellationException

/**
 * 统一非致命异常捕获入口：
 *  - [CancellationException] 原实例重抛（兼容协程取消）；
 *  - [InterruptedException] 恢复当前线程中断标志并原实例重抛；
 *  - [Error]（含 [VirtualMachineError]、[ThreadDeath]、[LinkageError] 等）默认原样传播；
 *  - 其余普通 [Exception] 包装为 [Result.failure]。
 */
inline fun <T> catchingNonFatal(block: () -> T): Result<T> = try {
    Result.success(block())
} catch (e: CancellationException) {
    throw e
} catch (e: InterruptedException) {
    Thread.currentThread().interrupt()
    throw e
} catch (e: Exception) {
    Result.failure(e)
}

/**
 * 执行 [block] 并在抛出普通非致命 [Exception] 时返回 `null`；
 * [CancellationException]、[InterruptedException]（恢复中断标志后）与所有 [Error] 均原样传播。
 */
inline fun <T> catchingNonFatalOrNull(block: () -> T): T? = catchingNonFatal(block).getOrNull()

/**
 * 隔离诊断或观测回调中的普通非致命 [Exception]，避免日志与监控异常影响主业务流程；
 * [CancellationException]、[InterruptedException]（恢复中断标志后）与所有 [Error] 均原样传播。
 */
inline fun runDiagnosticCallback(block: () -> Unit) {
    val _ = catchingNonFatal(block)
}
