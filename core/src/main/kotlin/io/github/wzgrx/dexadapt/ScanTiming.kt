package io.github.wzgrx.dexadapt

import kotlinx.serialization.Serializable
import java.util.concurrent.CancellationException

/** 只计耗时和稳定符号ID，不记录宿主参数。观察者失败不影响适配正确性，但绝不吞噬取消与严重 VM 错误。 */
class ScanTiming(
    private val clock: () -> Long = System::nanoTime,
    private val cpuClock: () -> Long? = { null },
    private val emit: (Sample) -> Unit = {},
) {
    @Serializable data class Sample(val phase: String, val elapsedNanos: Long, val cpuNanos: Long? = null,
                      val symbol: String? = null, val cached: Boolean = false, val selfNanos: Long? = null, val count: Long = 1)
    fun now(): Long = clock()
    fun cpu(): Long? = if (this === NONE) null else cpuClock()
    fun record(phase: String, elapsed: Long, cpu: Long? = null, symbol: String? = null, cached: Boolean = false, selfNanos: Long? = null, count: Long = 1) {
        if (this === NONE) return
        try {
            emit(Sample(phase, elapsed.coerceAtLeast(0), cpu?.coerceAtLeast(0), symbol, cached, selfNanos, count))
        } catch (e: CancellationException) {
            throw e
        } catch (e: VirtualMachineError) {
            throw e
        } catch (_: Exception) {
            // 观察者普通失败不影响适配正确性
        }
    }
    fun <T> measure(phase: String, symbol: String? = null, cached: Boolean = false, block: () -> T): T {
        if (this === NONE) return block()
        val start = safeClock()
        val cpu = safeCpu()
        var primaryError: Throwable? = null
        return try {
            block()
        } catch (t: Throwable) {
            primaryError = t
            throw t
        } finally {
            try {
                if (start != null) {
                    val end = safeClock()
                    if (end != null) {
                        val cpuDelta = cpu?.let { before -> safeCpu()?.minus(before) }
                        record(phase, end - start, cpuDelta, symbol, cached)
                    }
                }
            } catch (e: CancellationException) {
                if (primaryError == null) throw e else primaryError.addSuppressed(e)
            } catch (e: VirtualMachineError) {
                if (primaryError == null) throw e else primaryError.addSuppressed(e)
            } catch (_: Exception) {
                // 计时结束阶段普通异常不得覆盖业务结果或业务异常
            }
        }
    }

    private fun safeClock(): Long? = try {
        clock()
    } catch (e: CancellationException) {
        throw e
    } catch (e: VirtualMachineError) {
        throw e
    } catch (_: Exception) {
        null
    }

    private fun safeCpu(): Long? = try {
        cpuClock()
    } catch (e: CancellationException) {
        throw e
    } catch (e: VirtualMachineError) {
        throw e
    } catch (_: Exception) {
        null
    }

    companion object { val NONE = ScanTiming() }
}

/**
 * 单次解析/扫描运行上下文：承载计时观察者、协作取消探针、单调时钟截止时间与结构化标签，
 * 不污染进程级静态全局状态，向后兼容既有 [ScanTiming] 入口。
 */
class ScanContext(
    val timing: ScanTiming = ScanTiming.NONE,
    val runId: String = "",
    val isCancelled: () -> Boolean = { false },
    val deadlineNanos: Long? = null,
    val tags: Map<String, String> = emptyMap(),
) {
    /** 协作式检查当前扫描是否已取消或超过单调时钟截止点（使用差值比较免疫负值与回绕）。 */
    fun checkCancelled() {
        if (isCancelled()) {
            val suffix = if (runId.isEmpty()) "" else " ($runId)"
            throw CancellationException("scan cancelled$suffix")
        }
        val dl = deadlineNanos
        if (dl != null && timing.now() - dl >= 0L) {
            val suffix = if (runId.isEmpty()) "" else " ($runId)"
            throw CancellationException("scan deadline exceeded$suffix")
        }
    }

    /** 派生替换 [timing] 的新上下文，保留其余取消与标签配置。 */
    fun withTiming(value: ScanTiming): ScanContext =
        ScanContext(timing = value, runId = runId, isCancelled = isCancelled, deadlineNanos = deadlineNanos, tags = tags)

    companion object {
        val NONE = ScanContext()
    }
}
