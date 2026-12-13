package io.github.wzgrx.dexadapt.android

import java.util.concurrent.CancellationException
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

/**
 * 延迟类加载两阶段有界轮询等待器（纯 Android/JVM 零第三方依赖）：
 * - 承接加固壳、插件化与延迟动态 DEX 加载场景：先以短间隔执行 [RetryPolicy.fastRounds] 轮快速探测，
 *   再降频执行 [RetryPolicy.slowRounds] 轮慢速探测，避免无限空转耗电；
 * - 内置代际令牌与 [AutoCloseable] 句柄，模块热重载或宿主退出时关闭句柄即可原子取消后续调度与迟到回调；
 * - 默认调度线程名收敛为 `<= 15` 字节中性短名（`bg-dex-1`），并支持注入自定义 [ScheduledExecutorService]。
 */
class DynamicDexAdapter @JvmOverloads constructor(
    private val scheduler: ScheduledExecutorService = defaultScheduler(),
    private val policy: RetryPolicy = RetryPolicy(),
    private val ownsScheduler: Boolean = false,
) : AutoCloseable {
    /** 两阶段有界轮询策略。 */
    data class RetryPolicy(
        /** 快速探测轮数（含首次立即探测）。 */
        val fastRounds: Int = 12,
        /** 快速阶段轮询间隔（毫秒）。 */
        val fastDelayMs: Long = 150L,
        /** 慢速探测轮数。 */
        val slowRounds: Int = 20,
        /** 慢速阶段轮询间隔（毫秒）。 */
        val slowDelayMs: Long = 1_000L,
    ) {
        init {
            require(fastRounds >= 0) { "fastRounds 不能为负" }
            require(slowRounds >= 0) { "slowRounds 不能为负" }
            require(fastRounds + slowRounds >= 1) { "总探测轮数必须 >= 1" }
            require(fastDelayMs >= 0L && slowDelayMs >= 0L) { "轮询间隔不能为负" }
        }

        val totalRounds: Int get() = fastRounds + slowRounds

        fun delayAfterAttempt(attemptIndex: Int): Long =
            if (attemptIndex < fastRounds) fastDelayMs else slowDelayMs
    }

    /** 探测状态观测回调。 */
    data class AttemptStatus(
        val tag: String,
        val attempt: Int,
        val totalRounds: Int,
        val found: Boolean,
        val cancelled: Boolean,
    )

    private val generation = AtomicLong(1L)
    private val closed = AtomicBoolean(false)

    /** 递增代际，立即作废此前所有尚未命中的轮询任务（常用于热重载或宿主换包）。 */
    fun invalidateAll(): Long = generation.incrementAndGet()

    /**
     * 启动一次两阶段有界轮询：
     * - [probe] 返回非 null 即视为目标类/DEX 已就绪，立即触发 [onReady] 并终止轮询；
     * - 超过总轮数仍未命中时触发 [onTimeout]；
     * - 关闭返回的 [AutoCloseable] 句柄可随时中断并屏蔽迟到回调。
     */
    fun <T : Any> watch(
        tag: String,
        overridePolicy: RetryPolicy = policy,
        probe: () -> T?,
        onReady: (T) -> Unit,
        onTimeout: () -> Unit = {},
        onAttempt: (AttemptStatus) -> Unit = {},
    ): AutoCloseable {
        val token = generation.get()
        val taskCancelled = AtomicBoolean(false)
        val completed = AtomicBoolean(false)
        val currentFuture = AtomicReference<ScheduledFuture<*>?>(null)

        fun isActive(): Boolean = !closed.get() && !taskCancelled.get() && !completed.get() && generation.get() == token

        fun scheduleNext(attempt: Int, delayMs: Long) {
            if (!isActive()) return
            val runnable = Runnable {
                if (!isActive()) return@Runnable
                val result = try {
                    probe()
                } catch (e: CancellationException) {
                    throw e
                } catch (e: VirtualMachineError) {
                    throw e
                } catch (_: Throwable) {
                    null
                }
                if (!isActive()) {
                    safeAttempt(onAttempt, AttemptStatus(tag, attempt, overridePolicy.totalRounds, found = false, cancelled = true))
                    return@Runnable
                }
                if (result != null) {
                    if (completed.compareAndSet(false, true)) {
                        safeAttempt(onAttempt, AttemptStatus(tag, attempt, overridePolicy.totalRounds, found = true, cancelled = false))
                        onReady(result)
                    }
                    return@Runnable
                }
                safeAttempt(onAttempt, AttemptStatus(tag, attempt, overridePolicy.totalRounds, found = false, cancelled = false))
                val nextAttempt = attempt + 1
                if (nextAttempt > overridePolicy.totalRounds) {
                    if (completed.compareAndSet(false, true)) {
                        onTimeout()
                    }
                } else {
                    scheduleNext(nextAttempt, overridePolicy.delayAfterAttempt(attempt))
                }
            }
            try {
                currentFuture.set(scheduler.schedule(runnable, delayMs, TimeUnit.MILLISECONDS))
            } catch (_: Exception) {
                // 调度器已关闭时安静中止
                val _ = completed.compareAndSet(false, true)
            }
        }

        scheduleNext(attempt = 1, delayMs = 0L)

        return AutoCloseable {
            if (taskCancelled.compareAndSet(false, true)) {
                val _ = currentFuture.getAndSet(null)?.cancel(false)
            }
        }
    }

    /** 便捷方法：按类名轮询等待目标类可由 [classLoader] 加载。 */
    fun awaitClass(
        className: String,
        classLoader: ClassLoader,
        initialize: Boolean = false,
        overridePolicy: RetryPolicy = policy,
        onReady: (Class<*>) -> Unit,
        onTimeout: () -> Unit = {},
    ): AutoCloseable = watch(
        tag = className,
        overridePolicy = overridePolicy,
        probe = {
            try {
                Class.forName(className, initialize, classLoader)
            } catch (_: ClassNotFoundException) {
                null
            } catch (_: NoClassDefFoundError) {
                null
            }
        },
        onReady = onReady,
        onTimeout = onTimeout,
    )

    override fun close() {
        if (closed.compareAndSet(false, true)) {
            val _ = generation.incrementAndGet()
            if (ownsScheduler) {
                val _ = scheduler.shutdownNow()
            }
        }
    }

    private fun safeAttempt(cb: (AttemptStatus) -> Unit, status: AttemptStatus) {
        try {
            cb(status)
        } catch (e: CancellationException) {
            throw e
        } catch (e: VirtualMachineError) {
            throw e
        } catch (_: Throwable) {
            // 观测回调异常不中断轮询
        }
    }

    companion object {
        internal const val DEFAULT_THREAD_PREFIX = "bg-dex-"
        private val threadCounter = AtomicInteger(1)

        internal fun defaultThreadName(): String = "$DEFAULT_THREAD_PREFIX${threadCounter.getAndIncrement()}"

        private val sharedScheduler: ScheduledExecutorService by lazy(LazyThreadSafetyMode.PUBLICATION) {
            Executors.newSingleThreadScheduledExecutor { r ->
                Thread(r, defaultThreadName()).apply { isDaemon = true }
            }
        }

        fun defaultScheduler(): ScheduledExecutorService = sharedScheduler
    }
}
