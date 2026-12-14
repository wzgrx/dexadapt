package io.github.wzgrx.dexadapt.android

import java.util.concurrent.CancellationException
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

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
     * - [probe] 返回非 null 即视为目标类/DEX 已就绪，核验未被取消后立即触发 [onReady] 并终止轮询；
     * - 超过总轮数仍未命中且未被取消时触发 [onTimeout]；
     * - 关闭返回的 [AutoCloseable] 句柄或调用 [invalidateAll]/[close] 均可立即中断并屏蔽任何迟到终态回调。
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
        val stateLock = Any()
        var taskCancelled = false
        var completed = false
        var scheduleEpoch = 0L
        var activeFuture: ScheduledFuture<*>? = null

        fun isActiveLocked(): Boolean = !closed.get() && !taskCancelled && !completed && generation.get() == token
        fun isActive(): Boolean = synchronized(stateLock) { isActiveLocked() }

        fun scheduleNext(attempt: Int, delayMs: Long) {
            val myEpoch = synchronized(stateLock) {
                if (!isActiveLocked()) return
                ++scheduleEpoch
            }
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
                    safeAttempt(onAttempt, AttemptStatus(tag, attempt, overridePolicy.totalRounds, found = true, cancelled = false))
                    val shouldFireReady = synchronized(stateLock) {
                        if (isActiveLocked()) {
                            completed = true
                            activeFuture = null
                            true
                        } else {
                            false
                        }
                    }
                    if (shouldFireReady) {
                        onReady(result)
                    }
                    return@Runnable
                }
                safeAttempt(onAttempt, AttemptStatus(tag, attempt, overridePolicy.totalRounds, found = false, cancelled = false))
                if (!isActive()) return@Runnable
                if (attempt >= overridePolicy.totalRounds) {
                    val shouldFireTimeout = synchronized(stateLock) {
                        if (isActiveLocked()) {
                            completed = true
                            activeFuture = null
                            true
                        } else {
                            false
                        }
                    }
                    if (shouldFireTimeout) {
                        onTimeout()
                    }
                } else {
                    scheduleNext(attempt + 1, overridePolicy.delayAfterAttempt(attempt))
                }
            }
            val scheduledFuture = try {
                scheduler.schedule(runnable, delayMs, TimeUnit.MILLISECONDS)
            } catch (e: CancellationException) {
                throw e
            } catch (e: VirtualMachineError) {
                throw e
            } catch (_: Exception) {
                // 调度器已关闭时安静中止
                synchronized(stateLock) { completed = true }
                return
            }
            val cancelImmediate = synchronized(stateLock) {
                if (!isActiveLocked() || scheduleEpoch != myEpoch) {
                    true
                } else {
                    activeFuture = scheduledFuture
                    false
                }
            }
            if (cancelImmediate) {
                val _ = scheduledFuture.cancel(false)
            }
        }

        scheduleNext(attempt = 1, delayMs = 0L)

        return AutoCloseable {
            val toCancel = synchronized(stateLock) {
                if (taskCancelled) null
                else {
                    taskCancelled = true
                    val prev = activeFuture
                    activeFuture = null
                    prev
                }
            }
            val _ = toCancel?.cancel(false)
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
            // 严禁关闭进程级共享默认调度器，仅在调用方注入专属调度器且声明 ownsScheduler=true 时关闭
            if (ownsScheduler && scheduler !== sharedScheduler) {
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
