package io.github.wzgrx.dexadapt.hooks

import android.os.Debug
import android.os.Handler
import android.os.Looper
import android.os.Process
import java.util.concurrent.CancellationException
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/**
 * L2 前台零耗电主线程 ANR 看门狗（纯 Android 通用，零 Xposed 框架依赖）：
 * - 固定中性守护线程名 `bg-anr-1`（8 字节 ≤ 15 字节内核上限，零特征词），后台优先级；
 * - **后台零唤醒契约**：调用 `onForegroundChanged(false)` 时清空在途探针并在 `ReentrantLock` + `Condition.await()`
 *   上无限期休眠（0 唤醒、0 耗电）；`onForegroundChanged(true)` 立即 `signalAll()` 恢复探测；
 * - **抢在 AMS 5s SIGKILL 前双档落盘**：默认 `2500ms` 触发 `ANR_WARNING`、`4500ms` 触发 `ANR_CRITICAL`；
 *   单次阻塞周期内每档仅落盘一次（防抖），调试器挂载时自动跳过误报；
 * - 无缝联动 [ActiveHookStack]、[CrashGuard]、[BlackBoxFlightRecorder] 与 [FeatureQuarantineStore]。
 */
class MainThreadAnrWatchdog @JvmOverloads constructor(
    private val processName: String = "main",
    private val moduleClassLoader: ClassLoader? = null,
    private val activeStack: ActiveHookStack? = null,
    private val flightRecorder: BlackBoxFlightRecorder? = null,
    private val quarantineStore: FeatureQuarantineStore? = null,
    private val warnThresholdMs: Long = DEFAULT_WARN_THRESHOLD_MS,
    private val anrThresholdMs: Long = DEFAULT_ANR_THRESHOLD_MS,
    private val pollIntervalMs: Long = DEFAULT_POLL_INTERVAL_MS,
    private val threadName: String = DEFAULT_THREAD_NAME,
    private val clockMs: () -> Long = System::currentTimeMillis,
    private val isDebuggerConnected: () -> Boolean = Companion::defaultDebuggerConnected,
    private val mainThreadProvider: () -> Thread? = Companion::defaultMainThread,
    private val postToMainThread: (Runnable) -> Boolean = defaultPostToMainThread,
    private val onAnrCaptured: ((AnrEvent) -> Unit)? = null,
) : AutoCloseable {
    init {
        require(warnThresholdMs > 0L) { "warnThresholdMs 必须 > 0" }
        require(anrThresholdMs >= warnThresholdMs) { "anrThresholdMs 必须 >= warnThresholdMs" }
        require(pollIntervalMs > 0L) { "pollIntervalMs 必须 > 0" }
        require(threadName.toByteArray(Charsets.UTF_8).size <= 15) { "宿主线程名必须 <= 15 字节: $threadName" }
    }

    /** ANR 告警/危急事件详情。 */
    data class AnrEvent(
        val severity: Severity,
        val durationMs: Long,
        val timestampMs: Long,
        val attribution: CrashGuard.Attribution?,
        val quarantinedNow: Boolean,
        val redactedMainStack: String,
    )

    enum class Severity {
        ANR_WARNING,
        ANR_CRITICAL,
    }

    private class Probe(val sentAtMs: Long, val sentAtNanos: Long, val epoch: Long) {
        val acked = AtomicBoolean(false)
        @Volatile
        var emitted: Severity? = null

        fun alreadyEmitted(severity: Severity): Boolean = when (emitted) {
            Severity.ANR_CRITICAL -> true
            Severity.ANR_WARNING -> severity == Severity.ANR_WARNING
            null -> false
        }
    }

    // 生产环境使用默认墙钟时以 System.nanoTime() 计算单调阻塞耗时，规避 NTP 回拨；测试注入假时钟时沿用 clockMs 差值
    private val useMonotonicDuration: Boolean = clockMs == DEFAULT_CLOCK_MS

    private val lock = ReentrantLock()
    private val wakeCondition = lock.newCondition()
    private val lifecycleEpoch = AtomicLong(0L)
    @Volatile
    private var started = false
    @Volatile
    private var closed = false
    @Volatile
    private var foreground = false
    private val pendingProbe = AtomicReference<Probe?>(null)
    @Volatile
    private var workerThread: Thread? = null

    /** 启动后台看门狗线程（幂等；初始默认处于后台零唤醒休眠态，等待 `onForegroundChanged(true)` 唤醒）。 */
    fun start(initiallyForeground: Boolean = false) {
        lock.lock()
        try {
            if (closed || started) return
            started = true
            foreground = initiallyForeground
            val _ = lifecycleEpoch.incrementAndGet()
            pendingProbe.set(null)
            val t = Thread(::runLoop, threadName).apply {
                isDaemon = true
            }
            workerThread = t
            t.start()
        } finally {
            lock.unlock()
        }
    }

    /** 切换前后台状态：切入后台立即清空待处理探针并令看门狗无限期休眠（0 唤醒）；切回前台立即唤醒。 */
    fun onForegroundChanged(isForeground: Boolean) {
        lock.lock()
        try {
            if (closed || foreground == isForeground) return
            foreground = isForeground
            val _ = lifecycleEpoch.incrementAndGet()
            if (!isForeground) {
                pendingProbe.set(null)
            }
            wakeCondition.signalAll()
        } finally {
            lock.unlock()
        }
    }

    /** 停止并唤醒看门狗线程使其干净退出。 */
    override fun close() {
        lock.lock()
        try {
            closed = true
            foreground = false
            val _ = lifecycleEpoch.incrementAndGet()
            pendingProbe.set(null)
            wakeCondition.signalAll()
        } finally {
            lock.unlock()
        }
    }

    private fun runLoop() {
        try {
            try {
                Process.setThreadPriority(Process.THREAD_PRIORITY_BACKGROUND)
            } catch (_: Exception) {
                // 纯 JVM 单元测试环境中 android.os.Process 为空壳，安全忽略
            } catch (_: LinkageError) {
                // 非 Android 环境缺链接符号时安全忽略
            }
            while (!closed) {
                lock.lock()
                val shouldRun = try {
                    while (!closed && !foreground) {
                        wakeCondition.await()
                    }
                    !closed && foreground
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                    false
                } finally {
                    lock.unlock()
                }
                if (!shouldRun) break

                try {
                    val _ = tickOnce()
                } catch (_: CancellationException) {
                    // 取消信号转换为优雅退出，绝不流入线程未捕获异常处理器
                    break
                } catch (_: InterruptedException) {
                    // 单拍中断必须恢复中断标志并退出工作线程（DA20-14）
                    Thread.currentThread().interrupt()
                    break
                } catch (_: Exception) {
                    // 单拍探测/诊断受控异常隔离，不中断看门狗主循环
                } catch (_: LinkageError) {
                    // 宿主链接异常隔离，不击穿后台守护线程
                }

                lock.lock()
                try {
                    if (!closed && foreground) {
                        val _ = wakeCondition.await(pollIntervalMs, TimeUnit.MILLISECONDS)
                    }
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                    break
                } finally {
                    lock.unlock()
                }
            }
        } catch (_: CancellationException) {
            // 顶层取消兜底：安静退出
        } catch (_: Exception) {
            // 顶层受控异常兜底：绝不击穿宿主未捕获异常处理器
        } catch (_: LinkageError) {
            // 顶层链接错误兜底
        } finally {
            pendingProbe.set(null)
        }
        // 注意：绝不捕获 VirtualMachineError，保持 VM 致命错误向上传播
    }

    /** 检查当前生命周期代际是否仍处于有效前台运行态。 */
    private fun isEpochActive(expectedEpoch: Long): Boolean =
        !closed && foreground && lifecycleEpoch.get() == expectedEpoch

    /**
     * 执行一次确定性探测节拍（纯 JVM 单元测试可直接调用，无需等待真实墙钟）：
     * 返回本拍触发的事件（未阻塞、调试器挂接或同一阻塞已发过该档事件则返回 null）。
     */
    internal fun tickOnce(): AnrEvent? {
        lock.lock()
        val epoch = try {
            if (closed || !foreground) {
                pendingProbe.set(null)
                return null
            }
            lifecycleEpoch.get()
        } finally {
            lock.unlock()
        }
        val debuggerAttached = try {
            isDebuggerConnected()
        } catch (e: CancellationException) {
            throw e
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            throw e
        } catch (_: Exception) {
            false
        } catch (_: LinkageError) {
            false
        }
        if (debuggerAttached) {
            lock.withLock {
                if (isEpochActive(epoch)) pendingProbe.set(null)
            }
            return null
        }

        val now = clockMs()
        val nowNanos = System.nanoTime()
        val activeProbe = pendingProbe.get()?.takeIf { it.epoch == epoch }
        if (activeProbe == null || activeProbe.acked.get()) {
            val next = Probe(now, nowNanos, epoch)
            lock.lock()
            val installed = try {
                isEpochActive(epoch) && pendingProbe.compareAndSet(activeProbe, next)
            } finally {
                lock.unlock()
            }
            if (!installed) return null

            val posted = try {
                postToMainThread(Runnable {
                    if (lifecycleEpoch.get() == epoch) {
                        next.acked.set(true)
                    }
                })
            } catch (e: CancellationException) {
                val _ = pendingProbe.compareAndSet(next, null)
                throw e
            } catch (e: InterruptedException) {
                val _ = pendingProbe.compareAndSet(next, null)
                Thread.currentThread().interrupt()
                throw e
            } catch (_: Exception) {
                false
            } catch (_: LinkageError) {
                false
            }
            if (!posted || !isEpochActive(epoch)) {
                val _ = pendingProbe.compareAndSet(next, null)
            }
            return null
        }

        if (!isEpochActive(epoch) || activeProbe.acked.get()) {
            return null
        }

        val blockedMs = if (useMonotonicDuration) {
            ((nowNanos - activeProbe.sentAtNanos) / 1_000_000L).coerceAtLeast(0L)
        } else {
            (now - activeProbe.sentAtMs).coerceAtLeast(0L)
        }
        val severity = when {
            blockedMs >= anrThresholdMs -> Severity.ANR_CRITICAL
            blockedMs >= warnThresholdMs -> Severity.ANR_WARNING
            else -> return null
        }
        if (activeProbe.alreadyEmitted(severity)) return null
        return captureAndEmit(severity, blockedMs, now, epoch, activeProbe)
    }

    private inline fun <T> safeAnrStep(default: T, block: () -> T): T = try {
        block()
    } catch (e: CancellationException) {
        throw e
    } catch (e: InterruptedException) {
        Thread.currentThread().interrupt()
        throw e
    } catch (_: Exception) {
        default
    } catch (_: LinkageError) {
        default
    }

    private fun captureAndEmit(
        severity: Severity,
        durationMs: Long,
        nowMs: Long,
        expectedEpoch: Long,
        probe: Probe,
    ): AnrEvent? {
        if (!isEpochActive(expectedEpoch) || probe.acked.get()) return null
        val mainThread = safeAnrStep(null) { mainThreadProvider() }
        val stackFrames = safeAnrStep(emptyArray<StackTraceElement>()) { mainThread?.stackTrace ?: emptyArray() }
        val activeFrames = if (mainThread != null) {
            safeAnrStep(emptyList()) { activeStack?.snapshot(mainThread).orEmpty() }
        } else {
            emptyList()
        }
        val stackText = safeAnrStep("") {
            val text = buildString {
                for (frame in stackFrames) {
                    val prefix = if (isEmpty()) "    at " else "\n    at "
                    if (length + prefix.length >= MAX_STACK_CHARS) break
                    append(prefix)
                    val line = frame.toString()
                    append(line, 0, minOf(line.length, MAX_STACK_CHARS - length))
                }
            }
            DiagnosticRedact.redact(text).take(MAX_STACK_CHARS)
        }
        val summary = "${severity.name}: main thread blocked ${durationMs}ms"
        val attr = if (moduleClassLoader != null) {
            safeAnrStep(null) {
                CrashGuard.attributeStackTrace(
                    stackTrace = stackFrames,
                    moduleClassLoader = moduleClassLoader,
                    activeFrames = activeFrames,
                    recentBreadcrumb = safeAnrStep(null) { flightRecorder?.latestBreadcrumb() },
                    nowMs = nowMs,
                    summary = summary,
                )
            }
        } else {
            null
        }

        val recentBreadcrumbs = safeAnrStep(emptyList()) { flightRecorder?.snapshotBreadcrumbs().orEmpty() }
        val snapshot = BlackBoxFlightRecorder.AnrSnapshot(
            timestampMs = nowMs,
            processName = processName,
            durationMs = durationMs,
            critical = severity == Severity.ANR_CRITICAL,
            threadName = mainThread?.name ?: "main",
            attributionLevel = attr?.level ?: CrashGuard.AttributionLevel.HOST_OR_UNKNOWN,
            featureId = attr?.featureId,
            symbolId = attr?.symbolId,
            activeFrames = activeFrames,
            redactedMainStack = stackText,
            recentBreadcrumbs = recentBreadcrumbs,
        )
        // 采样在锁外完成，提交与前后台切换、关闭共用生命周期锁。
        val quarantinedNow = lock.withLock {
            if (!isEpochActive(expectedEpoch) || pendingProbe.get() !== probe || probe.acked.get()) return null
            if (probe.alreadyEmitted(severity)) return null
            probe.emitted = severity
            var quarantined = false
            if (severity == Severity.ANR_CRITICAL && attr != null && attr.shouldQuarantine && quarantineStore != null) {
                val fid = attr.featureId
                if (fid != null) {
                    quarantined = safeAnrStep(false) { quarantineStore.recordStrike(fid, summary, nowMs).quarantined }
                }
            }

            safeAnrStep(Unit) { flightRecorder?.appendAnrBlackboxSync(snapshot) }
            // 文件权限回调可能在当前线程重入生命周期方法。
            if (!isEpochActive(expectedEpoch)) return null
            safeAnrStep(Unit) {
                flightRecorder?.record(
                    level = if (severity == Severity.ANR_CRITICAL) BlackBoxFlightRecorder.Level.ANR else BlackBoxFlightRecorder.Level.WARN,
                    category = "anr_watchdog",
                    featureId = attr?.featureId.orEmpty(),
                    symbolId = attr?.symbolId.orEmpty(),
                    message = summary,
                    syncFlush = severity == Severity.ANR_CRITICAL,
                )
            }
            quarantined
        }

        val event = AnrEvent(
            severity = severity,
            durationMs = durationMs,
            timestampMs = nowMs,
            attribution = attr,
            quarantinedNow = quarantinedNow,
            redactedMainStack = stackText,
        )
        if (!isEpochActive(expectedEpoch) || probe.acked.get()) return null
        safeAnrStep(Unit) { onAnrCaptured?.invoke(event) }
        return event
    }

    companion object {
        /** 默认中性守护线程名（8 字节 ≤ 15 字节内核上限）。 */
        const val DEFAULT_THREAD_NAME: String = "bg-anr-1"
        const val DEFAULT_WARN_THRESHOLD_MS: Long = 2_500L
        const val DEFAULT_ANR_THRESHOLD_MS: Long = 4_500L
        const val DEFAULT_POLL_INTERVAL_MS: Long = 500L
        private const val MAX_STACK_CHARS = 16_384
        private val DEFAULT_CLOCK_MS: () -> Long = System::currentTimeMillis

        private fun defaultDebuggerConnected(): Boolean {
            return try {
                Debug.isDebuggerConnected() || Debug.waitingForDebugger()
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                false
            } catch (_: LinkageError) {
                false
            }
        }

        private fun defaultMainThread(): Thread? {
            return try {
                Looper.getMainLooper()?.thread
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                null
            } catch (_: LinkageError) {
                null
            }
        }

        private val defaultPostToMainThread = cachedMainThreadPoster {
            Handler(checkNotNull(Looper.getMainLooper()))::post
        }

        /** 首次投递才创建 Handler，初始化失败时允许下次重试。 */
        internal fun cachedMainThreadPoster(create: () -> (Runnable) -> Boolean): (Runnable) -> Boolean {
            val post by lazy(create)
            return { task -> post(task) }
        }
    }
}
