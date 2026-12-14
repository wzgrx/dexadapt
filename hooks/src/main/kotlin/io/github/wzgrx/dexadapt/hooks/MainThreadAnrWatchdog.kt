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
    private val postToMainThread: (Runnable) -> Boolean = Companion::defaultPostToMainThread,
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

    private class Probe(val sentAtMs: Long, val epoch: Long) {
        val acked = AtomicBoolean(false)
        var warnEmitted: Boolean = false
        var criticalEmitted: Boolean = false
    }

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
            if (!initiallyForeground) {
                pendingProbe.set(null)
            }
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
        } catch (_: Exception) {
            false
        } catch (_: LinkageError) {
            false
        }
        if (debuggerAttached) {
            pendingProbe.set(null)
            return null
        }

        val now = clockMs()
        val current = pendingProbe.get()
        if (current != null && current.epoch != epoch) {
            val _ = pendingProbe.compareAndSet(current, null)
        }
        val activeProbe = current?.takeIf { it.epoch == epoch }
        if (activeProbe == null || activeProbe.acked.get()) {
            val next = Probe(now, epoch)
            lock.lock()
            val installed = try {
                if (!isEpochActive(epoch)) {
                    false
                } else {
                    pendingProbe.set(next)
                    true
                }
            } finally {
                lock.unlock()
            }
            if (!installed) return null

            val posted = try {
                postToMainThread(Runnable { next.acked.set(true) })
            } catch (e: CancellationException) {
                val _ = pendingProbe.compareAndSet(next, null)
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

        val blockedMs = (now - activeProbe.sentAtMs).coerceAtLeast(0L)
        if (blockedMs >= anrThresholdMs && !activeProbe.criticalEmitted) {
            activeProbe.criticalEmitted = true
            activeProbe.warnEmitted = true
            return captureAndEmit(Severity.ANR_CRITICAL, blockedMs, now, epoch, activeProbe)
        }
        if (blockedMs >= warnThresholdMs && !activeProbe.warnEmitted) {
            activeProbe.warnEmitted = true
            return captureAndEmit(Severity.ANR_WARNING, blockedMs, now, epoch, activeProbe)
        }
        return null
    }

    private fun captureAndEmit(
        severity: Severity,
        durationMs: Long,
        nowMs: Long,
        expectedEpoch: Long,
        probe: Probe,
    ): AnrEvent? {
        if (!isEpochActive(expectedEpoch) || probe.acked.get()) return null
        val mainThread = try {
            mainThreadProvider()
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            null
        } catch (_: LinkageError) {
            null
        }
        val stackFrames = try {
            mainThread?.stackTrace ?: emptyArray()
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            emptyArray()
        } catch (_: LinkageError) {
            emptyArray()
        }
        val activeFrames = if (mainThread != null) {
            try {
                activeStack?.snapshot(mainThread).orEmpty()
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                emptyList()
            } catch (_: LinkageError) {
                emptyList()
            }
        } else {
            emptyList()
        }
        val stackText = try {
            DiagnosticRedact.redact(stackFrames.joinToString("\n") { "    at $it" }).take(16_384)
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            ""
        } catch (_: LinkageError) {
            ""
        }
        val summary = "${severity.name}: main thread blocked ${durationMs}ms"
        val attr = if (moduleClassLoader != null) {
            try {
                CrashGuard.attributeStackTrace(
                    stackTrace = stackFrames,
                    moduleClassLoader = moduleClassLoader,
                    activeFrames = activeFrames,
                    recentBreadcrumb = try {
                        flightRecorder?.latestBreadcrumb()
                    } catch (e: CancellationException) {
                        throw e
                    } catch (_: Exception) {
                        null
                    } catch (_: LinkageError) {
                        null
                    },
                    nowMs = nowMs,
                    summary = summary,
                )
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                null
            } catch (_: LinkageError) {
                null
            }
        } else {
            null
        }

        // 采样完成后、提交隔离与黑匣子落盘前再次复核生命周期代际与探针响应，防止退后台/关闭/恢复后误发事件
        if (!isEpochActive(expectedEpoch) || probe.acked.get()) return null

        var quarantinedNow = false
        if (severity == Severity.ANR_CRITICAL && attr != null && attr.shouldQuarantine && quarantineStore != null) {
            val fid = attr.featureId
            if (fid != null) {
                quarantinedNow = try {
                    quarantineStore.recordStrike(fid, summary, nowMs).quarantined
                } catch (e: CancellationException) {
                    throw e
                } catch (_: Exception) {
                    false
                } catch (_: LinkageError) {
                    false
                }
            }
        }

        val recentBreadcrumbs = try {
            flightRecorder?.snapshotBreadcrumbs().orEmpty()
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            emptyList()
        } catch (_: LinkageError) {
            emptyList()
        }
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
        try {
            flightRecorder?.appendAnrBlackboxSync(snapshot)
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            // 黑匣子写入异常不影响看门狗继续运行
        } catch (_: LinkageError) {
        }
        try {
            flightRecorder?.record(
                level = if (severity == Severity.ANR_CRITICAL) BlackBoxFlightRecorder.Level.ANR else BlackBoxFlightRecorder.Level.WARN,
                category = "anr_watchdog",
                featureId = attr?.featureId.orEmpty(),
                symbolId = attr?.symbolId.orEmpty(),
                message = summary,
                syncFlush = severity == Severity.ANR_CRITICAL,
            )
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
        } catch (_: LinkageError) {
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
        try {
            onAnrCaptured?.invoke(event)
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            // 回调异常不影响看门狗主循环
        } catch (_: LinkageError) {
        }
        return event
    }

    companion object {
        /** 默认中性守护线程名（8 字节 ≤ 15 字节内核上限）。 */
        const val DEFAULT_THREAD_NAME: String = "bg-anr-1"
        const val DEFAULT_WARN_THRESHOLD_MS: Long = 2_500L
        const val DEFAULT_ANR_THRESHOLD_MS: Long = 4_500L
        const val DEFAULT_POLL_INTERVAL_MS: Long = 500L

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

        private fun defaultPostToMainThread(task: Runnable): Boolean {
            return try {
                val looper = Looper.getMainLooper() ?: return false
                Handler(looper).post(task)
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                false
            } catch (_: LinkageError) {
                false
            }
        }
    }
}
