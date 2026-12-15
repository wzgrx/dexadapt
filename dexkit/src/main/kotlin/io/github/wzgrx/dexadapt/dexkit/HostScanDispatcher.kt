package io.github.wzgrx.dexadapt.dexkit

import io.github.wzgrx.dexadapt.runtime.HostCodeIdentity
import java.util.concurrent.CancellationException
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/**
 * 宿主内 DexKit 扫描有界单线程调度器（DA20-13）：
 * - 默认队列有界（默认容量 [DEFAULT_QUEUE_CAPACITY] = 16），满载时立即返回明确调度失败，绝不在调用线程同步执行重型扫描；
 * - 同 `(targetId, hostCode, catalogFingerprint)` 请求自动合并共享单次执行与结果交付；
 * - 同 `targetId` 新身份到达时移除尚未开始的过期排队请求并立即释放其持有的 ClassLoader/Catalog/回调引用；
 * - 取消等待中请求且无剩余合并监听者时立即出队并清空强引用；任务结束后自动释放全部外部对象引用；
 * - 调用方自传的 `executor` 归属调用方所有，本调度器绝不关闭外部执行器。
 */
internal class HostScanDispatcher(
    private val maxQueueCapacity: Int = DEFAULT_QUEUE_CAPACITY,
    private val workerFactory: () -> ExecutorService = {
        Executors.newSingleThreadExecutor { task ->
            Thread(task, HostDexKitAdaptEngine.DEFAULT_THREAD_NAME).apply { isDaemon = true }
        }
    },
) {
    internal data class RequestKey(
        val targetId: String,
        val hostCode: HostCodeIdentity,
        val catalogFingerprint: String,
    )

    internal class Listener(
        isActive: () -> Boolean,
        onSuccess: (HostDexKitAdaptEngine.Result) -> Unit,
        onFailure: (String) -> Unit,
    ) {
        val cancelled = AtomicBoolean(false)
        val terminalDelivered = AtomicBoolean(false)
        @Volatile
        var isActiveRef: (() -> Boolean)? = isActive
        @Volatile
        var onSuccessRef: ((HostDexKitAdaptEngine.Result) -> Unit)? = onSuccess
        @Volatile
        var onFailureRef: ((String) -> Unit)? = onFailure

        fun clearReferences() {
            isActiveRef = null
            onSuccessRef = null
            onFailureRef = null
        }

        fun isEffectivelyActive(): Boolean {
            if (cancelled.get()) return false
            val fn = isActiveRef ?: return false
            return try {
                fn()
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
        }

        fun deliverSuccess(result: HostDexKitAdaptEngine.Result) {
            try {
                if (cancelled.get()) return
                val active = try {
                    isEffectivelyActive()
                } catch (_: Exception) {
                    false
                }
                if (!active) return
                if (!terminalDelivered.compareAndSet(false, true)) return
                val cb = onSuccessRef ?: return
                try {
                    cb(result)
                } catch (_: CancellationException) {
                    // 业务回调取消直接结束
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                } catch (_: Exception) {
                    // 业务回调异常独立隔离
                } catch (_: LinkageError) {
                }
            } finally {
                clearReferences()
            }
        }

        fun deliverFailure(reason: String) {
            try {
                if (cancelled.get()) return
                val active = try {
                    isEffectivelyActive()
                } catch (_: Exception) {
                    false
                }
                if (!active) return
                if (!terminalDelivered.compareAndSet(false, true)) return
                val cb = onFailureRef ?: return
                try {
                    cb(reason)
                } catch (_: CancellationException) {
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                } catch (_: Exception) {
                } catch (_: LinkageError) {
                }
            } finally {
                clearReferences()
            }
        }
    }

    internal inner class ManagedTask(
        val key: RequestKey,
        request: HostDexKitAdaptEngine.Request,
        runner: (HostDexKitAdaptEngine.Request, ManagedTask) -> Unit,
    ) {
        @Volatile
        var requestRef: HostDexKitAdaptEngine.Request? = request
        @Volatile
        var runnerRef: ((HostDexKitAdaptEngine.Request, ManagedTask) -> Unit)? = runner
        val listeners = ArrayList<Listener>(2)
        var listenerVersion: Long = 0L
        var started: Boolean = false
        var finished: Boolean = false
        val cancelled = AtomicBoolean(false)

        fun hasAnyActiveListener(): Boolean {
            if (cancelled.get()) {
                clearReferences()
                return false
            }
            while (true) {
                var snapshot: List<Listener> = emptyList()
                var version = 0L
                val alreadyTerminal = synchronized(lock) {
                    if (finished) {
                        true
                    } else if (listeners.isEmpty()) {
                        finished = true
                        activeByKey.remove(key, this)
                        requestRef = null
                        runnerRef = null
                        listenerVersion++
                        true
                    } else {
                        snapshot = listeners.toList()
                        version = listenerVersion
                        false
                    }
                }
                if (alreadyTerminal) return false

                val anyActive = snapshot.any { l ->
                    !l.cancelled.get() && try {
                        l.isEffectivelyActive()
                    } catch (_: Exception) {
                        false
                    }
                }
                if (anyActive) return true

                // 锁外判定全部失活后重新进锁复核 listenerVersion：
                // - 若版本号未变化，原子置终态并移出 activeByKey，彻底关闭合并窗口；
                // - 若版本号已变化（有新监听者合并入同任务），重新检查绝不静默丢弃。
                val detachedOrRetry: List<Listener>? = synchronized(lock) {
                    if (finished) {
                        emptyList()
                    } else if (listenerVersion != version) {
                        null
                    } else {
                        finished = true
                        activeByKey.remove(key, this)
                        requestRef = null
                        runnerRef = null
                        val toClear = listeners.toList()
                        listeners.clear()
                        listenerVersion++
                        toClear
                    }
                }
                if (detachedOrRetry != null) {
                    for (l in detachedOrRetry) {
                        l.clearReferences()
                    }
                    return false
                }
            }
        }

        /** 在调度锁内原子完成终态标记、移出 activeByKey 并提取待交付监听者快照，彻底关闭合并窗口漏交付竞态。 */
        private fun transitionToTerminalAndDetachListeners(): List<Listener> = synchronized(lock) {
            if (finished) return emptyList()
            finished = true
            activeByKey.remove(key, this)
            requestRef = null
            runnerRef = null
            val snapshot = listeners.toList()
            listeners.clear()
            listenerVersion++
            snapshot
        }

        fun deliverSuccessToAll(result: HostDexKitAdaptEngine.Result) {
            val snapshot = transitionToTerminalAndDetachListeners()
            for (l in snapshot) {
                l.deliverSuccess(result)
            }
        }

        fun deliverFailureToAll(reason: String) {
            val snapshot = transitionToTerminalAndDetachListeners()
            for (l in snapshot) {
                l.deliverFailure(reason)
            }
        }

        fun clearReferences() {
            val snapshot = transitionToTerminalAndDetachListeners()
            for (l in snapshot) {
                l.clearReferences()
            }
        }
    }

    private val lock = Any()
    private val queue = ArrayDeque<ManagedTask>()
    private val activeByKey = HashMap<RequestKey, ManagedTask>()
    private var workerRunning: Boolean = false
    private val defaultWorker: ExecutorService by lazy(workerFactory)

    /** 仅用于测试断言当前排队长度。 */
    internal fun queuedCountForTest(): Int = synchronized(lock) { queue.size }

    fun submit(
        request: HostDexKitAdaptEngine.Request,
        isActive: () -> Boolean,
        onSuccess: (HostDexKitAdaptEngine.Result) -> Unit,
        onFailure: (String) -> Unit,
        runner: (HostDexKitAdaptEngine.Request, ManagedTask) -> Unit,
    ): AutoCloseable? {
        val key = RequestKey(request.targetId, request.hostCode, request.catalogFingerprint)
        val listener = Listener(isActive, onSuccess, onFailure)
        val customExecutor = request.executor

        // 调用方显式指定外部执行器时：仍支持句柄取消与引用清理，但绝不接管或关闭调用方执行器
        if (customExecutor != null) {
            val task = ManagedTask(key, request, runner).apply { listeners.add(listener) }
            val handle = AutoCloseable {
                listener.cancelled.set(true)
                listener.clearReferences()
                task.cancelled.set(true)
                val shouldClear = synchronized(lock) { !task.started }
                if (shouldClear) {
                    task.clearReferences()
                }
            }
            try {
                customExecutor.execute {
                    val req = synchronized(lock) {
                        if (task.cancelled.get() || task.finished) {
                            null
                        } else {
                            task.started = true
                            task.requestRef
                        }
                    }
                    if (req == null) {
                        task.clearReferences()
                        return@execute
                    }
                    val fn = task.runnerRef
                    if (fn == null) {
                        task.clearReferences()
                        return@execute
                    }
                    try {
                        fn(req, task)
                    } catch (_: CancellationException) {
                    } catch (_: InterruptedException) {
                        Thread.currentThread().interrupt()
                    } catch (e: Exception) {
                        task.deliverFailureToAll("scan_runner_exception:${e.javaClass.simpleName}")
                    } catch (e: LinkageError) {
                        task.deliverFailureToAll("scan_runner_exception:${e.javaClass.simpleName}")
                    } finally {
                        task.clearReferences()
                    }
                }
            } catch (e: CancellationException) {
                task.clearReferences()
                throw e
            } catch (e: InterruptedException) {
                Thread.currentThread().interrupt()
                task.clearReferences()
                throw e
            } catch (e: Exception) {
                task.clearReferences()
                onFailure("executor_rejected:${e.javaClass.simpleName}")
                return null
            } catch (e: LinkageError) {
                task.clearReferences()
                onFailure("executor_rejected:${e.javaClass.simpleName}")
                return null
            }
            return handle
        }

        // 默认有界调度器路径：支持同身份合并、新身份淘汰旧排队任务、有界队列容量拦截与取消即释放引用
        var needSchedule = false
        var rejectedReason: String? = null
        var targetTask: ManagedTask? = null
        var supersededListeners: List<Listener>? = null
        synchronized(lock) {
            // 1. 同一 (targetId, hostCode, catalogFingerprint) 正在排队或运行（尚未进入终态）：直接合并复用
            val existing = activeByKey[key]
            if (existing != null && !existing.finished && !existing.cancelled.get()) {
                existing.listeners.add(listener)
                existing.listenerVersion++
                targetTask = existing
                // 统一调度恢复入口：若队列非空且当前无排空所有者，合并提交同样恢复调度
                if (!workerRunning && queue.isNotEmpty()) {
                    workerRunning = true
                    needSchedule = true
                }
            } else {
                // 2. 同 targetId 存在尚未开始的过期排队任务：移除并收集引用待锁外清理
                val evicted = ArrayList<Listener>()
                val it = queue.iterator()
                while (it.hasNext()) {
                    val queued = it.next()
                    if (queued.key.targetId == request.targetId && queued.key != key) {
                        it.remove()
                        activeByKey.remove(queued.key, queued)
                        queued.cancelled.set(true)
                        queued.finished = true
                        queued.requestRef = null
                        queued.runnerRef = null
                        evicted.addAll(queued.listeners)
                        queued.listeners.clear()
                    }
                }
                if (evicted.isNotEmpty()) {
                    supersededListeners = evicted
                }
                // 3. 队列容量硬预算校验（仅在锁内确定拒绝原因，绝不在持锁状态调用外部 onFailure）
                if (queue.size >= maxQueueCapacity) {
                    rejectedReason = "executor_rejected:queue_full"
                } else {
                    val created = ManagedTask(key, request, runner).apply { listeners.add(listener) }
                    queue.addLast(created)
                    activeByKey[key] = created
                    targetTask = created
                    if (!workerRunning) {
                        workerRunning = true
                        needSchedule = true
                    }
                }
            }
        }

        supersededListeners?.forEach { it.clearReferences() }
        val reject = rejectedReason
        if (reject != null) {
            listener.clearReferences()
            onFailure(reject)
            return null
        }

        val boundTask = checkNotNull(targetTask)
        val handle = AutoCloseable {
            listener.cancelled.set(true)
            listener.clearReferences()
            var removedListeners: List<Listener>? = null
            synchronized(lock) {
                if (boundTask.listeners.remove(listener)) {
                    boundTask.listenerVersion++
                }
                if (boundTask.listeners.isEmpty()) {
                    boundTask.cancelled.set(true)
                    if (!boundTask.started && !boundTask.finished) {
                        val _ = queue.remove(boundTask)
                        activeByKey.remove(boundTask.key, boundTask)
                        boundTask.finished = true
                        boundTask.requestRef = null
                        boundTask.runnerRef = null
                        removedListeners = boundTask.listeners.toList()
                        boundTask.listeners.clear()
                    }
                }
            }
            removedListeners?.forEach { it.clearReferences() }
        }

        if (needSchedule) {
            try {
                defaultWorker.execute(::drainDefaultQueue)
            } catch (e: CancellationException) {
                handleScheduleControlAbort(boundTask, listener, "executor_rejected:${e.javaClass.simpleName}")
                throw e
            } catch (e: InterruptedException) {
                try {
                    handleScheduleControlAbort(boundTask, listener, "executor_rejected:${e.javaClass.simpleName}")
                } finally {
                    Thread.currentThread().interrupt()
                }
                throw e
            } catch (e: Exception) {
                val reason = "executor_rejected:${e.javaClass.simpleName}"
                failAllQueuedAfterScheduleRejection(boundTask, listener, reason)
                onFailure(reason)
                return null
            } catch (e: LinkageError) {
                val reason = "executor_rejected:${e.javaClass.simpleName}"
                failAllQueuedAfterScheduleRejection(boundTask, listener, reason)
                onFailure(reason)
                return null
            }
        }
        return handle
    }

    /** 调度提交遭执行器拒绝时，在锁内排空全部待执行任务并在锁外向所有受影响的合并/排队监听者交付失败，绝不永久滞留。 */
    private fun failAllQueuedAfterScheduleRejection(
        submittingTask: ManagedTask?,
        submittingListener: Listener?,
        reason: String,
    ) {
        val affectedListeners = ArrayList<Listener>()
        synchronized(lock) {
            workerRunning = false
            if (submittingTask != null && submittingListener != null) {
                submittingTask.listeners.remove(submittingListener)
            }
            while (true) {
                val queued = queue.removeFirstOrNull() ?: break
                activeByKey.remove(queued.key, queued)
                queued.cancelled.set(true)
                queued.finished = true
                queued.requestRef = null
                queued.runnerRef = null
                affectedListeners.addAll(queued.listeners)
                queued.listeners.clear()
            }
            if (submittingTask != null && !submittingTask.started && !submittingTask.finished) {
                activeByKey.remove(submittingTask.key, submittingTask)
                submittingTask.cancelled.set(true)
                submittingTask.finished = true
                submittingTask.requestRef = null
                submittingTask.runnerRef = null
                affectedListeners.addAll(submittingTask.listeners)
                submittingTask.listeners.clear()
            }
        }
        submittingListener?.clearReferences()
        for (l in affectedListeners) {
            l.deliverFailure(reason)
        }
    }

    /** 提交线程因取消/中断未能启动排空时，回收自身监听者；若队列仍有其他已接受请求，立即接续调度或锁外统一失败回调。 */
    private fun handleScheduleControlAbort(
        submittingTask: ManagedTask,
        submittingListener: Listener,
        fallbackReason: String,
    ) {
        val needRetry = synchronized(lock) {
            workerRunning = false
            submittingTask.listeners.remove(submittingListener)
            if (submittingTask.listeners.isEmpty() && !submittingTask.started && !submittingTask.finished) {
                val _ = queue.remove(submittingTask)
                activeByKey.remove(submittingTask.key, submittingTask)
                submittingTask.cancelled.set(true)
                submittingTask.finished = true
                submittingTask.requestRef = null
                submittingTask.runnerRef = null
            }
            if (queue.isNotEmpty()) {
                workerRunning = true
                true
            } else {
                false
            }
        }
        submittingListener.clearReferences()
        if (needRetry) {
            val wasInterrupted = Thread.interrupted()
            var rejectReason: String? = null
            try {
                defaultWorker.execute(::drainDefaultQueue)
            } catch (vm: VirtualMachineError) {
                synchronized(lock) { workerRunning = false }
                throw vm
            } catch (t: Throwable) {
                rejectReason = "executor_rejected:${t.javaClass.simpleName}"
            } finally {
                if (wasInterrupted) {
                    Thread.currentThread().interrupt()
                }
            }
            if (rejectReason != null) {
                failAllQueuedAfterScheduleRejection(null, null, rejectReason.ifEmpty { fallbackReason })
            }
        }
    }

    private fun drainDefaultQueue() {
        var normalExit = false
        try {
            while (true) {
                val next = synchronized(lock) {
                    val polled = queue.removeFirstOrNull()
                    if (polled == null) {
                        workerRunning = false
                        normalExit = true
                        return
                    }
                    polled.started = true
                    polled
                }
                val req = next.requestRef
                val fn = next.runnerRef
                try {
                    if (req != null && fn != null && !next.cancelled.get()) {
                        fn(req, next)
                    }
                } catch (_: CancellationException) {
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                    return
                } catch (e: Exception) {
                    next.deliverFailureToAll("scan_runner_exception:${e.javaClass.simpleName}")
                } catch (e: LinkageError) {
                    next.deliverFailureToAll("scan_runner_exception:${e.javaClass.simpleName}")
                } finally {
                    next.clearReferences()
                }
                // 若当前任务内部捕获中断并恢复了线程中断位，立刻结束本轮排空，交由 finally 投递下一轮干净任务
                if (Thread.currentThread().isInterrupted) {
                    return
                }
            }
        } finally {
            if (!normalExit) {
                val reschedule = synchronized(lock) {
                    if (queue.isNotEmpty()) {
                        workerRunning = true
                        true
                    } else {
                        workerRunning = false
                        false
                    }
                }
                if (reschedule) {
                    // 原工作线程的中断位不得阻止向执行器提交下一轮独立排空任务
                    val wasInterrupted = Thread.interrupted()
                    var rejectReason: String? = null
                    try {
                        defaultWorker.execute(::drainDefaultQueue)
                    } catch (vm: VirtualMachineError) {
                        synchronized(lock) { workerRunning = false }
                        throw vm
                    } catch (t: Throwable) {
                        rejectReason = "executor_rejected:${t.javaClass.simpleName}"
                    } finally {
                        if (wasInterrupted) {
                            Thread.currentThread().interrupt()
                        }
                    }
                    val reason = rejectReason
                    if (reason != null) {
                        failAllQueuedAfterScheduleRejection(null, null, reason)
                    }
                }
            }
        }
    }

    companion object {
        const val DEFAULT_QUEUE_CAPACITY: Int = 16
    }
}
