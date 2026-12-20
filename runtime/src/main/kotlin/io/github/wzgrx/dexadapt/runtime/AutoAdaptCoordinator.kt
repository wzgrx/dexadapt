package io.github.wzgrx.dexadapt.runtime

import io.github.wzgrx.dexadapt.common.runDiagnosticCallback
import java.io.Closeable
import java.util.concurrent.CancellationException
import java.util.concurrent.Executor
import java.util.concurrent.atomic.AtomicBoolean

/**
 * 按目标键（包名或目标标识）隔离的后台静默预适配单飞编排器（纯 JVM、零 Android 依赖）：
 * - 同一 `targetKey` 同时最多执行一个预适配任务（single-flight）；
 * - 执行期间若收到同一 `targetKey` 的新升级广播或复检请求，自动在槽位内覆盖保留最新待续检闭包，由当前工作循环迭代排空，并立即在锁外触发被覆盖任务的 `onSettled` 收尾回调；
 * - 不同 `targetKey` 之间无内部共享锁循环，交由 [executor] 独立调度：
 *   - 若 [executor] 在调用线程内同步直跑（如 `Executor(Runnable::run)` 或饱和 `CallerRunsPolicy`），自动通过实例级线程局部蹦床队列将跨键嵌套提交展平为 `O(1)` 栈深迭代执行，彻底杜绝深层跨键递归栈溢出；
 *   - 若任务体需要跨 `targetKey` 阻塞等待另一任务完成，调用方提供的 [executor] 必须具备足够并发度（至少 2 个可用工作线程；单线程执行器或已耗尽线程的固定池中等待同池任务属于调用方线程饥饿）；
 * - 严格区分“执行器派发拒绝”与“任务体/回调异常”：所有 [Error]、[CancellationException] 与 [InterruptedException]（恢复中断标志）
 *   均通过 `try/finally` 确保释放所属槽位并结算所有关联 `onSettled` 后原样重抛，绝不残留僵尸槽位。
 */
class AutoAdaptCoordinator @JvmOverloads constructor(
    private val executor: Executor,
    private val onFailure: (targetKey: String, error: Throwable) -> Unit = { _, _ -> },
) : Closeable {
    private class SettledOnce(private val callback: () -> Unit) {
        private val done = AtomicBoolean(false)

        fun finish() {
            if (done.compareAndSet(false, true)) {
                runDiagnosticCallback(callback)
            }
        }
    }

    private fun finishAllSettled(items: Iterable<SettledOnce?>) {
        var primary: Throwable? = null
        for (item in items) {
            if (item == null) continue
            try {
                item.finish()
            } catch (t: Throwable) {
                if (primary == null) {
                    primary = t
                } else if (primary !== t) {
                    primary.addSuppressed(t)
                }
            }
        }
        if (primary != null) {
            throw primary
        }
    }

    private fun finishAllSettled(first: SettledOnce?, second: SettledOnce?) {
        if (first == null && second == null) return
        finishAllSettled(listOf(first, second))
    }

    private class TaskEntry(
        val work: () -> Unit,
        val settled: SettledOnce,
    )

    private class Slot(
        val targetKey: String,
        var initial: TaskEntry?,
        var replay: TaskEntry? = null,
    )

    private val lock = Any()
    private val slots = LinkedHashMap<String, Slot>()
    private var closed = false
    private val inlineTrampoline = ThreadLocal<ArrayDeque<Slot>>()

    /** 当前正在运行或排队中的目标数量。 */
    val activeTargetCount: Int
        get() = synchronized(lock) { slots.size }

    /** 当前已有待重放续检任务的目标键快照。 */
    fun pendingReplayKeys(): Set<String> = synchronized(lock) {
        slots.values.filter { it.replay != null }.mapTo(LinkedHashSet()) { it.targetKey }
    }

    /** 是否已关闭。 */
    val isClosed: Boolean
        get() = synchronized(lock) { closed }

    /**
     * 提交目标 [targetKey] 的后台预适配任务。
     */
    fun submit(targetKey: String, work: () -> Unit): Boolean =
        submit(targetKey = targetKey, onSettled = {}, work = work)

    /**
     * 提交目标 [targetKey] 的后台预适配任务，并绑定幂等生命周期收尾回调 [onSettled]：
     * - 无论任务正常跑完、抛异常、被后续同键任务合并覆盖、被 [close] 取消还是被执行器拒绝派发，[onSettled] 均保证在锁外恰好执行一次；
     * - 若编排器已关闭或执行器在进入任务前拒绝接收任务，在触发 [onSettled] 后返回 `false`。
     */
    fun submit(
        targetKey: String,
        onSettled: () -> Unit,
        work: () -> Unit,
    ): Boolean {
        require(targetKey.isNotBlank()) { "targetKey 不能为空白" }
        val settled = SettledOnce(onSettled)
        val entry = TaskEntry(work, settled)
        val newSlot: Slot?
        var superseded: SettledOnce? = null
        var closedNow = false
        synchronized(lock) {
            if (closed) {
                closedNow = true
                newSlot = null
            } else {
                val existing = slots[targetKey]
                if (existing != null) {
                    superseded = existing.replay?.settled
                    existing.replay = entry
                    newSlot = null
                } else {
                    newSlot = Slot(targetKey = targetKey, initial = entry)
                    slots[targetKey] = newSlot
                }
            }
        }
        if (closedNow) {
            settled.finish()
            return false
        }
        superseded?.finish()
        if (newSlot == null) {
            return true
        }
        return dispatchSlot(newSlot, settled)
    }

    private fun dispatchSlot(initialSlot: Slot, initialSettled: SettledOnce): Boolean {
        var currentSlot = initialSlot
        var currentSettled = initialSettled
        var initialRejected = false
        while (true) {
            var enteredWorker = false
            val executingSlot = currentSlot
            val executingSettled = currentSettled
            val callerThread = Thread.currentThread()
            try {
                executor.execute {
                    enteredWorker = true
                    if (Thread.currentThread() === callerThread) {
                        val activeQueue = inlineTrampoline.get()
                        if (activeQueue != null) {
                            activeQueue.addLast(executingSlot)
                            return@execute
                        }
                        drainTrampolineQueue(executingSlot)
                    } else {
                        runSlotDrainLoop(executingSlot)
                    }
                }
                return !initialRejected
            } catch (ce: CancellationException) {
                if (!enteredWorker) {
                    try {
                        releaseSlotAndSettlePending(executingSlot)
                    } finally {
                        executingSettled.finish()
                    }
                }
                throw ce
            } catch (err: Error) {
                if (!enteredWorker) {
                    try {
                        releaseSlotAndSettlePending(executingSlot)
                    } finally {
                        executingSettled.finish()
                    }
                }
                throw err
            } catch (ex: Exception) {
                if (enteredWorker) {
                    throw ex
                }
                if (ex is InterruptedException) {
                    try {
                        releaseSlotAndSettlePending(executingSlot)
                    } finally {
                        Thread.currentThread().interrupt()
                        executingSettled.finish()
                    }
                    throw ex
                }
                if (executingSlot === initialSlot) {
                    initialRejected = true
                }
                var retrySlot: Slot? = null
                var retrySettled: SettledOnce? = null
                var abandonedReplaySettled: SettledOnce? = null
                synchronized(lock) {
                    val mergedReplay = executingSlot.replay
                    executingSlot.initial = null
                    executingSlot.replay = null
                    if (slots[executingSlot.targetKey] === executingSlot) {
                        val _ = slots.remove(executingSlot.targetKey)
                        if (!closed && mergedReplay != null) {
                            retrySlot = Slot(targetKey = executingSlot.targetKey, initial = mergedReplay).also {
                                slots[executingSlot.targetKey] = it
                            }
                            retrySettled = mergedReplay.settled
                        } else {
                            abandonedReplaySettled = mergedReplay?.settled
                        }
                    } else {
                        abandonedReplaySettled = mergedReplay?.settled
                    }
                }
                try {
                    finishAllSettled(executingSettled, abandonedReplaySettled)
                    runDiagnosticCallback { onFailure(executingSlot.targetKey, ex) }
                } catch (callbackAbort: Throwable) {
                    if (retrySlot != null) {
                        try {
                            releaseSlotAndSettlePending(retrySlot)
                        } catch (cleanupErr: Throwable) {
                            if (cleanupErr !== callbackAbort) {
                                callbackAbort.addSuppressed(cleanupErr)
                            }
                        }
                    }
                    throw callbackAbort
                }
                val nextSlot = retrySlot
                val nextSettled = retrySettled
                if (nextSlot != null && nextSettled != null) {
                    currentSlot = nextSlot
                    currentSettled = nextSettled
                    continue
                }
                return false
            }
        }
    }

    private fun drainTrampolineQueue(firstSlot: Slot) {
        val queue = ArrayDeque<Slot>()
        queue.addLast(firstSlot)
        inlineTrampoline.set(queue)
        var primaryThrowable: Throwable? = null
        try {
            while (queue.isNotEmpty()) {
                val nextSlot = queue.removeFirst()
                try {
                    runSlotDrainLoop(nextSlot)
                } catch (vmErr: VirtualMachineError) {
                    if (primaryThrowable != null && primaryThrowable !== vmErr) {
                        vmErr.addSuppressed(primaryThrowable)
                    }
                    primaryThrowable = vmErr
                    break
                } catch (t: Throwable) {
                    if (primaryThrowable == null) {
                        primaryThrowable = t
                    } else if (primaryThrowable !== t) {
                        primaryThrowable.addSuppressed(t)
                    }
                }
            }
        } finally {
            inlineTrampoline.remove()
            while (queue.isNotEmpty()) {
                val remaining = queue.removeFirst()
                try {
                    releaseSlotAndSettlePending(remaining)
                } catch (cleanupErr: Throwable) {
                    if (primaryThrowable == null) {
                        primaryThrowable = cleanupErr
                    } else if (primaryThrowable !== cleanupErr) {
                        primaryThrowable.addSuppressed(cleanupErr)
                    }
                }
            }
        }
        if (primaryThrowable != null) {
            throw primaryThrowable
        }
    }

    private fun runSlotDrainLoop(slot: Slot) {
        try {
            while (true) {
                var discardedInitial: SettledOnce? = null
                var discardedReplay: SettledOnce? = null
                val entry: TaskEntry? = synchronized(lock) {
                    if (closed) {
                        discardedInitial = slot.initial?.settled
                        discardedReplay = slot.replay?.settled
                        slot.initial = null
                        slot.replay = null
                        if (slots[slot.targetKey] === slot) {
                            val _ = slots.remove(slot.targetKey)
                        }
                        null
                    } else {
                        val next = slot.initial ?: slot.replay
                        if (slot.initial != null) {
                            slot.initial = null
                        } else {
                            slot.replay = null
                        }
                        if (next == null && slots[slot.targetKey] === slot) {
                            val _ = slots.remove(slot.targetKey)
                        }
                        next
                    }
                }
                finishAllSettled(discardedInitial, discardedReplay)
                if (entry == null) return

                try {
                    entry.work()
                } catch (ce: CancellationException) {
                    throw ce
                } catch (ie: InterruptedException) {
                    Thread.currentThread().interrupt()
                    throw ie
                } catch (err: Error) {
                    throw err
                } catch (ex: Exception) {
                    runDiagnosticCallback { onFailure(slot.targetKey, ex) }
                } finally {
                    entry.settled.finish()
                }
            }
        } finally {
            releaseSlotAndSettlePending(slot)
        }
    }

    private fun releaseSlotAndSettlePending(slot: Slot) {
        var initialSettled: SettledOnce? = null
        var replaySettled: SettledOnce? = null
        synchronized(lock) {
            initialSettled = slot.initial?.settled
            replaySettled = slot.replay?.settled
            slot.initial = null
            slot.replay = null
            if (slots[slot.targetKey] === slot) {
                val _ = slots.remove(slot.targetKey)
            }
        }
        finishAllSettled(initialSettled, replaySettled)
    }

    /** 关闭编排器，清空尚未开始的排队任务并在锁外触发其 `onSettled`（不影响已在执行中的任务自然收尾）。 */
    override fun close() {
        val discarded = ArrayList<SettledOnce>()
        synchronized(lock) {
            closed = true
            for (slot in slots.values) {
                slot.initial?.settled?.let(discarded::add)
                slot.replay?.settled?.let(discarded::add)
                slot.initial = null
                slot.replay = null
            }
        }
        finishAllSettled(discarded)
    }
}
