package io.github.wzgrx.dexadapt.runtime

import io.github.wzgrx.dexadapt.SymbolTable
import io.github.wzgrx.dexadapt.common.runDiagnosticCallback
import java.util.concurrent.CancellationException
import java.util.concurrent.Executor

/** 一个模块进程持有一个实例；启动广播、宿主首次打开和持久任务都投递到同一入口。 */
class UpgradeCoordinator(
    private val executor: Executor,
    private val currentIdentity: (String) -> HostCodeIdentity?,
    private val tables: AdaptationStore,
    private val scan: (Request, Checkpoint, (SymbolTable) -> Unit) -> SymbolTable,
    private val install: (Publication) -> Set<String>,
    private val observe: (Report) -> Unit = {},
    private val nanoTime: () -> Long = System::nanoTime,
) {
    enum class Trigger { HOST_FIRST_OPEN, HOST_PACKAGE_CHANGED, MODULE_STARTED, PERIODIC, RETRY, MANUAL_SCAN }
    enum class Outcome { SCANNED, REUSED, SUPERSEDED, FAILED }

    data class Feature(val id: String, val symbols: Set<String>, val startupOnly: Boolean = false) {
        init { require(id.isNotBlank() && symbols.isNotEmpty()) }
    }

    data class Request(val identity: HostCodeIdentity, val catalog: String, val enabled: Set<Feature>, val trigger: Trigger) {
        init {
            require(catalog.isNotBlank())
            require(enabled.map { it.id }.distinct().size == enabled.size)
        }
    }

    data class Publication(
        val request: Request,
        val table: SymbolTable,
        val ready: Set<String>,
        val restartRequired: Set<String>,
        val requiresObservation: Boolean,
    )

    data class Report(
        val request: Request,
        val outcome: Outcome,
        val firstRestoreNanos: Long?,
        val elapsedNanos: Long,
        val error: String? = null,
        val timing: List<RecoveryTrace.Sample> = emptyList(),
    )

    fun interface Checkpoint { fun check() }

    private class Cancelled : RuntimeException()
    private class Work(val request: Request, val started: Long, val trace: RecoveryTrace, val generation: Long) {
        var cancelled = false
        var firstRestore: Long? = null
        val acknowledged = HashSet<String>()
        fun matches(other: Request): Boolean =
            !cancelled && request.identity == other.identity && request.catalog == other.catalog && request.enabled == other.enabled &&
            (request.trigger == Trigger.MANUAL_SCAN) == (other.trigger == Trigger.MANUAL_SCAN)
    }

    private enum class ScheduleState { IDLE, SCHEDULED, DRAINING, RESCHEDULE_REQUIRED }

    private val lock = Any()
    // 按宿主包名隔离的单所有者提交队列（外部 install/save 回调全程脱离全局队列锁；submit/onEvent 不获取提交锁，消除循环等待）
    internal val commitQueue = HostCommitQueue()
    private val hostGenerations = HashMap<String, Long>()
    private val pending = LinkedHashMap<String, Work>()
    private var active: Work? = null
    private var scheduleState: ScheduleState = ScheduleState.IDLE
    private var nextEvent = 0L
    private val latestEvent = HashMap<String, Long>()

    private fun nextGenerationLocked(packageName: String): Long {
        val next = (hostGenerations[packageName] ?: 0L) + 1L
        hostGenerations[packageName] = next
        return next
    }

    /** 事件入口：由模块后台线程调用；以当前安装身份为准，不使用广播携带的版本号。 */
    fun onEvent(packageName: String, catalog: String, enabled: Set<Feature>, trigger: Trigger): Boolean {
        val started = nanoTime()
        val trace = RecoveryTrace(nanoTime, started)
        val event = synchronized(lock) { (++nextEvent).also { latestEvent[packageName] = it } }
        val identity = currentIdentity(packageName)
        require(identity == null || identity.packageName == packageName)
        val enqueue = synchronized(lock) {
            if (latestEvent[packageName] != event) return false
            latestEvent.remove(packageName)
            if (identity == null) {
                val _ = nextGenerationLocked(packageName)
                active?.takeIf { it.request.identity.packageName == packageName }?.cancelled = true
                pending.remove(packageName)
                return false
            }
            trace.mark(RecoveryTrace.Step.IDENTITY_VERIFIED)
            enqueueLocked(Request(identity, catalog, enabled, trigger), started, trace)
        }
        return dispatch(enqueue)
    }

    /** 返回 false 表示已有等价任务；扫描在 executor 上运行。 */
    fun submit(request: Request): Boolean {
        val pkg = request.identity.packageName
        val enqueue = synchronized(lock) {
            latestEvent.remove(pkg)
            val started = nanoTime()
            enqueueLocked(request, started, RecoveryTrace(nanoTime, started))
        }
        return dispatch(enqueue)
    }

    private enum class Enqueue { DUPLICATE, DUPLICATE_RESTART, QUEUED, SCHEDULE }

    private fun enqueueLocked(request: Request, started: Long, trace: RecoveryTrace): Enqueue {
        // 防止调用方在任务排队期间修改可变集合。
        val snapshot = request.copy(enabled = request.enabled.mapTo(LinkedHashSet()) { it.copy(symbols = it.symbols.toSet()) })
        val pkg = snapshot.identity.packageName
        val queued = pending[pkg]
        val running = active?.takeIf { it.request.identity.packageName == pkg }
        if (queued?.matches(snapshot) == true || (queued == null && running?.matches(snapshot) == true)) {
            if ((scheduleState == ScheduleState.IDLE || scheduleState == ScheduleState.RESCHEDULE_REQUIRED) && pending.isNotEmpty()) {
                scheduleState = ScheduleState.SCHEDULED
                return Enqueue.DUPLICATE_RESTART
            }
            return Enqueue.DUPLICATE
        }
        running?.cancelled = true
        val gen = nextGenerationLocked(pkg)
        pending[pkg] = Work(snapshot, started, trace, gen)
        if (scheduleState == ScheduleState.SCHEDULED || scheduleState == ScheduleState.DRAINING) {
            return Enqueue.QUEUED
        }
        scheduleState = ScheduleState.SCHEDULED
        return Enqueue.SCHEDULE
    }

    private fun dispatch(enqueue: Enqueue): Boolean {
        if (enqueue == Enqueue.SCHEDULE || enqueue == Enqueue.DUPLICATE_RESTART) {
            var taskStarted = false
            try {
                executor.execute {
                    taskStarted = true
                    drain()
                }
            } catch (t: Throwable) {
                if (!taskStarted) {
                    // 仅在执行器拒绝任务、drain 从未开始时回收调度权并保留 pending 以便后续重试
                    synchronized(lock) {
                        if (scheduleState == ScheduleState.SCHEDULED) {
                            scheduleState = if (pending.isNotEmpty()) ScheduleState.RESCHEDULE_REQUIRED else ScheduleState.IDLE
                        }
                    }
                }
                throw t
            }
        }
        return enqueue == Enqueue.QUEUED || enqueue == Enqueue.SCHEDULE
    }

    private fun drain() {
        synchronized(lock) {
            if (scheduleState == ScheduleState.DRAINING) return
            scheduleState = ScheduleState.DRAINING
        }
        var normalExit = false
        var fatalVmError = false
        try {
            while (true) {
                val work = synchronized(lock) {
                    val first = pending.entries.firstOrNull()
                    if (first == null) {
                        active = null
                        scheduleState = ScheduleState.IDLE
                        normalExit = true
                        return
                    }
                    first.value.also { pending.remove(first.key); active = it }
                }
                work.trace.mark(RecoveryTrace.Step.WORK_STARTED)
                val report = execute(work)
                synchronized(lock) { if (active === work) active = null }
                // 诊断回调仅隔离普通非致命异常；取消、中断与严重 VM 错误均严格传播（DA20-02）
                runDiagnosticCallback { observe(report) }
            }
        } catch (vm: VirtualMachineError) {
            fatalVmError = true
            throw vm
        } finally {
            if (!normalExit) {
                val needReschedule = synchronized(lock) {
                    active = null
                    if (pending.isNotEmpty() && !fatalVmError) {
                        scheduleState = ScheduleState.SCHEDULED
                        true
                    } else if (pending.isNotEmpty()) {
                        scheduleState = ScheduleState.RESCHEDULE_REQUIRED
                        false
                    } else {
                        scheduleState = ScheduleState.IDLE
                        false
                    }
                }
                if (needReschedule) {
                    var restarted = false
                    try {
                        executor.execute {
                            restarted = true
                            drain()
                        }
                    } catch (vm: VirtualMachineError) {
                        synchronized(lock) {
                            if (!restarted) scheduleState = ScheduleState.RESCHEDULE_REQUIRED
                        }
                        throw vm
                    } catch (_: Exception) {
                        // 执行器拒绝接续排空：保留 pending 并置 RESCHEDULE_REQUIRED 供下次提交重启
                        synchronized(lock) {
                            if (!restarted && scheduleState == ScheduleState.SCHEDULED) {
                                scheduleState = if (pending.isNotEmpty()) ScheduleState.RESCHEDULE_REQUIRED else ScheduleState.IDLE
                            }
                        }
                    } catch (_: LinkageError) {
                        synchronized(lock) {
                            if (!restarted && scheduleState == ScheduleState.SCHEDULED) {
                                scheduleState = if (pending.isNotEmpty()) ScheduleState.RESCHEDULE_REQUIRED else ScheduleState.IDLE
                            }
                        }
                    }
                }
            }
        }
    }

    private fun execute(work: Work): Report {
        val request = work.request
        fun report(outcome: Outcome, error: String? = null) = Report(
            request = request,
            outcome = outcome,
            firstRestoreNanos = work.firstRestore,
            elapsedNanos = nanoTime() - work.started,
            error = error?.let { DiagnosticSanitizer.redact(it, maxChars = 256, preserveLineBreaks = false) },
            timing = work.trace.snapshot(),
        )

        val pkg = request.identity.packageName
        fun checkStillActive() {
            if (Thread.currentThread().isInterrupted) {
                throw InterruptedException("适配任务被中断")
            }
            synchronized(lock) {
                if (work.cancelled || hostGenerations[pkg] != work.generation) {
                    throw Cancelled()
                }
            }
        }
        // 昂贵的身份检查不占队列锁；核对后再进入每宿主单一提交所有者完成代际校验、安装与条件落盘。
        fun current() {
            checkStillActive()
            if (currentIdentity(pkg) != request.identity) throw Cancelled()
            // currentIdentity 回调可能同步触发同包换代，返回后必须再次复验代际与中断态
            checkStillActive()
        }
        fun deliver(table: SymbolTable, complete: Boolean, save: Boolean, observation: Boolean = true) {
            if (complete) {
                SymbolTableValidator.requireComplete(table, request.identity, request.catalog)
            } else {
                SymbolTableValidator.requireStaged(table, request.identity, request.catalog)
            }
            work.trace.mark(if (complete) RecoveryTrace.Step.TABLE_READY else RecoveryTrace.Step.PRIORITY_READY)
            current()
            commitQueue.withCommitOwnership(pkg) {
                val (hot, restart) = synchronized(lock) {
                    if (Thread.currentThread().isInterrupted) {
                        throw InterruptedException("提交前检测到线程中断")
                    }
                    if (work.cancelled || hostGenerations[pkg] != work.generation) {
                        throw Cancelled()
                    }
                    val ready = request.enabled.filter { feature ->
                        feature.symbols.all { id -> id in table.entries || id in table.multiEntries }
                    }
                    val r = if (complete) ready.filter { it.startupOnly }.mapTo(sortedSetOf()) { it.id } else emptySet()
                    val h = ready.filterNot { it.startupOnly }.mapTo(sortedSetOf()) { it.id } - work.acknowledged
                    h to r
                }
                if (complete || hot.isNotEmpty()) {
                    if (currentIdentity(pkg) != request.identity) throw Cancelled()
                    // 防止 currentIdentity 回调同步提交新代际（如目录指纹或功能集变化但 DEX 身份不变）后仍安装旧表
                    checkStillActive()
                    val acknowledged = install(Publication(request, table, hot, restart, observation))
                    work.trace.mark(RecoveryTrace.Step.TABLE_DELIVERED)
                    require(hot.containsAll(acknowledged)) { "消费方确认了未提交的功能" }
                    synchronized(lock) {
                        // 过期代际严禁向新代际写入确认态
                        if (!work.cancelled && hostGenerations[pkg] == work.generation) {
                            work.acknowledged += acknowledged
                            if (acknowledged.isNotEmpty() && work.firstRestore == null) {
                                work.firstRestore = work.trace.mark(RecoveryTrace.Step.HOST_BOUND)
                            }
                        }
                    }
                }
                if (save) {
                    // install 可能同步投递下一次升级；这时不再持久化上一轮表。
                    checkStillActive()
                    if (currentIdentity(pkg) != request.identity) throw Cancelled()
                    checkStillActive()
                    tables.save(request.identity, table)
                }
            }
        }
        return try {
            current()
            work.trace.mark(RecoveryTrace.Step.IDENTITY_VERIFIED)
            val choice = if (request.trigger == Trigger.MANUAL_SCAN) {
                null
            } else {
                AdaptPolicy.chooseVerified(
                    request.identity,
                    tables.local(request.identity, request.catalog),
                    tables.bundled(request.identity),
                    request.catalog,
                )
            }
            val existing = choice?.table
            if (existing != null) {
                // 内置表可不带 catalog；交付时先确认身份与结构一致再绑定本次请求的目录。
                deliver(existing.copy(catalog = request.catalog), complete = true, save = false, observation = choice.observe)
                report(Outcome.REUSED)
            } else {
                work.trace.mark(RecoveryTrace.Step.SCAN_STARTED)
                val full = scan(request, Checkpoint {
                    checkStillActive()
                }) { partial -> deliver(partial, complete = false, save = false) }
                deliver(full, complete = true, save = true)
                report(Outcome.SCANNED)
            }
        } catch (_: Cancelled) {
            report(Outcome.SUPERSEDED)
        } catch (e: CancellationException) {
            throw e
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            throw e
        } catch (e: VirtualMachineError) {
            throw e
        } catch (e: Exception) {
            report(Outcome.FAILED, e.message ?: e.javaClass.simpleName)
        }
    }
}
