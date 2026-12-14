package io.github.wzgrx.dexadapt.runtime

import io.github.wzgrx.dexadapt.SymbolTable
import io.github.wzgrx.dexadapt.isStagedPartial
import java.util.concurrent.CancellationException
import java.util.concurrent.ConcurrentHashMap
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

    private val lock = Any()
    // 按宿主包名隔离的提交串行锁（严格锁序：hostCommitLock -> lock），确保换代与提交原子互斥且外部回调不占全局队列锁
    private val hostCommitLocks = ConcurrentHashMap<String, Any>()
    private val hostGenerations = HashMap<String, Long>()
    private val pending = LinkedHashMap<String, Work>()
    private var active: Work? = null
    private var scheduled = false
    private var nextEvent = 0L
    private val latestEvent = HashMap<String, Long>()

    private fun commitLockFor(packageName: String): Any =
        hostCommitLocks.computeIfAbsent(packageName) { Any() }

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
        val enqueue = synchronized(commitLockFor(packageName)) {
            synchronized(lock) {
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
        }
        return dispatch(enqueue)
    }

    /** 返回 false 表示已有等价任务；扫描在 executor 上运行。 */
    fun submit(request: Request): Boolean {
        val pkg = request.identity.packageName
        val enqueue = synchronized(commitLockFor(pkg)) {
            synchronized(lock) {
                latestEvent.remove(pkg)
                val started = nanoTime()
                enqueueLocked(request, started, RecoveryTrace(nanoTime, started))
            }
        }
        return dispatch(enqueue)
    }

    private enum class Enqueue { DUPLICATE, QUEUED, SCHEDULE }

    private fun enqueueLocked(request: Request, started: Long, trace: RecoveryTrace): Enqueue {
        // 防止调用方在任务排队期间修改可变集合。
        val snapshot = request.copy(enabled = request.enabled.mapTo(LinkedHashSet()) { it.copy(symbols = it.symbols.toSet()) })
        val pkg = snapshot.identity.packageName
        val queued = pending[pkg]
        val running = active?.takeIf { it.request.identity.packageName == pkg }
        if (queued?.matches(snapshot) == true || queued == null && running?.matches(snapshot) == true) {
            if (!scheduled && pending.isNotEmpty()) {
                scheduled = true
                return Enqueue.SCHEDULE
            }
            return Enqueue.DUPLICATE
        }
        running?.cancelled = true
        val gen = nextGenerationLocked(pkg)
        pending[pkg] = Work(snapshot, started, trace, gen)
        if (scheduled) return Enqueue.QUEUED
        scheduled = true
        return Enqueue.SCHEDULE
    }

    private fun dispatch(enqueue: Enqueue): Boolean {
        if (enqueue == Enqueue.SCHEDULE) {
            try {
                executor.execute(::drain)
            } catch (t: Throwable) {
                synchronized(lock) { scheduled = false }
                throw t
            }
        }
        return enqueue != Enqueue.DUPLICATE
    }

    private fun drain() {
        var normalExit = false
        try {
            while (true) {
                val work = synchronized(lock) {
                    val first = pending.entries.firstOrNull()
                    if (first == null) {
                        active = null
                        scheduled = false
                        normalExit = true
                        return
                    }
                    first.value.also { pending.remove(first.key); active = it }
                }
                work.trace.mark(RecoveryTrace.Step.WORK_STARTED)
                val report = execute(work)
                synchronized(lock) { if (active === work) active = null }
                // 诊断回调不应让后续扫描停住（严禁吞噬取消与严重 VM 错误）。
                try {
                    observe(report)
                } catch (e: CancellationException) {
                    throw e
                } catch (e: VirtualMachineError) {
                    throw e
                } catch (_: Exception) {
                    // 结果已经提交；诊断由调用方单独保存。
                }
            }
        } finally {
            if (!normalExit) {
                val needReschedule = synchronized(lock) {
                    active = null
                    if (pending.isNotEmpty()) {
                        scheduled = true
                        true
                    } else {
                        scheduled = false
                        false
                    }
                }
                if (needReschedule) {
                    try {
                        executor.execute(::drain)
                    } catch (_: Throwable) {
                        synchronized(lock) { scheduled = false }
                    }
                }
            }
        }
    }

    private fun execute(work: Work): Report {
        val request = work.request
        fun report(outcome: Outcome, error: String? = null) =
            Report(request, outcome, work.firstRestore, nanoTime() - work.started, error, work.trace.snapshot())

        val pkg = request.identity.packageName
        fun checkStillActive() {
            synchronized(lock) {
                if (work.cancelled || hostGenerations[pkg] != work.generation || Thread.currentThread().isInterrupted) {
                    throw Cancelled()
                }
            }
        }
        // 昂贵的身份检查不占队列锁；核对后再在按宿主划分的提交锁内做单调代际校验提交，禁止新事件插到验收和提交之间。
        fun current() {
            synchronized(lock) {
                if (work.cancelled || hostGenerations[pkg] != work.generation) throw Cancelled()
            }
            if (currentIdentity(pkg) != request.identity) throw Cancelled()
        }
        fun deliver(table: SymbolTable, complete: Boolean, save: Boolean, observation: Boolean = true) {
            require(request.identity.matches(table) && table.catalog == request.catalog && table.isStagedPartial != complete) {
                "扫描表身份或阶段无效"
            }
            require(table.entries.keys.none { it in table.absent || it in table.missing }) { "扫描表状态冲突" }
            work.trace.mark(if (complete) RecoveryTrace.Step.TABLE_READY else RecoveryTrace.Step.PRIORITY_READY)
            current()
            // 按宿主串行化提交与换代：外部 install 回调与磁盘落盘全程脱离全局队列锁，同时杜绝已取代任务发布或落盘旧表
            synchronized(commitLockFor(pkg)) {
                val (hot, restart) = synchronized(lock) {
                    if (work.cancelled || hostGenerations[pkg] != work.generation || Thread.currentThread().isInterrupted) {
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
                    val acknowledged = install(Publication(request, table, hot, restart, observation))
                    work.trace.mark(RecoveryTrace.Step.TABLE_DELIVERED)
                    require(hot.containsAll(acknowledged)) { "消费方确认了未提交的功能" }
                    synchronized(lock) {
                        work.acknowledged += acknowledged
                        if (acknowledged.isNotEmpty() && work.firstRestore == null) {
                            work.firstRestore = work.trace.mark(RecoveryTrace.Step.HOST_BOUND)
                        }
                    }
                }
                if (save) {
                    // install 可能同步投递下一次升级；这时不再提交上一轮表。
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
                // 内置表可不带 catalog；交付时绑定本次请求的目录。
                deliver(existing.copy(catalog = request.catalog), complete = true, save = false, observation = choice.observe)
                report(Outcome.REUSED)
            } else {
                work.trace.mark(RecoveryTrace.Step.SCAN_STARTED)
                val full = scan(request, Checkpoint {
                    synchronized(lock) { if (work.cancelled) throw Cancelled() }
                    if (Thread.currentThread().isInterrupted) throw InterruptedException("扫描中断")
                }) { partial -> deliver(partial, complete = false, save = false) }
                deliver(full, complete = true, save = true)
                report(Outcome.SCANNED)
            }
        } catch (_: Cancelled) {
            report(Outcome.SUPERSEDED)
        } catch (e: CancellationException) {
            throw e
        } catch (e: VirtualMachineError) {
            throw e
        } catch (e: Exception) {
            report(Outcome.FAILED, e.message ?: e.javaClass.simpleName)
        }
    }
}
