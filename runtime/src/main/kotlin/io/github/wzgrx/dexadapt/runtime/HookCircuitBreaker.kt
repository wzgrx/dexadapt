package io.github.wzgrx.dexadapt.runtime

import io.github.wzgrx.dexadapt.SymbolTable
import java.util.concurrent.CancellationException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong

/**
 * 生产级 Hook 熔断器（`CLOSED -> OPEN -> HALF_OPEN`）：
 * - 按 `symbolId` / `featureId` 维度独立隔离状态，同时覆盖内置表与已通过观察（`PASSED`）的符号，
 *   弥补 `ContractMonitor` 仅在 `OBSERVING` 期保护本机表的生产空窗；
 * - 支持连续失败次数与滑动时间窗口双阈值触发熔断、可选冷却试探半开（`HALF_OPEN`）自愈；
 * - 每次状态跃迁或熔断故障输出结构化黑匣子事件 [BreakerEvent] 供模块记录遥测；
 * - 当宿主升级或热替换符号表时调用 [onTableChanged] 自动复位全部熔断状态。
 */
class HookCircuitBreaker(
    val policy: BreakerPolicy = BreakerPolicy(),
    private val telemetry: BreakerTelemetry? = null,
    private val clockMs: () -> Long = DEFAULT_WALL_CLOCK,
) {
    /** 熔断器三态。 */
    enum class BreakerState {
        /** 正常放行。 */
        CLOSED,
        /** 已熔断，旁路模块逻辑直接放行宿主原方法。 */
        OPEN,
        /** 冷却到期后的半开试探态，允许受控探针验证是否恢复。 */
        HALF_OPEN,
    }

    /** 熔断策略配置。 */
    data class BreakerPolicy(
        /** 连续失败达到该次数立即熔断（必须 >= 1）。 */
        val maxConsecutiveFailures: Int = 3,
        /** 滑动窗口内累计失败达到该次数立即熔断（必须 >= 1）。 */
        val maxFailuresInWindow: Int = 5,
        /** 滑动统计窗口时长（毫秒，必须 >= 0）。 */
        val windowMs: Long = 60_000L,
        /** 冷却时长（毫秒）：0 表示本进程内保持熔断直至换表或显式复位；>0 时到期自动切入半开试探。 */
        val cooldownMs: Long = 0L,
        /** 半开态连续成功达到该次数后恢复闭合（必须 >= 1）。 */
        val halfOpenSuccessesToClose: Int = 1,
    ) {
        init {
            require(maxConsecutiveFailures >= 1) { "maxConsecutiveFailures 必须 >= 1" }
            require(maxFailuresInWindow >= 1) { "maxFailuresInWindow 必须 >= 1" }
            require(windowMs >= 0L) { "windowMs 不能为负" }
            require(cooldownMs >= 0L) { "cooldownMs 不能为负" }
            require(halfOpenSuccessesToClose >= 1) { "halfOpenSuccessesToClose 必须 >= 1" }
        }
    }

    /** 熔断器黑匣子遥测事件。 */
    data class BreakerEvent(
        val key: String,
        val symbolId: String,
        val featureId: String?,
        val previousState: BreakerState,
        val newState: BreakerState,
        val consecutiveFailures: Int,
        val windowFailures: Int,
        val errorClass: String?,
        val errorMessage: String?,
        val topFrame: String?,
        val tableDexSha256: String,
        val tableCatalog: String,
        val timestampMs: Long,
    )

    /** 结构化熔断遥测回调接口。 */
    fun interface BreakerTelemetry {
        fun onEvent(event: BreakerEvent)
    }

    /** 熔断键的只读快照。 */
    data class EntrySnapshot(
        val key: String,
        val state: BreakerState,
        val consecutiveFailures: Int,
        val windowFailures: Int,
        val openedAtMs: Long,
    )

    /** 单次放行凭据：绑定进入时的状态代际与是否为半开试探探针，防止旧在途调用迟到误关或误杀新半开探针。 */
    data class ExecutionPermit(
        val allowed: Boolean,
        val generation: Long,
        val isHalfOpenProbe: Boolean,
    )

    private data class TableStamp(
        val packageName: String,
        val versionCode: Long,
        val dexSha256: String,
        val catalog: String,
    )

    private class GenerationState(val generation: Long, val slots: ConcurrentHashMap<String, Slot>)

    private class Transition(val previous: BreakerState, slot: Slot, val windowCount: Int, val timestampMs: Long) {
        val next = slot.state
        val consecutive = slot.consecutiveFailures
    }

    private class Slot(initialGeneration: Long) {
        var state: BreakerState = BreakerState.CLOSED
        var generation: Long = initialGeneration
        var consecutiveFailures: Int = 0
        var halfOpenSuccesses: Int = 0
        var halfOpenProbeInFlight: Boolean = false
        var hasFailureHistory = false
        var openedAtElapsedMs: Long = 0L
        var openedAtMs: Long = 0L
        val failureTimestamps: ArrayDeque<Long> = ArrayDeque()

        fun accepts(permit: ExecutionPermit?): Boolean = when (state) {
            BreakerState.CLOSED -> permit == null || (permit.allowed && !permit.isHalfOpenProbe && permit.generation == generation)
            BreakerState.OPEN -> false
            BreakerState.HALF_OPEN -> halfOpenProbeInFlight && permit != null &&
                permit.allowed && permit.isHalfOpenProbe && permit.generation == generation
        }

        fun cooledDown(now: Long, cooldownMs: Long): Boolean =
            state == BreakerState.OPEN && cooldownMs > 0L && now - openedAtElapsedMs >= cooldownMs

        fun pruneWindow(nowMs: Long, windowMs: Long) {
            if (windowMs <= 0L) {
                failureTimestamps.clear()
                return
            }
            val cutoff = nowMs - windowMs
            while (failureTimestamps.isNotEmpty() && failureTimestamps.first() < cutoff) {
                val _ = failureTimestamps.removeFirst()
            }
        }
    }

    private val generationSeq = AtomicLong(0L)
    @Volatile
    private var current = GenerationState(0L, ConcurrentHashMap())
    private val threadPermits = ThreadLocal<HashMap<String, ArrayDeque<ExecutionPermit>>?>()
    private val tableLock = Any()
    @Volatile
    private var lastTableStamp: TableStamp? = null

    private fun elapsedMs(): Long = if (clockMs === DEFAULT_WALL_CLOCK) System.nanoTime() / 1_000_000L else clockMs()

    private fun wallTimeMs(elapsed: Long): Long = if (clockMs === DEFAULT_WALL_CLOCK) clockMs() else elapsed

    private fun saveThreadPermit(key: String, permit: ExecutionPermit) {
        var map = threadPermits.get()
        if (map == null) {
            map = HashMap(4)
            threadPermits.set(map)
        }
        map.getOrPut(key) { ArrayDeque(1) }.addLast(permit)
    }

    private fun consumeThreadPermit(key: String): ExecutionPermit? {
        val map = threadPermits.get() ?: return null
        val stack = map[key] ?: return null
        val permit = stack.removeLast()
        if (stack.isEmpty()) map.remove(key)
        if (map.isEmpty()) threadPermits.remove()
        return permit
    }

    /** 查询指定熔断键的当前状态（若冷却期已过，会反馈为 [BreakerState.HALF_OPEN] 语义但不提前占用探针）。 */
    fun state(key: String): BreakerState {
        val slot = current.slots[key] ?: return BreakerState.CLOSED
        return synchronized(slot) {
            if (slot.cooledDown(elapsedMs(), policy.cooldownMs)) BreakerState.HALF_OPEN else slot.state
        }
    }

    /** 是否处于熔断不可用态（未到冷却期的 [BreakerState.OPEN]）。 */
    fun isTripped(key: String): Boolean = state(key) == BreakerState.OPEN

    /** 当前所有已熔断的键集合快照。 */
    fun trippedKeys(): Set<String> {
        val now = elapsedMs()
        return current.slots.entries.mapNotNullTo(LinkedHashSet()) { (key, slot) ->
            synchronized(slot) {
                key.takeIf { slot.state == BreakerState.OPEN && !slot.cooledDown(now, policy.cooldownMs) }
            }
        }
    }

    /** 导出全部熔断槽位的诊断快照。 */
    fun snapshots(): Map<String, EntrySnapshot> {
        val now = elapsedMs()
        val out = LinkedHashMap<String, EntrySnapshot>()
        for ((key, slot) in current.slots) {
            synchronized(slot) {
                if (!slot.hasFailureHistory) return@synchronized
                slot.pruneWindow(now, policy.windowMs)
                val effective = if (slot.cooledDown(now, policy.cooldownMs)) {
                    BreakerState.HALF_OPEN
                } else {
                    slot.state
                }
                out[key] = EntrySnapshot(
                    key = key,
                    state = effective,
                    consecutiveFailures = slot.consecutiveFailures,
                    windowFailures = slot.failureTimestamps.size,
                    openedAtMs = slot.openedAtMs,
                )
            }
        }
        return out
    }

    /**
     * 申请执行许可并返回带代际令牌的 [ExecutionPermit]：
     * - `CLOSED` 放行，标记 `isHalfOpenProbe = false` 并绑定当前代际；
     * - `OPEN` 且冷却未到拒绝；
     * - `OPEN` 且冷却到期或 `HALF_OPEN` 无在途探针时递增代际，仅放行单个试探探针（`isHalfOpenProbe = true`）。
     */
    fun acquirePermit(
        key: String,
        symbolId: String = key,
        featureId: String? = null,
        table: SymbolTable? = null,
    ): ExecutionPermit {
        val state = current
        val slot = state.slots[key] ?: return ExecutionPermit(allowed = true, generation = state.generation, isHalfOpenProbe = false)
        var transition: Transition? = null
        val permit = synchronized(slot) {
            when (slot.state) {
                BreakerState.CLOSED -> ExecutionPermit(allowed = true, generation = slot.generation, isHalfOpenProbe = false)
                BreakerState.OPEN -> {
                    val now = elapsedMs()
                    if (slot.cooledDown(now, policy.cooldownMs)) {
                        val prev = slot.state
                        val nextGen = generationSeq.incrementAndGet()
                        slot.state = BreakerState.HALF_OPEN
                        slot.generation = nextGen
                        slot.halfOpenSuccesses = 0
                        slot.halfOpenProbeInFlight = true
                        slot.pruneWindow(now, policy.windowMs)
                        if (telemetry != null) {
                            transition = Transition(prev, slot, slot.failureTimestamps.size, wallTimeMs(now))
                        }
                        ExecutionPermit(allowed = true, generation = nextGen, isHalfOpenProbe = true)
                    } else {
                        ExecutionPermit(allowed = false, generation = slot.generation, isHalfOpenProbe = false)
                    }
                }
                BreakerState.HALF_OPEN -> {
                    if (slot.halfOpenProbeInFlight) {
                        ExecutionPermit(allowed = false, generation = slot.generation, isHalfOpenProbe = false)
                    } else {
                        val nextGen = generationSeq.incrementAndGet()
                        slot.generation = nextGen
                        slot.halfOpenProbeInFlight = true
                        ExecutionPermit(allowed = true, generation = nextGen, isHalfOpenProbe = true)
                    }
                }
            }
        }
        // 半开探针已占位，遥测抛出取消或中断时调用方尚未拿到许可。
        try {
            transition?.let { emit(key, symbolId, featureId, it, null, table) }
        } catch (t: Throwable) {
            releaseHalfOpenProbe(key, permit)
            throw t
        }
        return permit
    }

    /**
     * 申请执行权限（兼容旧布尔签名；放行时在当前线程暂存 [ExecutionPermit]，供同线程后续 [recordSuccess] / [recordFailure] 校验代际）：
     * - `CLOSED` 放行；
     * - `OPEN` 且冷却未到拒绝；
     * - `OPEN` 且冷却到期时切入 `HALF_OPEN` 并仅放行单个试探请求，避免并发惊群。
     */
    fun allowExecution(
        key: String,
        symbolId: String = key,
        featureId: String? = null,
        table: SymbolTable? = null,
    ): Boolean {
        val permit = acquirePermit(key, symbolId, featureId, table)
        if (permit.allowed) {
            saveThreadPermit(key, permit)
        }
        return permit.allowed
    }

    /** 记录一次成功执行：清零连续失败，若在半开态且代际校验通过且达标则恢复为闭合。 */
    fun recordSuccess(
        key: String,
        symbolId: String = key,
        featureId: String? = null,
        table: SymbolTable? = null,
    ) {
        recordSuccess(key, consumeThreadPermit(key), symbolId, featureId, table)
    }

    /** 使用显式放行凭据 [permit] 记录一次成功执行，严格拒绝旧代际在途调用误改 `CLOSED` / `HALF_OPEN` 状态。 */
    fun recordSuccess(
        key: String,
        permit: ExecutionPermit?,
        symbolId: String = key,
        featureId: String? = null,
        table: SymbolTable? = null,
    ) {
        val slot = current.slots[key] ?: return
        var transition: Transition? = null
        synchronized(slot) {
            if (!slot.accepts(permit)) return
            slot.consecutiveFailures = 0
            if (slot.state == BreakerState.HALF_OPEN) {
                slot.halfOpenProbeInFlight = false
                slot.halfOpenSuccesses++
                if (slot.halfOpenSuccesses >= policy.halfOpenSuccessesToClose) {
                    slot.state = BreakerState.CLOSED
                    slot.generation = generationSeq.incrementAndGet()
                    slot.halfOpenSuccesses = 0
                    slot.openedAtMs = 0L
                    slot.openedAtElapsedMs = 0L
                    slot.failureTimestamps.clear()
                    if (telemetry != null) transition = Transition(BreakerState.HALF_OPEN, slot, 0, clockMs())
                }
            }
        }
        transition?.let { emit(key, symbolId, featureId, it, null, table) }
    }

    /** 记录一次模块侧失败并更新状态机，返回最新状态。 */
    fun recordFailure(
        key: String,
        error: Throwable,
        symbolId: String = key,
        featureId: String? = null,
        table: SymbolTable? = null,
    ): BreakerState = recordFailure(key, error, consumeThreadPermit(key), symbolId, featureId, table)

    /** 使用显式放行凭据 [permit] 记录一次模块侧失败，统一校验 `CLOSED` / `OPEN` / `HALF_OPEN` 代际防止旧在途调用误记故障。 */
    fun recordFailure(
        key: String,
        error: Throwable,
        permit: ExecutionPermit?,
        symbolId: String = key,
        featureId: String? = null,
        table: SymbolTable? = null,
    ): BreakerState {
        if (permit != null && !permit.allowed) return state(key)
        val state = current
        val existing = state.slots[key]
        if (existing == null && permit != null && (permit.isHalfOpenProbe || permit.generation != state.generation)) {
            return BreakerState.CLOSED
        }
        val slot = existing ?: state.slots.computeIfAbsent(key) { Slot(state.generation) }
        var transition: Transition? = null
        val nextState = synchronized(slot) {
            val prev = slot.state
            if (!slot.accepts(permit)) return prev
            val now = elapsedMs()
            slot.hasFailureHistory = true
            slot.consecutiveFailures++
            if (policy.windowMs > 0L) {
                slot.pruneWindow(now, policy.windowMs)
                slot.failureTimestamps.addLast(now)
            }
            val windowCount = if (policy.windowMs > 0L) slot.failureTimestamps.size else slot.consecutiveFailures
            val shouldOpen = prev == BreakerState.HALF_OPEN ||
                slot.consecutiveFailures >= policy.maxConsecutiveFailures ||
                windowCount >= policy.maxFailuresInWindow
            if (prev == BreakerState.HALF_OPEN) {
                slot.halfOpenProbeInFlight = false
                slot.halfOpenSuccesses = 0
            }
            val timestamp = if (shouldOpen || telemetry != null) wallTimeMs(now) else 0L
            if (shouldOpen) {
                slot.state = BreakerState.OPEN
                slot.generation = generationSeq.incrementAndGet()
                slot.openedAtElapsedMs = now
                slot.openedAtMs = timestamp
            }
            if (telemetry != null) transition = Transition(prev, slot, windowCount, timestamp)
            slot.state
        }
        transition?.let { emit(key, symbolId, featureId, it, error, table) }
        return nextState
    }

    /**
     * 受熔断器保护的执行入口：
     * - 绝不吞噬 [VirtualMachineError] 与 [CancellationException]；
     * - 熔断放行前拒绝或 [action] 抛出受控异常后，执行 [fallback] 放行宿主原逻辑。
     */
    fun <T> guard(
        key: String,
        symbolId: String = key,
        featureId: String? = null,
        table: SymbolTable? = null,
        fallback: () -> T,
        action: () -> T,
    ): T {
        val permit = acquirePermit(key, symbolId, featureId, table)
        if (!permit.allowed) {
            return fallback()
        }
        val result = try {
            action()
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            releaseHalfOpenProbe(key, permit)
            throw e
        } catch (e: CancellationException) {
            releaseHalfOpenProbe(key, permit)
            throw e
        } catch (e: VirtualMachineError) {
            releaseHalfOpenProbe(key, permit)
            throw e
        } catch (e: Throwable) {
            val _ = recordFailure(key, e, permit, symbolId, featureId, table)
            return fallback()
        }
        recordSuccess(key, permit, symbolId, featureId, table)
        return result
    }

    /** 复位单个键的熔断状态。 */
    fun reset(key: String) {
        // 即使尚未发生故障，也要让已签发的基础代际凭据失效。
        val _ = current.slots.compute(key) { _, _ -> Slot(generationSeq.incrementAndGet()) }
    }

    /** 复位全部熔断状态并推进基础代际，阻止复位前在途旧凭据污染新周期。 */
    fun resetAll() {
        synchronized(tableLock) {
            current = GenerationState(generationSeq.incrementAndGet(), ConcurrentHashMap())
        }
    }

    /**
     * 当宿主升级、热替换符号表或目录指纹变化时自动复位熔断器；
     * 若新旧表身份完全一致则保持当前熔断状态不变。返回是否发生了自动复位。
     */
    fun onTableChanged(newTable: SymbolTable?): Boolean {
        val nextStamp = newTable?.let {
            TableStamp(it.packageName, it.versionCode, it.dexSha256, it.catalog)
        }
        synchronized(tableLock) {
            val prev = lastTableStamp
            lastTableStamp = nextStamp
            if (prev == null || prev == nextStamp) return false
            current = GenerationState(generationSeq.incrementAndGet(), ConcurrentHashMap())
            return true
        }
    }

    /** 释放因取消或 VM 异常而中断的半开探针占位，避免熔断器永久卡死在 `HALF_OPEN`。 */
    fun releaseHalfOpenProbe(key: String) {
        releaseHalfOpenProbe(key, consumeThreadPermit(key))
    }

    /** 使用显式放行凭据 [permit] 释放半开探针占位，拒绝旧代际或未放行凭据误释放新探针。 */
    fun releaseHalfOpenProbe(key: String, permit: ExecutionPermit?) {
        val slot = current.slots[key] ?: return
        synchronized(slot) {
            if (slot.state == BreakerState.HALF_OPEN && slot.accepts(permit)) {
                slot.halfOpenProbeInFlight = false
            }
        }
    }

    private fun emit(
        key: String,
        symbolId: String,
        featureId: String?,
        transition: Transition,
        error: Throwable?,
        table: SymbolTable?,
    ) {
        val cb = telemetry ?: return
        try {
            val event = BreakerEvent(
                key = key,
                symbolId = symbolId,
                featureId = featureId,
                previousState = transition.previous,
                newState = transition.next,
                consecutiveFailures = transition.consecutive,
                windowFailures = transition.windowCount,
                errorClass = error?.javaClass?.name,
                errorMessage = error?.message?.take(240),
                topFrame = error?.stackTrace?.firstOrNull()?.toString(),
                tableDexSha256 = table?.dexSha256.orEmpty(),
                tableCatalog = table?.catalog.orEmpty(),
                timestampMs = transition.timestampMs,
            )
            cb.onEvent(event)
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            throw e
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            // 遥测异常绝不影响宿主主路径
        } catch (_: LinkageError) {
        }
    }

    companion object {
        private val DEFAULT_WALL_CLOCK: () -> Long = System::currentTimeMillis

        /** 构造按功能 + 符号隔离的标准熔断键。 */
        fun keyOf(symbolId: String, featureId: String? = null): String =
            if (featureId.isNullOrBlank()) symbolId else "$featureId::$symbolId"
    }
}
