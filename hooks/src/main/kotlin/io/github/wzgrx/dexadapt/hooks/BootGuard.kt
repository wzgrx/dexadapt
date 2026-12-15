package io.github.wzgrx.dexadapt.hooks

import io.github.wzgrx.dexadapt.Hex
import io.github.wzgrx.dexadapt.io.AtomicFiles
import io.github.wzgrx.dexadapt.io.BoundedFileReads
import io.github.wzgrx.dexadapt.io.BoundedStateFile
import java.io.File
import java.nio.file.Files
import java.security.MessageDigest
import java.util.concurrent.CancellationException
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.locks.ReentrantLock

/** 冷启保护运行模式。 */
enum class BootMode {
    /** 正常运行全部 Hook。 */
    NORMAL,
    /** 逼近熔断阈值，仅启用保底核心 Hook。 */
    CONSERVATIVE,
    /** 用户手动开启安全模式。 */
    SAFE_MODE,
    /** 连续冷启崩环已熔断（0 Hook，等待新配置/版本代际清零）。 */
    BOOT_GUARD_TRIPPED,
    /** 总开关关闭。 */
    MASTER_DISABLED,
}

/**
 * 进程级冷启崩环阶梯熔断器（`NORMAL -> CONSERVATIVE -> BOOT_GUARD_TRIPPED`，DA20-07 硬化）：
 * - 状态文件采用 `boot_<readable-prefix>_<process-name-digest>.state` 防碰撞命名（摘要基于原始未截断进程名），
 *   同时兼容只读一次性迁移历史 `boot_<safe64>.state`；
 * - 严格先完成跨进程协调原子落盘（`fsync = true`），确认成功后再提交 `armed`/`healthyMarked`/自动模式内存态；
 *   布防写入失败时返回保守模式 [BootMode.CONSERVATIVE] 并保持未布防状态允许后续重试；
 * - 隔离手动安全模式/总开关覆盖与自动启动裁决，杜绝覆盖污染自动模式状态；
 * - `strikes` / `selfStrikes` 采用饱和递增防止整数溢出。
 */
class BootGuard @JvmOverloads constructor(
    private val dir: File,
    private val processName: String,
    private val generation: Long,
    private val maxStrikes: Int = DEFAULT_MAX_STRIKES,
    private val maxSelfStrikes: Int = DEFAULT_MAX_SELF_STRIKES,
    private val clockMs: () -> Long = System::currentTimeMillis,
    private val onPermissions: ((File) -> Unit)? = null,
) {
    init {
        require(maxStrikes >= 1) { "maxStrikes 必须 >= 1" }
        require(maxSelfStrikes >= 1) { "maxSelfStrikes 必须 >= 1" }
    }

    /** 当前持久化的冷启计数快照。 */
    data class StateSnapshot(
        val generation: Long,
        val strikes: Int,
        val selfStrikes: Int,
        val updatedAtMs: Long,
    )

    private val lock = ReentrantLock()
    private val armed = AtomicBoolean(false)
    private var healthyMarked = false
    @Volatile
    private var autoSelectedMode: BootMode? = null
    @Volatile
    private var lastOverrideMode: BootMode? = null

    private inline fun <T> withInstanceLock(block: () -> T): T {
        lock.lock()
        try {
            return block()
        } finally {
            lock.unlock()
        }
    }

    private val processDigest: String = computeProcessDigest(processName)
    private val readablePrefix: String = SAFE_NAME_REGEX.replace(processName.ifBlank { "main" }, "_").take(32)
    private val legacySafeName: String = SAFE_NAME_REGEX.replace(processName.ifBlank { "main" }, "_").take(64)

    val stateFile: File
        get() = File(dir, "boot_${readablePrefix}_${processDigest}.state")

    private val legacyStateFile: File
        get() = File(dir, "boot_${legacySafeName}.state")

    /** 读取当前冷启保护计数快照（代际变化时返回归零态）。 */
    fun currentState(): StateSnapshot = withInstanceLock {
        readStateLocked()
    }

    /** 结合本实例实际阈值与已裁决模式，无副作用读取当前冷启保护状态与有效模式。 */
    internal fun currentStateAndMode(): Pair<StateSnapshot, BootMode> = withInstanceLock {
        val state = readStateLocked()
        val mode = lastOverrideMode ?: autoSelectedMode ?: computeAutoMode(state)
        state to mode
    }

    /**
     * 裁决本次进程启动的运行模式并在首次进入 `NORMAL`/`CONSERVATIVE` 时先落盘自增启动计数再提交内存态。
     * - 手动安全模式或总开关关闭仅作本次覆盖返回，绝不污染或覆写已裁决的自动模式；
     * - 若首次布防落盘失败，保持 `armed = false` 允许后续重试，并返回 [BootMode.CONSERVATIVE] 保守降级；
     * - 一旦原子写盘成功即提交 `armed = true` 与自动模式，后续附加权限回调异常不得破坏已提交计数语义。
     */
    fun selectBootMode(manualSafeMode: Boolean = false, masterEnabled: Boolean = true): BootMode = withInstanceLock {
        if (!masterEnabled) {
            lastOverrideMode = BootMode.MASTER_DISABLED
            return@withInstanceLock BootMode.MASTER_DISABLED
        }
        if (manualSafeMode) {
            lastOverrideMode = BootMode.SAFE_MODE
            return@withInstanceLock BootMode.SAFE_MODE
        }
        lastOverrideMode = null
        val prevAuto = autoSelectedMode
        if (prevAuto != null && (armed.get() || healthyMarked)) {
            return@withInstanceLock prevAuto
        }
        val persisted = withStateLock(maxWaitMs = 0L) {
            val state = readStateLocked()
            val candidateMode = computeAutoMode(state)
            if (candidateMode == BootMode.NORMAL || candidateMode == BootMode.CONSERVATIVE) {
                val next = StateSnapshot(
                    generation = generation,
                    strikes = saturatingInc(state.strikes),
                    selfStrikes = state.selfStrikes,
                    updatedAtMs = clockMs(),
                )
                val ok = writeStateCommittedLocked(next)
                if (ok) {
                    armed.set(true)
                    autoSelectedMode = candidateMode
                    applyPermissionsQuietly(stateFile)
                    candidateMode
                } else {
                    // 布防落盘失败：保持未布防态允许重试，返回 CONSERVATIVE
                    BootMode.CONSERVATIVE
                }
            } else {
                autoSelectedMode = candidateMode
                candidateMode
            }
        }
        persisted ?: BootMode.CONSERVATIVE
    }

    /**
     * 宿主首帧稳定渲染（或启动健康超时兜底）后调用，仅在当前会话已实际布防（`armed == true`）且运行于
     * `NORMAL` 或 `CONSERVATIVE` 模式时先落盘清零本代际启动崩环计数再更新内存态。
     */
    fun markHealthy(): Boolean = withInstanceLock {
        val mode = autoSelectedMode
        if (!armed.get() || (mode != BootMode.NORMAL && mode != BootMode.CONSERVATIVE)) {
            return@withInstanceLock false
        }
        val ok = withStateLock(maxWaitMs = 0L) {
            val committed = writeStateCommittedLocked(
                StateSnapshot(
                    generation = generation,
                    strikes = 0,
                    selfStrikes = 0,
                    updatedAtMs = clockMs(),
                ),
            )
            if (committed) {
                armed.set(false)
                healthyMarked = true
                applyPermissionsQuietly(stateFile)
            }
            committed
        } ?: false
        ok
    }

    /** 显式复位当前代际的冷启熔断与故障计数：严格先确认落盘成功，再清除内存态。 */
    fun reset(): Boolean = withInstanceLock {
        val ok = withStateLock(maxWaitMs = 0L) {
            val committed = writeStateCommittedLocked(
                StateSnapshot(
                    generation = generation,
                    strikes = 0,
                    selfStrikes = 0,
                    updatedAtMs = clockMs(),
                ),
            )
            if (committed) {
                armed.set(false)
                healthyMarked = false
                autoSelectedMode = null
                lastOverrideMode = null
                applyPermissionsQuietly(stateFile)
            }
            committed
        } ?: false
        ok
    }

    /**
     * 崩溃回调中核验异常是否归因于模块自身（或 [forceSelf] = true）；
     * 若确认为模块归因崩溃，在单一共享单调截止时间预算（[CRASH_LOCK_WAIT_MS]）内依次获取实例锁、路径锁与跨进程文件锁，
     * 原子递增 `selfStrikes` 并立即 `fsync` 落盘，仅落盘成功时返回 `true`；超限立即跳过记录避免卡死崩溃链。
     */
    fun recordSelfAttributedCrash(
        thread: Thread,
        throwable: Throwable,
        moduleClassLoader: ClassLoader,
        activeStack: ActiveHookStack? = null,
        forceSelf: Boolean = false,
    ): Boolean {
        val isSelf = forceSelf || run {
            val attr = CrashGuard.attribute(
                thread = thread,
                throwable = throwable,
                moduleClassLoader = moduleClassLoader,
                activeStack = activeStack,
                nowMs = clockMs(),
            )
            attr.level == CrashGuard.AttributionLevel.DIRECT_STACK ||
                attr.level == CrashGuard.AttributionLevel.ACTIVE_HOOK_IN_FLIGHT
        }
        if (!isSelf) return false
        val deadlineNanos = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(CRASH_LOCK_WAIT_MS)
        val instanceLocked = try {
            val remNanos = deadlineNanos - System.nanoTime()
            if (remNanos <= 0L) false else lock.tryLock(remNanos, TimeUnit.NANOSECONDS)
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            throw e
        }
        if (!instanceLocked) return false
        try {
            if (deadlineNanos - System.nanoTime() <= 0L) return false
            return withStateLockUntil(deadlineNanos) {
                val cur = readStateLocked()
                val committed = writeStateCommittedLocked(
                    StateSnapshot(
                        generation = generation,
                        strikes = cur.strikes,
                        selfStrikes = saturatingInc(cur.selfStrikes),
                        updatedAtMs = clockMs(),
                    ),
                )
                if (committed) {
                    applyPermissionsQuietly(stateFile)
                }
                committed
            } ?: false
        } finally {
            lock.unlock()
        }
    }

    private fun computeAutoMode(state: StateSnapshot): BootMode = when {
        state.strikes >= maxStrikes || state.selfStrikes >= maxSelfStrikes -> BootMode.BOOT_GUARD_TRIPPED
        state.strikes == maxStrikes - 1 || state.selfStrikes == maxSelfStrikes - 1 -> BootMode.CONSERVATIVE
        else -> BootMode.NORMAL
    }

    private fun <T> withStateLockUntil(deadlineNanos: Long, block: () -> T): T? {
        return try {
            val dirPath = dir.toPath()
            if (Files.exists(dirPath) && Files.isSymbolicLink(dirPath)) return null
            BoundedStateFile.withFileLockUntil(stateFile, deadlineNanos = deadlineNanos, block = block)
        } catch (e: CancellationException) {
            throw e
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            throw e
        } catch (e: VirtualMachineError) {
            throw e
        } catch (_: Exception) {
            null
        } catch (_: LinkageError) {
            null
        }
    }

    private fun <T> withStateLock(maxWaitMs: Long, block: () -> T): T? {
        return try {
            val dirPath = dir.toPath()
            if (Files.exists(dirPath) && Files.isSymbolicLink(dirPath)) return null
            BoundedStateFile.withFileLock(stateFile, maxWaitMs = maxWaitMs, block = block)
        } catch (e: CancellationException) {
            throw e
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            throw e
        } catch (e: VirtualMachineError) {
            throw e
        } catch (_: Exception) {
            null
        } catch (_: LinkageError) {
            null
        }
    }

    private fun readStateLocked(): StateSnapshot {
        val primary = readSpecificFile(stateFile, expectDigest = processDigest)
        if (primary != null) return primary
        // 仅当新格式文件尚不存在时，只读尝试一次性迁移历史旧文件名（保守策略：不删除旧文件，避免误伤同名截断前缀进程）
        if (!Files.exists(stateFile.toPath())) {
            val legacy = readSpecificFile(legacyStateFile, expectDigest = null)
            if (legacy != null) return legacy
        }
        return StateSnapshot(generation, 0, 0, 0L)
    }

    private fun readSpecificFile(file: File, expectDigest: String?): StateSnapshot? {
        val p = file.toPath()
        if (!Files.exists(p) || Files.isSymbolicLink(p) || !Files.isRegularFile(p)) {
            return null
        }
        return try {
            val raw = BoundedFileReads.readUtf8(file, MAX_STATE_BYTES).trim()
            if (raw.isEmpty()) return null
            val parts = raw.split(':')
            if (parts.firstOrNull() == STATE_FORMAT_V2) {
                if (parts.size < 6) return null
                val storedGen = parts[1].toLongOrNull() ?: return null
                val storedDigest = parts[5]
                if (expectDigest != null && storedDigest != expectDigest) return null
                if (storedGen != generation) return StateSnapshot(generation, 0, 0, 0L)
                val strikes = (parts[2].toIntOrNull() ?: 0).coerceAtLeast(0)
                val selfStrikes = (parts[3].toIntOrNull() ?: 0).coerceAtLeast(0)
                val updatedAt = parts[4].toLongOrNull() ?: 0L
                StateSnapshot(storedGen, strikes, selfStrikes, updatedAt)
            } else {
                // 兼容 v1 历史格式：<gen>:<strikes>:<selfStrikes>:<updatedAtMs>
                if (parts.size < 4) return null
                val storedGen = parts[0].toLongOrNull() ?: return null
                if (storedGen != generation) return StateSnapshot(generation, 0, 0, 0L)
                val strikes = (parts[1].toIntOrNull() ?: 0).coerceAtLeast(0)
                val selfStrikes = (parts[2].toIntOrNull() ?: 0).coerceAtLeast(0)
                val updatedAt = parts[3].toLongOrNull() ?: 0L
                StateSnapshot(storedGen, strikes, selfStrikes, updatedAt)
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            throw e
        } catch (e: VirtualMachineError) {
            throw e
        } catch (_: Exception) {
            null
        } catch (_: LinkageError) {
            null
        }
    }

    /** 原子落盘提交点：返回 `true` 即表示新状态已通过 `fsync` 持久化成功。 */
    private fun writeStateCommittedLocked(snapshot: StateSnapshot): Boolean {
        return try {
            val dirPath = dir.toPath()
            if (Files.exists(dirPath) && Files.isSymbolicLink(dirPath)) return false
            val f = stateFile
            if (f.exists() && Files.isSymbolicLink(f.toPath())) return false
            val text = "$STATE_FORMAT_V2:${snapshot.generation}:${snapshot.strikes}:${snapshot.selfStrikes}:${snapshot.updatedAtMs}:$processDigest\n"
            if (text.toByteArray(Charsets.UTF_8).size > MAX_STATE_BYTES) return false
            AtomicFiles.writeText(f, text, fsync = true)
            true
        } catch (e: CancellationException) {
            throw e
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            throw e
        } catch (e: VirtualMachineError) {
            throw e
        } catch (_: Exception) {
            false
        } catch (_: LinkageError) {
            false
        }
    }

    /** 附加权限回调与原子落盘成功语义解耦：普通异常独立隔离，控制流与严重错误原样传播。 */
    private fun applyPermissionsQuietly(file: File) {
        val callback = onPermissions ?: return
        try {
            callback(file)
        } catch (e: CancellationException) {
            throw e
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            throw e
        } catch (e: VirtualMachineError) {
            throw e
        } catch (_: Exception) {
            // 落盘已提交，附加权限调整失败不得回滚或否定已落盘状态
        } catch (_: LinkageError) {
        }
    }

    companion object {
        const val DEFAULT_MAX_STRIKES: Int = 3
        const val DEFAULT_MAX_SELF_STRIKES: Int = 2
        const val MAX_STATE_BYTES: Long = 256L
        private const val STATE_FORMAT_V2 = "v2"
        private const val CRASH_LOCK_WAIT_MS: Long = 250L
        private val SAFE_NAME_REGEX = Regex("[^A-Za-z0-9._-]")

        private fun saturatingInc(value: Int): Int =
            if (value == Int.MAX_VALUE) Int.MAX_VALUE else value + 1

        private fun computeProcessDigest(rawProcessName: String): String {
            val md = MessageDigest.getInstance("SHA-256")
            md.update(rawProcessName.toByteArray(Charsets.UTF_8))
            return Hex.of(md.digest()).take(16)
        }
    }
}
