package io.github.wzgrx.dexadapt.hooks

import io.github.wzgrx.dexadapt.io.AtomicFiles
import java.io.File
import java.nio.file.Files
import java.util.concurrent.CancellationException
import java.util.concurrent.atomic.AtomicBoolean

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
 * 进程级冷启崩环阶梯熔断器（`NORMAL -> CONSERVATIVE -> BOOT_GUARD_TRIPPED`，纯 JVM 可测）：
 * - 状态文件 `boot_<safeProcessName>.state`（拒绝符号链接，上限 256 字节，[AtomicFiles.writeText] + `fsync = true`）；
 * - 当 [generation] 变更（模块升级、配置变更或符号表更新）时自动清零历史违规计数；
 * - 首次进入 `NORMAL` 或 `CONSERVATIVE` 时立即落盘自增 `strikes` 并置 `armed = true`，
 *   待宿主首帧渲染或启动稳定后调用 [markHealthy] 立即清零；若在此前进程猝死，下次冷启自动阶梯降级直至 0 Hook 熔断。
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

    private val lock = Any()
    private val armed = AtomicBoolean(false)
    private var healthyMarked = false
    @Volatile
    private var selectedMode: BootMode? = null

    val stateFile: File
        get() = File(dir, "boot_${SAFE_NAME_REGEX.replace(processName.ifBlank { "main" }, "_").take(64)}.state")

    /** 读取当前冷启保护计数快照（代际变化时返回归零态）。 */
    fun currentState(): StateSnapshot = synchronized(lock) {
        readStateLocked()
    }

    /** 结合本实例实际阈值与已裁决模式，无副作用读取当前冷启保护状态与有效模式。 */
    internal fun currentStateAndMode(): Pair<StateSnapshot, BootMode> = synchronized(lock) {
        val state = readStateLocked()
        val mode = selectedMode ?: when {
            state.strikes >= maxStrikes || state.selfStrikes >= maxSelfStrikes -> BootMode.BOOT_GUARD_TRIPPED
            state.strikes == maxStrikes - 1 || state.selfStrikes == maxSelfStrikes - 1 -> BootMode.CONSERVATIVE
            else -> BootMode.NORMAL
        }
        state to mode
    }

    /** 裁决本次进程启动的运行模式并在首次进入 `NORMAL`/`CONSERVATIVE` 时加锁自增启动计数。 */
    fun selectBootMode(manualSafeMode: Boolean = false, masterEnabled: Boolean = true): BootMode = synchronized(lock) {
        if (!masterEnabled) {
            selectedMode = BootMode.MASTER_DISABLED
            return@synchronized BootMode.MASTER_DISABLED
        }
        if (manualSafeMode) {
            selectedMode = BootMode.SAFE_MODE
            return@synchronized BootMode.SAFE_MODE
        }
        val prev = selectedMode
        if (prev != null && (armed.get() || healthyMarked)) {
            return@synchronized prev
        }
        val state = readStateLocked()
        val mode = when {
            state.strikes >= maxStrikes || state.selfStrikes >= maxSelfStrikes -> BootMode.BOOT_GUARD_TRIPPED
            state.strikes == maxStrikes - 1 || state.selfStrikes == maxSelfStrikes - 1 -> BootMode.CONSERVATIVE
            else -> BootMode.NORMAL
        }
        selectedMode = mode
        if ((mode == BootMode.NORMAL || mode == BootMode.CONSERVATIVE) && armed.compareAndSet(false, true)) {
            writeStateLocked(
                StateSnapshot(
                    generation = generation,
                    strikes = state.strikes + 1,
                    selfStrikes = state.selfStrikes,
                    updatedAtMs = clockMs(),
                ),
            )
        }
        mode
    }

    /**
     * 宿主首帧稳定渲染（或启动健康超时兜底）后调用，仅在当前会话已实际布防（`armed == true`）且运行于
     * `NORMAL` 或 `CONSERVATIVE` 模式时清零本代际启动崩环计数；
     * 若当前处于 `BOOT_GUARD_TRIPPED` / `SAFE_MODE` / `MASTER_DISABLED` 或尚未布防，直接返回 `false` 保持熔断态不变。
     */
    fun markHealthy(): Boolean = synchronized(lock) {
        val mode = selectedMode
        if (!armed.get() || (mode != BootMode.NORMAL && mode != BootMode.CONSERVATIVE)) {
            return@synchronized false
        }
        val ok = writeStateLocked(
            StateSnapshot(
                generation = generation,
                strikes = 0,
                selfStrikes = 0,
                updatedAtMs = clockMs(),
            ),
        )
        if (ok) {
            armed.set(false)
            healthyMarked = true
        }
        ok
    }

    /** 显式复位当前代际的冷启熔断与故障计数（供用户手动解除熔断或管理端显式重置）。 */
    fun reset(): Boolean = synchronized(lock) {
        armed.set(false)
        healthyMarked = false
        selectedMode = null
        writeStateLocked(
            StateSnapshot(
                generation = generation,
                strikes = 0,
                selfStrikes = 0,
                updatedAtMs = clockMs(),
            ),
        )
    }

    /**
     * 崩溃回调中核验异常是否归因于模块自身（或 [forceSelf] = true）；
     * 若确认为模块归因崩溃，原子递增 `selfStrikes` 并立即 `fsync` 落盘，返回 `true`。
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
        synchronized(lock) {
            val cur = readStateLocked()
            val _ = writeStateLocked(
                StateSnapshot(
                    generation = generation,
                    strikes = cur.strikes,
                    selfStrikes = cur.selfStrikes + 1,
                    updatedAtMs = clockMs(),
                ),
            )
        }
        return true
    }

    private fun readStateLocked(): StateSnapshot {
        val f = stateFile
        val p = f.toPath()
        if (!Files.exists(p) || Files.isSymbolicLink(p) || !Files.isRegularFile(p)) {
            return StateSnapshot(generation, 0, 0, 0L)
        }
        val len = f.length()
        if (len !in 1L..MAX_STATE_BYTES) {
            return StateSnapshot(generation, 0, 0, 0L)
        }
        return try {
            val parts = f.readText(Charsets.UTF_8).trim().split(':')
            if (parts.size < 4) return StateSnapshot(generation, 0, 0, 0L)
            val storedGen = parts[0].toLongOrNull() ?: return StateSnapshot(generation, 0, 0, 0L)
            if (storedGen != generation) {
                return StateSnapshot(generation, 0, 0, 0L)
            }
            val strikes = (parts[1].toIntOrNull() ?: 0).coerceAtLeast(0)
            val selfStrikes = (parts[2].toIntOrNull() ?: 0).coerceAtLeast(0)
            val updatedAt = parts[3].toLongOrNull() ?: 0L
            StateSnapshot(storedGen, strikes, selfStrikes, updatedAt)
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            StateSnapshot(generation, 0, 0, 0L)
        } catch (_: LinkageError) {
            StateSnapshot(generation, 0, 0, 0L)
        }
    }

    private fun writeStateLocked(snapshot: StateSnapshot): Boolean {
        return try {
            val dirPath = dir.toPath()
            if (Files.exists(dirPath) && Files.isSymbolicLink(dirPath)) return false
            val f = stateFile
            if (f.exists() && Files.isSymbolicLink(f.toPath())) return false
            val text = "${snapshot.generation}:${snapshot.strikes}:${snapshot.selfStrikes}:${snapshot.updatedAtMs}\n"
            if (text.toByteArray(Charsets.UTF_8).size > MAX_STATE_BYTES) return false
            AtomicFiles.writeText(f, text, fsync = true)
            onPermissions?.invoke(f)
            true
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            false
        } catch (_: LinkageError) {
            false
        }
    }

    companion object {
        const val DEFAULT_MAX_STRIKES: Int = 3
        const val DEFAULT_MAX_SELF_STRIKES: Int = 2
        const val MAX_STATE_BYTES: Long = 256L
        private val SAFE_NAME_REGEX = Regex("[^A-Za-z0-9._-]")
    }
}
