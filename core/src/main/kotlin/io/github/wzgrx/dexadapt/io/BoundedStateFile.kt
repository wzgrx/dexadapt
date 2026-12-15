package io.github.wzgrx.dexadapt.io

import java.io.File
import java.io.IOException
import java.nio.channels.FileChannel
import java.nio.channels.FileLock
import java.nio.channels.OverlappingFileLockException
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.locks.ReentrantLock

/**
 * 同进程 + 跨进程协同的有界状态文件读改写工具（DA20-07）：
 * - 使用同目录独立 `.lock` 旁路锁文件避免 Windows 上对目标文件加锁与 `ATOMIC_MOVE` 冲突；
 * - 同进程通过无全局监视器的 [ConcurrentHashMap] + 原子引用计数路径级 [ReentrantLock] 串行化，空闲后自动回收防止表膨胀；
 * - 跨进程通过 [FileChannel] 文件锁实现读改写一致性，崩溃路径支持绝对单调截止时间 [withFileLockUntil] 全程有界获取避免卡死。
 */
object BoundedStateFile {
    private class PathLockSlot {
        val lock = ReentrantLock()
        val refs = AtomicInteger(1)
    }

    private val pathLocks = ConcurrentHashMap<Path, PathLockSlot>()

    /**
     * 在同进程路径锁与跨进程文件锁保护下执行 [block]（读-改-写）。
     * [maxWaitMs] 为 0 表示普通阻塞等待；大于 0 表示有界尽力等待（同进程路径锁与跨进程文件锁共享同一单调截止时间，
     * 适用于崩溃路径，超限时若未获锁则跳过执行并返回 null）。
     */
    fun <T> withFileLock(
        target: File,
        maxWaitMs: Long = 0L,
        block: () -> T,
    ): T? {
        val bounded = maxWaitMs > 0L
        val deadlineNanos = if (bounded) {
            val safeMs = maxWaitMs.coerceAtMost(Long.MAX_VALUE / 2_000_000L)
            System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(safeMs)
        } else {
            0L
        }
        return withFileLockInternal(target = target, bounded = bounded, deadlineNanos = deadlineNanos, block = block)
    }

    /**
     * 在绝对单调截止时间 [deadlineNanos]（基于 [System.nanoTime]）约束下，依次获取同进程路径锁与跨进程文件锁并执行 [block]。
     * 任一锁等待阶段或进入 [block] 前超过 [deadlineNanos] 即放弃执行并释放已持锁后返回 `null`，
     * 避免多级锁反复按毫秒重算截止时间导致总等待超出声明预算。
     */
    fun <T> withFileLockUntil(
        target: File,
        deadlineNanos: Long,
        block: () -> T,
    ): T? = withFileLockInternal(target = target, bounded = true, deadlineNanos = deadlineNanos, block = block)

    private fun <T> withFileLockInternal(
        target: File,
        bounded: Boolean,
        deadlineNanos: Long,
        block: () -> T,
    ): T? {
        if (bounded && deadlineNanos - System.nanoTime() <= 0L) {
            return null
        }
        val normalized = target.toPath().toAbsolutePath().normalize()
        val parent = normalized.parent ?: throw IOException("目标路径没有父目录：$normalized")
        if (Files.exists(parent) && Files.isSymbolicLink(parent)) {
            throw IOException("拒绝在符号链接目录加锁：$parent")
        }
        Files.createDirectories(parent)
        val lockPath = parent.resolve(".${normalized.fileName}.lock")
        if (Files.isSymbolicLink(lockPath)) {
            throw IOException("拒绝使用符号链接锁文件：$lockPath")
        }

        val slot = acquireSlot(normalized, bounded, deadlineNanos) ?: return null
        var inProcLocked = false
        try {
            inProcLocked = if (bounded) {
                val remainingNanos = deadlineNanos - System.nanoTime()
                if (remainingNanos <= 0L) {
                    false
                } else {
                    slot.lock.tryLock(remainingNanos, TimeUnit.NANOSECONDS)
                }
            } else {
                slot.lock.lock()
                true
            }
            if (!inProcLocked) return null
            if (bounded && deadlineNanos - System.nanoTime() <= 0L) return null

            FileChannel.open(
                lockPath,
                StandardOpenOption.CREATE,
                StandardOpenOption.WRITE,
            ).use { channel ->
                val fileLock = acquireCrossProcessLock(channel, bounded, deadlineNanos)
                if (fileLock == null && bounded) {
                    return null
                }
                try {
                    if (bounded && deadlineNanos - System.nanoTime() <= 0L) {
                        return null
                    }
                    return block()
                } finally {
                    try {
                        fileLock?.release()
                    } catch (_: IOException) {
                    }
                }
            }
        } finally {
            if (inProcLocked) {
                slot.lock.unlock()
            }
            releaseSlot(normalized, slot)
        }
    }

    private fun acquireCrossProcessLock(channel: FileChannel, bounded: Boolean, deadlineNanos: Long): FileLock? {
        if (!bounded) {
            return channel.lock()
        }
        while (true) {
            // 每次 tryLock 前严格校验截止时间，绝不在超时后仍获取文件锁
            if (deadlineNanos - System.nanoTime() <= 0L) return null
            try {
                val acquired = channel.tryLock()
                if (acquired != null) {
                    if (deadlineNanos - System.nanoTime() <= 0L) {
                        try {
                            acquired.release()
                        } catch (_: IOException) {
                        }
                        return null
                    }
                    return acquired
                }
            } catch (_: OverlappingFileLockException) {
                // 同 JVM 其他通道暂持锁，在共享截止时间内稍后重试
            }
            val remainingNanos = deadlineNanos - System.nanoTime()
            if (remainingNanos <= 0L) return null
            val sleepNanos = minOf(5_000_000L, remainingNanos)
            TimeUnit.NANOSECONDS.sleep(sleepNanos)
        }
    }

    private fun acquireSlot(path: Path, bounded: Boolean, deadlineNanos: Long): PathLockSlot? {
        while (true) {
            if (bounded && deadlineNanos - System.nanoTime() <= 0L) return null
            val existing = pathLocks[path]
            if (existing != null) {
                val cur = existing.refs.get()
                if (cur > 0 && existing.refs.compareAndSet(cur, cur + 1)) {
                    return existing
                }
                if (cur <= 0) {
                    val _ = pathLocks.remove(path, existing)
                }
                continue
            }
            val created = PathLockSlot()
            val prev = pathLocks.putIfAbsent(path, created)
            if (prev == null) return created
        }
    }

    private fun releaseSlot(path: Path, slot: PathLockSlot) {
        if (slot.refs.decrementAndGet() <= 0) {
            val _ = pathLocks.remove(path, slot)
        }
    }
}
