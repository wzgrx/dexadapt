package io.github.wzgrx.dexadapt.android

import java.util.concurrent.locks.ReentrantLock

/** 持锁者和排队者都计入引用，最后一个使用者退出时回收包锁。 */
internal class PackageLockRegistry {
    private class PackageLockSlot {
        val lock = ReentrantLock()
        var users: Int = 0
    }

    private val lockRegistryGuard = Any()
    private val packageLocks = HashMap<String, PackageLockSlot>()

    fun activeCount(): Int = synchronized(lockRegistryGuard) { packageLocks.size }

    fun <T> withPackageLock(packageName: String, block: () -> T): T {
        val slot = synchronized(lockRegistryGuard) {
            val s = packageLocks.getOrPut(packageName) { PackageLockSlot() }
            s.users++
            s
        }
        slot.lock.lock()
        try {
            return block()
        } finally {
            slot.lock.unlock()
            synchronized(lockRegistryGuard) {
                slot.users--
                if (slot.users == 0 && packageLocks[packageName] === slot) {
                    val _ = packageLocks.remove(packageName)
                }
            }
        }
    }
}
