package io.github.wzgrx.dexadapt.runtime

import java.util.concurrent.locks.ReentrantLock

/**
 * 按宿主包名管理的单所有者提交串行器（DA20-06）：
 * - 通过引用计数精确管理每包状态槽生命周期，仅在无持有者、无等待者且为同一槽位实例时从映射表中移除，
 *   彻底杜绝 `finally { map.remove(pkg) }` 导致同包两把锁同时生效及映射表内存泄漏；
 * - 外部回调（`install` / `tables.save` / `currentIdentity`）运行于本提交所有权之内、全局队列锁之外，
 *   且 `submit()` / `onEvent()` 绝不获取本提交所有权，消除同包重入及跨包嵌套提交的循环等待条件。
 */
internal class HostCommitQueue {
    private class HostSlot {
        val lock = ReentrantLock()
        var users: Int = 0
    }

    private val registryLock = Any()
    private val slots = HashMap<String, HostSlot>()

    /** 获取指定宿主包名的独占提交所有权并执行 [block]，退出后自动归还并在无人使用时回收槽位。 */
    fun <T> withCommitOwnership(packageName: String, block: () -> T): T {
        val slot = synchronized(registryLock) {
            val s = slots.getOrPut(packageName) { HostSlot() }
            s.users++
            s
        }
        slot.lock.lock()
        try {
            return block()
        } finally {
            slot.lock.unlock()
            synchronized(registryLock) {
                slot.users--
                if (slot.users == 0 && slots[packageName] === slot) {
                    val _ = slots.remove(packageName)
                }
            }
        }
    }

    /** 仅用于测试断言：返回当前活跃（仍有持有者或等待者）的包槽位数量。 */
    internal fun activeSlotCountForTest(): Int = synchronized(registryLock) { slots.size }
}
