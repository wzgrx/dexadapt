package io.github.wzgrx.dexadapt.hooks

import java.lang.ref.ReferenceQueue
import java.lang.ref.WeakReference
import java.util.concurrent.ConcurrentHashMap

/**
 * 基于引用身份（`===` + `System.identityHashCode`）的无全局锁弱引用调用状态存储（DA20-15）：
 * - 彻底消除 `Collections.synchronizedMap(WeakHashMap)` 的值相等（`equals/hashCode`）碰撞、可变哈希失联与全局锁竞争；
 * - 键比较严格使用引用身份，且两个已被回收的弱引用键绝不互相判定相等，防止误删其他失效键；
 * - 通过 `ReferenceQueue` 在常规操作上执行有界清理（每次至多清理 [MAX_EXPUNGE_PER_OP] 项），
 *   即使框架漏调 `after` 回调也不会导致内存泄漏。
 */
internal class WeakIdentityStateStore<V : Any> {
    private class WeakIdentityKey(
        referent: Any,
        queue: ReferenceQueue<Any>?,
    ) : WeakReference<Any>(referent, queue) {
        private val identityHash: Int = System.identityHashCode(referent)

        override fun hashCode(): Int = identityHash

        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is WeakIdentityKey) return false
            val self = get()
            val target = other.get()
            if (self == null || target == null) return false
            return self === target
        }
    }

    private val queue = ReferenceQueue<Any>()
    private val map = ConcurrentHashMap<WeakIdentityKey, V>()

    fun put(key: Any, value: V) {
        expungeBounded()
        map[WeakIdentityKey(key, queue)] = value
    }

    fun take(key: Any): V? {
        expungeBounded()
        return map.remove(WeakIdentityKey(key, null))
    }

    fun clear(key: Any) {
        expungeBounded()
        val _ = map.remove(WeakIdentityKey(key, null))
    }

    fun sizeForTest(): Int {
        expungeAll()
        return map.size
    }

    internal fun expungeBounded(maxItems: Int = MAX_EXPUNGE_PER_OP): Int {
        var count = 0
        while (count < maxItems) {
            val ref = queue.poll() ?: break
            val _ = map.remove(ref)
            count++
        }
        return count
    }

    private fun expungeAll() {
        while (true) {
            val ref = queue.poll() ?: break
            val _ = map.remove(ref)
        }
    }

    companion object {
        private const val MAX_EXPUNGE_PER_OP: Int = 16
    }
}
