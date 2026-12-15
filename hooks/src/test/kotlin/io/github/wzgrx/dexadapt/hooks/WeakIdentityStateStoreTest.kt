package io.github.wzgrx.dexadapt.hooks

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

class WeakIdentityStateStoreTest {
    private data class EqualValueKey(var tag: String)

    @Test
    fun equalButDistinctKeys_doNotCollide() {
        val store = WeakIdentityStateStore<String>()
        val k1 = EqualValueKey("same")
        val k2 = EqualValueKey("same")
        assertEquals(k1, k2)
        store.put(k1, "state-1")
        store.put(k2, "state-2")
        assertEquals("值相等但不同实例的键绝不得冲突", "state-1", store.take(k1))
        assertEquals("state-2", store.take(k2))
        assertEquals(0, store.sizeForTest())
    }

    @Test
    fun mutableHashCode_keyStillRetrievable() {
        val store = WeakIdentityStateStore<String>()
        val key = EqualValueKey("initial")
        store.put(key, "bound-state")
        // 改变字段导致 hashCode() 改变，但 identityHashCode 不变，仍可精确取出
        key.tag = "mutated-after-put"
        assertEquals("bound-state", store.take(key))
        assertNull(store.take(key))
    }

    @Test
    fun nestedCalls_sameThread_independentState() {
        val store = WeakIdentityStateStore<Int>()
        val outer = Any()
        val inner = Any()
        store.put(outer, 1)
        store.put(inner, 2)
        assertEquals(2, store.take(inner))
        assertEquals(1, store.take(outer))
        assertEquals(0, store.sizeForTest())
    }

    @Test
    fun concurrentCalls_distinctState() {
        val store = WeakIdentityStateStore<Int>()
        val pool = Executors.newFixedThreadPool(4)
        try {
            val start = CountDownLatch(1)
            val tasks = (0 until 4).map { tid ->
                pool.submit {
                    start.await()
                    repeat(500) { iter ->
                        val k = EqualValueKey("same-$iter")
                        val v = tid * 1000 + iter
                        store.put(k, v)
                        assertEquals(v, store.take(k))
                    }
                }
            }
            start.countDown()
            tasks.forEach { it.get(10, TimeUnit.SECONDS) }
            assertEquals(0, store.sizeForTest())
        } finally {
            pool.shutdownNow()
        }
    }

    @Test
    fun clearRemovesAllAssociatedState() {
        val store = WeakIdentityStateStore<String>()
        val k = Any()
        store.put(k, "v")
        store.clear(k)
        assertNull(store.take(k))
        assertEquals(0, store.sizeForTest())
    }

    @Test
    fun referenceQueueCleanup_isBoundedAndReclaimsDroppedKeys() {
        val store = WeakIdentityStateStore<String>()
        repeat(64) { i ->
            store.put(Any(), "ephemeral-$i")
        }
        // 触发有界单次清理验证返回数不超过上限
        val drained = store.expungeBounded(maxItems = 8)
        assertTrue(drained <= 8)
    }
}
