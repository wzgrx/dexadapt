package io.github.wzgrx.dexadapt.hooks

import java.lang.ref.WeakReference
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

/**
 * R8 混淆免疫的零分配固定深度活跃 Hook 调用栈（Seqlock 无锁读 + `definingClassLoader` 归因）：
 * - 热路径 `push`/`pop` 直接写入每线程固定长度 16 的槽位数组，0 堆对象分配；
 * - 使用偶/奇 Seqlock 序列号保护读写，崩溃黑匣子或 ANR 看门狗线程可无锁安全快照任意线程当前活跃的 Hook 帧；
 * - 提供 [isModuleClass]：在 R8 Release 将模块类名压平为 `ma1`/`na1` 后，不再依赖包名字符串匹配，
 *   而是通过 `Class.forName(name, false, moduleClassLoader).classLoader === moduleClassLoader`（带缓存、`initialize = false`）
 *   实现 100% 抗混淆的模块代码归因。
 */
class ActiveHookStack {
    /** 一帧活跃 Hook 的只读快照。 */
    data class Frame(
        val featureId: String,
        val symbolId: String,
        val enteredAtMs: Long,
    )

    private class ThreadSlot(thread: Thread) {
        val threadRef: WeakReference<Thread> = WeakReference(thread)
        @Volatile
        var detached: Boolean = false
        /**
         * 全屏障 Seqlock 序号（偶=稳定，奇=写入中）：
         * - 写端前后使用 `incrementAndGet()` 全内存屏障 RMW，禁止 ARM64 下普通数组写越过奇数写重排；
         * - 读端起始 `get()`（acquire）、结束 `addAndGet(0L)`（全屏障 RMW），杜绝普通数组读下沉越过末尾校验产生读撕裂。
         */
        val seq: AtomicLong = AtomicLong(0L)
        var depth: Int = 0
        val features = arrayOfNulls<String>(MAX_DEPTH)
        val symbols = arrayOfNulls<String>(MAX_DEPTH)
        val enteredAt = LongArray(MAX_DEPTH)
    }

    private val slotsByThreadId = ConcurrentHashMap<Long, ThreadSlot>()
    private val localSlot = ThreadLocal<ThreadSlot>()

    private val slotsUntilPrune = AtomicInteger(1)

    private fun currentSlot(): ThreadSlot {
        val existing = localSlot.get()
        val current = Thread.currentThread()
        if (existing != null && !existing.detached && existing.threadRef.get() === current) return existing
        val tid = threadIdOf(current)
        val size = slotsByThreadId.size
        // 存活线程多时，按表大小摊销扫描成本，仅由倒计时归零的线程清扫。
        if (size >= DEAD_THREAD_PRUNE_THRESHOLD && slotsUntilPrune.decrementAndGet() == 0) {
            slotsUntilPrune.set(size)
            pruneDeadThreads()
        }
        val created = slotsByThreadId.compute(tid) { _, prev ->
            if (prev != null && !prev.detached && prev.threadRef.get() === current) prev else ThreadSlot(current)
        } ?: error("线程槽创建失败")
        localSlot.set(created)
        return created
    }

    private fun pruneDeadThreads() {
        for ((tid, slot) in slotsByThreadId) {
            val thread = slot.threadRef.get()
            if (thread == null || !thread.isAlive) {
                if (slotsByThreadId.remove(tid, slot)) {
                    slot.detached = true
                }
            }
        }
    }

    /**
     * 压入一层活跃 Hook 帧（热路径零分配）；返回压入深度令牌，必须在 `finally` 中原样交给 [pop]。
     * 超过 [MAX_DEPTH] 时返回 `-1`（仍安全放行，不抛异常）。
     */
    fun push(featureId: String, symbolId: String, nowMs: Long = System.currentTimeMillis()): Int {
        val slot = currentSlot()
        val d = slot.depth
        if (d >= MAX_DEPTH) return -1
        val _ = slot.seq.incrementAndGet() // 奇数：全屏障写开始
        slot.features[d] = featureId
        slot.symbols[d] = symbolId
        slot.enteredAt[d] = nowMs
        slot.depth = d + 1
        val _ = slot.seq.incrementAndGet() // 偶数：全屏障写完成
        return d
    }

    /** 弹出与 [token] 对应的活跃 Hook 帧（热路径零分配）。 */
    fun pop(token: Int) {
        if (token < 0) return
        val slot = localSlot.get() ?: return
        if (slot.detached || slot.threadRef.get() !== Thread.currentThread()) return
        val currentDepth = slot.depth
        if (currentDepth <= 0) return
        val targetDepth = token.coerceAtMost(currentDepth - 1)
        val _ = slot.seq.incrementAndGet() // 奇数：全屏障写开始
        for (i in currentDepth - 1 downTo targetDepth) {
            slot.features[i] = null
            slot.symbols[i] = null
            slot.enteredAt[i] = 0L
        }
        slot.depth = targetDepth
        val _ = slot.seq.incrementAndGet() // 偶数：全屏障写完成
    }

    /** 在当前线程上以活跃 Hook 帧包裹执行 [block]。 */
    inline fun <T> withFrame(featureId: String, symbolId: String, block: () -> T): T {
        val token = push(featureId, symbolId)
        return try {
            block()
        } finally {
            pop(token)
        }
    }

    /** 重试耗尽时仍兼容空列表，诊断端可通过引用相等区分真正的空栈。 */
    internal object RetryLimitReached : AbstractList<Frame>() {
        override val size: Int get() = 0
        override fun get(index: Int): Frame = throw IndexOutOfBoundsException(index.toString())
    }

    /** 无锁快照活跃栈（顶层在最后），读竞争耗尽重试时返回 [RetryLimitReached]。 */
    fun snapshot(threadId: Long): List<Frame> = snapshot(threadId, null)

    /** 按线程对象快照时排除相同 ID 的旧线程。 */
    fun snapshot(thread: Thread = Thread.currentThread()): List<Frame> = snapshot(threadIdOf(thread), thread)

    private fun snapshot(threadId: Long, expected: Thread?): List<Frame> {
        val slot = slotsByThreadId[threadId] ?: return emptyList()
        val owner = slot.threadRef.get() ?: return emptyList()
        if (slot.detached || !owner.isAlive || (expected != null && owner !== expected)) return emptyList()
        for (attempt in 0 until SEQLOCK_MAX_RETRIES) {
            val s1 = slot.seq.get()
            if ((s1 and 1L) != 0L) continue
            val d = slot.depth.coerceIn(0, MAX_DEPTH)
            if (d == 0) {
                if (slot.seq.addAndGet(0L) == s1) return emptyList()
                continue
            }
            val copy = ArrayList<Frame>(d)
            for (i in 0 until d) {
                val f = slot.features[i] ?: continue
                val sym = slot.symbols[i] ?: ""
                val ts = slot.enteredAt[i]
                copy.add(Frame(f, sym, ts))
            }
            // 使用全屏障原子读（addAndGet(0L)）防止 ARM64 下前置普通数组读下沉越过末尾校验
            val s2 = slot.seq.addAndGet(0L)
            if (s1 == s2) return if (slotsByThreadId[threadId] === slot) copy else emptyList()
        }
        return RetryLimitReached
    }

    /** 清理已退出线程的残留槽位引用。 */
    fun removeThread(threadId: Long) {
        val slot = slotsByThreadId[threadId] ?: return
        val owner = slot.threadRef.get()
        if (owner !== Thread.currentThread() && owner?.isAlive == true) return
        if (slotsByThreadId.remove(threadId, slot)) slot.detached = true
    }

    companion object {
        const val MAX_DEPTH: Int = 16
        private const val SEQLOCK_MAX_RETRIES = 6
        private const val DEAD_THREAD_PRUNE_THRESHOLD = 128
        private const val MAX_CLASSLOADER_CACHE = 4096

        private val loaderClassCaches = java.util.Collections.synchronizedMap(
            java.util.WeakHashMap<ClassLoader, ConcurrentHashMap<String, Boolean>>(),
        )

        /** 兼容 JDK 17+ 获取线程 ID。 */
        @Suppress("DEPRECATION")
        internal fun threadIdOf(thread: Thread): Long = thread.id

        /**
         * R8 混淆免疫的模块类归因判定：
         * 通过 `Class.forName(className, false, moduleClassLoader)`（绝不触发 `<clinit>` 静态初始化！）
         * 严格核验 `loaded.classLoader === moduleClassLoader`，即使类名被混淆成 `ma1`/`na1` 也能 100% 准确归因。
         */
        fun isModuleClass(className: String, moduleClassLoader: ClassLoader): Boolean {
            if (className.isBlank()) return false
            val cache = synchronized(loaderClassCaches) {
                loaderClassCaches.getOrPut(moduleClassLoader) { ConcurrentHashMap() }
            }
            cache[className]?.let { return it }
            // 只有加载成功且确认由其他加载器定义，才能缓存负结果。
            val result = hookStepOrNull {
                Class.forName(className, false, moduleClassLoader).classLoader === moduleClassLoader
            } ?: return false
            if (cache.size < MAX_CLASSLOADER_CACHE) {
                cache[className] = result
            }
            return result
        }
    }
}
