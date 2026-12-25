package io.github.wzgrx.dexadapt.android

import android.os.Binder
import android.os.IBinder
import android.os.Parcel
import io.github.wzgrx.dexadapt.runtime.StageNotice
import java.util.concurrent.CancellationException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.Executor
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

/**
 * Android Binder 只传就绪标记，不推送可直接安装的符号表。
 *
 * v0.17.0 修复与增强：
 * - 修复多进程宿主（主进程 + `:web` / `:player` / `:push` 等）订阅覆盖 P0 缺陷：
 *   [Publisher] 改为按 `pkg -> CopyOnWriteArrayList<Target>` 维护多端点，按 `binder` 身份去重、单包上限 16、
 *   广播通知全部存活进程，单个端点异常仅摘除该端点绝不连坐主进程；
 * - 默认后台线程名收敛至 `<= 15` 字节中性短名（`bg-ipc-1`），并支持外部注入自定义 [Executor]。
 */
object StageChannel {
    const val METHOD = "adapt.stage.subscribe.v1"
    const val CALLBACK = "stageCallback"
    const val EPOCH = "stageServer"
    const val SERVER = "stageServerBinder"
    const val DEFAULT_MAX_TARGETS_PER_PACKAGE = 16
    internal const val DESCRIPTOR = "io.github.wzgrx.dexadapt.StageSignal.v1"
    internal const val DEFAULT_THREAD_PREFIX = "bg-ipc-"
    private const val NOTICE = IBinder.FIRST_CALL_TRANSACTION
    private val threadCounter = AtomicInteger(1)

    internal fun defaultThreadName(): String = "$DEFAULT_THREAD_PREFIX${threadCounter.getAndIncrement()}"

    internal fun acceptNotice(
        callingUid: Int,
        trustedUid: Int,
        raw: String?,
        allowCrossUserSameApp: Boolean = false,
    ): StageNotice? {
        if (!AndroidMultiUser.isSameApp(callingUid, trustedUid, allowCrossUser = allowCrossUserSameApp) || raw == null) {
            return null
        }
        return StageNotice.parse(raw)
    }

    internal fun selectNewer(old: StageNotice?, incoming: StageNotice): StageNotice =
        if (old == null || old.sequence < incoming.sequence) incoming else old

    class Receiver(
        private val trustedUid: Int,
        private val allowCrossUserSameApp: Boolean,
        private val receive: (StageNotice) -> Unit,
    ) : Binder() {
        constructor(trustedUid: Int, receive: (StageNotice) -> Unit) : this(
            trustedUid = trustedUid,
            allowCrossUserSameApp = false,
            receive = receive,
        )

        override fun onTransact(code: Int, data: Parcel, reply: Parcel?, flags: Int): Boolean {
            if (code != NOTICE) return super.onTransact(code, data, reply, flags)
            val caller = getCallingUid()
            if (!AndroidMultiUser.isSameApp(caller, trustedUid, allowCrossUser = allowCrossUserSameApp)) return false
            data.enforceInterface(DESCRIPTOR)
            val raw = data.readString() ?: return false
            acceptNotice(caller, trustedUid, raw, allowCrossUserSameApp = allowCrossUserSameApp)?.let { notice ->
                try {
                    receive(notice)
                } catch (e: CancellationException) {
                    throw e
                } catch (e: VirtualMachineError) {
                    throw e
                } catch (_: Throwable) {
                    // 回调异常不破坏 Binder 事务返回
                }
            }
            return true
        }
    }

    /**
     * 多进程安全的阶段通知端点注册表（纯 JVM 可测，供 [Publisher] 复用）：
     * 按 `pkg -> CopyOnWriteArrayList<Entry>` 管理多端点，按 `endpoint` 引用身份去重，超出 [maxPerPackage] 时淘汰最旧端点。
     */
    internal class TargetRegistry<E : Any>(
        private val maxPerPackage: Int = DEFAULT_MAX_TARGETS_PER_PACKAGE,
        private val onAttach: (E, onDeath: () -> Unit) -> Unit,
        private val onDetach: (E) -> Unit,
    ) {
        init {
            require(maxPerPackage >= 1) { "maxPerPackage 必须 >= 1" }
        }

        private class Entry<E : Any>(val endpoint: E)

        private val targets = ConcurrentHashMap<String, CopyOnWriteArrayList<Entry<E>>>()

        fun subscribe(pkg: String, endpoint: E) {
            while (true) {
                val list = targets.computeIfAbsent(pkg) { CopyOnWriteArrayList() }
                synchronized(list) {
                    // 若该 list 刚被 removeEntryLocked 清空并从 targets 移除，则重试获取新列表，杜绝订阅丢失
                    if (targets[pkg] !== list) return@synchronized
                    val existing = list.firstOrNull { it.endpoint === endpoint }
                    if (existing != null) return
                    val entry = Entry(endpoint)
                    try {
                        onAttach(endpoint) { removeEntry(pkg, list, entry) }
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: InterruptedException) {
                        Thread.currentThread().interrupt()
                        throw e
                    } catch (e: VirtualMachineError) {
                        throw e
                    } catch (_: Throwable) {
                        if (list.isEmpty()) {
                            val _ = targets.remove(pkg, list)
                        }
                        detachQuietly(endpoint)
                        return
                    }
                    val _ = list.add(entry)
                    while (list.size > maxPerPackage) {
                        val evicted = list.removeAt(0)
                        detachQuietly(evicted.endpoint)
                    }
                    return
                }
            }
        }

        fun remove(pkg: String, endpoint: E) {
            val list = targets[pkg] ?: return
            synchronized(list) {
                val entry = list.firstOrNull { it.endpoint === endpoint } ?: return
                removeEntryLocked(pkg, list, entry)
            }
        }

        private fun removeEntry(pkg: String, list: CopyOnWriteArrayList<Entry<E>>, entry: Entry<E>) {
            synchronized(list) {
                removeEntryLocked(pkg, list, entry)
            }
        }

        private fun removeEntryLocked(pkg: String, list: CopyOnWriteArrayList<Entry<E>>, entry: Entry<E>) {
            if (list.remove(entry)) {
                detachQuietly(entry.endpoint)
                if (list.isEmpty()) {
                    val _ = targets.remove(pkg, list)
                }
            }
        }

        private fun detachQuietly(endpoint: E) {
            try {
                onDetach(endpoint)
            } catch (e: CancellationException) {
                throw e
            } catch (e: InterruptedException) {
                Thread.currentThread().interrupt()
                throw e
            } catch (e: VirtualMachineError) {
                throw e
            } catch (_: Throwable) {
                // 解除死亡监听失败不阻断清理
            }
        }

        fun endpointsOf(pkg: String): List<E> = targets[pkg]?.map { it.endpoint }.orEmpty()

        fun count(pkg: String): Int = targets[pkg]?.size ?: 0
    }

    internal fun transactNotice(binder: IBinder, payload: String): Boolean {
        val data = Parcel.obtain()
        return try {
            data.writeInterfaceToken(DESCRIPTOR)
            data.writeString(payload)
            binder.transact(NOTICE, data, null, IBinder.FLAG_ONEWAY)
        } finally {
            data.recycle()
        }
    }

    class Publisher internal constructor(
        executor: Executor?,
        maxTargetsPerPackage: Int,
        endpointFactory: () -> IBinder,
        private val sendNotice: (IBinder, String) -> Boolean,
    ) {
        @JvmOverloads
        constructor(
            executor: Executor? = null,
            maxTargetsPerPackage: Int = DEFAULT_MAX_TARGETS_PER_PACKAGE,
        ) : this(executor, maxTargetsPerPackage, { Binder() }, ::transactNotice)

        val epoch: String = java.util.UUID.randomUUID().toString()
        val endpoint: IBinder = endpointFactory()

        private class BinderKey(val pkg: String, val binder: IBinder) {
            override fun equals(other: Any?): Boolean =
                other is BinderKey && pkg == other.pkg && binder === other.binder

            override fun hashCode(): Int = 31 * pkg.hashCode() + System.identityHashCode(binder)
        }

        private class Target(val pkg: String, val binder: IBinder) {
            @Volatile
            var death: IBinder.DeathRecipient? = null
        }

        private val registry = TargetRegistry<Target>(
            maxPerPackage = maxTargetsPerPackage,
            onAttach = { target, onDeath ->
                val recipient = IBinder.DeathRecipient { onDeath() }
                target.death = recipient
                target.binder.linkToDeath(recipient, 0)
            },
            onDetach = { target ->
                val _ = binderToTarget.remove(BinderKey(target.pkg, target.binder), target)
                target.death?.let { d -> target.binder.unlinkToDeath(d, 0) }
            },
        )
        // 按 (pkg, IBinder) 复合键索引，避免同一 Binder 订阅多包时覆盖或误删他包 DeathRecipient
        private val binderToTarget = ConcurrentHashMap<BinderKey, Target>()
        private val latest = ConcurrentHashMap<String, StageNotice>()
        private val dirtyPackages = ConcurrentHashMap.newKeySet<String>()
        private val serial = AtomicLong()
        private val sent = AtomicLong()
        private val dispatchVersion = AtomicLong()
        private val queued = AtomicBoolean()
        private val io: Executor = executor ?: Executors.newSingleThreadExecutor { r ->
            Thread(r, defaultThreadName()).apply { isDaemon = true }
        }

        fun subscribe(pkg: String, binder: IBinder): String {
            val target = binderToTarget.computeIfAbsent(BinderKey(pkg, binder)) { Target(pkg, binder) }
            registry.subscribe(pkg, target)
            val _ = dirtyPackages.add(pkg)
            val _ = dispatchVersion.incrementAndGet()
            schedule()
            return epoch
        }

        /** 查询指定包名当前存活的订阅端点数量。 */
        fun subscriberCount(pkg: String): Int = registry.count(pkg)

        fun publish(pkg: String, version: Long, digest: String, catalog: String, partial: Boolean, at: Long) {
            val notice = StageNotice(epoch, serial.incrementAndGet(), pkg, version, digest, catalog, partial, at)
            val _ = latest.compute(pkg) { _, old -> selectNewer(old, notice) }
            val _ = dirtyPackages.add(pkg)
            val _ = dispatchVersion.incrementAndGet()
            schedule()
        }

        /** 清除指定包名缓存的最新阶段通知（用于优先批交付后全量失败或取消时的收尾，避免后续订阅收到悬空 partial 提示）。 */
        internal fun clearLatest(pkg: String) {
            val _ = latest.remove(pkg)
            val _ = dirtyPackages.remove(pkg)
        }

        private fun remove(pkg: String, target: Target) {
            registry.remove(pkg, target)
            val _ = binderToTarget.remove(BinderKey(pkg, target.binder), target)
        }

        private fun schedule() {
            if (!queued.compareAndSet(false, true)) return
            try {
                io.execute {
                    val observedDispatch = dispatchVersion.get()
                    val boundary = serial.get()
                    try {
                        // 仅派发已标记为待分发的包，避免任一包更新触发无关包的重复通知
                        for (pkg in dirtyPackages.toList()) {
                            if (!dirtyPackages.remove(pkg)) continue
                            val notice = latest[pkg] ?: continue
                            val endpoints = registry.endpointsOf(pkg)
                            if (endpoints.isEmpty()) continue
                            val payload = notice.toJson()
                            for (target in endpoints) {
                                try {
                                    if (!sendNotice(target.binder, payload)) {
                                        remove(pkg, target)
                                    }
                                } catch (e: CancellationException) {
                                    throw e
                                } catch (e: InterruptedException) {
                                    Thread.currentThread().interrupt()
                                    throw e
                                } catch (e: VirtualMachineError) {
                                    throw e
                                } catch (_: Exception) {
                                    // 仅移除失效或权限异常的单个对端，绝不连坐中断同包其他存活进程广播
                                    remove(pkg, target)
                                }
                            }
                        }
                    } finally {
                        val _ = sent.accumulateAndGet(boundary, ::maxOf)
                        queued.set(false)
                        // 发送期间若有新发布或新进程订阅，立即补派一轮，旧标记由宿主序号门禁丢弃。
                        if (dirtyPackages.isNotEmpty() || dispatchVersion.get() != observedDispatch) {
                            schedule()
                        }
                    }
                }
            } catch (t: Throwable) {
                // 防止外部执行器拒绝（RejectedExecutionException）或异常导致 queued 永久卡死在 true
                queued.set(false)
                throw t
            }
        }
    }
}
