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

    internal fun acceptNotice(callingUid: Int, trustedUid: Int, raw: String?): StageNotice? {
        if (callingUid != trustedUid || raw == null) return null
        return StageNotice.parse(raw)
    }

    internal fun selectNewer(old: StageNotice?, incoming: StageNotice): StageNotice =
        if (old == null || old.sequence < incoming.sequence) incoming else old

    class Receiver(private val trustedUid: Int, private val receive: (StageNotice) -> Unit) : Binder() {
        override fun onTransact(code: Int, data: Parcel, reply: Parcel?, flags: Int): Boolean {
            if (code != NOTICE) return super.onTransact(code, data, reply, flags)
            if (getCallingUid() != trustedUid) return false
            data.enforceInterface(DESCRIPTOR)
            val raw = data.readString() ?: return false
            acceptNotice(getCallingUid(), trustedUid, raw)?.let { notice ->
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
            } catch (e: VirtualMachineError) {
                throw e
            } catch (_: Throwable) {
                // 解除死亡监听失败不阻断清理
            }
        }

        fun endpointsOf(pkg: String): List<E> = targets[pkg]?.map { it.endpoint }.orEmpty()

        fun count(pkg: String): Int = targets[pkg]?.size ?: 0
    }

    class Publisher @JvmOverloads constructor(
        executor: Executor? = null,
        maxTargetsPerPackage: Int = DEFAULT_MAX_TARGETS_PER_PACKAGE,
    ) {
        val epoch: String = java.util.UUID.randomUUID().toString()
        val endpoint: IBinder = Binder()

        private class Target(val binder: IBinder) {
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
                val _ = binderToTarget.remove(target.binder, target)
                target.death?.let { d -> target.binder.unlinkToDeath(d, 0) }
            },
        )
        private val binderToTarget = ConcurrentHashMap<IBinder, Target>()
        private val latest = ConcurrentHashMap<String, StageNotice>()
        private val serial = AtomicLong()
        private val sent = AtomicLong()
        private val dispatchVersion = AtomicLong()
        private val queued = AtomicBoolean()
        private val io: Executor = executor ?: Executors.newSingleThreadExecutor { r ->
            Thread(r, defaultThreadName()).apply { isDaemon = true }
        }

        fun subscribe(pkg: String, binder: IBinder): String {
            val target = binderToTarget.computeIfAbsent(binder) { Target(binder) }
            registry.subscribe(pkg, target)
            val _ = dispatchVersion.incrementAndGet()
            schedule()
            return epoch
        }

        /** 查询指定包名当前存活的订阅端点数量。 */
        fun subscriberCount(pkg: String): Int = registry.count(pkg)

        fun publish(pkg: String, version: Long, digest: String, catalog: String, partial: Boolean, at: Long) {
            val notice = StageNotice(epoch, serial.incrementAndGet(), pkg, version, digest, catalog, partial, at)
            val _ = latest.compute(pkg) { _, old -> selectNewer(old, notice) }
            val _ = dispatchVersion.incrementAndGet()
            schedule()
        }

        private fun remove(pkg: String, target: Target) {
            registry.remove(pkg, target)
            val _ = binderToTarget.remove(target.binder, target)
        }

        private fun schedule() {
            if (!queued.compareAndSet(false, true)) return
            io.execute {
                val observedDispatch = dispatchVersion.get()
                val boundary = serial.get()
                try {
                    latest.forEach { (pkg, notice) ->
                        val endpoints = registry.endpointsOf(pkg)
                        if (endpoints.isEmpty()) return@forEach
                        val payload = notice.toJson()
                        for (target in endpoints) {
                            val data = Parcel.obtain()
                            try {
                                data.writeInterfaceToken(DESCRIPTOR)
                                data.writeString(payload)
                                if (!target.binder.transact(NOTICE, data, null, IBinder.FLAG_ONEWAY)) {
                                    remove(pkg, target)
                                }
                            } catch (_: android.os.RemoteException) {
                                // 仅移除失效端点，绝不连坐同包其他存活进程
                                remove(pkg, target)
                            } finally {
                                data.recycle()
                            }
                        }
                    }
                } finally {
                    val _ = sent.accumulateAndGet(boundary, ::maxOf)
                    queued.set(false)
                    // 发送期间若有新发布或新进程订阅，立即补派一轮，旧标记由宿主序号门禁丢弃。
                    if (dispatchVersion.get() != observedDispatch || latest.values.any { it.sequence > sent.get() }) {
                        schedule()
                    }
                }
            }
        }
    }
}
