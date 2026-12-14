package io.github.wzgrx.dexadapt.android

import io.github.wzgrx.dexadapt.SymbolTable
import io.github.wzgrx.dexadapt.runtime.HostCodeIdentity
import io.github.wzgrx.dexadapt.runtime.RecoveryOutbox
import io.github.wzgrx.dexadapt.runtime.StageNotice
import io.github.wzgrx.dexadapt.runtime.StageNoticeGate
import java.util.concurrent.CancellationException
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

/**
 * 宿主侧热适配协议协调器（收敛业务仓数百行断线重连 + 待发箱续签胶水代码）：
 * - 封装 `StageChannel` 订阅与指数退避断线自愈（`250ms * 2^attempt`，封顶 `8000ms`）；
 * - 内置 [StageNoticeGate] 严格校验 `epoch`、单调 `sequence`、宿主 [HostCodeIdentity] 与 `catalog`；
 * - 内置 [RecoveryOutbox] 回执派发循环，自动处理 `TEMPORARY` 退避重发与 `RENEW` 令牌续约（更新本地令牌后再重放）。
 */
class HostRuntimeAdapterClient @JvmOverloads constructor(
    private val identity: HostCodeIdentity,
    private val catalog: String,
    private val transport: Transport,
    private val onStageReady: (StageNotice) -> Unit,
    private val scheduler: ScheduledExecutorService = defaultScheduler(),
    private val ownsScheduler: Boolean = false,
    private val clockNanos: () -> Long = System::nanoTime,
    private val maxRenewAttempts: Int = DEFAULT_MAX_RENEW_ATTEMPTS,
) : AutoCloseable {
    /** 宿主与模块间通信传输抽象（生产环境对接 ContentProvider + StageChannel.Receiver，单测可纯 JVM 模拟）。 */
    interface Transport {
        /** 订阅阶段通道：成功返回服务端 [Subscription]（含 `epoch` 与死亡监听注册入口），失败返回 null。 */
        fun subscribe(onNotice: (StageNotice) -> Unit, onDisconnected: () -> Unit): Subscription?

        /** 向模块上报宿主绑定/首效回执。 */
        fun sendReceipt(message: RecoveryOutbox.Message): RecoveryOutbox.Reply

        /** 收到 [RecoveryOutbox.Reply.RENEW] 时向模块请求为同一张已绑定表换发新交付令牌。 */
        fun renewToken(previousToken: String): String? = null
    }

    /** 单次成功订阅句柄。 */
    data class Subscription(
        val epoch: String,
        val closeHandle: AutoCloseable = AutoCloseable {},
    )

    private val gate = StageNoticeGate(identity, catalog)
    private val outbox = RecoveryOutbox(clockNanos)
    private val lock = Any()
    private val started = AtomicBoolean(false)
    private val closed = AtomicBoolean(false)
    private val reconnectAttempt = AtomicInteger(0)
    private val renewAttempts = AtomicInteger(0)

    private var activeSubscription: Subscription? = null
    private var reconnectFuture: ScheduledFuture<*>? = null
    private var outboxFuture: ScheduledFuture<*>? = null
    private var drainingOutbox = false
    private var pendingImmediateDrain = false

    /** 启动阶段通知订阅（幂等）。 */
    fun start() {
        if (closed.get()) return
        if (started.compareAndSet(false, true)) {
            scheduleConnect(0L)
        }
    }

    /** 记录宿主已绑定指定交付令牌的表，并触发待发箱投递。 */
    fun recordHostBound(token: String, observedNanos: Long = clockNanos()) {
        if (closed.get() || token.isBlank()) return
        outbox.bind(token, observedNanos)
        renewAttempts.set(0)
        scheduleOutboxDrain(0L)
    }

    /** 记录宿主首次产生实际功能效果，并触发待发箱投递（若之前已上报首效则忽略）。 */
    fun recordFirstEffect(token: String, observedNanos: Long = clockNanos()) {
        if (closed.get() || token.isBlank()) return
        if (!outbox.needsEffect(token)) return
        outbox.effect(token, observedNanos)
        scheduleOutboxDrain(0L)
    }

    /** 当宿主收到同内容新交付表时平滑转移原始首效证据到新令牌。 */
    fun transferDelivery(previousToken: String, nextTable: SymbolTable): Boolean {
        val nextToken = nextTable.recoveryToken
        if (closed.get() || previousToken.isBlank() || nextToken.isBlank() || previousToken == nextToken) return false
        val ok = outbox.transfer(previousToken, nextToken)
        if (ok) {
            renewAttempts.set(0)
            scheduleOutboxDrain(0L)
        }
        return ok
    }

    /** 通知客户端通道已恢复，立即取消旧退避并唤醒待发箱。 */
    fun onChannelReady() {
        if (closed.get()) return
        outbox.ready()
        scheduleOutboxDrain(0L)
    }

    /** 返回当前是否持有活跃订阅。 */
    fun isConnected(): Boolean = synchronized(lock) { activeSubscription != null && !closed.get() }

    /** 计算第 [attempt] 次（从 0 开始）重连的指数退避毫秒数（`250L shl attempt.coerceAtMost(5)`，封顶 8000ms）。 */
    fun backoffDelayMs(attempt: Int): Long = 250L shl attempt.coerceIn(0, 5)

    private fun scheduleConnect(delayMs: Long) {
        if (closed.get()) return
        synchronized(lock) {
            if (closed.get()) return
            val _ = reconnectFuture?.cancel(false)
            reconnectFuture = try {
                scheduler.schedule(::connectOnce, delayMs, TimeUnit.MILLISECONDS)
            } catch (_: Exception) {
                null
            }
        }
    }

    private fun closeQuietly(sub: Subscription?) {
        if (sub == null) return
        try {
            sub.closeHandle.close()
        } catch (e: VirtualMachineError) {
            throw e
        } catch (_: Throwable) {
            // 忽略订阅句柄关闭异常
        }
    }

    private fun connectOnce() {
        if (closed.get()) return
        // 在 transport.subscribe 返回并完成 gate.subscribe(epoch) 之前暂存早到通知与早到断连，并绑定本次订阅实例身份防旧回调误杀新订阅
        val connectStateLock = Any()
        var gateReady = false
        var disconnectedDuringConnect = false
        val earlyNotices = ArrayList<StageNotice>()
        val boundSubRef = AtomicReference<Subscription?>(null)

        val sub = try {
            transport.subscribe(
                onNotice = { notice ->
                    val defer = synchronized(connectStateLock) {
                        if (!gateReady) {
                            earlyNotices += notice
                            true
                        } else {
                            false
                        }
                    }
                    if (!defer) handleNotice(notice)
                },
                onDisconnected = {
                    val expectedSub = synchronized(connectStateLock) {
                        if (!gateReady) {
                            disconnectedDuringConnect = true
                            null
                        } else {
                            boundSubRef.get()
                        }
                    }
                    if (expectedSub != null) handleDisconnected(expectedSub)
                },
            )
        } catch (e: CancellationException) {
            throw e
        } catch (e: VirtualMachineError) {
            throw e
        } catch (_: Throwable) {
            null
        }
        if (sub == null || sub.epoch.isBlank()) {
            try {
                // 无效空 epoch 订阅也必须释放其 closeHandle，杜绝监听器或文件句柄泄漏
                closeQuietly(sub)
            } finally {
                val attempt = reconnectAttempt.getAndIncrement()
                scheduleConnect(backoffDelayMs(attempt))
            }
            return
        }
        boundSubRef.set(sub)
        val old = synchronized(lock) {
            if (closed.get()) {
                closeQuietly(sub)
                return
            }
            val prev = activeSubscription
            activeSubscription = sub
            prev
        }
        closeQuietly(old)
        reconnectAttempt.set(0)
        gate.subscribe(sub.epoch)
        val (bufferedNotices, earlyDisconnect) = synchronized(connectStateLock) {
            gateReady = true
            earlyNotices.toList() to disconnectedDuringConnect
        }
        for (notice in bufferedNotices) {
            handleNotice(notice)
        }
        if (earlyDisconnect) {
            handleDisconnected(sub)
            return
        }
        outbox.ready()
        scheduleOutboxDrain(0L)
    }

    private fun handleNotice(notice: StageNotice) {
        if (closed.get()) return
        if (!gate.accept(notice)) return
        try {
            onStageReady(notice)
        } catch (e: CancellationException) {
            throw e
        } catch (e: VirtualMachineError) {
            throw e
        } catch (_: Throwable) {
            // 业务回调异常不影响阶段通道存活
        }
    }

    /** 仅当 [expected] 仍是当前活跃订阅实例时才清理并调度重连，防止迟到的旧连接断连事件误杀健康新订阅。 */
    private fun handleDisconnected(expected: Subscription) {
        if (closed.get()) return
        val matched = synchronized(lock) {
            if (activeSubscription !== expected) {
                false
            } else {
                activeSubscription = null
                true
            }
        }
        if (!matched) return
        closeQuietly(expected)
        val attempt = reconnectAttempt.getAndIncrement()
        scheduleConnect(backoffDelayMs(attempt))
    }

    private fun scheduleOutboxDrain(delayMs: Long) {
        if (closed.get()) return
        synchronized(lock) {
            if (closed.get()) return
            if (drainingOutbox && delayMs == 0L) {
                pendingImmediateDrain = true
                return
            }
            val _ = outboxFuture?.cancel(false)
            outboxFuture = try {
                scheduler.schedule(::drainOutboxOnce, delayMs, TimeUnit.MILLISECONDS)
            } catch (_: Exception) {
                null
            }
        }
    }

    private fun drainOutboxOnce() {
        if (closed.get()) return
        synchronized(lock) {
            if (drainingOutbox || closed.get()) return
            drainingOutbox = true
        }
        var nextDelayMs: Long? = null
        try {
            while (!closed.get()) {
                val msg = outbox.next() ?: break
                val reply = try {
                    transport.sendReceipt(msg)
                } catch (e: CancellationException) {
                    throw e
                } catch (e: VirtualMachineError) {
                    throw e
                } catch (_: Throwable) {
                    RecoveryOutbox.Reply.TEMPORARY
                }
                when (reply) {
                    RecoveryOutbox.Reply.ACCEPTED -> {
                        val _ = outbox.complete(msg, RecoveryOutbox.Reply.ACCEPTED)
                        renewAttempts.set(0)
                    }
                    RecoveryOutbox.Reply.REJECTED -> {
                        val _ = outbox.complete(msg, RecoveryOutbox.Reply.REJECTED)
                    }
                    RecoveryOutbox.Reply.TEMPORARY -> {
                        nextDelayMs = outbox.complete(msg, RecoveryOutbox.Reply.TEMPORARY)
                        break
                    }
                    RecoveryOutbox.Reply.RENEW -> {
                        val retryDelay = outbox.complete(msg, RecoveryOutbox.Reply.RENEW)
                        if (renewAttempts.incrementAndGet() <= maxRenewAttempts) {
                            val renewed = try {
                                transport.renewToken(msg.token)
                            } catch (e: CancellationException) {
                                throw e
                            } catch (e: VirtualMachineError) {
                                throw e
                            } catch (_: Throwable) {
                                null
                            }
                            if (!renewed.isNullOrBlank() && renewed != msg.token && outbox.renew(msg.token, renewed)) {
                                continue
                            }
                        }
                        nextDelayMs = retryDelay
                        break
                    }
                }
            }
        } finally {
            val rerunNow = synchronized(lock) {
                drainingOutbox = false
                val pending = pendingImmediateDrain
                pendingImmediateDrain = false
                pending
            }
            if (!closed.get()) {
                if (rerunNow) {
                    scheduleOutboxDrain(0L)
                } else if (nextDelayMs != null) {
                    scheduleOutboxDrain(nextDelayMs)
                }
            }
        }
    }

    override fun close() {
        if (!closed.compareAndSet(false, true)) return
        val sub = synchronized(lock) {
            val _ = reconnectFuture?.cancel(false)
            val _ = outboxFuture?.cancel(false)
            reconnectFuture = null
            outboxFuture = null
            val prev = activeSubscription
            activeSubscription = null
            prev
        }
        var primaryError: Throwable? = null
        try {
            if (sub != null) {
                try {
                    sub.closeHandle.close()
                } catch (e: CancellationException) {
                    primaryError = e
                    throw e
                } catch (e: VirtualMachineError) {
                    primaryError = e
                    throw e
                } catch (_: Throwable) {
                    // 忽略普通关闭异常
                }
            }
        } finally {
            // 无论订阅关闭是否抛出 CancellationException 或其他异常，专属调度线程池均须确保关闭无泄漏
            if (ownsScheduler && scheduler !== sharedScheduler) {
                try {
                    val _ = scheduler.shutdownNow()
                } catch (t: Throwable) {
                    val primary = primaryError
                    if (primary != null) {
                        primary.addSuppressed(t)
                    } else {
                        throw t
                    }
                }
            }
        }
    }

    companion object {
        const val DEFAULT_MAX_RENEW_ATTEMPTS = 4
        internal const val DEFAULT_THREAD_PREFIX = "bg-rc-"
        private val threadCounter = AtomicInteger(1)

        internal fun defaultThreadName(): String = "$DEFAULT_THREAD_PREFIX${threadCounter.getAndIncrement()}"

        private val sharedScheduler: ScheduledExecutorService by lazy(LazyThreadSafetyMode.PUBLICATION) {
            Executors.newSingleThreadScheduledExecutor { r ->
                Thread(r, defaultThreadName()).apply { isDaemon = true }
            }
        }

        fun defaultScheduler(): ScheduledExecutorService = sharedScheduler
    }
}
