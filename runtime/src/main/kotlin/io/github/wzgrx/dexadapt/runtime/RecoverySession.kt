package io.github.wzgrx.dexadapt.runtime

import java.util.concurrent.TimeUnit

/** 单个宿主的交付确认及有限重试预算；调用方只在 [Decision.RETRY] 时安排一次工作。 */
class RecoverySession(private val clock: () -> Long = System::nanoTime) {
    enum class Decision { ACCEPTED, DUPLICATE, RETRY, STOP, EXPIRED, IDENTITY_CHANGED, CATALOG_CHANGED, INVALID }
    data class Confirmation(val decision: Decision, val event: RecoveryTrace.Sample? = null)
    private val receipt = RecoveryReceipt()
    private var failures = 0
    private var scope: Pair<HostCodeIdentity, String>? = null
    private var trace = RecoveryTrace(clock)

    @Synchronized fun publish(identity: HostCodeIdentity, catalog: String, partial: Boolean,
                              trace: RecoveryTrace = RecoveryTrace(clock)): RecoveryReceipt.Delivery {
        val delivery = receipt.publish(identity, catalog, partial)
        val key = identity to catalog
        if (scope != key) failures = 0
        scope = key
        this.trace = trace
        return delivery
    }

    @Synchronized fun delivery(): RecoveryReceipt.Delivery? = receipt.status()?.delivery
    @Synchronized fun belongsToStart(started: Long): Boolean =
        receipt.status() != null && trace.started == started

    @Synchronized fun failurePending(): Boolean = receipt.status()?.state == RecoveryReceipt.State.RETRYABLE_FAILURE

    @Synchronized fun confirm(token: String, identity: HostCodeIdentity, catalog: String, state: RecoveryReceipt.State,
                              observed: Long): Confirmation = when (val reply = receipt.confirm(token, identity, catalog, state)) {
        is RecoveryReceipt.Confirmation.Duplicate -> Confirmation(Decision.DUPLICATE)
        is RecoveryReceipt.Confirmation.Rejected -> Confirmation(when (reply.reason) {
            RecoveryReceipt.Rejection.EXPIRED -> Decision.EXPIRED
            RecoveryReceipt.Rejection.IDENTITY_CHANGED -> Decision.IDENTITY_CHANGED
            RecoveryReceipt.Rejection.CATALOG_CHANGED -> Decision.CATALOG_CHANGED
            RecoveryReceipt.Rejection.INVALID_TRANSITION -> Decision.INVALID
        })
        is RecoveryReceipt.Confirmation.Advanced -> when (state) {
            RecoveryReceipt.State.HOST_BOUND -> Confirmation(Decision.ACCEPTED, trace.observe(RecoveryTrace.Step.HOST_BOUND, observed))
            RecoveryReceipt.State.FIRST_EFFECT -> {
                failures = 0
                Confirmation(Decision.ACCEPTED, trace.observe(RecoveryTrace.Step.FIRST_EFFECT, observed))
            }
            RecoveryReceipt.State.RETRYABLE_FAILURE -> Confirmation(
                if (reply.status.delivery.partial) Decision.STOP else if (++failures <= 2) Decision.RETRY else Decision.STOP)
            RecoveryReceipt.State.DELIVERED -> error("Invalid receipt state")
        }
    }

    @Synchronized fun invalidate() {
        receipt.invalidate()
        scope = null
        failures = 0
    }
}

/** 宿主内存待发箱。保留原始效果时间；即使功能只触发一次，连接恢复后也能补发。使用差值比较免疫负值单调时钟与回绕。 */
class RecoveryOutbox(private val clock: () -> Long = System::nanoTime) {
    enum class Reply { ACCEPTED, TEMPORARY, RENEW, REJECTED }
    data class Message(val token: String, val state: RecoveryReceipt.State, val observed: Long)
    private data class Target(
        val token: String,
        val boundAt: Long,
        var effectAt: Long? = null,
        var bound: Boolean = false,
        var done: Boolean = false,
        var failures: Int = 0,
        var inFlight: Message? = null,
        var nextAttemptAt: Long? = null,
        var readyDuringFlight: Boolean = false,
        val deadline: Long,
    )
    private var target: Target? = null

    @Synchronized fun bind(token: String, observed: Long = clock()) {
        require(token.isNotBlank())
        if (target?.token != token) target = Target(token, observed, deadline = clock() + TimeUnit.MINUTES.toNanos(3))
    }

    @Synchronized fun needsEffect(token: String): Boolean =
        target?.let { it.token != token || !it.done && it.effectAt == null } ?: true

    /** 仅在尚未建立任何目标时自动绑定；已有目标时忽略来自旧交付或无关令牌的迟到效果事件，绝不覆写当前交付。 */
    @Synchronized fun effect(token: String, observed: Long = clock()) {
        require(token.isNotBlank())
        if (target == null) bind(token, observed)
        val current = target?.takeIf { it.token == token } ?: return
        if (!current.done && current.effectAt == null) current.effectAt = observed
    }

    /** 仅当使用方确认新令牌对应原来已经绑定的同一张表时调用。 */
    @Synchronized fun renew(previous: String, next: String): Boolean {
        val old = target?.takeIf { it.token == previous && !it.done } ?: return false
        require(next.isNotBlank() && next != previous)
        target = Target(next, old.boundAt, old.effectAt, deadline = old.deadline)
        return true
    }

    /** 调用方已确认绑定内容不变时，把证据转给新交付；旧回执成功或迟到都不能抹掉原始首效。
     * 不能用于身份/目录/目标变化，且不会延长原来的补报截止时间。
     */
    @Synchronized fun transfer(previous: String, next: String): Boolean {
        require(next.isNotBlank())
        val old = target?.takeIf { it.token == previous && previous != next } ?: return false
        if (clock() - old.deadline >= 0L) return false
        target = Target(next, old.boundAt, old.effectAt, deadline = old.deadline)
        return true
    }

    /** 已确认通道恢复时取消旧退避；不复制在途消息，不重置原始时间及截止时间。 */
    @Synchronized fun ready() {
        target?.let {
            if (!it.done) {
                it.nextAttemptAt = null
                if (it.inFlight != null) it.readyDuringFlight = true
            }
        }
    }

    @Synchronized fun next(): Message? {
        val t = target ?: return null
        val now = clock()
        if (now - t.deadline >= 0L) t.done = true
        val blockedByBackoff = t.nextAttemptAt?.let { now - it < 0L } == true
        if (t.done || t.inFlight != null || blockedByBackoff) return null
        val event = if (!t.bound) Message(t.token, RecoveryReceipt.State.HOST_BOUND, t.boundAt)
            else Message(t.token, RecoveryReceipt.State.FIRST_EFFECT, t.effectAt ?: return null)
        t.readyDuringFlight = false
        t.inFlight = event
        return event
    }

    @Synchronized fun complete(message: Message, reply: Reply): Long? {
        val t = target?.takeIf { it.inFlight === message } ?: return null
        t.inFlight = null
        when (reply) {
            Reply.ACCEPTED -> {
                t.failures = 0
                t.nextAttemptAt = null
                if (message.state == RecoveryReceipt.State.HOST_BOUND) t.bound = true else t.done = true
            }
            Reply.TEMPORARY, Reply.RENEW -> {
                val delay = if (t.readyDuringFlight) 0L else 250L shl t.failures.coerceAtMost(5)
                t.failures = (t.failures + 1).coerceAtMost(5)
                t.nextAttemptAt = if (delay == 0L) null else clock() + TimeUnit.MILLISECONDS.toNanos(delay)
                return delay
            }
            Reply.REJECTED -> t.done = true
        }
        return null
    }
}

/** 续发只认同一规范化内容（统一 UTF-8、剥离易变诊断与交付元数据、对齐 isStagedPartial）。目录由模块另行核对。 */
fun recoveryTableFingerprint(table: io.github.wzgrx.dexadapt.SymbolTable): String {
    val stable = AdaptPolicy.canonicalDelivery(table).copy(catalog = "")
    return io.github.wzgrx.dexadapt.Hex.of(
        java.security.MessageDigest.getInstance("SHA-256").digest(stable.toJson().toByteArray(Charsets.UTF_8)),
    )
}
