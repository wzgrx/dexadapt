package io.github.wzgrx.dexadapt.android

import android.content.Context
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import java.security.MessageDigest
import java.util.concurrent.CancellationException
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutionException
import java.util.concurrent.Executor
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.SynchronousQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicInteger

/**
 * 前台身份请求的只读绑定通道。只连接指定签名模块，不启动握手或界面。
 *
 * v0.17.0 加固：
 * - [trustedUid] 兼容 API < 28 自动回退 `GET_SIGNATURES`；
 * - 按票据 `name` 维度的 Single-Flight 并发合并，消除高并发下 `queue_full` 假失败；
 * - `attempted` 节流表有界淘汰，防止长期运行内存增长；
 * - 默认线程名改为 `<= 15` 字节中性名（`bg-io-1`），并支持通过 [setExecutor] 注入自定义 [Executor]。
 */
object DigestChannel {
    const val METHOD = "identity.ticket.get.v1"
    const val NAME = "identityTicketName"
    internal const val MAX_REPLY_BYTES = 2048
    internal const val THROTTLE_WINDOW_MS = 3000L
    internal const val MAX_ATTEMPTED_ENTRIES = 256
    internal const val DEFAULT_TIMEOUT_MS = 1800L
    internal const val DEFAULT_THREAD_PREFIX = "bg-io-"

    private val TICKET_NAME_REGEX = Regex("identity-ticket-v1-[a-f0-9]{64}\\.json")
    private val attempted = ConcurrentHashMap<String, Long>()
    private val inFlight = ConcurrentHashMap<String, CompletableFuture<String?>>()
    private val threadCounter = AtomicInteger(1)

    internal fun defaultThreadName(): String = "$DEFAULT_THREAD_PREFIX${threadCounter.getAndIncrement()}"

    private val defaultCalls: ThreadPoolExecutor = ThreadPoolExecutor(
        2,
        2,
        0,
        TimeUnit.MILLISECONDS,
        SynchronousQueue(),
        { task -> Thread(task, defaultThreadName()).apply { isDaemon = true } },
        ThreadPoolExecutor.AbortPolicy(),
    )

    @Volatile
    private var customExecutor: Executor? = null

    /** 注入自定义后台执行器（传 null 恢复默认有界中性线程池）。 */
    fun setExecutor(executor: Executor?) {
        customExecutor = executor
    }

    internal fun activeExecutor(): Executor = customExecutor ?: defaultCalls

    internal fun isValidTicketName(name: String): Boolean = name.matches(TICKET_NAME_REGEX)

    internal fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { String.format(java.util.Locale.ROOT, "%02x", it.toInt() and 255) }

    internal fun matchesCertificate(signatures: Collection<ByteArray>, expectedCertificate: String): Boolean =
        signatures.any { sha256Hex(it) == expectedCertificate }

    internal fun acceptReply(reply: String?): String? = reply?.takeIf { it.length <= MAX_REPLY_BYTES }

    internal fun tryAcquireAttemptSlot(name: String, nowMs: Long): Boolean {
        pruneAttemptedIfNeeded(nowMs)
        val previous = attempted.putIfAbsent(name, nowMs)
        if (previous != null) {
            if (nowMs - previous < THROTTLE_WINDOW_MS || !attempted.replace(name, previous, nowMs)) return false
        }
        return true
    }

    private fun pruneAttemptedIfNeeded(nowMs: Long) {
        if (attempted.size < MAX_ATTEMPTED_ENTRIES) return
        val staleCutoff = nowMs - THROTTLE_WINDOW_MS * 4L
        for ((k, ts) in attempted) {
            if (ts < staleCutoff) {
                val _ = attempted.remove(k, ts)
            }
        }
        if (attempted.size >= MAX_ATTEMPTED_ENTRIES) {
            val overflow = attempted.size - (MAX_ATTEMPTED_ENTRIES / 2)
            attempted.entries.sortedBy { it.value }.take(overflow).forEach { (k, ts) ->
                val _ = attempted.remove(k, ts)
            }
        }
    }

    internal fun attemptedSizeForTest(): Int = attempted.size

    internal fun clearAttemptsForTest() {
        attempted.clear()
        inFlight.clear()
    }

    /**
     * 按 [name] 执行 Single-Flight 合并请求：首个调用方派发至后台 [activeExecutor] 执行 [fetch]，
     * 同名并发调用方直接挂接同一个 [CompletableFuture]，不重复占用线程池，消灭 `queue_full` 假失败。
     */
    internal fun executeSingleFlight(
        name: String,
        nowMs: Long,
        timeoutMs: Long = DEFAULT_TIMEOUT_MS,
        observe: (String) -> Unit = {},
        fetch: () -> String?,
    ): String? {
        fun status(value: String) {
            try {
                observe(value)
            } catch (e: CancellationException) {
                throw e
            } catch (e: VirtualMachineError) {
                throw e
            } catch (_: Throwable) {
                // 诊断回调异常不阻断主请求
            }
        }

        // 先以原子 putIfAbsent 抢占 Single-Flight 槽位，避免并发调用方在 tryAcquireAttemptSlot 处互相误拒
        val created = CompletableFuture<String?>()
        val existing = inFlight.putIfAbsent(name, created)
        if (existing != null) {
            status("coalesced")
            return awaitFuture(existing, timeoutMs, ::status)
        }

        if (!tryAcquireAttemptSlot(name, nowMs)) {
            val _ = inFlight.remove(name, created)
            val _ = created.complete(null)
            return null
        }

        try {
            activeExecutor().execute {
                try {
                    val reply = acceptReply(fetch())
                    val _ = created.complete(reply)
                } catch (e: CancellationException) {
                    val _ = created.completeExceptionally(e)
                    throw e
                } catch (e: VirtualMachineError) {
                    val _ = created.completeExceptionally(e)
                    throw e
                } catch (e: Throwable) {
                    val _ = created.completeExceptionally(e)
                } finally {
                    val _ = inFlight.remove(name, created)
                }
            }
        } catch (_: RejectedExecutionException) {
            val _ = inFlight.remove(name, created)
            val _ = created.complete(null)
            status("queue_full")
            return null
        } catch (e: CancellationException) {
            val _ = inFlight.remove(name, created)
            val _ = created.completeExceptionally(e)
            throw e
        } catch (e: VirtualMachineError) {
            val _ = inFlight.remove(name, created)
            val _ = created.completeExceptionally(e)
            throw e
        } catch (t: Throwable) {
            val _ = inFlight.remove(name, created)
            val _ = created.completeExceptionally(t)
            status("failed_" + t.javaClass.simpleName + "_" + t.message.orEmpty().take(180))
            return null
        }

        status("submitted")
        return awaitFuture(created, timeoutMs, ::status)
    }

    private fun awaitFuture(
        future: CompletableFuture<String?>,
        timeoutMs: Long,
        status: (String) -> Unit,
    ): String? = try {
        val result = future.get(timeoutMs, TimeUnit.MILLISECONDS)
        status(if (result != null) "success" else "empty_reply")
        result
    } catch (e: CancellationException) {
        throw e
    } catch (_: TimeoutException) {
        // 不取消共享 CompletableFuture，避免误伤并发 coalesced 的其他等待线程；后台任务结束后在 finally 自动移出 inFlight。
        status("timeout")
        null
    } catch (_: InterruptedException) {
        status("interrupted")
        Thread.currentThread().interrupt()
        null
    } catch (error: ExecutionException) {
        val cause = error.cause ?: error
        if (cause is CancellationException) throw cause
        if (cause is VirtualMachineError) throw cause
        status("failed_" + cause.javaClass.simpleName + "_" + cause.message.orEmpty().take(180))
        null
    } catch (e: VirtualMachineError) {
        throw e
    } catch (error: Exception) {
        val cause = error.cause ?: error
        status("failed_" + cause.javaClass.simpleName + "_" + cause.message.orEmpty().take(180))
        null
    }

    @Suppress("DEPRECATION")
    fun trustedUid(context: Context, module: String, certificate: String): Int? = try {
        val pm = context.packageManager
        val info = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            pm.getPackageInfo(module, PackageManager.GET_SIGNING_CERTIFICATES)
        } else {
            pm.getPackageInfo(module, PackageManager.GET_SIGNATURES)
        }
        val signatures = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            info.signingInfo?.apkContentsSigners.orEmpty().ifEmpty { info.signingInfo?.signingCertificateHistory.orEmpty() }
        } else {
            info.signatures.orEmpty()
        }
        val trusted = matchesCertificate(signatures.map { it.toByteArray() }, certificate)
        if (trusted) info.applicationInfo?.uid else null
    } catch (e: CancellationException) {
        throw e
    } catch (e: VirtualMachineError) {
        throw e
    } catch (_: Exception) {
        null
    }

    @Suppress("DEPRECATION")
    fun request(
        context: Context,
        uri: Uri,
        module: String,
        certificate: String,
        pkg: String,
        name: String,
        observe: (String) -> Unit = {},
    ): String? {
        fun status(value: String) {
            try {
                observe(value)
            } catch (e: CancellationException) {
                throw e
            } catch (e: VirtualMachineError) {
                throw e
            } catch (_: Throwable) {
                // 忽略回调异常
            }
        }
        if (!isValidTicketName(name)) {
            status("invalid_name")
            return null
        }
        val provider = try {
            context.packageManager.resolveContentProvider(uri.authority.orEmpty(), 0)
        } catch (e: CancellationException) {
            throw e
        } catch (e: VirtualMachineError) {
            throw e
        } catch (_: Exception) {
            null
        } ?: run {
            status("provider_unavailable")
            return null
        }
        val uid = trustedUid(context, module, certificate) ?: run {
            status("module_untrusted_or_invisible")
            return null
        }
        if (provider.packageName != module || provider.applicationInfo.uid != uid) {
            status("provider_mismatch")
            return null
        }
        val now = android.os.SystemClock.elapsedRealtime()
        return executeSingleFlight(
            name = name,
            nowMs = now,
            timeoutMs = DEFAULT_TIMEOUT_MS,
            observe = observe,
        ) {
            context.contentResolver.call(uri, METHOD, pkg, Bundle().apply { putString(NAME, name) })?.getString("json")
        }
    }
}
