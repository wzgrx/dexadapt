package io.github.wzgrx.dexadapt.android

import android.content.Context
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import java.security.MessageDigest
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutionException
import java.util.concurrent.Executor
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ScheduledThreadPoolExecutor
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
        15L,
        TimeUnit.SECONDS,
        SynchronousQueue(),
        { task -> Thread(task, defaultThreadName()).apply { isDaemon = true } },
        ThreadPoolExecutor.AbortPolicy(),
    ).apply { allowCoreThreadTimeOut(true) }

    private val deadlines = ScheduledThreadPoolExecutor(1, defaultCalls.threadFactory).apply {
        removeOnCancelPolicy = true
        setKeepAliveTime(15L, TimeUnit.SECONDS)
        allowCoreThreadTimeOut(true)
    }

    // 同步 Binder 调用可能忽略中断。仅在过期任务尚未退出时允许补位，最多额外两个线程。
    private var expiredWorkers = 0

    private fun adjustExpiredWorkers(delta: Int) = synchronized(defaultCalls) {
        expiredWorkers += delta
        defaultCalls.maximumPoolSize = 2 + minOf(expiredWorkers, 2)
    }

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

    internal fun acceptReply(reply: String?): String? = reply?.takeIf {
        it.length <= MAX_REPLY_BYTES && it.toByteArray(Charsets.UTF_8).size <= MAX_REPLY_BYTES
    }

    internal fun tryAcquireAttemptSlot(name: String, nowMs: Long): Boolean {
        pruneAttemptedIfNeeded(nowMs)
        var acquired = false
        val _ = attempted.compute(name) { _, previous ->
            if (previous != null && nowMs - previous < THROTTLE_WINDOW_MS) {
                previous
            } else {
                acquired = true
                nowMs
            }
        }
        return acquired
    }

    private fun pruneAttemptedIfNeeded(nowMs: Long) {
        if (attempted.size < MAX_ATTEMPTED_ENTRIES) return
        val staleCutoff = nowMs - THROTTLE_WINDOW_MS * 4L
        for ((k, ts) in attempted) {
            if (ts < staleCutoff) {
                val _ = attempted.remove(k, ts)
            }
        }
        val size = attempted.size
        val overflow = size - MAX_ATTEMPTED_ENTRIES / 2
        if (size >= MAX_ATTEMPTED_ENTRIES && overflow > 0) {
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

    private fun report(observe: (String) -> Unit, value: String) {
        try {
            observe(value)
        } catch (t: Throwable) {
            t.rethrowIfChannelAbort()
        }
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
        fun status(value: String) = report(observe, value)

        // 先以原子 putIfAbsent 抢占 Single-Flight 槽位，避免并发调用方在 tryAcquireAttemptSlot 处互相误拒
        val created = CompletableFuture<String?>()
        val existing = inFlight.putIfAbsent(name, created)
        if (existing != null) {
            status("coalesced")
            return awaitFuture(existing, timeoutMs, ::status)
        }

        var submitted = false
        try {
            if (!tryAcquireAttemptSlot(name, nowMs)) return null
            val executor = activeExecutor()
            var worker: Thread? = null
            var expired = false
            // 共享任务有独立截止时间。锁内登记和撤销线程，避免中断已复用该线程的下一项任务。
            val deadline = deadlines.schedule({
                synchronized(created) {
                    if (created.completeExceptionally(TimeoutException())) {
                        val _ = inFlight.remove(name, created)
                        worker?.let {
                            expired = true
                            if (executor === defaultCalls) adjustExpiredWorkers(1)
                            it.interrupt()
                        }
                    }
                }
            }, DEFAULT_TIMEOUT_MS, TimeUnit.MILLISECONDS)
            val _ = created.whenComplete { _, _ -> deadline.cancel(false) }
            executor.execute {
                synchronized(created) {
                    if (created.isDone) return@execute
                    worker = Thread.currentThread()
                }
                try {
                    val reply = acceptReply(fetch())
                    val _ = inFlight.remove(name, created)
                    val _ = created.complete(reply)
                } catch (t: Throwable) {
                    val _ = inFlight.remove(name, created)
                    val _ = created.completeExceptionally(t)
                    t.rethrowIfChannelAbort()
                } finally {
                    synchronized(created) {
                        worker = null
                        if (expired && executor === defaultCalls) adjustExpiredWorkers(-1)
                    }
                    val _ = inFlight.remove(name, created)
                }
            }
            submitted = true
        } catch (_: RejectedExecutionException) {
            status("queue_full")
            return null
        } catch (t: Throwable) {
            val _ = created.completeExceptionally(t)
            t.rethrowIfChannelAbort()
            status("failed_" + t.javaClass.simpleName + "_" + t.message.orEmpty().take(180))
            return null
        } finally {
            if (!submitted) {
                val _ = inFlight.remove(name, created)
                val _ = created.complete(null)
            }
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
    } catch (_: TimeoutException) {
        // 单个等待者提前离开不影响其余调用方。
        status("timeout")
        null
    } catch (error: Exception) {
        val cause = if (error is ExecutionException) error.cause ?: error else error
        cause.rethrowIfChannelAbort()
        if (cause is TimeoutException) status("timeout")
        else status("failed_" + cause.javaClass.simpleName + "_" + cause.message.orEmpty().take(180))
        null
    }

    @Suppress("DEPRECATION")
    fun verifyArchiveCertificate(
        pm: PackageManager,
        archivePath: String,
        expectedModule: String,
        expectedCertificate: String,
    ): Boolean = try {
        if (archivePath.isBlank() || expectedModule.isBlank() || expectedCertificate.isBlank()) {
            false
        } else {
            val info = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                pm.getPackageArchiveInfo(archivePath, PackageManager.GET_SIGNING_CERTIFICATES)
            } else {
                pm.getPackageArchiveInfo(archivePath, PackageManager.GET_SIGNATURES)
            }
            if (info == null || info.packageName != expectedModule) {
                false
            } else {
                val signatures = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    info.signingInfo?.apkContentsSigners.orEmpty()
                        .ifEmpty { info.signingInfo?.signingCertificateHistory.orEmpty() }
                } else {
                    info.signatures.orEmpty()
                }
                matchesCertificate(signatures.map { it.toByteArray() }, expectedCertificate)
            }
        }
    } catch (e: Exception) {
        e.rethrowIfChannelAbort()
        false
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
    } catch (e: Exception) {
        e.rethrowIfChannelAbort()
        null
    }

    /**
     * 多用户 / 应用分身感知的受信任模块 UID 解析：
     * 当前用户内未安装模块（如双开用户 `999` 仅由 LSPosed 注入主用户 `0` 的模块 APK）时，
     * 校验 [fallbackModuleApkPath] 的包名与签名证书均匹配后采用 [fallbackModuleUid]。
     */
    @JvmOverloads
    fun trustedUid(
        context: Context,
        module: String,
        certificate: String,
        fallbackModuleApkPath: String?,
        fallbackModuleUid: Int? = null,
    ): Int? {
        trustedUid(context, module, certificate)?.let { return it }
        val apkPath = fallbackModuleApkPath?.takeIf { it.isNotBlank() } ?: return null
        val uid = fallbackModuleUid?.takeIf { it >= 0 } ?: return null
        return if (verifyArchiveCertificate(context.packageManager, apkPath, module, certificate)) uid else null
    }

    fun request(
        context: Context,
        uri: Uri,
        module: String,
        certificate: String,
        pkg: String,
        name: String,
        observe: (String) -> Unit = {},
    ): String? = request(
        context = context,
        uri = uri,
        module = module,
        certificate = certificate,
        pkg = pkg,
        name = name,
        allowCrossUser = false,
        fallbackModuleApkPath = null,
        fallbackModuleUid = null,
        observe = observe,
    )

    /**
     * 支持跨用户 `<userId>@<authority>`（如分身 `999` 访问 `content://0@<authority>`）的身份票据请求：
     * - 自动剥离 `<userId>@` 前缀后再调用 `resolveContentProvider`；
     * - 当 [allowCrossUser] 为 `true` 时，允许同 `appId` 跨用户匹配，或在子用户 `PackageManager` 不可见主用户模块时
     *   凭已验签的 [fallbackModuleApkPath] 放行跨用户 `ContentResolver.call`。
     */
    @JvmOverloads
    fun request(
        context: Context,
        uri: Uri,
        module: String,
        certificate: String,
        pkg: String,
        name: String,
        allowCrossUser: Boolean,
        fallbackModuleApkPath: String? = null,
        fallbackModuleUid: Int? = null,
        observe: (String) -> Unit = {},
    ): String? {
        fun status(value: String) = report(observe, value)
        if (!isValidTicketName(name)) {
            status("invalid_name")
            return null
        }
        val parsedAuth = AndroidMultiUser.parseAuthority(uri.authority)
        if (parsedAuth.authority.isEmpty()) {
            status("provider_unavailable")
            return null
        }
        val provider = try {
            context.packageManager.resolveContentProvider(parsedAuth.authority, 0)
        } catch (e: Exception) {
            e.rethrowIfChannelAbort()
            null
        }
        if (provider != null) {
            val uid = if (allowCrossUser) {
                trustedUid(context, module, certificate, fallbackModuleApkPath, fallbackModuleUid)
            } else {
                trustedUid(context, module, certificate)
            } ?: run {
                status("module_untrusted_or_invisible")
                return null
            }
            val uidMatches = AndroidMultiUser.isSameApp(provider.applicationInfo.uid, uid, allowCrossUser = allowCrossUser)
            if (provider.packageName != module || !uidMatches) {
                status("provider_mismatch")
                return null
            }
        } else {
            val archiveVerified = allowCrossUser &&
                parsedAuth.userId != null &&
                !fallbackModuleApkPath.isNullOrBlank() &&
                verifyArchiveCertificate(context.packageManager, fallbackModuleApkPath, module, certificate)
            if (!archiveVerified) {
                status("provider_unavailable")
                return null
            }
        }
        return executeSingleFlight(
            name = name,
            nowMs = System.nanoTime() / 1_000_000L,
            timeoutMs = DEFAULT_TIMEOUT_MS,
            observe = observe,
        ) {
            context.contentResolver.call(uri, METHOD, pkg, Bundle().apply { putString(NAME, name) })?.getString("json")
        }
    }
}
