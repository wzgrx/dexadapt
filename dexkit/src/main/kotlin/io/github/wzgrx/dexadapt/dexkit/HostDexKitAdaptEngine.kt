package io.github.wzgrx.dexadapt.dexkit

import io.github.wzgrx.dexadapt.Catalog
import io.github.wzgrx.dexadapt.SymbolTable
import io.github.wzgrx.dexadapt.io.AtomicFiles
import io.github.wzgrx.dexadapt.isStagedPartial
import io.github.wzgrx.dexadapt.resolve.DexDigest
import io.github.wzgrx.dexadapt.resolve.SymbolResolver
import io.github.wzgrx.dexadapt.resolve.SymbolSource
import io.github.wzgrx.dexadapt.resolve.forBuild
import io.github.wzgrx.dexadapt.runtime.AdaptPolicy
import io.github.wzgrx.dexadapt.runtime.HostCodeIdentity
import java.io.File
import java.nio.file.Files
import java.util.concurrent.CancellationException
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/**
 * 宿主进程内 DexKit 兜底适配引擎（通用纯 JVM / Android）：
 * - 私有缓存目录管理（拒绝符号链接，原子写入 + 可选 0600 权限回调）；
 * - 失败退避冷却（默认 10 分钟，宿主版本/DEX 摘要/目录指纹变化立即失效）；
 * - 单线程串行防 OOM 调度（默认中性守护线程名 `bg-dk-1`，≤ 15 字节）与 `AutoCloseable` 代际取消；
 * - 优先使用 `DexKitScan.verified` 扫描物理代码 APK，失败或无可读磁盘 DEX 时自动回退
 *   `DexKitScan.ofClassLoader(useMemoryDexFile = true)`（复用 [DynamicDexIdentity] 真实 64 位 SHA-256）；
 * - 严禁把全量扫描中的可选符号缺失误标为 `partial = true`：全量扫完一律标记 `partial = false, staged = false`。
 */
object HostDexKitAdaptEngine {
    /** 默认失败退避冷却时间（10 分钟）。 */
    const val DEFAULT_FAILURE_COOLDOWN_MS: Long = 10L * 60L * 1000L

    /** 宿主默认单线程扫描工作线程名（7 字节 ≤ 15 字节中性名，零特征词）。 */
    const val DEFAULT_THREAD_NAME: String = "bg-dk-1"

    /** 缓存与冷却文件的最大可读字节数上限（防畸形文件 OOM）。 */
    private const val MAX_CACHE_BYTES: Long = 8L * 1024L * 1024L
    private const val MAX_COOLDOWN_BYTES: Long = 2048L

    private val SAFE_ID_REGEX = Regex("[^A-Za-z0-9._-]")

    /** 延迟初始化的单线程串行执行器，防止宿主内多目标并发扫描触发 OOM。 */
    private val defaultExecutor: ExecutorService by lazy {
        Executors.newSingleThreadExecutor { task ->
            Thread(task, DEFAULT_THREAD_NAME).apply { isDaemon = true }
        }
    }

    /** 宿主内 DexKit 兜底扫描请求参数。 */
    data class Request(
        val targetId: String,
        val packageName: String,
        val versionCode: Long,
        val moduleVersion: String,
        val catalog: Catalog,
        val catalogFingerprint: String,
        val hostCode: HostCodeIdentity,
        val hostApkPaths: List<File>,
        val hostClassLoader: ClassLoader,
        val cacheDir: File?,
        val verifiedBuildTag: String? = null,
        val cooldownMs: Long = DEFAULT_FAILURE_COOLDOWN_MS,
        val config: DexKitConfig = DexKitConfig(threadNum = 2, maxConcurrentQueries = 1),
        val ensureNativeLoaded: () -> Boolean,
        val apkIdentity: String = "",
        val reason: String = "host_dexkit_fallback",
        val clockMs: () -> Long = System::currentTimeMillis,
        val onPermissions: ((File) -> Unit)? = null,
        val executor: ExecutorService? = null,
        val openApkScan: (List<File>, String, DexKitConfig) -> Pair<SymbolSource, AutoCloseable> = { apks, sha, cfg ->
            val scan = DexKitScan.verified(apks, sha, config = cfg)
            scan.source to scan
        },
        val openClassLoaderScan: (ClassLoader, DexKitConfig) -> Pair<SymbolSource, AutoCloseable> = { loader, cfg ->
            val scan = DexKitScan.ofClassLoader(loader, useMemoryDexFile = true, config = cfg)
            scan.source to scan
        },
    )

    /** 宿主内 DexKit 适配成功结果。 */
    data class Result(
        val table: SymbolTable,
        val source: String,
        val elapsedMs: Long,
        val persisted: Boolean,
    )

    /** 读取并校验宿主私有缓存目录中的已验证完整符号表；不匹配或分阶段半成品返回 null。 */
    fun readCachedVerified(
        cacheDir: File?,
        targetId: String,
        hostCode: HostCodeIdentity,
        catalogFingerprint: String,
    ): SymbolTable? {
        val file = cacheFile(cacheDir, targetId) ?: return null
        if (!isSafeRegularFile(file, MAX_CACHE_BYTES)) return null
        val table = try {
            SymbolTable.fromJson(file.readText(Charsets.UTF_8))
        } catch (e: CancellationException) {
            throw e
        } catch (e: VirtualMachineError) {
            throw e
        } catch (_: Exception) {
            return null
        }
        if (table.isStagedPartial) return null
        if (table.catalog != catalogFingerprint) return null
        if (!hostCode.matches(table)) return null
        return table
    }

    /** 检查指定目标在当前宿主版本/DEX/目录指纹下是否仍处于失败退避冷却期。 */
    fun isInFailureCooldown(
        cacheDir: File?,
        targetId: String,
        hostCode: HostCodeIdentity,
        catalogFingerprint: String,
        cooldownMs: Long = DEFAULT_FAILURE_COOLDOWN_MS,
        nowMs: Long = System.currentTimeMillis(),
    ): Boolean {
        if (cooldownMs <= 0L) return false
        val file = cooldownFile(cacheDir, targetId) ?: return false
        if (!isSafeRegularFile(file, MAX_COOLDOWN_BYTES)) return false
        val lines = try {
            file.readLines(Charsets.UTF_8)
        } catch (e: CancellationException) {
            throw e
        } catch (e: VirtualMachineError) {
            throw e
        } catch (_: Exception) {
            return false
        }
        if (lines.size < 4) return false
        val failedAt = lines[0].toLongOrNull() ?: return false
        val storedVersion = lines[1].toLongOrNull() ?: return false
        val storedDex = lines[2]
        val storedCatalog = lines[3]
        if (storedVersion != hostCode.versionCode || storedDex != hostCode.dexSha256 || storedCatalog != catalogFingerprint) {
            return false
        }
        val elapsed = nowMs - failedAt
        return elapsed in 0L until cooldownMs
    }

    /** 清理指定目标的失败退避冷却标记。 */
    fun clearFailureCooldown(cacheDir: File?, targetId: String) {
        val file = cooldownFile(cacheDir, targetId) ?: return
        try {
            if (!Files.isSymbolicLink(file.toPath())) {
                val _ = file.delete()
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: VirtualMachineError) {
            throw e
        } catch (_: Exception) {
        }
    }

    /**
     * 在单线程串行执行器上调度一次宿主内 DexKit 兜底适配，返回代际取消句柄（调用 `close()` 可立即阻断过期回调交付）。
     * 若当前不活跃或仍处失败冷却期，立即回调 [onFailure] 并返回 null。
     */
    fun scheduleFallback(
        request: Request,
        isActive: () -> Boolean,
        onSuccess: (Result) -> Unit,
        onFailure: (String) -> Unit = {},
    ): AutoCloseable? {
        if (!isActive()) {
            onFailure("inactive")
            return null
        }
        if (isInFailureCooldown(request.cacheDir, request.targetId, request.hostCode, request.catalogFingerprint, request.cooldownMs, request.clockMs())) {
            onFailure("cooldown")
            return null
        }
        val cancelled = AtomicBoolean(false)
        val terminalDelivered = AtomicBoolean(false)
        val exec = request.executor ?: defaultExecutor
        // 扫描资源严格归属工作线程单一所有权：取消句柄仅设置取消标志，绝不与工作线程并发或重复 close() 原生 DexKit 资源
        val handle = AutoCloseable {
            cancelled.set(true)
        }
        try {
            exec.execute {
                try {
                    executeFallback(request, cancelled, terminalDelivered, isActive, onSuccess, onFailure)
                } catch (_: CancellationException) {
                    // 取消异常在工作线程顶层优雅退出，绝不流入宿主未捕获异常处理器
                } catch (_: Exception) {
                    // 顶层受控异常隔离，防止工作线程未捕获异常击穿宿主进程
                } catch (_: LinkageError) {
                    // 宿主链接异常隔离
                }
                // 注意：绝不捕获 VirtualMachineError，保持 VM 致命错误传播语义
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            onFailure("executor_rejected:${e.javaClass.simpleName}")
            return null
        } catch (e: LinkageError) {
            onFailure("executor_rejected:${e.javaClass.simpleName}")
            return null
        }
        return handle
    }

    private fun safeIsActive(isActive: () -> Boolean): Boolean = try {
        isActive()
    } catch (e: CancellationException) {
        throw e
    } catch (_: Exception) {
        false
    } catch (_: LinkageError) {
        false
    }

    private fun deliverSuccessSafely(
        terminalDelivered: AtomicBoolean,
        cancelled: AtomicBoolean,
        isActive: () -> Boolean,
        result: Result,
        onSuccess: (Result) -> Unit,
    ) {
        if (cancelled.get() || !safeIsActive(isActive)) return
        if (!terminalDelivered.compareAndSet(false, true)) return
        try {
            onSuccess(result)
        } catch (_: CancellationException) {
            // 业务回调取消直接结束，绝不误判为 resolve_failed 或补发 onFailure
        } catch (_: Exception) {
            // 业务回调异常独立隔离：绝不写 10 分钟冷却、不重复回调 onFailure、不击穿工作线程 UCEH
        } catch (_: LinkageError) {
            // 业务回调链接错误隔离
        }
    }

    private fun deliverFailureSafely(
        terminalDelivered: AtomicBoolean,
        cancelled: AtomicBoolean,
        isActive: () -> Boolean,
        reason: String,
        onFailure: (String) -> Unit,
    ) {
        if (cancelled.get() || !safeIsActive(isActive)) return
        if (!terminalDelivered.compareAndSet(false, true)) return
        try {
            onFailure(reason)
        } catch (_: CancellationException) {
            // 失败回调取消安静退出
        } catch (_: Exception) {
            // 失败回调异常独立隔离，绝不击穿工作线程 UCEH
        } catch (_: LinkageError) {
            // 失败回调链接错误隔离
        }
    }

    private fun executeFallback(
        request: Request,
        cancelled: AtomicBoolean,
        terminalDelivered: AtomicBoolean,
        isActive: () -> Boolean,
        onSuccess: (Result) -> Unit,
        onFailure: (String) -> Unit,
    ) {
        if (cancelled.get() || !safeIsActive(isActive)) return
        val startedMs = request.clockMs()

        // 1. 排队期间可能已有同代缓存落盘，先做一次快速命中检查（业务回调走独立受控边界）
        readCachedVerified(request.cacheDir, request.targetId, request.hostCode, request.catalogFingerprint)?.let { cached ->
            val result = Result(
                table = cached,
                source = "cache",
                elapsedMs = (request.clockMs() - startedMs).coerceAtLeast(0L),
                persisted = true,
            )
            deliverSuccessSafely(terminalDelivered, cancelled, isActive, result, onSuccess)
            return
        }

        // 2. 排队期间同目标前序任务可能刚失败并写入冷却，开始扫描前重新核查冷却期
        if (isInFailureCooldown(request.cacheDir, request.targetId, request.hostCode, request.catalogFingerprint, request.cooldownMs, request.clockMs())) {
            deliverFailureSafely(terminalDelivered, cancelled, isActive, "cooldown", onFailure)
            return
        }

        if (cancelled.get() || !safeIsActive(isActive)) return

        // 3. 加载 libdexkit 原生库（通常接入 SafeNativeLibraryLoader）
        val nativeOk = try {
            request.ensureNativeLoaded()
        } catch (_: CancellationException) {
            return
        } catch (e: Exception) {
            if (!cancelled.get() && safeIsActive(isActive)) {
                val reason = "native_load_exception:${e.javaClass.simpleName}"
                recordFailureCooldown(request, reason)
                deliverFailureSafely(terminalDelivered, cancelled, isActive, reason, onFailure)
            }
            return
        } catch (e: LinkageError) {
            if (!cancelled.get() && safeIsActive(isActive)) {
                val reason = "native_load_exception:${e.javaClass.simpleName}"
                recordFailureCooldown(request, reason)
                deliverFailureSafely(terminalDelivered, cancelled, isActive, reason, onFailure)
            }
            return
        }
        if (!nativeOk) {
            if (!cancelled.get() && safeIsActive(isActive)) {
                recordFailureCooldown(request, "native_load_failed")
                deliverFailureSafely(terminalDelivered, cancelled, isActive, "native_load_failed", onFailure)
            }
            return
        }

        if (cancelled.get() || !safeIsActive(isActive)) return

        // 4. 优先扫描物理代码 APK，失败或无可读磁盘 DEX 时自动回退 ClassLoader 内存 DEX 扫描
        val opened = openBestScan(request)
        if (opened == null) {
            if (!cancelled.get() && safeIsActive(isActive)) {
                recordFailureCooldown(request, "scan_open_failed")
                deliverFailureSafely(terminalDelivered, cancelled, isActive, "scan_open_failed", onFailure)
            }
            return
        }
        val (source, closeable, scanSourceName) = opened
        val resourceClosed = AtomicBoolean(false)
        fun closeResourceOnce() {
            if (resourceClosed.compareAndSet(false, true)) {
                try {
                    closeable.close()
                } catch (_: Exception) {
                    // 资源释放异常不影响扫描结果与宿主线程存活
                } catch (_: LinkageError) {
                }
            }
        }

        var resolvedResult: Result? = null
        var failureReason: String? = null
        try {
            if (cancelled.get() || !safeIsActive(isActive)) return
            val rawTable = SymbolResolver.forBuild(source, request.versionCode, request.verifiedBuildTag)
                .table(request.catalog)
            if (cancelled.get() || !safeIsActive(isActive)) return
            val elapsedMs = (request.clockMs() - startedMs).coerceAtLeast(0L)
            val nowMs = request.clockMs()
            // 严禁将全量扫完后的可选 missing 误标为 partial = true；明确写入 partial = false, staged = false
            val stamped = AdaptPolicy.stamp(
                table = rawTable.copy(
                    packageName = request.packageName,
                    partial = false,
                    staged = false,
                ),
                catalog = request.catalogFingerprint,
                module = request.moduleVersion,
                apkIdentity = request.apkIdentity,
                seconds = elapsedMs / 1000L,
                reason = request.reason,
                now = nowMs,
            )
            if (stamped.entries.isEmpty() && stamped.multiEntries.isEmpty()) {
                failureReason = "empty_resolved_table"
            } else {
                val persisted = writeCachedTable(request, stamped)
                clearFailureCooldown(request.cacheDir, request.targetId)
                resolvedResult = Result(
                    table = stamped,
                    source = scanSourceName,
                    elapsedMs = elapsedMs,
                    persisted = persisted,
                )
            }
        } catch (_: CancellationException) {
            // 取消不写入失败冷却，也不触发 onFailure
            return
        } catch (e: Exception) {
            failureReason = "resolve_failed:${e.javaClass.simpleName}"
        } catch (e: LinkageError) {
            failureReason = "resolve_failed:${e.javaClass.simpleName}"
        } finally {
            // 唯一关闭点：仅工作线程在扫描完全结束后至多 close() 一次
            closeResourceOnce()
        }

        // 5. 扫描与资源释放已彻底收口，以下在独立回调边界交付唯一终态（绝不把 onSuccess 异常误判为 resolve_failed）
        if (cancelled.get() || !safeIsActive(isActive)) return
        val ok = resolvedResult
        if (ok != null) {
            deliverSuccessSafely(terminalDelivered, cancelled, isActive, ok, onSuccess)
            return
        }
        val err = failureReason
        if (err != null) {
            recordFailureCooldown(request, err)
            deliverFailureSafely(terminalDelivered, cancelled, isActive, err, onFailure)
        }
    }

    private fun openBestScan(request: Request): Triple<SymbolSource, AutoCloseable, String>? {
        val codeApks = request.hostApkPaths.filter { f ->
            f.isFile && f.canRead() && try {
                DexDigest.hasCode(f)
            } catch (_: Exception) {
                false
            }
        }
        if (codeApks.isNotEmpty()) {
            try {
                val (src, res) = request.openApkScan(codeApks, request.hostCode.dexSha256, request.config)
                return Triple(src, res, "apk")
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                // 物理 APK 扫描失败（如加固壳或只读限制），自动回退到 ClassLoader 内存 DEX 扫描
            } catch (_: LinkageError) {
                // 原生库链接差异时尝试回退 ClassLoader 路径
            }
        }
        return try {
            val (src, res) = request.openClassLoaderScan(request.hostClassLoader, request.config)
            Triple(src, res, "classloader_memory")
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            null
        } catch (_: LinkageError) {
            null
        }
    }

    private fun writeCachedTable(request: Request, table: SymbolTable): Boolean {
        val file = cacheFile(request.cacheDir, request.targetId) ?: return false
        return try {
            val dir = file.parentFile ?: return false
            if (Files.isSymbolicLink(dir.toPath())) return false
            AtomicFiles.writeText(file, table.toJson(), fsync = true)
            request.onPermissions?.invoke(file)
            true
        } catch (e: CancellationException) {
            throw e
        } catch (e: VirtualMachineError) {
            throw e
        } catch (_: Exception) {
            false
        }
    }

    private fun recordFailureCooldown(request: Request, reason: String) {
        if (request.cooldownMs <= 0L) return
        val file = cooldownFile(request.cacheDir, request.targetId) ?: return
        try {
            val dir = file.parentFile ?: return
            if (Files.isSymbolicLink(dir.toPath())) return
            val payload = buildString {
                append(request.clockMs()).append('\n')
                append(request.hostCode.versionCode).append('\n')
                append(request.hostCode.dexSha256).append('\n')
                append(request.catalogFingerprint).append('\n')
                append(reason.replace('\n', ' ').take(160)).append('\n')
            }
            AtomicFiles.writeText(file, payload, fsync = true)
            request.onPermissions?.invoke(file)
        } catch (e: CancellationException) {
            throw e
        } catch (e: VirtualMachineError) {
            throw e
        } catch (_: Exception) {
        }
    }

    private fun safeKey(targetId: String): String =
        SAFE_ID_REGEX.replace(targetId.ifBlank { "default" }, "_").take(80)

    private fun cacheFile(cacheDir: File?, targetId: String): File? {
        val dir = cacheDir ?: return null
        if (dir.exists() && Files.isSymbolicLink(dir.toPath())) return null
        return File(dir, "host_dk_${safeKey(targetId)}.json")
    }

    private fun cooldownFile(cacheDir: File?, targetId: String): File? {
        val dir = cacheDir ?: return null
        if (dir.exists() && Files.isSymbolicLink(dir.toPath())) return null
        return File(dir, "host_dk_${safeKey(targetId)}.backoff")
    }

    private fun isSafeRegularFile(file: File, maxBytes: Long): Boolean {
        val path = file.toPath()
        if (!Files.exists(path) || Files.isSymbolicLink(path) || !Files.isRegularFile(path)) return false
        val len = file.length()
        return len in 1L..maxBytes
    }
}
