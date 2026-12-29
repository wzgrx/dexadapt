package io.github.wzgrx.dexadapt.dexkit

import io.github.wzgrx.dexadapt.Catalog
import io.github.wzgrx.dexadapt.SymbolTable
import io.github.wzgrx.dexadapt.common.catchingNonFatal
import io.github.wzgrx.dexadapt.dexkit.DynamicDexIdentity.IdentityResult
import io.github.wzgrx.dexadapt.dexkit.DynamicDexIdentity.TrustLevel
import io.github.wzgrx.dexadapt.io.AtomicFiles
import io.github.wzgrx.dexadapt.io.BoundedFileReads
import io.github.wzgrx.dexadapt.resolve.DexDigest
import io.github.wzgrx.dexadapt.resolve.SymbolResolver
import io.github.wzgrx.dexadapt.resolve.SymbolSource
import io.github.wzgrx.dexadapt.resolve.forBuild
import io.github.wzgrx.dexadapt.runtime.AdaptPolicy
import io.github.wzgrx.dexadapt.runtime.HostCodeIdentity
import io.github.wzgrx.dexadapt.runtime.SymbolTableValidator
import java.io.File
import java.nio.file.Files
import java.util.concurrent.CancellationException
import java.util.concurrent.ExecutorService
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

    /** 默认有界单线程调度器（容量 16，支持同身份合并、新身份淘汰旧排队任务与取消即释放强引用）。 */
    internal val defaultDispatcher: HostScanDispatcher = HostScanDispatcher()

    private val defaultClassLoaderScan: (ClassLoader, DexKitConfig) -> Pair<SymbolSource, AutoCloseable> = { loader, cfg ->
        val scan = DexKitScan.ofClassLoader(loader, useMemoryDexFile = true, config = cfg)
        scan.source to scan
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
        val openClassLoaderScan: (ClassLoader, DexKitConfig) -> Pair<SymbolSource, AutoCloseable> = defaultClassLoaderScan,
    )

    /** 宿主内 DexKit 适配成功结果。 */
    data class Result(
        val table: SymbolTable,
        val source: String,
        val elapsedMs: Long,
        val persisted: Boolean,
    )

    /** 读取并校验宿主私有缓存目录中的已验证完整符号表（流式读取硬预算 + 统一结构/身份校验）；不匹配或分阶段半成品返回 null。 */
    fun readCachedVerified(
        cacheDir: File?,
        targetId: String,
        hostCode: HostCodeIdentity,
        catalogFingerprint: String,
    ): SymbolTable? = readCachedVerified(cacheDir, targetId, hostCode, catalogFingerprint, emptySet())

    /**
     * 读取并校验宿主私有缓存目录中的已验证完整符号表，支持额外接受的合法 64 位 SHA-256 动态身份集合
     * （例如物理 APK 扫描失败回退至 `ClassLoader` 扫描落盘的 `DynamicDexIdentity`）。
     */
    fun readCachedVerified(
        cacheDir: File?,
        targetId: String,
        hostCode: HostCodeIdentity,
        catalogFingerprint: String,
        extraAcceptedDexSha256s: Set<String>,
    ): SymbolTable? = readCachedVerified(cacheDir, targetId, hostCode, catalogFingerprint, extraAcceptedDexSha256s::contains)

    private fun readCachedVerified(
        cacheDir: File?,
        targetId: String,
        hostCode: HostCodeIdentity,
        catalogFingerprint: String,
        acceptsDynamic: (String) -> Boolean,
    ): SymbolTable? {
        val file = cacheFile(cacheDir, targetId) ?: return null
        if (!isSafeRegularFile(file, MAX_CACHE_BYTES)) return null
        val table = try {
            SymbolTable.fromJson(BoundedFileReads.readUtf8(file, MAX_CACHE_BYTES))
        } catch (e: CancellationException) {
            throw e
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            throw e
        } catch (e: VirtualMachineError) {
            throw e
        } catch (_: Exception) {
            return null
        }
        val acceptedHost = if (
            table.dexSha256 != hostCode.dexSha256 &&
            DynamicDexIdentity.isValidSha256(table.dexSha256) &&
            acceptsDynamic(table.dexSha256)
        ) {
            hostCode.copy(dexSha256 = table.dexSha256)
        } else {
            hostCode
        }
        return try {
            SymbolTableValidator.requireComplete(table, acceptedHost, catalogFingerprint)
            table
        } catch (_: IllegalArgumentException) {
            null
        }
    }

    /** 检查指定目标在当前宿主版本/DEX/目录指纹下是否仍处于失败退避冷却期（含流式上限与时钟回拨防永久锁死校验）。 */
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
            BoundedFileReads.readUtf8(file, MAX_COOLDOWN_BYTES).lines()
        } catch (e: CancellationException) {
            throw e
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            throw e
        } catch (e: VirtualMachineError) {
            throw e
        } catch (_: Exception) {
            return false
        }
        if (lines.size < 4) return false
        val failedAt = lines[0].toLongOrNull() ?: return false
        if (failedAt < 0L) return false
        val storedVersion = lines[1].toLongOrNull() ?: return false
        val storedDex = lines[2]
        val storedCatalog = lines[3]
        if (storedVersion != hostCode.versionCode || storedDex != hostCode.dexSha256 || storedCatalog != catalogFingerprint) {
            return false
        }
        // 时钟回拨（nowMs < failedAt）或溢出时绝不陷入永久冷却
        if (nowMs < failedAt) return false
        val elapsed = nowMs - failedAt
        if (elapsed < 0L) return false
        return elapsed < cooldownMs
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
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            throw e
        } catch (e: VirtualMachineError) {
            throw e
        } catch (_: Exception) {
        }
    }

    /**
     * 同步单会话分阶段与增量扫描入口（DA20-11）：
     * - 仅打开数据源 1 次、创建解析器 1 次、执行单会话 `tableIncrementally` 1 次，并在 `finally` 释放资源 1 次；
     * - 仅当数据源匹配宿主或独立核验的动态内容摘要时启用 [DexKitCandidateLookup] 跨版本验证；
     * - 持久化与远端交付归属外层协调器，本方法不重复落盘或写冷却。
     */
    fun scanIncrementally(
        request: Request,
        seed: SymbolTable?,
        priorityIds: Set<String>,
        onStage: (SymbolTable) -> Unit,
        onProgress: (done: Int, total: Int) -> Unit,
    ): SymbolTable {
        if (Thread.currentThread().isInterrupted) {
            throw InterruptedException("增量扫描启动前检测到线程中断")
        }
        val nativeOk = request.ensureNativeLoaded()
        check(nativeOk) { "native_load_failed" }
        val opened = openBestScan(request) ?: error("scan_open_failed")
        val (rawSource, closeable) = opened
        var primaryError: Throwable? = null
        try {
            // 数据源取得后立即进入 try/finally 保护区，覆盖 dexSha256 身份读取、包装、解析与扫描全周期
            val identityProven = opened.verifiedHost(request, rawSource.dexSha256) != null
            val effectiveSource: SymbolSource = if (identityProven) DexKitCandidateLookup(rawSource) else rawSource
            val effectiveSeed = if (identityProven) seed else null
            val resolver = SymbolResolver.forBuild(effectiveSource, request.versionCode, request.verifiedBuildTag)
            return resolver.tableIncrementally(
                catalog = request.catalog,
                seed = effectiveSeed,
                priorityIds = priorityIds,
                onStage = onStage,
                onProgress = onProgress,
            )
        } catch (t: Throwable) {
            if (t is InterruptedException) {
                Thread.currentThread().interrupt()
            }
            primaryError = t
            throw t
        } finally {
            try {
                closeable.close()
            } catch (closeErr: Throwable) {
                if (closeErr is InterruptedException) {
                    Thread.currentThread().interrupt()
                }
                val primary = primaryError
                if (primary == null) {
                    when (closeErr) {
                        is CancellationException,
                        is InterruptedException,
                        is VirtualMachineError -> throw closeErr
                        is Exception,
                        is LinkageError -> Unit
                        else -> throw closeErr
                    }
                } else {
                    if (closeErr is VirtualMachineError && primary !is VirtualMachineError) {
                        val _ = catchingNonFatal { closeErr.addSuppressed(primary) }
                        throw closeErr
                    }
                    if (closeErr !== primary) {
                        val _ = catchingNonFatal { primary.addSuppressed(closeErr) }
                    }
                }
            }
        }
    }

    /**
     * 在有界单线程串行执行器上调度一次宿主内 DexKit 兜底适配，返回代际取消句柄（调用 `close()` 可立即阻断过期回调交付并释放引用）。
     * 若当前不活跃、仍处失败冷却期或队列已满，立即回调 [onFailure] 并返回 null。
     */
    fun scheduleFallback(
        request: Request,
        isActive: () -> Boolean,
        onSuccess: (Result) -> Unit,
        onFailure: (String) -> Unit = {},
    ): AutoCloseable? = scheduleFallbackWithDispatcher(defaultDispatcher, request, isActive, onSuccess, onFailure)

    internal fun scheduleFallbackWithDispatcher(
        dispatcher: HostScanDispatcher,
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
        return dispatcher.submit(
            request = request,
            isActive = isActive,
            onSuccess = onSuccess,
            onFailure = onFailure,
        ) { req, managedTask ->
            executeFallbackManaged(req, managedTask)
        }
    }

    private fun executeFallbackManaged(
        request: Request,
        task: HostScanDispatcher.ManagedTask,
    ) {
        fun stillActive(): Boolean = !Thread.currentThread().isInterrupted && task.hasAnyActiveListener()
        if (!stillActive()) return
        val startedMs = request.clockMs()
        val startedNanos = System.nanoTime()

        // 1. 排队期间可能已有同代缓存落盘（含物理 ClassLoader 动态身份缓存），先做一次免加载 libdexkit 的快速命中检查
        // 仅当缓存存在且标准摘要不匹配时才读取加载器文件。
        val cached = readCachedVerified(request.cacheDir, request.targetId, request.hostCode, request.catalogFingerprint) { digest ->
            DynamicDexIdentity.ofClassLoaderFilesOrNull(request.hostClassLoader) == digest
        }
        if (cached != null) {
            val elapsedMs = computeElapsedMs(request, startedMs, startedNanos)
            val result = Result(
                table = cached,
                source = "cache",
                elapsedMs = elapsedMs,
                persisted = true,
            )
            task.deliverSuccessToAll(result)
            return
        }

        // 2. 排队期间同目标前序任务可能刚失败并写入冷却，开始扫描前重新核查冷却期
        if (isInFailureCooldown(request.cacheDir, request.targetId, request.hostCode, request.catalogFingerprint, request.cooldownMs, request.clockMs())) {
            task.deliverFailureToAll("cooldown")
            return
        }

        if (!stillActive()) return

        // 3. 加载 libdexkit 原生库（通常接入 SafeNativeLibraryLoader）
        val nativeOk = try {
            request.ensureNativeLoaded()
        } catch (_: CancellationException) {
            return
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            return
        } catch (e: Exception) {
            if (stillActive()) {
                val reason = "native_load_exception:${e.javaClass.simpleName}"
                recordFailureCooldown(request, reason)
                task.deliverFailureToAll(reason)
            }
            return
        } catch (e: LinkageError) {
            if (stillActive()) {
                val reason = "native_load_exception:${e.javaClass.simpleName}"
                recordFailureCooldown(request, reason)
                task.deliverFailureToAll(reason)
            }
            return
        }
        if (!nativeOk) {
            if (stillActive()) {
                recordFailureCooldown(request, "native_load_failed")
                task.deliverFailureToAll("native_load_failed")
            }
            return
        }

        if (!stillActive()) return

        // 4. 优先扫描物理代码 APK，失败或无可读磁盘 DEX 时自动回退 ClassLoader 内存 DEX 扫描
        val opened = openBestScan(request) {
            if (task.cancelled.get()) throw CancellationException("扫描已取消")
            if (Thread.currentThread().isInterrupted) throw InterruptedException("扫描已中断")
        }
        if (opened == null) {
            if (stillActive()) {
                recordFailureCooldown(request, "scan_open_failed")
                task.deliverFailureToAll("scan_open_failed")
            }
            return
        }
        val (source, closeable, scanSourceName) = opened
        val resourceClosed = AtomicBoolean(false)
        fun closeResourceOnce() {
            if (resourceClosed.compareAndSet(false, true)) {
                try {
                    closeable.close()
                } catch (e: CancellationException) {
                    throw e
                } catch (e: InterruptedException) {
                    Thread.currentThread().interrupt()
                    throw e
                } catch (_: Exception) {
                } catch (_: LinkageError) {
                }
            }
        }

        var resolvedResult: Result? = null
        var failureReason: String? = null
        try {
            if (!stillActive()) return
            val sourceDigest = source.dexSha256
            val verifiedHost = opened.verifiedHost(request, sourceDigest)
            val rawTable = SymbolResolver.forBuild(source, request.versionCode, request.verifiedBuildTag)
                .table(request.catalog)
            if (!stillActive()) return
            val elapsedMs = computeElapsedMs(request, startedMs, startedNanos)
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
            if (verifiedHost != null) {
                SymbolTableValidator.requireComplete(stamped, verifiedHost, request.catalogFingerprint)
            } else {
                // 未证实的加载器结果只交付给本次调用，仍校验结构、宿主和扫描期间摘要一致性。
                require(scanSourceName == "classloader_memory" && DynamicDexIdentity.isValidSha256(sourceDigest))
                require(stamped.dexSha256 == sourceDigest && stamped.packageName == request.hostCode.packageName)
                require(stamped.versionCode == request.hostCode.versionCode && stamped.catalog.isNotBlank())
                SymbolTableValidator.requireConsistent(stamped)
            }
            if (stamped.entries.isEmpty() && stamped.multiEntries.isEmpty()) {
                failureReason = "empty_resolved_table"
            } else {
                val persisted = verifiedHost != null && writeCachedTable(request, stamped)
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
        } catch (_: InterruptedException) {
            // 中断恢复中断标志，不写入失败冷却
            Thread.currentThread().interrupt()
            return
        } catch (e: Exception) {
            failureReason = "resolve_failed:${e.javaClass.simpleName}"
        } catch (e: LinkageError) {
            failureReason = "resolve_failed:${e.javaClass.simpleName}"
        } finally {
            closeResourceOnce()
        }

        if (!stillActive()) return
        val ok = resolvedResult
        if (ok != null) {
            task.deliverSuccessToAll(ok)
            return
        }
        val err = failureReason
        if (err != null) {
            recordFailureCooldown(request, err)
            task.deliverFailureToAll(err)
        }
    }

    private fun computeElapsedMs(request: Request, startedMs: Long, startedNanos: Long): Long {
        val wallDelta = request.clockMs() - startedMs
        return if (wallDelta > 0L) wallDelta else ((System.nanoTime() - startedNanos) / 1_000_000L).coerceAtLeast(0L)
    }

    private data class OpenedScan(
        val source: SymbolSource,
        val closeable: AutoCloseable,
        val name: String,
        val loaderIdentity: IdentityResult? = null,
    ) {
        fun verifiedHost(request: Request, digest: String): HostCodeIdentity? {
            if (!DynamicDexIdentity.isValidSha256(digest)) return null
            if (loaderIdentity != null && loaderIdentity.digest == digest) {
                if (loaderIdentity.trustLevel != TrustLevel.STRONG_CONTENT) return null
                return request.hostCode.copy(dexSha256 = loaderIdentity.digest)
            }
            // APK 和自定义数据源可以直接提供与宿主已验证内容一致的摘要。
            return request.hostCode.takeIf { it.dexSha256 == digest }
        }
    }

    private fun openBestScan(
        request: Request,
        checkCancelled: () -> Unit = {
            if (Thread.currentThread().isInterrupted) throw InterruptedException("扫描已中断")
        },
    ): OpenedScan? {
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
                return OpenedScan(src, res, "apk")
            } catch (e: CancellationException) {
                throw e
            } catch (e: InterruptedException) {
                Thread.currentThread().interrupt()
                throw e
            } catch (_: Exception) {
                // 物理 APK 扫描失败（如加固壳或只读限制），自动回退到 ClassLoader 内存 DEX 扫描
            } catch (_: LinkageError) {
                // 原生库链接差异时尝试回退 ClassLoader 路径
            }
        }
        return try {
            val loader = request.hostClassLoader
            if (request.openClassLoaderScan === defaultClassLoaderScan) {
                lateinit var identity: IdentityResult
                val scan = DexKitScan.ofClassLoader(loader, useMemoryDexFile = true, config = request.config) { l, bridge ->
                    identity = DynamicDexIdentity.classLoaderIdentity(l, bridge, request.cacheDir, checkCancelled)
                    identity.digest
                }
                OpenedScan(scan.source, scan, "classloader_memory", identity)
            } else {
                val identity = DynamicDexIdentity.classLoaderIdentity(loader, checkCancelled = checkCancelled)
                val (src, res) = request.openClassLoaderScan(loader, request.config)
                OpenedScan(src, res, "classloader_memory", identity)
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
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
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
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
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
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
