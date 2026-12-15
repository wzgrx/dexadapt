package io.github.wzgrx.dexadapt.android

import io.github.wzgrx.dexadapt.Catalog
import io.github.wzgrx.dexadapt.Symbol
import io.github.wzgrx.dexadapt.SymbolTable
import io.github.wzgrx.dexadapt.apk.ApkLiteInspector
import io.github.wzgrx.dexadapt.isStagedPartial
import io.github.wzgrx.dexadapt.runtime.AdaptPolicy
import io.github.wzgrx.dexadapt.runtime.AdaptationStore
import io.github.wzgrx.dexadapt.runtime.DiagnosticSanitizer
import io.github.wzgrx.dexadapt.runtime.HostCodeIdentity
import io.github.wzgrx.dexadapt.runtime.InstalledDexIdentityCache
import io.github.wzgrx.dexadapt.runtime.StagedAdaptation
import io.github.wzgrx.dexadapt.runtime.SymbolTableValidator
import io.github.wzgrx.dexadapt.runtime.UpgradeCoordinator
import io.github.wzgrx.dexadapt.runtime.WarmSeedProvider
import java.io.File
import java.util.UUID
import java.util.concurrent.CancellationException
import java.util.concurrent.locks.ReentrantLock

/**
 * 模块 App 侧通用单包/多包高层适配编排状态机（零 WorkManager / UI 强耦合）：
 * - 通过引用计数的包锁注册表按宿主包名执行同包串行互斥（single-flight），最后一名使用者退出后自动释放槽位（DA20-06 E）；
 * - 统一串联 [InstalledDexIdentityCache] 摘要核验 → 内置表 / 共享表 / 本机缓存表核对 →
 *   [SymbolTableValidator] 身份与结构一致性强校验（DA20-08）→ 单会话分阶段与 Warm-Start 增量扫描（DA20-11）→
 *   `canonicalDelivery` 等价内置交付切换 → 原子落盘与 [RemoteFileTableChannel] / [StageChannel.Publisher] 交付；
 * - 严格传播 [CancellationException] / [InterruptedException] / [VirtualMachineError]，并对所有对外错误文本执行 [DiagnosticSanitizer] 脱敏。
 */
class AndroidHostAdapterCoordinator @JvmOverloads constructor(
    private val identityCache: InstalledDexIdentityCache,
    private val localStore: AdaptationStore,
    private val remoteChannel: RemoteFileTableChannel? = null,
    private val stagePublisher: StageChannel.Publisher? = null,
    private val onProgress: (ProgressEvent) -> Unit = {},
    private val clockNanos: () -> Long = System::nanoTime,
    private val clockMs: () -> Long = System::currentTimeMillis,
    private val tokenGenerator: () -> String = { UUID.randomUUID().toString() },
    private val progressMinStep: Int = DEFAULT_PROGRESS_MIN_STEP,
    private val progressMinIntervalMs: Long = DEFAULT_PROGRESS_MIN_INTERVAL_MS,
) {
    /** 适配触发模式。 */
    enum class Mode {
        /** 常规核对：命中最新内置/共享/本机缓存即跳过重扫，否则执行完整适配。 */
        CHECK,
        /** 强制重扫：忽略既有本机缓存，强制重新扫描并刷新落盘与远程交付。 */
        FORCE,
        /** 自检模式：强制重扫并与内置表比对（[AdaptPolicy.compare]），不覆写已有有效本机缓存。 */
        SELF_CHECK,
    }

    /** 适配进度事件。 */
    data class ProgressEvent(
        val targetId: String,
        val packageName: String,
        val stage: String,
        val done: Int,
        val total: Int,
    )

    /** 单个宿主目标的声明式适配配置。 */
    data class TargetSpec(
        val targetId: String,
        val packageName: String,
        val catalog: Catalog,
        val catalogFingerprint: String,
        val moduleVersion: String,
        val channel: String = "",
        val prioritySymbols: Set<String> = emptySet(),
        val bundledTableProvider: (HostCodeIdentity) -> SymbolTable? = { null },
        val verifiedBuildTag: (HostCodeIdentity) -> String? = { null },
        val sharedTableFetcher: ((HostCodeIdentity) -> SymbolTable?)? = null,
    )

    /** 单次适配编排结果。 */
    data class ScanOutcome(
        val status: UpgradeCoordinator.Outcome,
        val table: SymbolTable?,
        val publishedRemote: Boolean,
        val elapsedMs: Long,
        val error: String? = null,
        val selfCheck: AdaptPolicy.CheckResult? = null,
    )

    private class PackageLockSlot {
        val lock = ReentrantLock()
        var users: Int = 0
    }

    private val lockRegistryGuard = Any()
    private val packageLocks = HashMap<String, PackageLockSlot>()

    internal fun activePackageLockCountForTest(): Int = synchronized(lockRegistryGuard) { packageLocks.size }

    private fun <T> withPackageLock(packageName: String, block: () -> T): T {
        val slot = synchronized(lockRegistryGuard) {
            val s = packageLocks.getOrPut(packageName) { PackageLockSlot() }
            s.users++
            s
        }
        slot.lock.lock()
        try {
            return block()
        } finally {
            slot.lock.unlock()
            synchronized(lockRegistryGuard) {
                slot.users--
                if (slot.users == 0 && packageLocks[packageName] === slot) {
                    val _ = packageLocks.remove(packageName)
                }
            }
        }
    }

    /**
     * 按包名串行互斥执行适配决策与扫描交付（保留既有 runner 签名 100% 向后兼容）。
     */
    fun adapt(
        spec: TargetSpec,
        installation: InstalledDexIdentityCache.Installation,
        mode: Mode = Mode.CHECK,
        reason: String = "auto",
        scanRunner: (
            codeFiles: List<File>,
            identity: HostCodeIdentity,
            symbols: List<Symbol>,
            onSymbolDone: (Int, Int) -> Unit,
        ) -> SymbolTable,
    ): ScanOutcome = withPackageLock(spec.packageName) {
        adaptLocked(spec, installation, mode, reason, scanRunner)
    }

    /**
     * 单会话分阶段与跨版本 Warm-Start 适配入口（DA20-11）：
     * - 仅调用 [scanRunner] 一次，在单个数据源与单个解析会话内完成历史候选重新验证、优先批回调与最终完整表返回；
     * - 优先批阶段表严格经 [SymbolTableValidator.requireStaged] 校验且绝不写入本地完整表缓存；
     * - 完整表严格经 [SymbolTableValidator.requireComplete] 校验后至多落盘一次并同步远端通道。
     */
    fun adaptIncrementally(
        spec: TargetSpec,
        installation: InstalledDexIdentityCache.Installation,
        mode: Mode,
        reason: String,
        seedProvider: WarmSeedProvider?,
        scanRunner: CatalogScanRunner,
    ): ScanOutcome = withPackageLock(spec.packageName) {
        adaptIncrementallyLocked(spec, installation, mode, reason, seedProvider, scanRunner)
    }

    /** 与宿主重连或远程通道就绪时，将已校验的最新表补同步至 [remoteChannel] 并自动清理同目标过期版本表。 */
    fun resyncRemote(spec: TargetSpec, activeIdentity: HostCodeIdentity): Boolean {
        val channel = remoteChannel ?: return false
        return withPackageLock(spec.packageName) {
            val bundled = spec.bundledTableProvider(activeIdentity)
                ?: localStore.bundled(activeIdentity)
            val local = localStore.local(activeIdentity, spec.catalogFingerprint)
            val choice = AdaptPolicy.chooseVerified(activeIdentity, local, bundled, spec.catalogFingerprint)
            val chosen = choice.table ?: return@withPackageLock false
            val withMeta = ensureDeliveryMetadata(chosen, spec, activeIdentity, keepToken = chosen.recoveryToken)
            try {
                SymbolTableValidator.requireComplete(withMeta, activeIdentity, spec.catalogFingerprint)
                val res = channel.syncTable(
                    identity = activeIdentity,
                    table = withMeta,
                    channel = spec.channel,
                    cleanStaleForScope = true,
                )
                res.written || res.skippedEquivalent
            } catch (e: CancellationException) {
                throw e
            } catch (e: InterruptedException) {
                Thread.currentThread().interrupt()
                throw e
            } catch (_: Exception) {
                false
            } catch (_: LinkageError) {
                false
            }
        }
    }

    private fun adaptIncrementallyLocked(
        spec: TargetSpec,
        installation: InstalledDexIdentityCache.Installation,
        mode: Mode,
        reason: String,
        seedProvider: WarmSeedProvider?,
        scanRunner: CatalogScanRunner,
    ): ScanOutcome {
        val startedNanos = clockNanos()
        val codeFiles = ApkLiteInspector.codeApks(installation.files)
        if (codeFiles.isEmpty()) {
            return failedOutcome(startedNanos, "未找到包含 classes*.dex 的宿主 APK")
        }
        val identity = computeIdentityOrFailure(spec, installation, codeFiles, startedNanos)
            ?: return failedOutcome(startedNanos, "计算宿主 DEX 身份失败")
        val (resolvedIdentity, idError) = identity
        if (resolvedIdentity == null) {
            return failedOutcome(startedNanos, idError ?: "计算宿主 DEX 身份失败")
        }

        val baseApk = codeFiles.first()
        val apkId = SymbolTable.apkIdentity(baseApk.absolutePath, baseApk.length(), installation.lastUpdateTime)
        val bundled = (spec.bundledTableProvider(resolvedIdentity) ?: localStore.bundled(resolvedIdentity))
            ?.takeIf { !it.isStagedPartial && resolvedIdentity.matches(it) && isStructurallyConsistent(it) }
        val local = localStore.local(resolvedIdentity, spec.catalogFingerprint)
        val verifiedFallback = AdaptPolicy.chooseVerified(resolvedIdentity, local, bundled, spec.catalogFingerprint)
            .table
            ?.takeIf { !it.isStagedPartial && (it.entries.isNotEmpty() || it.multiEntries.isNotEmpty()) }

        // 1. CHECK 模式优先复用当前身份精确缓存 / 内置表 / 共享表
        if (mode == Mode.CHECK) {
            tryReuseExisting(spec, resolvedIdentity, local, bundled, startedNanos)?.let { return it }
        }

        // 2. 获取历史完整表作为 Warm-Start 候选提示（FORCE/SELF_CHECK 按需提供，由解析器重新验证等价性）
        val seed = seedProvider?.let { provider ->
            try {
                provider.findNearest(resolvedIdentity.packageName, resolvedIdentity.versionCode, spec.catalogFingerprint)
                    ?.takeIf { candidate ->
                        !candidate.isStagedPartial &&
                            isStructurallyConsistent(candidate) &&
                            (candidate.packageName.isEmpty() || candidate.packageName == resolvedIdentity.packageName)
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

        // 3. O(P + N) 预过滤有效优先符号 ID（SELF_CHECK 不发射阶段表）
        val allowStaged = mode != Mode.SELF_CHECK && spec.prioritySymbols.isNotEmpty() && (remoteChannel != null || stagePublisher != null)
        val effectivePriorityIds: Set<String> = if (allowStaged) {
            filterKnownPriorityIds(spec.catalog, spec.prioritySymbols)
        } else {
            emptySet()
        }

        var stagedRemoteWritten = false
        var stagedRemoteToken: String? = null
        var stagedStagePublished = false
        val progressEmitter = ThrottledProgress(spec, if (effectivePriorityIds.isNotEmpty()) "incremental" else "full")

        val rawFull = try {
            scanRunner.scan(
                codeFiles = codeFiles,
                identity = resolvedIdentity,
                catalog = spec.catalog,
                priorityIds = effectivePriorityIds,
                seed = seed,
                onStage = { rawStaged ->
                    if (allowStaged) {
                        handleStageTable(
                            rawStaged = rawStaged,
                            spec = spec,
                            identity = resolvedIdentity,
                            apkId = apkId,
                            startedNanos = startedNanos,
                            reason = reason,
                            onDelivered = { remoteOk, stageToken, stageOk ->
                                if (remoteOk) {
                                    stagedRemoteWritten = true
                                    stagedRemoteToken = stageToken
                                }
                                if (stageOk) stagedStagePublished = true
                            },
                        )
                    }
                },
                onProgress = { done, total -> progressEmitter.emit(done, total) },
            )
        } catch (e: CancellationException) {
            finalizeStagedAbortOnControl(e, spec, resolvedIdentity, verifiedFallback, stagedRemoteWritten, stagedRemoteToken, stagedStagePublished)
            throw e
        } catch (e: InterruptedException) {
            try {
                finalizeStagedAbortOnControl(e, spec, resolvedIdentity, verifiedFallback, stagedRemoteWritten, stagedRemoteToken, stagedStagePublished)
            } finally {
                Thread.currentThread().interrupt()
            }
            throw e
        } catch (t: Exception) {
            finalizeStagedAbort(spec, resolvedIdentity, verifiedFallback, stagedRemoteWritten, stagedRemoteToken, stagedStagePublished, "staged_failed")
            return failedOutcome(startedNanos, t.message ?: t.javaClass.simpleName)
        } catch (t: LinkageError) {
            finalizeStagedAbort(spec, resolvedIdentity, verifiedFallback, stagedRemoteWritten, stagedRemoteToken, stagedStagePublished, "staged_failed")
            return failedOutcome(startedNanos, t.message ?: t.javaClass.simpleName)
        }

        return commitFullScanResult(
            rawFull = rawFull,
            spec = spec,
            identity = resolvedIdentity,
            apkId = apkId,
            mode = mode,
            reason = reason,
            bundled = bundled,
            verifiedFallback = verifiedFallback,
            stagedRemoteWritten = stagedRemoteWritten,
            stagedRemoteToken = stagedRemoteToken,
            stagedStagePublished = stagedStagePublished,
            startedNanos = startedNanos,
        )
    }

    private fun adaptLocked(
        spec: TargetSpec,
        installation: InstalledDexIdentityCache.Installation,
        mode: Mode,
        reason: String,
        scanRunner: (
            codeFiles: List<File>,
            identity: HostCodeIdentity,
            symbols: List<Symbol>,
            onSymbolDone: (Int, Int) -> Unit,
        ) -> SymbolTable,
    ): ScanOutcome {
        val startedNanos = clockNanos()
        val codeFiles = ApkLiteInspector.codeApks(installation.files)
        if (codeFiles.isEmpty()) {
            return failedOutcome(startedNanos, "未找到包含 classes*.dex 的宿主 APK")
        }

        val identityResult = computeIdentityOrFailure(spec, installation, codeFiles, startedNanos)
            ?: return failedOutcome(startedNanos, "计算宿主 DEX 身份失败")
        val (identity, idError) = identityResult
        if (identity == null) {
            return failedOutcome(startedNanos, idError ?: "计算宿主 DEX 身份失败")
        }

        val baseApk = codeFiles.first()
        val apkId = SymbolTable.apkIdentity(baseApk.absolutePath, baseApk.length(), installation.lastUpdateTime)
        val bundled = (spec.bundledTableProvider(identity) ?: localStore.bundled(identity))
            ?.takeIf { !it.isStagedPartial && identity.matches(it) && isStructurallyConsistent(it) }
        val local = localStore.local(identity, spec.catalogFingerprint)
        val verifiedFallback = AdaptPolicy.chooseVerified(identity, local, bundled, spec.catalogFingerprint)
            .table
            ?.takeIf { !it.isStagedPartial && (it.entries.isNotEmpty() || it.multiEntries.isNotEmpty()) }

        // 1. CHECK 模式下优先复用内置表、本机已校验缓存表或远端共享表
        if (mode == Mode.CHECK) {
            tryReuseExisting(spec, identity, local, bundled, startedNanos)?.let { return it }
        }

        // 2. 分阶段优先批（仅当配置了 prioritySymbols 且非 SELF_CHECK 且存在远端/阶段通道时）
        var stagedRemoteWritten = false
        var stagedRemoteToken: String? = null
        var stagedStagePublished = false
        if (mode != Mode.SELF_CHECK && spec.prioritySymbols.isNotEmpty() && (remoteChannel != null || stagePublisher != null)) {
            val knownPriority = filterKnownPriorityIds(spec.catalog, spec.prioritySymbols)
            val plannedStages = if (knownPriority.isEmpty()) emptyList() else {
                StagedAdaptation.plan(spec.catalog, knownPriority)
            }
            val priorityList = if (plannedStages.size >= 2) plannedStages.first() else emptyList()
            if (priorityList.isNotEmpty() && priorityList.size < spec.catalog.symbols.size) {
                try {
                    val stagedEmitter = ThrottledProgress(spec, "priority")
                    val rawStaged = scanRunner(codeFiles, identity, priorityList) { done, total ->
                        stagedEmitter.emit(done, total)
                    }
                    handleStageTable(
                        rawStaged = rawStaged,
                        spec = spec,
                        identity = identity,
                        apkId = apkId,
                        startedNanos = startedNanos,
                        reason = reason,
                        onDelivered = { remoteOk, stageToken, stageOk ->
                            if (remoteOk) {
                                stagedRemoteWritten = true
                                stagedRemoteToken = stageToken
                            }
                            if (stageOk) stagedStagePublished = true
                        },
                    )
                } catch (e: CancellationException) {
                    finalizeStagedAbortOnControl(e, spec, identity, verifiedFallback, stagedRemoteWritten, stagedRemoteToken, stagedStagePublished)
                    throw e
                } catch (e: InterruptedException) {
                    try {
                        finalizeStagedAbortOnControl(e, spec, identity, verifiedFallback, stagedRemoteWritten, stagedRemoteToken, stagedStagePublished)
                    } finally {
                        Thread.currentThread().interrupt()
                    }
                    throw e
                } catch (_: Exception) {
                    // 优先批失败不阻断后续全量扫描
                } catch (_: LinkageError) {
                    // 优先批链接错误不阻断后续全量扫描
                }
            }
        }

        // 3. 全量扫描（严禁把可选 missing 误标为 partial = true）
        val fullEmitter = ThrottledProgress(spec, "full")
        val rawFull = try {
            scanRunner(codeFiles, identity, spec.catalog.symbols) { done, total ->
                fullEmitter.emit(done, total)
            }
        } catch (e: CancellationException) {
            finalizeStagedAbortOnControl(e, spec, identity, verifiedFallback, stagedRemoteWritten, stagedRemoteToken, stagedStagePublished)
            throw e
        } catch (e: InterruptedException) {
            try {
                finalizeStagedAbortOnControl(e, spec, identity, verifiedFallback, stagedRemoteWritten, stagedRemoteToken, stagedStagePublished)
            } finally {
                Thread.currentThread().interrupt()
            }
            throw e
        } catch (t: Exception) {
            finalizeStagedAbort(spec, identity, verifiedFallback, stagedRemoteWritten, stagedRemoteToken, stagedStagePublished, "staged_failed")
            return failedOutcome(startedNanos, t.message ?: t.javaClass.simpleName)
        } catch (t: LinkageError) {
            finalizeStagedAbort(spec, identity, verifiedFallback, stagedRemoteWritten, stagedRemoteToken, stagedStagePublished, "staged_failed")
            return failedOutcome(startedNanos, t.message ?: t.javaClass.simpleName)
        }

        return commitFullScanResult(
            rawFull = rawFull,
            spec = spec,
            identity = identity,
            apkId = apkId,
            mode = mode,
            reason = reason,
            bundled = bundled,
            verifiedFallback = verifiedFallback,
            stagedRemoteWritten = stagedRemoteWritten,
            stagedRemoteToken = stagedRemoteToken,
            stagedStagePublished = stagedStagePublished,
            startedNanos = startedNanos,
        )
    }

    private fun computeIdentityOrFailure(
        spec: TargetSpec,
        installation: InstalledDexIdentityCache.Installation,
        codeFiles: List<File>,
        startedNanos: Long,
    ): Pair<HostCodeIdentity?, String?>? {
        val _ = startedNanos
        return try {
            val id = identityCache.current(spec.packageName)
                ?: HostCodeIdentity(
                    packageName = spec.packageName,
                    versionCode = installation.versionCode,
                    dexSha256 = io.github.wzgrx.dexadapt.resolve.DexDigest.of(codeFiles),
                )
            id to null
        } catch (e: CancellationException) {
            throw e
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            throw e
        } catch (t: Exception) {
            null to "计算宿主 DEX 身份失败：${t.message ?: t.javaClass.simpleName}"
        } catch (t: LinkageError) {
            null to "计算宿主 DEX 身份失败：${t.message ?: t.javaClass.simpleName}"
        }
    }

    private fun tryReuseExisting(
        spec: TargetSpec,
        identity: HostCodeIdentity,
        local: SymbolTable?,
        bundled: SymbolTable?,
        startedNanos: Long,
    ): ScanOutcome? {
        val choice = AdaptPolicy.chooseVerified(identity, local, bundled, spec.catalogFingerprint)
        val chosenTable = choice.table
        if (chosenTable != null && !choice.needsAdaptation) {
            val chosen = ensureDeliveryMetadata(chosenTable, spec, identity, keepToken = tokenGenerator())
            SymbolTableValidator.requireComplete(chosen, identity, spec.catalogFingerprint)
            val published = syncRemoteQuietly(spec, identity, chosen)
            if (canPublishStage(published)) {
                val _ = publishStageQuietly(spec, identity, partial = false)
            }
            return ScanOutcome(
                status = UpgradeCoordinator.Outcome.REUSED,
                table = chosen,
                publishedRemote = published,
                elapsedMs = elapsedMsSince(startedNanos),
            )
        }
        val shared = spec.sharedTableFetcher?.let { fetcher ->
            try {
                fetcher(identity)?.takeIf {
                    !it.isStagedPartial &&
                        isStructurallyConsistent(it) &&
                        it.catalog == spec.catalogFingerprint &&
                        identity.matches(it) &&
                        (it.entries.isNotEmpty() || it.multiEntries.isNotEmpty())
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
        if (shared != null) {
            val normalized = shared.copy(
                packageName = spec.packageName,
                partial = false,
                staged = false,
                recoveryToken = tokenGenerator(),
            )
            SymbolTableValidator.requireComplete(normalized, identity, spec.catalogFingerprint)
            localStore.save(identity, normalized)
            val published = syncRemoteQuietly(spec, identity, normalized)
            if (canPublishStage(published)) {
                val _ = publishStageQuietly(spec, identity, partial = false)
            }
            return ScanOutcome(
                status = UpgradeCoordinator.Outcome.REUSED,
                table = normalized,
                publishedRemote = published,
                elapsedMs = elapsedMsSince(startedNanos),
            )
        }
        return null
    }

    private fun handleStageTable(
        rawStaged: SymbolTable,
        spec: TargetSpec,
        identity: HostCodeIdentity,
        apkId: String,
        startedNanos: Long,
        reason: String,
        onDelivered: (remoteWritten: Boolean, stageToken: String?, stagePublished: Boolean) -> Unit,
    ) {
        // 盖章前独立验证原始扫描结果的身份与结构一致性（DA20-08）
        requireRawScanTableValid(rawStaged, identity, spec)
        val stageToken = tokenGenerator()
        val stagedStamped = AdaptPolicy.stamp(
            table = rawStaged.copy(
                packageName = spec.packageName,
                partial = true,
                staged = true,
                recoveryToken = stageToken,
            ),
            catalog = spec.catalogFingerprint,
            module = spec.moduleVersion,
            apkIdentity = apkId,
            seconds = elapsedMsSince(startedNanos) / 1000L,
            reason = "$reason:staged",
            now = clockMs(),
        )
        SymbolTableValidator.requireStaged(stagedStamped, identity, spec.catalogFingerprint)
        // 分阶段半成品绝不写入本地完整表缓存；每次外部副作用成功后立即分步登记，防止后续取消导致误判未写入
        if (stagedStamped.entries.isNotEmpty() || stagedStamped.multiEntries.isNotEmpty()) {
            val synced = syncRemoteQuietly(spec, identity, stagedStamped, cleanStale = false)
            if (synced) {
                onDelivered(true, stageToken, false)
            }
            if (canPublishStage(synced)) {
                val publishedStage = publishStageQuietly(spec, identity, partial = true)
                if (publishedStage) {
                    onDelivered(false, null, true)
                }
            }
        }
    }

    private fun commitFullScanResult(
        rawFull: SymbolTable,
        spec: TargetSpec,
        identity: HostCodeIdentity,
        apkId: String,
        mode: Mode,
        reason: String,
        bundled: SymbolTable?,
        verifiedFallback: SymbolTable?,
        stagedRemoteWritten: Boolean,
        stagedRemoteToken: String?,
        stagedStagePublished: Boolean,
        startedNanos: Long,
    ): ScanOutcome {
        try {
            requireRawScanTableValid(rawFull, identity, spec)
            require(!rawFull.isStagedPartial) {
                "完整扫描结果不得为分阶段半成品表（partial=${rawFull.partial}, staged=${rawFull.staged}）"
            }
        } catch (e: IllegalArgumentException) {
            finalizeStagedAbort(spec, identity, verifiedFallback, stagedRemoteWritten, stagedRemoteToken, stagedStagePublished, "staged_failed")
            return failedOutcome(startedNanos, e.message ?: "invalid_scan_table")
        }

        if (mode != Mode.SELF_CHECK && rawFull.entries.isEmpty() && rawFull.multiEntries.isEmpty()) {
            finalizeStagedAbort(spec, identity, verifiedFallback, stagedRemoteWritten, stagedRemoteToken, stagedStagePublished, "staged_failed")
            return failedOutcome(startedNanos, "empty_resolved_table")
        }

        try {
            requireCatalogCoverage(rawFull, spec.catalog)
        } catch (e: IllegalArgumentException) {
            finalizeStagedAbort(spec, identity, verifiedFallback, stagedRemoteWritten, stagedRemoteToken, stagedStagePublished, "staged_failed")
            return failedOutcome(startedNanos, e.message ?: "incomplete_catalog_coverage")
        }

        val elapsedMs = elapsedMsSince(startedNanos)
        val deliveryToken = tokenGenerator()
        val stampedLocal = AdaptPolicy.stamp(
            table = rawFull.copy(
                packageName = spec.packageName,
                partial = false,
                staged = false,
                recoveryToken = deliveryToken,
            ),
            catalog = spec.catalogFingerprint,
            module = spec.moduleVersion,
            apkIdentity = apkId,
            seconds = elapsedMs / 1000L,
            reason = reason,
            now = clockMs(),
        )
        try {
            SymbolTableValidator.requireComplete(stampedLocal, identity, spec.catalogFingerprint)
        } catch (e: IllegalArgumentException) {
            finalizeStagedAbort(spec, identity, verifiedFallback, stagedRemoteWritten, stagedRemoteToken, stagedStagePublished, "staged_failed")
            return failedOutcome(startedNanos, e.message ?: "invalid_complete_table")
        }

        if (mode == Mode.SELF_CHECK) {
            val checkRes = bundled?.let { AdaptPolicy.compare(it, stampedLocal, elapsedMs / 1000L) }
            return ScanOutcome(
                status = UpgradeCoordinator.Outcome.SCANNED,
                table = stampedLocal,
                publishedRemote = false,
                elapsedMs = elapsedMs,
                selfCheck = checkRes,
            )
        }

        val finalDelivery = if (bundled != null && AdaptPolicy.equivalentDelivery(bundled, stampedLocal)) {
            ensureDeliveryMetadata(bundled, spec, identity, keepToken = deliveryToken)
        } else {
            stampedLocal
        }
        SymbolTableValidator.requireComplete(finalDelivery, identity, spec.catalogFingerprint)

        if (finalDelivery.entries.isEmpty() && finalDelivery.multiEntries.isEmpty()) {
            finalizeStagedAbort(spec, identity, verifiedFallback, stagedRemoteWritten, stagedRemoteToken, stagedStagePublished, "staged_failed")
            return failedOutcome(startedNanos, "empty_resolved_table")
        }

        var localCompleteCommitted = false
        var remoteCompleteCommitted = false
        val published = try {
            localStore.save(identity, finalDelivery)
            localCompleteCommitted = true

            val synced = syncRemoteQuietly(spec, identity, finalDelivery)
            if (synced) {
                remoteCompleteCommitted = true
            }
            if (canPublishStage(synced)) {
                val completeNoticePublished = publishStageQuietly(spec, identity, partial = false)
                if (!completeNoticePublished && stagedStagePublished) {
                    stagePublisher?.clearLatest(identity.packageName)
                }
            } else if (stagedRemoteWritten || stagedStagePublished) {
                if (stagedRemoteWritten) {
                    val _ = deleteStagedRemoteQuietly(spec, identity, stagedRemoteToken)
                }
                if (stagedStagePublished) {
                    stagePublisher?.clearLatest(identity.packageName)
                }
            }
            synced
        } catch (e: CancellationException) {
            finalizeFullDeliveryAbortOnControl(
                cause = e,
                spec = spec,
                identity = identity,
                fallbackComplete = verifiedFallback,
                stagedRemoteWritten = stagedRemoteWritten,
                stagedRemoteToken = stagedRemoteToken,
                stagedStagePublished = stagedStagePublished,
                localCompleteCommitted = localCompleteCommitted,
                remoteCompleteCommitted = remoteCompleteCommitted,
            )
            throw e
        } catch (e: InterruptedException) {
            try {
                finalizeFullDeliveryAbortOnControl(
                    cause = e,
                    spec = spec,
                    identity = identity,
                    fallbackComplete = verifiedFallback,
                    stagedRemoteWritten = stagedRemoteWritten,
                    stagedRemoteToken = stagedRemoteToken,
                    stagedStagePublished = stagedStagePublished,
                    localCompleteCommitted = localCompleteCommitted,
                    remoteCompleteCommitted = remoteCompleteCommitted,
                )
            } finally {
                Thread.currentThread().interrupt()
            }
            throw e
        } catch (t: Exception) {
            if (!localCompleteCommitted) {
                finalizeStagedAbort(spec, identity, verifiedFallback, stagedRemoteWritten, stagedRemoteToken, stagedStagePublished, "staged_failed")
                return failedOutcome(startedNanos, "local_save_failed:${t.message ?: t.javaClass.simpleName}")
            }
            if (!remoteCompleteCommitted && stagedRemoteWritten) {
                val _ = deleteStagedRemoteQuietly(spec, identity, stagedRemoteToken)
            }
            if (stagedStagePublished) {
                stagePublisher?.clearLatest(identity.packageName)
            }
            remoteCompleteCommitted
        } catch (t: LinkageError) {
            if (!localCompleteCommitted) {
                finalizeStagedAbort(spec, identity, verifiedFallback, stagedRemoteWritten, stagedRemoteToken, stagedStagePublished, "staged_failed")
                return failedOutcome(startedNanos, "local_save_failed:${t.message ?: t.javaClass.simpleName}")
            }
            if (!remoteCompleteCommitted && stagedRemoteWritten) {
                val _ = deleteStagedRemoteQuietly(spec, identity, stagedRemoteToken)
            }
            if (stagedStagePublished) {
                stagePublisher?.clearLatest(identity.packageName)
            }
            remoteCompleteCommitted
        }

        return ScanOutcome(
            status = UpgradeCoordinator.Outcome.SCANNED,
            table = finalDelivery,
            publishedRemote = published,
            elapsedMs = elapsedMsSince(startedNanos),
        )
    }

    /** O(P + N) 预建目录符号 ID 集合过滤优先 ID（DA20-11 E）。 */
    private fun filterKnownPriorityIds(catalog: Catalog, prioritySymbols: Set<String>): Set<String> {
        val knownIds = HashSet<String>(catalog.symbols.size + catalog.multiSymbols.size)
        for (s in catalog.symbols) knownIds.add(s.id)
        for (ms in catalog.multiSymbols) knownIds.add(ms.id)
        return prioritySymbols.filterTo(LinkedHashSet()) { it in knownIds }
    }

    /** 盖章前独立核验扫描表自身结构与目标包名/版本/DEX 身份一致，防止错误身份被 copy() 静默覆写。 */
    private fun requireRawScanTableValid(raw: SymbolTable, identity: HostCodeIdentity, spec: TargetSpec) {
        SymbolTableValidator.requireConsistent(raw)
        require(raw.versionCode == identity.versionCode && raw.dexSha256 == identity.dexSha256) {
            "扫描结果版本或 DEX 身份不匹配"
        }
        require(raw.packageName.isEmpty() || raw.packageName == identity.packageName) {
            "扫描结果宿主包名不匹配：${raw.packageName} != ${identity.packageName}"
        }
        require(raw.catalog.isEmpty() || raw.catalog == spec.catalogFingerprint) {
            "扫描结果目录指纹不匹配：${raw.catalog} != ${spec.catalogFingerprint}"
        }
    }

    /** 校验完整扫描结果必须按最终公开表语义完整覆盖目录中的全部公开单目标与多命中符号，并排除内部符号及类别错放。 */
    private fun requireCatalogCoverage(raw: SymbolTable, catalog: Catalog) {
        val absentSet = raw.absent.toHashSet()
        for (sym in catalog.symbols) {
            if (sym.internal) {
                require(
                    sym.id !in raw.entries &&
                        sym.id !in raw.multiEntries &&
                        sym.id !in raw.missing &&
                        sym.id !in absentSet,
                ) {
                    "完整扫描结果不得包含内部符号：${sym.id}"
                }
                continue
            }
            require(sym.id !in raw.multiEntries) {
                "完整扫描结果单目标符号误入多命中映射：${sym.id}"
            }
            val covered = (sym.id in raw.entries) || (sym.id in raw.missing) || (sym.id in absentSet)
            require(covered) {
                "完整扫描结果未覆盖目录公开符号：${sym.id}"
            }
        }
        for (ms in catalog.multiSymbols) {
            require(ms.id !in raw.entries) {
                "完整扫描结果多命中符号误入单目标映射：${ms.id}"
            }
            val covered = (ms.id in raw.multiEntries) || (ms.id in raw.missing) || (ms.id in absentSet)
            require(covered) {
                "完整扫描结果未覆盖目录多命中符号：${ms.id}"
            }
        }
    }

    private fun isStructurallyConsistent(table: SymbolTable): Boolean = try {
        SymbolTableValidator.requireConsistent(table)
        true
    } catch (_: IllegalArgumentException) {
        false
    }

    private fun failedOutcome(startedNanos: Long, rawError: String): ScanOutcome = ScanOutcome(
        status = UpgradeCoordinator.Outcome.FAILED,
        table = null,
        publishedRemote = false,
        elapsedMs = elapsedMsSince(startedNanos),
        error = DiagnosticSanitizer.redact(rawError, maxChars = 256, preserveLineBreaks = false),
    )

    /** 统一阶段发布提交条件：未配置远端通道时直接允许发布，配置了远端通道时必须以远端同步成功为前提。 */
    private fun canPublishStage(publishedRemote: Boolean): Boolean =
        remoteChannel == null || publishedRemote

    /** 优先批已交付但全量扫描失败或取消时的收尾逻辑：有已验证完整回退表则恢复远端并结束优先批态，恢复失败或无回退表时按本轮 token 条件清理远端半成品并清除滞留 partial 通知。 */
    private fun finalizeStagedAbort(
        spec: TargetSpec,
        identity: HostCodeIdentity,
        fallbackComplete: SymbolTable?,
        stagedRemoteWritten: Boolean,
        stagedRemoteToken: String?,
        stagedStagePublished: Boolean,
        stageLabel: String,
    ) {
        if (!stagedRemoteWritten && !stagedStagePublished) return
        if (fallbackComplete != null) {
            val restoredTable = ensureDeliveryMetadata(
                table = fallbackComplete,
                spec = spec,
                identity = identity,
                keepToken = fallbackComplete.recoveryToken.ifEmpty { tokenGenerator() },
            )
            val restored = if (stagedRemoteWritten) {
                syncRemoteQuietly(spec, identity, restoredTable, cleanStale = false)
            } else {
                false
            }
            if (stagedRemoteWritten && !restored) {
                val _ = deleteStagedRemoteQuietly(spec, identity, stagedRemoteToken)
            }
            if (stagedStagePublished) {
                val noticePublished = if (canPublishStage(restored)) {
                    publishStageQuietly(spec, identity, partial = false)
                } else {
                    false
                }
                if (!noticePublished) {
                    stagePublisher?.clearLatest(identity.packageName)
                }
            }
        } else {
            if (stagedRemoteWritten) {
                val _ = deleteStagedRemoteQuietly(spec, identity, stagedRemoteToken)
            }
            if (stagedStagePublished) {
                stagePublisher?.clearLatest(identity.packageName)
            }
        }
        emitProgressQuietly(ProgressEvent(spec.targetId, spec.packageName, stageLabel, 0, 0))
    }

    /** 完整提交阶段发生取消/中断时，依据实际提交状态精确收尾：绝不误删已提交的完整远端表，同时条件清理本轮悬空阶段表与阶段通知。 */
    private fun finalizeFullDeliveryAbortOnControl(
        cause: Throwable,
        spec: TargetSpec,
        identity: HostCodeIdentity,
        fallbackComplete: SymbolTable?,
        stagedRemoteWritten: Boolean,
        stagedRemoteToken: String?,
        stagedStagePublished: Boolean,
        localCompleteCommitted: Boolean,
        remoteCompleteCommitted: Boolean,
    ) {
        if (!localCompleteCommitted) {
            finalizeStagedAbortOnControl(
                cause = cause,
                spec = spec,
                identity = identity,
                fallbackComplete = fallbackComplete,
                stagedRemoteWritten = stagedRemoteWritten,
                stagedRemoteToken = stagedRemoteToken,
                stagedStagePublished = stagedStagePublished,
            )
            return
        }
        if (!stagedRemoteWritten && !stagedStagePublished) return
        try {
            if (!remoteCompleteCommitted && stagedRemoteWritten) {
                val _ = deleteStagedRemoteQuietly(spec, identity, stagedRemoteToken)
            }
            if (stagedStagePublished) {
                stagePublisher?.clearLatest(identity.packageName)
            }
            emitProgressQuietly(ProgressEvent(spec.targetId, spec.packageName, "staged_cancelled", 0, 0))
        } catch (vm: VirtualMachineError) {
            throw vm
        } catch (cleanupErr: Throwable) {
            if (cleanupErr !== cause) {
                try {
                    cause.addSuppressed(cleanupErr)
                } catch (_: Throwable) {
                }
            }
        }
    }

    private fun finalizeStagedAbortOnControl(
        cause: Throwable,
        spec: TargetSpec,
        identity: HostCodeIdentity,
        fallbackComplete: SymbolTable?,
        stagedRemoteWritten: Boolean,
        stagedRemoteToken: String?,
        stagedStagePublished: Boolean,
    ) {
        try {
            finalizeStagedAbort(
                spec = spec,
                identity = identity,
                fallbackComplete = fallbackComplete,
                stagedRemoteWritten = stagedRemoteWritten,
                stagedRemoteToken = stagedRemoteToken,
                stagedStagePublished = stagedStagePublished,
                stageLabel = "staged_cancelled",
            )
        } catch (vm: VirtualMachineError) {
            throw vm
        } catch (cleanupErr: Throwable) {
            if (cleanupErr !== cause) {
                try {
                    cause.addSuppressed(cleanupErr)
                } catch (_: Throwable) {
                }
            }
        }
    }

    private fun deleteStagedRemoteQuietly(
        spec: TargetSpec,
        identity: HostCodeIdentity,
        expectedStageToken: String?,
    ): Boolean {
        val channel = remoteChannel ?: return false
        return try {
            channel.deleteStagedIfMatches(
                identity = identity,
                channel = spec.channel,
                expectedRecoveryToken = expectedStageToken,
            )
        } catch (e: CancellationException) {
            throw e
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            throw e
        } catch (_: Exception) {
            false
        } catch (_: LinkageError) {
            false
        }
    }

    private fun emitProgressQuietly(event: ProgressEvent) {
        try {
            onProgress(event)
        } catch (e: CancellationException) {
            throw e
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            throw e
        } catch (_: Exception) {
            // 进度回调异常不中断收尾流程
        } catch (_: LinkageError) {
        }
    }

    private fun ensureDeliveryMetadata(
        table: SymbolTable,
        spec: TargetSpec,
        identity: HostCodeIdentity,
        keepToken: String,
    ): SymbolTable = table.copy(
        packageName = table.packageName.ifEmpty { identity.packageName },
        catalog = table.catalog.ifEmpty { spec.catalogFingerprint },
        partial = false,
        staged = false,
        recoveryToken = keepToken.ifEmpty { table.recoveryToken },
    )

    private fun syncRemoteQuietly(
        spec: TargetSpec,
        identity: HostCodeIdentity,
        table: SymbolTable,
        cleanStale: Boolean = true,
    ): Boolean {
        val channel = remoteChannel ?: return false
        return try {
            val res = channel.syncTable(
                identity = identity,
                table = table,
                channel = spec.channel,
                cleanStaleForScope = cleanStale,
            )
            res.written || res.skippedEquivalent
        } catch (e: CancellationException) {
            throw e
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            throw e
        } catch (_: Exception) {
            false
        } catch (_: LinkageError) {
            false
        }
    }

    private fun publishStageQuietly(spec: TargetSpec, identity: HostCodeIdentity, partial: Boolean): Boolean {
        val publisher = stagePublisher ?: return false
        return try {
            publisher.publish(
                pkg = identity.packageName,
                version = identity.versionCode,
                digest = identity.dexSha256,
                catalog = spec.catalogFingerprint,
                partial = partial,
                at = clockNanos(),
            )
            true
        } catch (e: CancellationException) {
            throw e
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            throw e
        } catch (_: Exception) {
            // 阶段广播异常时清理可能残留的 partial 或未送达通知状态，不影响主落盘结果
            publisher.clearLatest(identity.packageName)
            false
        } catch (_: LinkageError) {
            publisher.clearLatest(identity.packageName)
            false
        }
    }

    private fun elapsedMsSince(startedNanos: Long): Long =
        ((clockNanos() - startedNanos) / 1_000_000L).coerceAtLeast(0L)

    private inner class ThrottledProgress(
        private val spec: TargetSpec,
        private val stage: String,
    ) {
        private var lastDone = -1
        private var lastEmitNanos = Long.MIN_VALUE

        fun emit(done: Int, total: Int) {
            val now = clockNanos()
            val isEdge = done <= 1 || done >= total
            val stepHit = lastDone < 0 || done - lastDone >= progressMinStep
            val timeHit = lastEmitNanos == Long.MIN_VALUE || (now - lastEmitNanos) >= progressMinIntervalMs * 1_000_000L
            if (!isEdge && !stepHit && !timeHit) return
            lastDone = done
            lastEmitNanos = now
            emitProgressQuietly(ProgressEvent(spec.targetId, spec.packageName, stage, done, total))
        }
    }

    companion object {
        const val DEFAULT_PROGRESS_MIN_STEP: Int = 40
        const val DEFAULT_PROGRESS_MIN_INTERVAL_MS: Long = 300L
    }
}
