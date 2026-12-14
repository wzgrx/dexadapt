package io.github.wzgrx.dexadapt.android

import io.github.wzgrx.dexadapt.Catalog
import io.github.wzgrx.dexadapt.Symbol
import io.github.wzgrx.dexadapt.SymbolTable
import io.github.wzgrx.dexadapt.apk.ApkLiteInspector
import io.github.wzgrx.dexadapt.isStagedPartial
import io.github.wzgrx.dexadapt.runtime.AdaptPolicy
import io.github.wzgrx.dexadapt.runtime.AdaptationStore
import io.github.wzgrx.dexadapt.runtime.HostCodeIdentity
import io.github.wzgrx.dexadapt.runtime.InstalledDexIdentityCache
import io.github.wzgrx.dexadapt.runtime.UpgradeCoordinator
import java.io.File
import java.util.UUID
import java.util.concurrent.CancellationException
import java.util.concurrent.ConcurrentHashMap

/**
 * 模块 App 侧通用单包/多包高层适配编排状态机（零 WorkManager / UI 强耦合）：
 * - 按宿主包名执行同包串行互斥（single-flight），防止多触发器并发重扫；
 * - 统一串联 [InstalledDexIdentityCache] 摘要核验 → 内置表 / 共享表 / 本机缓存表核对 →
 *   优先批 `staged = true` 通知（不污染磁盘缓存）→ 全量扫描（`staged = false, partial = false`，允许可选符号缺失）
 *   → `canonicalDelivery` 等价内置交付切换（退出观察模式同时保留 `recoveryToken`）→ 原子落盘与 [RemoteFileTableChannel] / [StageChannel.Publisher] 交付；
 * - 内置进度回调默认节流（每 40 个符号或 300ms 发射一次，首尾必达）。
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

    private val packageLocks = ConcurrentHashMap<String, Any>()

    /**
     * 按包名串行互斥执行适配决策与扫描交付：
     * - [scanRunner] 仅在需要执行实际扫描时调用，由调用方接入桌面/移动端 DexKit 引擎；
     * - 完整扫描产出的表严格设置 `staged = false, partial = false`（绝不因可选 `missing` 误标 `partial = true`）。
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
    ): ScanOutcome {
        val lock = packageLocks.computeIfAbsent(spec.packageName) { Any() }
        return synchronized(lock) {
            adaptLocked(spec, installation, mode, reason, scanRunner)
        }
    }

    /** 与宿主重连或远程通道就绪时，将已校验的最新表补同步至 [remoteChannel] 并自动清理同目标过期版本表。 */
    fun resyncRemote(spec: TargetSpec, activeIdentity: HostCodeIdentity): Boolean {
        val channel = remoteChannel ?: return false
        val lock = packageLocks.computeIfAbsent(spec.packageName) { Any() }
        return synchronized(lock) {
            val bundled = spec.bundledTableProvider(activeIdentity)
                ?: localStore.bundled(activeIdentity)
            val local = localStore.local(activeIdentity, spec.catalogFingerprint)
            val choice = AdaptPolicy.chooseVerified(activeIdentity, local, bundled, spec.catalogFingerprint)
            val chosen = choice.table ?: return@synchronized false
            val withMeta = ensureDeliveryMetadata(chosen, spec, activeIdentity, keepToken = chosen.recoveryToken)
            try {
                val res = channel.syncTable(
                    identity = activeIdentity,
                    table = withMeta,
                    channel = spec.channel,
                    cleanStaleForScope = true,
                )
                res.written || res.skippedEquivalent
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                false
            } catch (_: LinkageError) {
                false
            }
        }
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
            return ScanOutcome(
                status = UpgradeCoordinator.Outcome.FAILED,
                table = null,
                publishedRemote = false,
                elapsedMs = elapsedMsSince(startedNanos),
                error = "未找到包含 classes*.dex 的宿主 APK",
            )
        }

        val identity = try {
            identityCache.current(spec.packageName)
                ?: HostCodeIdentity(
                    packageName = spec.packageName,
                    versionCode = installation.versionCode,
                    dexSha256 = io.github.wzgrx.dexadapt.resolve.DexDigest.of(codeFiles),
                )
        } catch (e: CancellationException) {
            throw e
        } catch (t: Exception) {
            return ScanOutcome(
                status = UpgradeCoordinator.Outcome.FAILED,
                table = null,
                publishedRemote = false,
                elapsedMs = elapsedMsSince(startedNanos),
                error = "计算宿主 DEX 身份失败：${t.message ?: t.javaClass.simpleName}",
            )
        } catch (t: LinkageError) {
            return ScanOutcome(
                status = UpgradeCoordinator.Outcome.FAILED,
                table = null,
                publishedRemote = false,
                elapsedMs = elapsedMsSince(startedNanos),
                error = "计算宿主 DEX 身份失败：${t.message ?: t.javaClass.simpleName}",
            )
        }

        val baseApk = codeFiles.first()
        val apkId = SymbolTable.apkIdentity(baseApk.absolutePath, baseApk.length(), installation.lastUpdateTime)
        val bundled = (spec.bundledTableProvider(identity) ?: localStore.bundled(identity))
            ?.takeIf { !it.isStagedPartial && identity.matches(it) }
        val local = localStore.local(identity, spec.catalogFingerprint)
        val verifiedFallback = AdaptPolicy.chooseVerified(identity, local, bundled, spec.catalogFingerprint)
            .table
            ?.takeIf { !it.isStagedPartial && (it.entries.isNotEmpty() || it.multiEntries.isNotEmpty()) }

        // 1. CHECK 模式下优先复用内置表、本机已校验缓存表或远端共享表
        if (mode == Mode.CHECK) {
            val choice = AdaptPolicy.chooseVerified(identity, local, bundled, spec.catalogFingerprint)
            val chosenTable = choice.table
            if (chosenTable != null && !choice.needsAdaptation) {
                val chosen = ensureDeliveryMetadata(chosenTable, spec, identity, keepToken = tokenGenerator())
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
                            it.catalog == spec.catalogFingerprint &&
                            identity.matches(it) &&
                            (it.entries.isNotEmpty() || it.multiEntries.isNotEmpty())
                    }
                } catch (e: CancellationException) {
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
        }

        // 2. 分阶段优先批（仅当配置了 prioritySymbols 且非 SELF_CHECK 且存在远端/阶段通道时）
        var stagedRemoteWritten = false
        var stagedStagePublished = false
        if (mode != Mode.SELF_CHECK && spec.prioritySymbols.isNotEmpty() && (remoteChannel != null || stagePublisher != null)) {
            val knownPriority = spec.prioritySymbols.filterTo(LinkedHashSet()) { id ->
                spec.catalog.symbols.any { it.id == id } || spec.catalog.multiSymbols.any { it.id == id }
            }
            val plannedStages = if (knownPriority.isEmpty()) emptyList() else {
                io.github.wzgrx.dexadapt.runtime.StagedAdaptation.plan(spec.catalog, knownPriority)
            }
            val priorityList = if (plannedStages.size >= 2) plannedStages.first() else emptyList()
            if (priorityList.isNotEmpty() && priorityList.size < spec.catalog.symbols.size) {
                try {
                    val stagedEmitter = ThrottledProgress(spec, "priority")
                    val rawStaged = scanRunner(codeFiles, identity, priorityList) { done, total ->
                        stagedEmitter.emit(done, total)
                    }
                    val stagedStamped = AdaptPolicy.stamp(
                        table = rawStaged.copy(
                            packageName = spec.packageName,
                            partial = true,
                            staged = true,
                            recoveryToken = tokenGenerator(),
                        ),
                        catalog = spec.catalogFingerprint,
                        module = spec.moduleVersion,
                        apkIdentity = apkId,
                        seconds = elapsedMsSince(startedNanos) / 1000L,
                        reason = "$reason:staged",
                        now = clockMs(),
                    )
                    // 分阶段半成品仅在非空且远端交付成功（或未配置远端通道）时发给在运宿主，绝不写入本地持久缓存
                    if (stagedStamped.entries.isNotEmpty() || stagedStamped.multiEntries.isNotEmpty()) {
                        val synced = syncRemoteQuietly(spec, identity, stagedStamped, cleanStale = false)
                        stagedRemoteWritten = synced
                        if (canPublishStage(synced)) {
                            stagedStagePublished = publishStageQuietly(spec, identity, partial = true)
                        }
                    }
                } catch (e: CancellationException) {
                    finalizeStagedAbortOnCancel(
                        cause = e,
                        spec = spec,
                        identity = identity,
                        fallbackComplete = verifiedFallback,
                        stagedRemoteWritten = stagedRemoteWritten,
                        stagedStagePublished = stagedStagePublished,
                    )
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
            finalizeStagedAbortOnCancel(
                cause = e,
                spec = spec,
                identity = identity,
                fallbackComplete = verifiedFallback,
                stagedRemoteWritten = stagedRemoteWritten,
                stagedStagePublished = stagedStagePublished,
            )
            throw e
        } catch (t: Exception) {
            finalizeStagedAbort(
                spec = spec,
                identity = identity,
                fallbackComplete = verifiedFallback,
                stagedRemoteWritten = stagedRemoteWritten,
                stagedStagePublished = stagedStagePublished,
                stageLabel = "staged_failed",
            )
            return ScanOutcome(
                status = UpgradeCoordinator.Outcome.FAILED,
                table = null,
                publishedRemote = false,
                elapsedMs = elapsedMsSince(startedNanos),
                error = t.message ?: t.javaClass.simpleName,
            )
        } catch (t: LinkageError) {
            finalizeStagedAbort(
                spec = spec,
                identity = identity,
                fallbackComplete = verifiedFallback,
                stagedRemoteWritten = stagedRemoteWritten,
                stagedStagePublished = stagedStagePublished,
                stageLabel = "staged_failed",
            )
            return ScanOutcome(
                status = UpgradeCoordinator.Outcome.FAILED,
                table = null,
                publishedRemote = false,
                elapsedMs = elapsedMsSince(startedNanos),
                error = t.message ?: t.javaClass.simpleName,
            )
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

        // 若全量扫描结果与内置表完全等价，切回规范内置交付以退出观察模式，同时保留本次 recoveryToken
        val finalDelivery = if (bundled != null && AdaptPolicy.equivalentDelivery(bundled, stampedLocal)) {
            ensureDeliveryMetadata(bundled, spec, identity, keepToken = deliveryToken)
        } else {
            stampedLocal
        }

        // 空表严格进入失败路径（与 HostDexKitAdaptEngine 一致）：不落盘、不远端交付、不发 partial = false，并收尾已发优先批
        if (finalDelivery.entries.isEmpty() && finalDelivery.multiEntries.isEmpty()) {
            finalizeStagedAbort(
                spec = spec,
                identity = identity,
                fallbackComplete = verifiedFallback,
                stagedRemoteWritten = stagedRemoteWritten,
                stagedStagePublished = stagedStagePublished,
                stageLabel = "staged_failed",
            )
            return ScanOutcome(
                status = UpgradeCoordinator.Outcome.FAILED,
                table = null,
                publishedRemote = false,
                elapsedMs = elapsedMsSince(startedNanos),
                error = "empty_resolved_table",
            )
        }

        try {
            localStore.save(identity, finalDelivery)
        } catch (e: CancellationException) {
            finalizeStagedAbortOnCancel(
                cause = e,
                spec = spec,
                identity = identity,
                fallbackComplete = verifiedFallback,
                stagedRemoteWritten = stagedRemoteWritten,
                stagedStagePublished = stagedStagePublished,
            )
            throw e
        } catch (t: Exception) {
            finalizeStagedAbort(
                spec = spec,
                identity = identity,
                fallbackComplete = verifiedFallback,
                stagedRemoteWritten = stagedRemoteWritten,
                stagedStagePublished = stagedStagePublished,
                stageLabel = "staged_failed",
            )
            return ScanOutcome(
                status = UpgradeCoordinator.Outcome.FAILED,
                table = null,
                publishedRemote = false,
                elapsedMs = elapsedMsSince(startedNanos),
                error = "local_save_failed:${t.message ?: t.javaClass.simpleName}",
            )
        } catch (t: LinkageError) {
            finalizeStagedAbort(
                spec = spec,
                identity = identity,
                fallbackComplete = verifiedFallback,
                stagedRemoteWritten = stagedRemoteWritten,
                stagedStagePublished = stagedStagePublished,
                stageLabel = "staged_failed",
            )
            return ScanOutcome(
                status = UpgradeCoordinator.Outcome.FAILED,
                table = null,
                publishedRemote = false,
                elapsedMs = elapsedMsSince(startedNanos),
                error = "local_save_failed:${t.message ?: t.javaClass.simpleName}",
            )
        }

        val published = syncRemoteQuietly(spec, identity, finalDelivery)
        if (canPublishStage(published)) {
            val _ = publishStageQuietly(spec, identity, partial = false)
        } else if (stagedRemoteWritten || stagedStagePublished) {
            // 远端完整交付失败时绝不发布完成事件；同时清理优先批残留的远端半成品与阶段缓存，避免宿主长期滞留优先批态
            if (stagedRemoteWritten) {
                val _ = deleteRemoteQuietly(spec, identity)
            }
            if (stagedStagePublished) {
                stagePublisher?.clearLatest(identity.packageName)
            }
        }

        return ScanOutcome(
            status = UpgradeCoordinator.Outcome.SCANNED,
            table = finalDelivery,
            publishedRemote = published,
            elapsedMs = elapsedMsSince(startedNanos),
        )
    }

    /** 统一阶段发布提交条件：未配置远端通道时直接允许发布，配置了远端通道时必须以远端同步成功为前提。 */
    private fun canPublishStage(publishedRemote: Boolean): Boolean =
        remoteChannel == null || publishedRemote

    /** 优先批已交付但全量扫描失败或取消时的收尾逻辑：有已验证完整回退表则恢复远端并结束优先批态，否则清理悬空半成品与阶段缓存。 */
    private fun finalizeStagedAbort(
        spec: TargetSpec,
        identity: HostCodeIdentity,
        fallbackComplete: SymbolTable?,
        stagedRemoteWritten: Boolean,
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
            if (stagedStagePublished) {
                if (canPublishStage(restored)) {
                    val _ = publishStageQuietly(spec, identity, partial = false)
                } else {
                    stagePublisher?.clearLatest(identity.packageName)
                }
            }
        } else {
            if (stagedRemoteWritten) {
                val _ = deleteRemoteQuietly(spec, identity)
            }
            if (stagedStagePublished) {
                stagePublisher?.clearLatest(identity.packageName)
            }
        }
        emitProgressQuietly(ProgressEvent(spec.targetId, spec.packageName, stageLabel, 0, 0))
    }

    private fun finalizeStagedAbortOnCancel(
        cause: CancellationException,
        spec: TargetSpec,
        identity: HostCodeIdentity,
        fallbackComplete: SymbolTable?,
        stagedRemoteWritten: Boolean,
        stagedStagePublished: Boolean,
    ) {
        try {
            finalizeStagedAbort(
                spec = spec,
                identity = identity,
                fallbackComplete = fallbackComplete,
                stagedRemoteWritten = stagedRemoteWritten,
                stagedStagePublished = stagedStagePublished,
                stageLabel = "staged_cancelled",
            )
        } catch (cancelDuringCleanup: CancellationException) {
            cause.addSuppressed(cancelDuringCleanup)
        }
    }

    private fun deleteRemoteQuietly(spec: TargetSpec, identity: HostCodeIdentity): Boolean {
        val channel = remoteChannel ?: return false
        return try {
            val fileName = RemoteFileTableChannel.fileNameFor(identity.packageName, identity.versionCode, spec.channel)
            channel.deleteFiles(listOf(fileName)).isNotEmpty()
        } catch (e: CancellationException) {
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
        } catch (_: Exception) {
            // 阶段广播异常不影响主落盘结果
            false
        } catch (_: LinkageError) {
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
