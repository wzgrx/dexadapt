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

    private val packageLocks = PackageLockRegistry()
    private val remote = RemoteTableSyncHelper(localStore, remoteChannel, stagePublisher, clockNanos, tokenGenerator)

    internal fun activePackageLockCountForTest(): Int = packageLocks.activeCount()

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
    ): ScanOutcome = runAdaptation(spec, installation, mode, reason) { codeFiles, identity, delivery ->
        if (allowStaged(spec, mode)) {
            val knownPriority = filterKnownPriorityIds(spec.catalog, spec.prioritySymbols)
            val plannedStages = if (knownPriority.isEmpty()) emptyList() else {
                StagedAdaptation.plan(spec.catalog, knownPriority)
            }
            val priorityList = if (plannedStages.size >= 2) plannedStages.first() else emptyList()
            if (priorityList.isNotEmpty() && priorityList.size < spec.catalog.symbols.size) {
                try {
                    val progress = ThrottledProgress(spec, "priority")
                    delivery.deliverStage(scanRunner(codeFiles, identity, priorityList, progress::emit))
                } catch (e: CancellationException) {
                    throw e
                } catch (e: InterruptedException) {
                    Thread.currentThread().interrupt()
                    throw e
                } catch (_: Exception) {
                    // 优先批失败不阻断后续全量扫描
                } catch (_: LinkageError) {
                    // 优先批链接错误不阻断后续全量扫描
                }
            }
        }
        scanRunner(codeFiles, identity, spec.catalog.symbols, ThrottledProgress(spec, "full")::emit)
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
    ): ScanOutcome = runAdaptation(spec, installation, mode, reason) { codeFiles, identity, delivery ->
        // 获取历史完整表作为 Warm-Start 候选提示（FORCE/SELF_CHECK 按需提供，由解析器重新验证等价性）
        val seed = seedProvider?.let { provider ->
            try {
                provider.findNearest(identity.packageName, identity.versionCode, spec.catalogFingerprint)
                    ?.takeIf { candidate ->
                        !candidate.isStagedPartial &&
                            remote.isStructurallyConsistent(candidate) &&
                            (candidate.packageName.isEmpty() || candidate.packageName == identity.packageName)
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
        val staged = allowStaged(spec, mode)
        val priorityIds = if (staged) filterKnownPriorityIds(spec.catalog, spec.prioritySymbols) else emptySet()
        val progress = ThrottledProgress(spec, if (priorityIds.isNotEmpty()) "incremental" else "full")
        scanRunner.scan(
            codeFiles = codeFiles,
            identity = identity,
            catalog = spec.catalog,
            priorityIds = priorityIds,
            seed = seed,
            onStage = { if (staged) delivery.deliverStage(it) },
            onProgress = progress::emit,
        )
    }

    /** 与宿主重连或远程通道就绪时，将已校验的最新表补同步至 [remoteChannel] 并自动清理同目标过期版本表。 */
    fun resyncRemote(spec: TargetSpec, activeIdentity: HostCodeIdentity): Boolean {
        require(spec.packageName == activeIdentity.packageName) { "重同步目标包名与当前宿主身份不匹配" }
        if (remoteChannel == null) return false
        return packageLocks.withPackageLock(spec.packageName) {
            remote.resyncRemote(spec, activeIdentity)
        }
    }

    /** 两种扫描入口共用包锁、身份核验、缓存选择和本轮交付状态。 */
    private fun runAdaptation(
        spec: TargetSpec,
        installation: InstalledDexIdentityCache.Installation,
        mode: Mode,
        reason: String,
        scan: (List<File>, HostCodeIdentity, StagedDeliveryCommitter) -> SymbolTable,
    ): ScanOutcome = packageLocks.withPackageLock(spec.packageName) {
        val startedNanos = clockNanos()
        val codeFiles = ApkLiteInspector.codeApks(installation.files)
        if (codeFiles.isEmpty()) {
            return@withPackageLock remote.failedOutcome(startedNanos, "未找到包含 classes*.dex 的宿主 APK")
        }
        val (identity, idError) = computeIdentityOrFailure(spec, installation, codeFiles)
        if (identity == null) {
            return@withPackageLock remote.failedOutcome(startedNanos, idError ?: "计算宿主 DEX 身份失败")
        }

        val baseApk = codeFiles.first()
        val apkId = SymbolTable.apkIdentity(baseApk.absolutePath, baseApk.length(), installation.lastUpdateTime)
        val (bundled, choice) = remote.selectTables(spec, identity)
        if (mode == Mode.CHECK) {
            remote.tryReuseExisting(spec, identity, choice, startedNanos)?.let { return@withPackageLock it }
        }
        val delivery = StagedDeliveryCommitter(
            remote = remote,
            localStore = localStore,
            spec = spec,
            identity = identity,
            apkId = apkId,
            startedNanos = startedNanos,
            reason = reason,
            bundled = bundled,
            fallbackComplete = choice.table?.takeIf { it.entries.isNotEmpty() || it.multiEntries.isNotEmpty() },
            clockMs = clockMs,
            tokenGenerator = tokenGenerator,
            emitProgress = ::emitProgressQuietly,
        )
        delivery.scanAndCommit(mode) { scan(codeFiles, identity, delivery) }
    }

    private fun allowStaged(spec: TargetSpec, mode: Mode): Boolean =
        mode != Mode.SELF_CHECK && spec.prioritySymbols.isNotEmpty() && (remoteChannel != null || stagePublisher != null)

    private fun computeIdentityOrFailure(
        spec: TargetSpec,
        installation: InstalledDexIdentityCache.Installation,
        codeFiles: List<File>,
    ): Pair<HostCodeIdentity?, String?> {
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

    /** O(P + N) 预建目录符号 ID 集合过滤优先 ID（DA20-11 E）。 */
    private fun filterKnownPriorityIds(catalog: Catalog, prioritySymbols: Set<String>): Set<String> {
        val knownIds = HashSet<String>(catalog.symbols.size + catalog.multiSymbols.size)
        for (s in catalog.symbols) knownIds.add(s.id)
        for (ms in catalog.multiSymbols) knownIds.add(ms.id)
        return prioritySymbols.filterTo(LinkedHashSet()) { it in knownIds }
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
