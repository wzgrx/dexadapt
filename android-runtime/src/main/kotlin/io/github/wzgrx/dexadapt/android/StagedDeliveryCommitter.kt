package io.github.wzgrx.dexadapt.android

import io.github.wzgrx.dexadapt.Catalog
import io.github.wzgrx.dexadapt.SymbolTable
import io.github.wzgrx.dexadapt.android.AndroidHostAdapterCoordinator.Mode
import io.github.wzgrx.dexadapt.android.AndroidHostAdapterCoordinator.ProgressEvent
import io.github.wzgrx.dexadapt.android.AndroidHostAdapterCoordinator.ScanOutcome
import io.github.wzgrx.dexadapt.android.AndroidHostAdapterCoordinator.TargetSpec
import io.github.wzgrx.dexadapt.isStagedPartial
import io.github.wzgrx.dexadapt.runtime.AdaptPolicy
import io.github.wzgrx.dexadapt.runtime.AdaptationStore
import io.github.wzgrx.dexadapt.runtime.HostCodeIdentity
import io.github.wzgrx.dexadapt.runtime.SymbolTableValidator
import io.github.wzgrx.dexadapt.runtime.UpgradeCoordinator
import java.util.concurrent.CancellationException

/** 单轮扫描的交付状态。每次成功写入或发布后立即登记，收尾只处理本轮已发生的副作用。 */
internal class StagedDeliveryCommitter(
    private val remote: RemoteTableSyncHelper,
    private val localStore: AdaptationStore,
    private val spec: TargetSpec,
    private val identity: HostCodeIdentity,
    private val apkId: String,
    private val startedNanos: Long,
    private val reason: String,
    private val bundled: SymbolTable?,
    private val fallbackComplete: SymbolTable?,
    private val clockMs: () -> Long,
    private val tokenGenerator: () -> String,
    private val emitProgress: (ProgressEvent) -> Unit,
) {
    private var stagedRemoteToken: String? = null
    private var stagePublished = false
    private var localCompleteCommitted = false
    private var remoteCompleteCommitted = false

    fun scanAndCommit(mode: Mode, scan: () -> SymbolTable): ScanOutcome {
        val rawFull = try {
            scan()
        } catch (e: CancellationException) {
            abortOnControl(e)
        } catch (e: InterruptedException) {
            abortOnControl(e)
        } catch (e: Exception) {
            return fail(e.message ?: e.javaClass.simpleName)
        } catch (e: LinkageError) {
            return fail(e.message ?: e.javaClass.simpleName)
        }
        return commitFullScanResult(rawFull, mode)
    }

    fun deliverStage(rawStaged: SymbolTable) {
        // 盖章前独立验证原始扫描结果的身份与结构一致性（DA20-08）
        requireRawScanTableValid(rawStaged)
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
            seconds = remote.elapsedMsSince(startedNanos) / 1000L,
            reason = "$reason:staged",
            now = clockMs(),
        )
        SymbolTableValidator.requireStaged(stagedStamped, identity, spec.catalogFingerprint)
        if (stagedStamped.entries.isEmpty() && stagedStamped.multiEntries.isEmpty()) return
        val synced = remote.syncRemoteQuietly(spec, identity, stagedStamped, cleanStale = false)
        if (synced) stagedRemoteToken = stageToken
        if (remote.canPublishStage(synced) && remote.publishStageQuietly(spec, identity, partial = true)) {
            stagePublished = true
        }
    }

    private fun commitFullScanResult(rawFull: SymbolTable, mode: Mode): ScanOutcome {
        try {
            requireRawScanTableValid(rawFull)
            require(!rawFull.isStagedPartial) {
                "完整扫描结果不得为分阶段半成品表（partial=${rawFull.partial}, staged=${rawFull.staged}）"
            }
        } catch (e: IllegalArgumentException) {
            return fail(e.message ?: "invalid_scan_table")
        }

        if (mode != Mode.SELF_CHECK && rawFull.entries.isEmpty() && rawFull.multiEntries.isEmpty()) {
            return fail("empty_resolved_table")
        }

        try {
            requireCatalogCoverage(rawFull, spec.catalog)
        } catch (e: IllegalArgumentException) {
            return fail(e.message ?: "incomplete_catalog_coverage")
        }

        val elapsedMs = remote.elapsedMsSince(startedNanos)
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
            return fail(e.message ?: "invalid_complete_table")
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
            remote.ensureDeliveryMetadata(bundled, spec, identity, keepToken = deliveryToken)
        } else {
            stampedLocal
        }
        SymbolTableValidator.requireComplete(finalDelivery, identity, spec.catalogFingerprint)

        if (finalDelivery.entries.isEmpty() && finalDelivery.multiEntries.isEmpty()) {
            return fail("empty_resolved_table")
        }

        try {
            localStore.save(identity, finalDelivery)
            localCompleteCommitted = true
            remoteCompleteCommitted = remote.syncRemoteQuietly(spec, identity, finalDelivery)
            if (remote.canPublishStage(remoteCompleteCommitted)) {
                val _ = remote.publishStageQuietly(spec, identity, partial = false)
            } else {
                clearPendingStage()
            }
        } catch (e: CancellationException) {
            abortOnControl(e)
        } catch (e: InterruptedException) {
            abortOnControl(e)
        } catch (e: Exception) {
            if (!localCompleteCommitted) return fail("local_save_failed:${e.message ?: e.javaClass.simpleName}")
            clearPendingStage()
        } catch (e: LinkageError) {
            if (!localCompleteCommitted) return fail("local_save_failed:${e.message ?: e.javaClass.simpleName}")
            clearPendingStage()
        }

        return ScanOutcome(
            status = UpgradeCoordinator.Outcome.SCANNED,
            table = finalDelivery,
            publishedRemote = remoteCompleteCommitted,
            elapsedMs = remote.elapsedMsSince(startedNanos),
        )
    }

    private fun fail(error: String): ScanOutcome {
        rollback("staged_failed")
        return remote.failedOutcome(startedNanos, error)
    }

    /** 本地完整表已提交后，不再恢复旧版本，也不删除已经提交的远端完整表。 */
    private fun clearPendingStage() {
        if (!remoteCompleteCommitted && stagedRemoteToken != null) {
            val _ = remote.deleteStagedRemoteQuietly(spec, identity, stagedRemoteToken)
        }
        if (stagePublished) remote.clearStage(identity)
    }

    private fun rollback(stageLabel: String) {
        if (stagedRemoteToken == null && !stagePublished) return
        if (!localCompleteCommitted && fallbackComplete != null) {
            val restoredTable = remote.ensureDeliveryMetadata(
                table = fallbackComplete,
                spec = spec,
                identity = identity,
                keepToken = fallbackComplete.recoveryToken.ifEmpty { tokenGenerator() },
            )
            val outcome = if (stagedRemoteToken != null) {
                remote.rollbackStagedRemoteQuietly(spec, identity, stagedRemoteToken, restoredTable)
            } else {
                RemoteFileTableChannel.StagedRollbackOutcome.DELETED
            }
            if (stagePublished && outcome != RemoteFileTableChannel.StagedRollbackOutcome.SUPERSEDED) {
                val restored = outcome == RemoteFileTableChannel.StagedRollbackOutcome.RESTORED
                if (remote.canPublishStage(restored)) {
                    val _ = remote.publishStageQuietly(spec, identity, partial = false)
                } else {
                    remote.clearStage(identity)
                }
            }
        } else {
            clearPendingStage()
        }
        emitProgress(ProgressEvent(spec.targetId, spec.packageName, stageLabel, 0, 0))
    }

    /** 只把普通清理失败附加到原异常。清理期间的取消、中断和致命错误继续向上传播。 */
    private fun abortOnControl(cause: Exception): Nothing {
        try {
            rollback("staged_cancelled")
        } catch (e: CancellationException) {
            throw e
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            throw e
        } catch (e: Exception) {
            cause.addSuppressed(e)
        } catch (e: LinkageError) {
            cause.addSuppressed(e)
        } finally {
            if (cause is InterruptedException) Thread.currentThread().interrupt()
        }
        throw cause
    }

    /** 盖章前独立核验扫描表自身结构与目标包名/版本/DEX 身份一致，防止错误身份被 copy() 静默覆写。 */
    private fun requireRawScanTableValid(raw: SymbolTable) {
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
}
