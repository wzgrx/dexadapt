package io.github.wzgrx.dexadapt.android

import io.github.wzgrx.dexadapt.SymbolTable
import io.github.wzgrx.dexadapt.android.AndroidHostAdapterCoordinator.ScanOutcome
import io.github.wzgrx.dexadapt.android.AndroidHostAdapterCoordinator.TargetSpec
import io.github.wzgrx.dexadapt.common.catchingNonFatalOrNull
import io.github.wzgrx.dexadapt.isStagedPartial
import io.github.wzgrx.dexadapt.runtime.AdaptPolicy
import io.github.wzgrx.dexadapt.runtime.AdaptationStore
import io.github.wzgrx.dexadapt.runtime.DiagnosticSanitizer
import io.github.wzgrx.dexadapt.runtime.HostCodeIdentity
import io.github.wzgrx.dexadapt.runtime.SymbolTableValidator
import io.github.wzgrx.dexadapt.runtime.UpgradeCoordinator

/** 负责完整表选取、复用和远端读写。阶段提交状态由每轮扫描单独保存。 */
internal class RemoteTableSyncHelper(
    private val localStore: AdaptationStore,
    private val remoteChannel: RemoteFileTableChannel?,
    private val stagePublisher: StageChannel.Publisher?,
    private val clockNanos: () -> Long,
    private val tokenGenerator: () -> String,
) {
    fun selectTables(spec: TargetSpec, identity: HostCodeIdentity): Pair<SymbolTable?, AdaptPolicy.Choice> {
        val bundled = (spec.bundledTableProvider(identity) ?: localStore.bundled(identity))
            ?.takeIf { !it.isStagedPartial && identity.matches(it) && isStructurallyConsistent(it) }
        val local = localStore.local(identity, spec.catalogFingerprint)
        return bundled to AdaptPolicy.chooseVerified(identity, local, bundled, spec.catalogFingerprint)
    }

    fun resyncRemote(spec: TargetSpec, identity: HostCodeIdentity): Boolean {
        val chosen = selectTables(spec, identity).second.table ?: return false
        val table = ensureDeliveryMetadata(chosen, spec, identity, keepToken = chosen.recoveryToken)
        attempt { SymbolTableValidator.requireComplete(table, identity, spec.catalogFingerprint) } ?: return false
        return syncRemoteQuietly(spec, identity, table)
    }

    fun tryReuseExisting(
        spec: TargetSpec,
        identity: HostCodeIdentity,
        choice: AdaptPolicy.Choice,
        startedNanos: Long,
    ): ScanOutcome? {
        val chosen = choice.table?.takeUnless { choice.needsAdaptation }
        val table = if (chosen != null) {
            ensureDeliveryMetadata(chosen, spec, identity, keepToken = tokenGenerator())
        } else {
            val fetcher = spec.sharedTableFetcher ?: return null
            val shared = attempt {
                fetcher(identity)?.takeIf {
                    !it.isStagedPartial &&
                        isStructurallyConsistent(it) &&
                        it.catalog == spec.catalogFingerprint &&
                        identity.matches(it) &&
                        (it.entries.isNotEmpty() || it.multiEntries.isNotEmpty())
                }
            } ?: return null
            shared.copy(
                packageName = spec.packageName,
                partial = false,
                staged = false,
                recoveryToken = tokenGenerator(),
            )
        }
        SymbolTableValidator.requireComplete(table, identity, spec.catalogFingerprint)
        if (chosen == null) localStore.save(identity, table)
        val published = syncRemoteQuietly(spec, identity, table)
        if (canPublishStage(published)) {
            val _ = publishStageQuietly(spec, identity, partial = false)
        }
        return ScanOutcome(
            status = UpgradeCoordinator.Outcome.REUSED,
            table = table,
            publishedRemote = published,
            elapsedMs = elapsedMsSince(startedNanos),
        )
    }

    fun isStructurallyConsistent(table: SymbolTable): Boolean = try {
        SymbolTableValidator.requireConsistent(table)
        true
    } catch (_: IllegalArgumentException) {
        false
    }

    fun failedOutcome(startedNanos: Long, rawError: String): ScanOutcome = ScanOutcome(
        status = UpgradeCoordinator.Outcome.FAILED,
        table = null,
        publishedRemote = false,
        elapsedMs = elapsedMsSince(startedNanos),
        error = DiagnosticSanitizer.redact(rawError, maxChars = 256, preserveLineBreaks = false),
    )

    /** 统一阶段发布提交条件：未配置远端通道时直接允许发布，配置了远端通道时必须以远端同步成功为前提。 */
    fun canPublishStage(publishedRemote: Boolean): Boolean =
        remoteChannel == null || publishedRemote

    fun ensureDeliveryMetadata(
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

    fun syncRemoteQuietly(
        spec: TargetSpec,
        identity: HostCodeIdentity,
        table: SymbolTable,
        cleanStale: Boolean = true,
    ): Boolean {
        val channel = remoteChannel ?: return false
        return attempt {
            val res = channel.syncTable(
                identity = identity,
                table = table,
                channel = spec.channel,
                cleanStaleForScope = cleanStale,
            )
            res.written || res.skippedEquivalent
        } ?: false
    }

    fun rollbackStagedRemoteQuietly(
        spec: TargetSpec,
        identity: HostCodeIdentity,
        expectedStageToken: String?,
        restoreTable: SymbolTable?,
    ): RemoteFileTableChannel.StagedRollbackOutcome {
        val channel = remoteChannel ?: return RemoteFileTableChannel.StagedRollbackOutcome.DELETED
        return attempt {
            channel.rollbackStagedIfMatches(
                identity = identity,
                channel = spec.channel,
                expectedRecoveryToken = expectedStageToken,
                restoreTable = restoreTable,
            )
        } ?: RemoteFileTableChannel.StagedRollbackOutcome.DELETED
    }

    fun deleteStagedRemoteQuietly(
        spec: TargetSpec,
        identity: HostCodeIdentity,
        expectedStageToken: String?,
    ): Boolean {
        val channel = remoteChannel ?: return false
        return attempt {
            channel.deleteStagedIfMatches(
                identity = identity,
                channel = spec.channel,
                expectedRecoveryToken = expectedStageToken,
            )
        } ?: false
    }

    fun publishStageQuietly(spec: TargetSpec, identity: HostCodeIdentity, partial: Boolean): Boolean {
        val publisher = stagePublisher ?: return false
        return attempt {
            publisher.publish(
                pkg = identity.packageName,
                version = identity.versionCode,
                digest = identity.dexSha256,
                catalog = spec.catalogFingerprint,
                partial = partial,
                at = clockNanos(),
            )
            true
        } ?: run {
            publisher.clearLatest(identity.packageName)
            false
        }
    }

    fun clearStage(identity: HostCodeIdentity) {
        stagePublisher?.clearLatest(identity.packageName)
    }

    fun elapsedMsSince(startedNanos: Long): Long =
        ((clockNanos() - startedNanos) / 1_000_000L).coerceAtLeast(0L)

    private inline fun <T> attempt(block: () -> T): T? = try {
        catchingNonFatalOrNull(block)
    } catch (_: LinkageError) {
        null
    }
}
