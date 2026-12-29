package io.github.wzgrx.dexadapt.android

import io.github.wzgrx.dexadapt.Hex
import io.github.wzgrx.dexadapt.SymbolTable
import io.github.wzgrx.dexadapt.common.catchingNonFatalOrNull
import io.github.wzgrx.dexadapt.isStagedPartial
import io.github.wzgrx.dexadapt.runtime.AdaptPolicy
import io.github.wzgrx.dexadapt.runtime.HostCodeIdentity
import java.security.MessageDigest
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap

/**
 * 面向远程文件（例如 LSPosed `XposedService.openRemoteFile` / `XposedInterface.openRemoteFile`）的抽象符号表通道：
 * - 通过轻量 [Backend] 接口完全解耦 Xposed API，不向 `:android-runtime` 引入任何 Hook 框架依赖；
 * - 统一管理按包名/版本/渠道命名的 ASCII 安全符号表读写（含非 ASCII/中文渠道与长渠道稳定哈希往返一致）；
 * - 按 `(packageName, channel)` 作用域串行化同步与清理事务，杜绝并发同步互相删除刚写入的新版本表。
 */
class RemoteFileTableChannel(
    private val backend: Backend,
    private val maxTableBytes: Int = DEFAULT_MAX_TABLE_BYTES,
) {
    /** 底层远程文件读写接口（App 侧实现读写删，宿主侧可只实现 listFiles + readText）。 */
    interface Backend {
        fun listFiles(): List<String>
        /** 后端应在读流时限制字节数。通道另在解析前校验返回文本的 UTF-8 字节数。 */
        fun readText(name: String): String?
        fun writeText(name: String, text: String): Boolean = false
        fun delete(name: String): Boolean = false
    }

    /** 一次远程同步的结果摘要。 */
    data class SyncResult(
        val fileName: String,
        val written: Boolean,
        val skippedEquivalent: Boolean,
        val deletedStale: List<String>,
    )

    private val scopeLocks = ConcurrentHashMap<String, Any>()

    // 规范文件名以 -<versionCode>.json 结尾，保留最后的连字符即可还原 scopePrefix。
    private fun fileScope(name: String): String = name.substring(0, name.lastIndexOf('-') + 1)

    private inline fun <T> withScopeLock(prefix: String, block: () -> T): T {
        val lock = scopeLocks.computeIfAbsent(prefix) { Any() }
        return synchronized(lock, block)
    }

    /**
     * 原子同步一张符号表到远程文件后端：
     * - 校验表身份与非空目录指纹；
     * - 按 `(packageName, channel)` 串行化等价判断、写入与旧表清理，防止并发同步互相删除新版本；
     * - 若目标文件已存在且内容与新表等价（[AdaptPolicy.equivalentDelivery]）且 `recoveryToken` 未变，跳过冗余写入。
     */
    fun syncTable(
        identity: HostCodeIdentity,
        table: SymbolTable,
        channel: String = "",
        cleanStaleForScope: Boolean = true,
    ): SyncResult {
        require(identity.matches(table)) { "待同步表的身份与当前宿主不匹配" }
        require(table.catalog.isNotBlank()) { "待同步表缺少 catalog 目录指纹" }
        val fileName = fileNameFor(identity.packageName, identity.versionCode, channel)
        val prefix = fileScope(fileName)

        return withScopeLock(prefix) {
            val existing = readRaw(fileName)
            val equivalent = existing != null && identity.matches(existing) && existing.catalog == table.catalog &&
                existing.recoveryToken == table.recoveryToken &&
                existing.isStagedPartial == table.isStagedPartial &&
                AdaptPolicy.equivalentDelivery(existing, table)
            if (!equivalent) {
                val payload = table.toJson()
                require(withinByteLimit(payload)) { "符号表超过远程文件字节上限：$maxTableBytes" }
                if (!backend.writeText(fileName, payload)) {
                    return@withScopeLock SyncResult(fileName, written = false, skippedEquivalent = false, deletedStale = emptyList())
                }
            }
            val stale = if (cleanStaleForScope) cleanupStaleLocked(prefix, setOf(fileName)) else emptyList()
            SyncResult(fileName, written = !equivalent, skippedEquivalent = equivalent, deletedStale = stale)
        }
    }

    /**
     * 读取并严格校验匹配当前宿主 [identity] 与 [catalog] 的远程符号表：
     * - 只读取当前包名、渠道和版本对应的规范文件；
     * - [allowStagedPartial] 为 false（默认）时拒绝分阶段未完成的部分表，避免冷启动误用半成品表。
     */
    fun readVerifiedTable(
        identity: HostCodeIdentity,
        catalog: String,
        channel: String = "",
        allowStagedPartial: Boolean = false,
    ): SymbolTable? {
        val name = fileNameFor(identity.packageName, identity.versionCode, channel)
        val table = readRaw(name) ?: return null
        if (!identity.matches(table) || table.catalog != catalog) return null
        if (!allowStagedPartial && table.isStagedPartial) return null
        return table
    }

    /** 读取指定名称的远程表（不校验宿主身份，仅做体积上限与 JSON 解析保护）。 */
    fun readRaw(name: String): SymbolTable? {
        if (!isSafeFileName(name) || maxTableBytes <= 0) return null
        val text = catchingNonFatalOrNull { backend.readText(name) } ?: return null
        if (text.isEmpty() || !withinByteLimit(text)) return null
        return catchingNonFatalOrNull { SymbolTable.fromJson(text) }
    }

    /** 按码点扣减 UTF-8 预算，超限立即停止，避免为整张表分配编码副本。 */
    private fun withinByteLimit(text: String): Boolean {
        if (text.length > maxTableBytes) return false
        var remaining = maxTableBytes
        var index = 0
        while (index < text.length) {
            val codePoint = text.codePointAt(index)
            remaining -= when {
                codePoint <= 0x7f -> 1
                codePoint <= 0x7ff -> 2
                codePoint in 0xd800..0xdfff -> return false
                codePoint <= 0xffff -> 3
                else -> 4
            }
            if (remaining < 0) return false
            index += Character.charCount(codePoint)
        }
        return true
    }

    /** 清理指定 `(packageName, channel)` 作用域下不在 [keepNames] 内的过期远程符号表文件，返回实际删除的文件名列表。 */
    fun cleanupStale(
        packageName: String,
        channel: String = "",
        keepNames: Set<String> = emptySet(),
    ): List<String> {
        val prefix = scopePrefix(packageName, channel)
        return withScopeLock(prefix) { cleanupStaleLocked(prefix, keepNames) }
    }

    private fun cleanupStaleLocked(prefix: String, keepNames: Set<String>): List<String> {
        val deleted = ArrayList<String>()
        val files = catchingNonFatalOrNull { backend.listFiles() } ?: return emptyList()
        for (name in files) {
            if (!isSafeFileName(name) || !name.startsWith(prefix) || !name.endsWith(".json")) continue
            val versionPart = name.substring(prefix.length, name.length - ".json".length)
            // 严格匹配 <prefix><versionCode>.json，防止默认空渠道清理误删其他具名渠道的表文件
            if (versionPart.isEmpty() || !versionPart.all(Char::isDigit)) continue
            if (name in keepNames) continue
            if (deleteLocked(name)) deleted += name
        }
        return deleted
    }

    /** 按文件所属作用域逐个删除，跨渠道批次不同时持有多把锁。 */
    fun deleteFiles(names: Collection<String>): List<String> = names.filter { name ->
        isSafeFileName(name) && withScopeLock(fileScope(name)) { deleteLocked(name) }
    }

    internal enum class StagedRollbackOutcome {
        /** 远端仍为本轮阶段表且成功恢复为旧完整表。 */
        RESTORED,
        /** 远端仍为本轮阶段表，恢复失败或无旧完整表，已安全删除该阶段表。 */
        DELETED,
        /** 远端表已不存在或已被其他轮次更新（身份/阶段态/token 不匹配），原样保留远端与通知。 */
        SUPERSEDED,
    }

    /**
     * 在同一作用域锁内原子校验远端目标文件是否仍为本轮写入的分阶段半成品表（匹配 [identity]、`isStagedPartial` 与 [expectedRecoveryToken]）：
     * - 若已失配（例如另一并发协调器已提交新完整表），立即返回 [StagedRollbackOutcome.SUPERSEDED]，绝不覆盖新表；
     * - 若匹配且传入 [restoreTable]，原子回写旧完整表（写失败时退而删除阶段表）；
     * - 若匹配且无旧完整表，直接删除本轮阶段表。
     */
    internal fun rollbackStagedIfMatches(
        identity: HostCodeIdentity,
        channel: String = "",
        expectedRecoveryToken: String?,
        restoreTable: SymbolTable? = null,
    ): StagedRollbackOutcome {
        if (expectedRecoveryToken.isNullOrBlank()) return StagedRollbackOutcome.SUPERSEDED
        if (restoreTable != null) {
            require(identity.matches(restoreTable)) { "待恢复表的身份与当前宿主不匹配" }
            require(restoreTable.catalog.isNotBlank()) { "待恢复表缺少 catalog 目录指纹" }
        }
        val fileName = fileNameFor(identity.packageName, identity.versionCode, channel)
        return withScopeLock(fileScope(fileName)) {
            val existing = readRaw(fileName) ?: return@withScopeLock StagedRollbackOutcome.SUPERSEDED
            if (!identity.matches(existing) || !existing.isStagedPartial || existing.recoveryToken != expectedRecoveryToken) {
                return@withScopeLock StagedRollbackOutcome.SUPERSEDED
            }
            if (restoreTable != null) {
                val payload = restoreTable.toJson()
                val written = withinByteLimit(payload) && (catchingNonFatalOrNull { backend.writeText(fileName, payload) } == true)
                if (written) return@withScopeLock StagedRollbackOutcome.RESTORED
            }
            val _ = deleteLocked(fileName)
            StagedRollbackOutcome.DELETED
        }
    }

    /**
     * 仅当远端目标文件当前仍是本轮写入的分阶段半成品表（`isStagedPartial == true` 且匹配 [expectedRecoveryToken]）时
     * 在作用域锁内原子删除，防止并发提交的新完整表被过期阶段收尾误删。
     */
    internal fun deleteStagedIfMatches(
        identity: HostCodeIdentity,
        channel: String = "",
        expectedRecoveryToken: String?,
    ): Boolean {
        if (expectedRecoveryToken.isNullOrBlank()) return false
        val fileName = fileNameFor(identity.packageName, identity.versionCode, channel)
        return withScopeLock(fileScope(fileName)) {
            val existing = readRaw(fileName) ?: return@withScopeLock false
            identity.matches(existing) && existing.isStagedPartial &&
                existing.recoveryToken == expectedRecoveryToken && deleteLocked(fileName)
        }
    }

    private fun deleteLocked(name: String): Boolean = catchingNonFatalOrNull { backend.delete(name) } ?: false

    companion object {
        const val DEFAULT_MAX_TABLE_BYTES = 8 * 1024 * 1024

        /** 远程文件名只接受单层 ASCII 名称，禁止路径穿越。 */
        fun isSafeFileName(name: String): Boolean =
            name.length in 1..160 && name != "." && ".." !in name && name.all {
                it in 'a'..'z' || it in 'A'..'Z' || it in '0'..'9' || it == '.' || it == '_' || it == '-'
            }

        /** 计算同 `(packageName, channel)` 作用域的稳定纯 ASCII 前缀（含原始渠道摘要，彻底区分中文/长渠道/相似渠道名）。 */
        fun scopePrefix(packageName: String, channel: String = ""): String {
            val pkgHash = shortHash(packageName)
            val ch = encodeChannelToken(channel)
            return if (ch.isEmpty()) "symbols-$pkgHash-" else "symbols-$pkgHash-$ch-"
        }

        /** 生成包名 + 渠道 + 版本码隔离的纯 ASCII 远程符号表文件名，读写与清理共用同一规则。 */
        fun fileNameFor(packageName: String, versionCode: Long, channel: String = ""): String {
            require(packageName.isNotBlank()) { "packageName 不能为空" }
            require(versionCode >= 0L) { "versionCode 不能为负" }
            return "${scopePrefix(packageName, channel)}$versionCode.json"
        }

        private fun encodeChannelToken(channel: String): String {
            val normalized = channel.trim().lowercase(Locale.ROOT)
            if (normalized.isEmpty()) return ""
            val asciiPrefix = buildString {
                for (c in normalized) {
                    if ((c in 'a'..'z') || (c in '0'..'9') || c == '_') {
                        append(c)
                        if (length >= 16) break
                    }
                }
            }
            val digest = shortHash(normalized).take(8)
            return if (asciiPrefix.isEmpty()) "ch_$digest" else "${asciiPrefix}_$digest"
        }

        private fun shortHash(value: String): String =
            Hex.of(MessageDigest.getInstance("SHA-256").digest(value.toByteArray(Charsets.UTF_8))).take(12)
    }
}
