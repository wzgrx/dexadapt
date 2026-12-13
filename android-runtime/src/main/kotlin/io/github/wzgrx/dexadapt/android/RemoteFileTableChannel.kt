package io.github.wzgrx.dexadapt.android

import io.github.wzgrx.dexadapt.Hex
import io.github.wzgrx.dexadapt.SymbolTable
import io.github.wzgrx.dexadapt.isStagedPartial
import io.github.wzgrx.dexadapt.runtime.AdaptPolicy
import io.github.wzgrx.dexadapt.runtime.HostCodeIdentity
import java.security.MessageDigest
import java.util.concurrent.CancellationException

/**
 * 面向远程文件（例如 LSPosed `XposedService.openRemoteFile` / `XposedInterface.openRemoteFile`）的抽象符号表通道：
 * - 通过轻量 [Backend] 接口完全解耦 Xposed API，不向 `:android-runtime` 引入任何 Hook 框架依赖；
 * - 统一管理按包名/版本/渠道命名的符号表读写、完整性与身份核验、等价交付跳过冗余写、以及过期远程文件清理。
 */
class RemoteFileTableChannel(
    private val backend: Backend,
    private val maxTableBytes: Int = DEFAULT_MAX_TABLE_BYTES,
) {
    /** 底层远程文件读写接口（App 侧实现读写删，宿主侧可只实现 listFiles + readText）。 */
    interface Backend {
        fun listFiles(): List<String>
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

    /**
     * 原子同步一张符号表到远程文件后端：
     * - 校验表身份与非空目录指纹；
     * - 若目标文件已存在且内容与新表等价（[AdaptPolicy.equivalentDelivery]）且 `recoveryToken` 未变，跳过冗余写入；
     * - 写入成功后可选按同一 `(packageName, channel)` 清理其余过期历史表文件。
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
        val payload = table.toJson()
        require(payload.toByteArray(Charsets.UTF_8).size <= maxTableBytes) { "符号表超过远程文件字节上限：$maxTableBytes" }

        val existing = readRaw(fileName)
        if (existing != null &&
            AdaptPolicy.equivalentDelivery(existing, table) &&
            existing.recoveryToken == table.recoveryToken &&
            existing.isStagedPartial == table.isStagedPartial
        ) {
            val stale = if (cleanStaleForScope) cleanupStale(identity.packageName, channel, keepNames = setOf(fileName)) else emptyList()
            return SyncResult(fileName, written = false, skippedEquivalent = true, deletedStale = stale)
        }

        val ok = backend.writeText(fileName, payload)
        if (!ok) {
            return SyncResult(fileName, written = false, skippedEquivalent = false, deletedStale = emptyList())
        }
        val stale = if (cleanStaleForScope) cleanupStale(identity.packageName, channel, keepNames = setOf(fileName)) else emptyList()
        return SyncResult(fileName, written = true, skippedEquivalent = false, deletedStale = stale)
    }

    /**
     * 读取并严格校验匹配当前宿主 [identity] 与 [catalog] 的远程符号表：
     * - 依次尝试作用域命名文件与历史兼容命名 `symbols-<versionCode>.json`；
     * - [allowStagedPartial] 为 false（默认）时拒绝分阶段未完成的部分表，避免冷启动误用半成品表。
     */
    fun readVerifiedTable(
        identity: HostCodeIdentity,
        catalog: String,
        channel: String = "",
        allowStagedPartial: Boolean = false,
    ): SymbolTable? {
        val candidates = listOf(
            fileNameFor(identity.packageName, identity.versionCode, channel),
            SymbolTable.remoteFileName(identity.versionCode),
        ).distinct()
        for (name in candidates) {
            val table = readRaw(name) ?: continue
            if (!identity.matches(table)) continue
            if (table.catalog != catalog) continue
            if (!allowStagedPartial && table.isStagedPartial) continue
            return table
        }
        return null
    }

    /** 读取指定名称的远程表（不校验宿主身份，仅做体积上限与 JSON 解析保护）。 */
    fun readRaw(name: String): SymbolTable? {
        if (!isSafeFileName(name)) return null
        val text = try {
            backend.readText(name)
        } catch (e: CancellationException) {
            throw e
        } catch (e: VirtualMachineError) {
            throw e
        } catch (_: Exception) {
            null
        } ?: return null
        if (text.isEmpty() || text.toByteArray(Charsets.UTF_8).size > maxTableBytes) return null
        return try {
            SymbolTable.fromJson(text)
        } catch (e: CancellationException) {
            throw e
        } catch (e: VirtualMachineError) {
            throw e
        } catch (_: Exception) {
            null
        }
    }

    /** 清理指定 `(packageName, channel)` 作用域下不在 [keepNames] 内的过期远程符号表文件，返回实际删除的文件名列表。 */
    fun cleanupStale(
        packageName: String,
        channel: String = "",
        keepNames: Set<String> = emptySet(),
    ): List<String> {
        val prefix = scopePrefix(packageName, channel)
        val deleted = ArrayList<String>()
        val files = try {
            backend.listFiles()
        } catch (_: Exception) {
            return emptyList()
        }
        for (name in files) {
            if (!name.startsWith(prefix) || !name.endsWith(".json")) continue
            val versionPart = name.substring(prefix.length, name.length - ".json".length)
            // 严格匹配 <prefix><versionCode>.json，防止默认空渠道清理误删其他具名渠道的表文件
            if (versionPart.isEmpty() || !versionPart.all(Char::isDigit)) continue
            if (name in keepNames) continue
            if (safeDelete(name)) deleted += name
        }
        return deleted
    }

    /** 按显式名称集合清理远程文件。 */
    fun deleteFiles(names: Collection<String>): List<String> =
        names.filter { isSafeFileName(it) && safeDelete(it) }

    private fun safeDelete(name: String): Boolean = try {
        backend.delete(name)
    } catch (e: CancellationException) {
        throw e
    } catch (e: VirtualMachineError) {
        throw e
    } catch (_: Exception) {
        false
    }

    companion object {
        const val DEFAULT_MAX_TABLE_BYTES = 8 * 1024 * 1024
        private val SAFE_NAME = Regex("[A-Za-z0-9._-]+")

        fun isSafeFileName(name: String): Boolean =
            name.isNotBlank() && name.length <= 160 && name.matches(SAFE_NAME) && ".." !in name

        /** 计算同 `(packageName, channel)` 作用域的稳定前缀，避免不同包/渠道间清理误伤。 */
        fun scopePrefix(packageName: String, channel: String = ""): String {
            val pkgHash = shortHash(packageName)
            val ch = sanitizeChannel(channel)
            return if (ch.isEmpty()) "symbols-$pkgHash-" else "symbols-$pkgHash-$ch-"
        }

        /** 生成包名 + 渠道 + 版本码隔离的远程符号表文件名。 */
        fun fileNameFor(packageName: String, versionCode: Long, channel: String = ""): String {
            require(packageName.isNotBlank()) { "packageName 不能为空" }
            require(versionCode >= 0L) { "versionCode 不能为负" }
            return "${scopePrefix(packageName, channel)}$versionCode.json"
        }

        private fun sanitizeChannel(channel: String): String =
            channel.trim().lowercase().filter { it.isLetterOrDigit() || it == '_' }.take(24)

        private fun shortHash(value: String): String =
            Hex.of(MessageDigest.getInstance("SHA-256").digest(value.toByteArray(Charsets.UTF_8))).take(12)
    }
}
