package io.github.wzgrx.dexadapt.runtime

import io.github.wzgrx.dexadapt.Hex
import io.github.wzgrx.dexadapt.SymbolTable
import io.github.wzgrx.dexadapt.io.AtomicFiles
import io.github.wzgrx.dexadapt.isStagedPartial
import java.io.File
import java.nio.file.Files
import java.security.MessageDigest
import java.util.concurrent.CancellationException

interface AdaptationStore {
    fun bundled(identity: HostCodeIdentity): SymbolTable?
    fun local(identity: HostCodeIdentity, catalog: String): SymbolTable?
    fun save(identity: HostCodeIdentity, table: SymbolTable)
}

/**
 * 基于模块私有目录的符号表持久化存储：
 * - 只保存完整扫描表（`!table.isStagedPartial`），允许带可选 `missing` 的完整表安全落盘缓存；
 * - 使用 [AtomicFiles] 执行跨平台唯一临时文件 + `fsync` + 降级原子替换；
 * - 内置基于修改时间的 LRU 淘汰策略（默认最多 [maxEntries] 份、总计 [maxBytes] 字节），自动清理历史旧表。
 */
class DirectoryAdaptationStore @JvmOverloads constructor(
    private val dir: File,
    private val bundledTable: (HostCodeIdentity) -> SymbolTable? = { null },
    private val maxEntries: Int = DEFAULT_MAX_ENTRIES,
    private val maxBytes: Long = DEFAULT_MAX_BYTES,
) : AdaptationStore {

    init {
        require(maxEntries >= 1) { "maxEntries 必须 >= 1" }
        require(maxBytes >= 1L) { "maxBytes 必须 >= 1" }
    }

    override fun bundled(identity: HostCodeIdentity): SymbolTable? = bundledTable(identity)

    override fun local(identity: HostCodeIdentity, catalog: String): SymbolTable? {
        val loaded = try {
            val file = path(identity, catalog)
            if (file.length() !in 1..MAX_TABLE_BYTES) null else {
                val parsed = SymbolTable.fromJson(file.readText())
                // 读取命中时刷新最近使用时间，便于 LRU 保留活跃宿主表
                val _ = file.setLastModified(System.currentTimeMillis())
                parsed
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: VirtualMachineError) {
            throw e
        } catch (_: Exception) {
            null
        }
        return loaded
            ?.takeIf { !it.isStagedPartial && it.catalog == catalog && identity.matches(it) }
            ?.let { if (it.recoveryToken.isEmpty()) it else it.copy(recoveryToken = "") }
    }

    override fun save(identity: HostCodeIdentity, table: SymbolTable) {
        require(!table.isStagedPartial && table.catalog.isNotBlank() && identity.matches(table))
        val bytes = table.copy(recoveryToken = "").toJson().toByteArray(Charsets.UTF_8)
        require(bytes.size.toLong() <= MAX_TABLE_BYTES)
        val target = path(identity, table.catalog)
        AtomicFiles.writeBytes(target, bytes, fsync = true)
        evictIfNeeded(keep = target)
    }

    /** 按最旧修改时间优先淘汰超出 [maxEntries] 或 [maxBytes] 预算的历史表，绝不删掉刚写入的 [keep]。 */
    private fun evictIfNeeded(keep: File) {
        val keepPath = try {
            keep.canonicalPath
        } catch (_: Exception) {
            keep.absolutePath
        }
        val entries = dir.listFiles { f -> f.isFile && f.name.endsWith(".json") }
            ?.toList()
            ?: return
        var count = entries.size
        var totalBytes = entries.sumOf { it.length() }
        if (count <= maxEntries && totalBytes <= maxBytes) return

        val ordered = entries.sortedWith(compareBy<File>({ it.lastModified() }, { it.name }))
        for (candidate in ordered) {
            if (count <= maxEntries && totalBytes <= maxBytes) break
            val candidatePath = try {
                candidate.canonicalPath
            } catch (_: Exception) {
                candidate.absolutePath
            }
            if (candidatePath == keepPath) continue
            val size = candidate.length()
            val deleted = try {
                Files.deleteIfExists(candidate.toPath())
            } catch (_: Exception) {
                false
            }
            if (deleted) {
                count--
                totalBytes -= size
            }
        }
    }

    private fun path(identity: HostCodeIdentity, catalog: String): File {
        val raw = listOf(identity.packageName, identity.versionCode.toString(), identity.dexSha256, catalog).joinToString("\n")
        val id = Hex.of(MessageDigest.getInstance("SHA-256").digest(raw.toByteArray(Charsets.UTF_8)))
        return File(dir, "$id.json")
    }

    companion object {
        const val DEFAULT_MAX_ENTRIES: Int = 16
        const val DEFAULT_MAX_BYTES: Long = 32L * 1024 * 1024
        private const val MAX_TABLE_BYTES = 8L * 1024 * 1024
    }
}
