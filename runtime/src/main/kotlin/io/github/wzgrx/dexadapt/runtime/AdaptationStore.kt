package io.github.wzgrx.dexadapt.runtime

import io.github.wzgrx.dexadapt.Hex
import io.github.wzgrx.dexadapt.SymbolTable
import io.github.wzgrx.dexadapt.io.AtomicFiles
import io.github.wzgrx.dexadapt.isStagedPartial
import java.io.File
import java.nio.file.Files
import java.security.MessageDigest
import java.util.concurrent.CancellationException
import java.util.concurrent.ConcurrentHashMap

interface AdaptationStore {
    fun bundled(identity: HostCodeIdentity): SymbolTable?
    fun local(identity: HostCodeIdentity, catalog: String): SymbolTable?
    fun save(identity: HostCodeIdentity, table: SymbolTable)
}

/**
 * 基于模块私有目录的符号表持久化存储：
 * - 只保存完整扫描表（`!table.isStagedPartial`），允许带可选 `missing` 的完整表安全落盘缓存；
 * - 使用 [AtomicFiles] 执行跨平台唯一临时文件 + `fsync` + 降级原子替换；
 * - 通过按规范目录共享的目录级互斥锁串行化“写入 + 淘汰”，避免并发保存互相删掉刚写入的表；
 * - 淘汰逻辑严格仅管理自身 `<64位十六进制SHA-256>.json` 命名空间，绝不误删同目录其他业务 JSON。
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
            if (Files.isSymbolicLink(file.toPath()) || file.length() !in 1..MAX_TABLE_BYTES) null else {
                val parsed = SymbolTable.fromJson(file.readText(Charsets.UTF_8))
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
        require(bytes.size.toLong() <= MAX_TABLE_BYTES) { "符号表超过单文件上限（>$MAX_TABLE_BYTES 字节）" }
        require(bytes.size.toLong() <= maxBytes) { "单张符号表大小（${bytes.size} 字节）超出目录缓存预算 maxBytes=$maxBytes" }
        val target = path(identity, table.catalog)
        withDirectoryLock(dir) {
            AtomicFiles.writeBytes(target, bytes, fsync = true)
            evictLocked(keep = target)
        }
    }

    /** 按最旧修改时间优先淘汰超出 [maxEntries] 或 [maxBytes] 预算的历史表，仅作用于本存储命名空间且绝不删掉刚写入的 [keep]。 */
    private fun evictLocked(keep: File) {
        val keepPath = canonicalKey(keep)
        val entries = dir.listFiles { f ->
            f.isFile && !Files.isSymbolicLink(f.toPath()) && TABLE_FILE_PATTERN.matches(f.name)
        }?.toList() ?: return
        var count = entries.size
        var totalBytes = entries.sumOf { it.length() }
        if (count <= maxEntries && totalBytes <= maxBytes) return

        val ordered = entries.sortedWith(compareBy<File>({ it.lastModified() }, { it.name }))
        for (candidate in ordered) {
            if (count <= maxEntries && totalBytes <= maxBytes) break
            if (canonicalKey(candidate) == keepPath) continue
            val size = candidate.length()
            val deleted = try {
                Files.deleteIfExists(candidate.toPath())
            } catch (e: CancellationException) {
                throw e
            } catch (e: VirtualMachineError) {
                throw e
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
        private val TABLE_FILE_PATTERN = Regex("""^[0-9a-fA-F]{64}\.json$""")
        private val directoryLocks = ConcurrentHashMap<String, Any>()

        private fun canonicalKey(file: File): String = try {
            file.canonicalPath
        } catch (_: Exception) {
            file.absolutePath
        }

        private inline fun <T> withDirectoryLock(directory: File, block: () -> T): T {
            val lock = directoryLocks.computeIfAbsent(canonicalKey(directory)) { Any() }
            return synchronized(lock, block)
        }
    }
}
