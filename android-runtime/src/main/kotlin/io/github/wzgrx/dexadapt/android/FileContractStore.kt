package io.github.wzgrx.dexadapt.android

import io.github.wzgrx.dexadapt.Hex
import io.github.wzgrx.dexadapt.io.AtomicFiles
import io.github.wzgrx.dexadapt.runtime.ContractMonitor
import kotlinx.serialization.builtins.MapSerializer
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.json.Json
import java.io.File
import java.nio.file.Files
import java.security.MessageDigest
import java.util.concurrent.CancellationException
import java.util.concurrent.ConcurrentHashMap

/**
 * 基于 `:core` [AtomicFiles] 的 [ContractMonitor.Store] 文件持久化实现：
 * - 按 `contract-<SHA-256(tableKey)>.json` 隔离文件，防止路径穿越，且淘汰仅作用于该专属命名空间，绝不误删同目录其他 JSON；
 * - 写入与淘汰共享按规范目录划分的互斥锁，杜绝并发保存互相删除刚落盘的记录；
 * - 写入采用唯一临时文件 + `fsync` + 降级原子替换，读取前拒绝符号链接并施加有界字节上限。
 */
class FileContractStore(
    private val directory: File,
    private val maxEntries: Int = DEFAULT_MAX_ENTRIES,
) : ContractMonitor.Store {
    init {
        require(maxEntries >= 1) { "maxEntries 必须 >= 1" }
    }

    override fun load(tableKey: String): Map<String, String> {
        val file = fileFor(tableKey)
        val path = file.toPath()
        if (Files.isSymbolicLink(path) || !file.isFile || file.length() !in 1..MAX_FILE_BYTES) return emptyMap()
        return try {
            json.decodeFromString(mapSerializer, file.readText(Charsets.UTF_8))
        } catch (e: CancellationException) {
            throw e
        } catch (e: VirtualMachineError) {
            throw e
        } catch (_: Exception) {
            emptyMap()
        }
    }

    override fun save(tableKey: String, verdicts: Map<String, String>) {
        val target = fileFor(tableKey)
        val sorted = verdicts.toSortedMap()
        val payload = json.encodeToString(mapSerializer, sorted)
        require(payload.toByteArray(Charsets.UTF_8).size <= MAX_FILE_BYTES) { "契约持久化记录超出大小上限" }
        withDirectoryLock(directory) {
            AtomicFiles.writeText(target, payload, fsync = true)
            pruneLocked(keep = target)
        }
    }

    /** 删除指定表的持久化判定记录。 */
    fun delete(tableKey: String): Boolean = withDirectoryLock(directory) {
        try {
            Files.deleteIfExists(fileFor(tableKey).toPath())
        } catch (e: CancellationException) {
            throw e
        } catch (e: VirtualMachineError) {
            throw e
        } catch (_: Exception) {
            false
        }
    }

    /** 清理超出 [maxEntries] 预算的最旧契约记录（仅操作 `contract-<64位十六进制>.json`）。 */
    fun prune(keep: File? = null) {
        withDirectoryLock(directory) {
            pruneLocked(keep)
        }
    }

    private fun pruneLocked(keep: File?) {
        val files = directory.listFiles { f ->
            f.isFile && !Files.isSymbolicLink(f.toPath()) && CONTRACT_FILE_PATTERN.matches(f.name)
        }?.toList() ?: return
        if (files.size <= maxEntries) return
        val keepPath = keep?.let(::canonicalKey)
        var remaining = files.size
        val ordered = files.sortedWith(compareBy<File>({ it.lastModified() }, { it.name }))
        for (candidate in ordered) {
            if (remaining <= maxEntries) break
            if (canonicalKey(candidate) == keepPath) continue
            val deleted = try {
                Files.deleteIfExists(candidate.toPath())
            } catch (e: CancellationException) {
                throw e
            } catch (e: VirtualMachineError) {
                throw e
            } catch (_: Exception) {
                false
            }
            if (deleted) remaining--
        }
    }

    private fun fileFor(tableKey: String): File {
        val digest = Hex.of(MessageDigest.getInstance("SHA-256").digest(tableKey.toByteArray(Charsets.UTF_8)))
        return File(directory, "contract-$digest$SUFFIX")
    }

    companion object {
        const val DEFAULT_MAX_ENTRIES = 32
        private const val MAX_FILE_BYTES = 1024 * 1024L
        private const val SUFFIX = ".json"
        private val CONTRACT_FILE_PATTERN = Regex("""^contract-[0-9a-fA-F]{64}\.json$""")
        private val json = Json { prettyPrint = false; ignoreUnknownKeys = true }
        private val mapSerializer = MapSerializer(String.serializer(), String.serializer())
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
