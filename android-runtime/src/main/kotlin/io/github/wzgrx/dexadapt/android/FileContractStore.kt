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

/**
 * 基于 `:core` [AtomicFiles] 的 [ContractMonitor.Store] 文件持久化实现：
 * - 按 `SHA-256(tableKey)` 隔离文件，防止路径穿越；
 * - 写入采用唯一临时文件 + `fsync` + 降级原子替换，杜绝崩溃截断或损坏 JSON；
 * - 支持有界字节上限读取与按最新修改时间裁剪过期记录（[prune]）。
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
        if (!file.isFile || file.length() !in 1..MAX_FILE_BYTES) return emptyMap()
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
        AtomicFiles.writeText(target, payload, fsync = true)
        prune(keep = target)
    }

    /** 删除指定表的持久化判定记录。 */
    fun delete(tableKey: String): Boolean = try {
        Files.deleteIfExists(fileFor(tableKey).toPath())
    } catch (_: Exception) {
        false
    }

    /** 清理超出 [maxEntries] 预算的最旧契约记录。 */
    fun prune(keep: File? = null) {
        val files = directory.listFiles { f -> f.isFile && f.name.endsWith(SUFFIX) }?.toList() ?: return
        if (files.size <= maxEntries) return
        val keepPath = keep?.let {
            try {
                it.canonicalPath
            } catch (_: Exception) {
                it.absolutePath
            }
        }
        var remaining = files.size
        val ordered = files.sortedWith(compareBy<File>({ it.lastModified() }, { it.name }))
        for (candidate in ordered) {
            if (remaining <= maxEntries) break
            val candidatePath = try {
                candidate.canonicalPath
            } catch (_: Exception) {
                candidate.absolutePath
            }
            if (candidatePath == keepPath) continue
            val deleted = try {
                Files.deleteIfExists(candidate.toPath())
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
        private val json = Json { prettyPrint = false; ignoreUnknownKeys = true }
        private val mapSerializer = MapSerializer(String.serializer(), String.serializer())
    }
}
