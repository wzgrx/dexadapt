package io.github.wzgrx.dexadapt.cli

import io.github.wzgrx.dexadapt.Hex
import io.github.wzgrx.dexadapt.SymbolTable
import io.github.wzgrx.dexadapt.io.AtomicFiles
import io.github.wzgrx.dexadapt.resolve.SymbolMargin
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.io.File
import java.nio.file.Files
import java.security.MessageDigest
import java.util.concurrent.CancellationException

/** 仅在明确要求 incremental 时复用；key 含完整 spec、引擎字节码、构建及代码身份。parity 始终另跑。 */
internal object MatrixCache {
    private val json = Json { encodeDefaults = true; ignoreUnknownKeys = true }

    @Serializable
    data class Drop(val constraint: String, val count: Int)

    @Serializable
    data class Margin(val id: String, val drops: List<Drop>)

    @Serializable
    data class Payload(val table: String, val margins: List<Margin>)

    @Serializable
    data class Record(val key: String, val payload: Payload, val checksum: String)

    fun hash(text: String): String = Hex.of(MessageDigest.getInstance("SHA-256").digest(text.toByteArray(Charsets.UTF_8)))

    fun engine(): String {
        val hash = MessageDigest.getInstance("SHA-256")
        val classes = listOf(
            MatrixCache::class.java,
            io.github.wzgrx.dexadapt.resolve.SymbolResolver::class.java,
            io.github.wzgrx.dexadapt.dexlib.DexIndex::class.java,
            io.github.wzgrx.dexadapt.spec.Spec::class.java,
        )
        val locations = classes.mapNotNull { cls ->
            val url = cls.protectionDomain?.codeSource?.location
            if (url == null) {
                hash.update("unknown:${cls.name}".toByteArray(Charsets.UTF_8))
                null
            } else {
                File(url.toURI())
            }
        }.distinctBy { it.canonicalPath }
        for (location in locations) {
            val files = if (location.isDirectory) {
                location.walkTopDown()
                    .filter { it.isFile }
                    .sortedBy { normalizedRelPath(location, it) }
                    .toList()
            } else {
                listOf(location)
            }
            for (file in files) {
                if (location.isDirectory) {
                    hash.update(normalizedRelPath(location, file).toByteArray(Charsets.UTF_8))
                    hash.update(0)
                }
                file.inputStream().use { input ->
                    val b = ByteArray(65536)
                    while (true) {
                        val n = input.read(b)
                        if (n < 0) break
                        hash.update(b, 0, n)
                    }
                }
            }
        }
        return Hex.of(hash.digest())
    }

    internal fun normalizedRelPath(root: File, file: File): String =
        file.relativeTo(root).path.replace(File.separatorChar, '/')

    fun read(dir: File, key: String): Pair<SymbolTable, List<SymbolMargin>>? = try {
        val file = File(dir, "$key.json")
        require(!Files.isSymbolicLink(file.toPath()))
        require(file.length() in 1..32L * 1024 * 1024)
        val record = json.decodeFromString(Record.serializer(), file.readText(Charsets.UTF_8))
        require(record.key == key)
        require(hash(json.encodeToString(Payload.serializer(), record.payload)) == record.checksum)
        SymbolTable.fromJson(record.payload.table) to record.payload.margins.map { row ->
            SymbolMargin(row.id, row.drops.map { SymbolMargin.Drop(it.constraint, it.count) })
        }
    } catch (e: CancellationException) {
        throw e
    } catch (e: VirtualMachineError) {
        throw e
    } catch (_: Exception) {
        null
    }

    /** 改用 `:core` [AtomicFiles] 原子持久化，彻底修复 Windows 下 `renameTo` 覆盖目标必败问题。 */
    fun write(dir: File, key: String, table: SymbolTable, margins: List<SymbolMargin>) {
        val payload = Payload(
            table.toJson(),
            margins.map { row -> Margin(row.id, row.drops.map { Drop(it.constraint, it.count) }) },
        )
        val record = Record(key, payload, hash(json.encodeToString(Payload.serializer(), payload)))
        val bytes = json.encodeToString(Record.serializer(), record).toByteArray(Charsets.UTF_8)
        AtomicFiles.writeBytes(File(dir, "$key.json"), bytes, fsync = true)
    }
}
