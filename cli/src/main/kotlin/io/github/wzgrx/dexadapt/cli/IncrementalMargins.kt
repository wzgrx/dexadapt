package io.github.wzgrx.dexadapt.cli

import io.github.wzgrx.dexadapt.Resolved
import io.github.wzgrx.dexadapt.Symbol
import io.github.wzgrx.dexadapt.SymbolTable
import io.github.wzgrx.dexadapt.io.AtomicFiles
import io.github.wzgrx.dexadapt.resolve.SymbolGraph
import io.github.wzgrx.dexadapt.resolve.SymbolMargin
import io.github.wzgrx.dexadapt.spec.Spec
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.io.File
import java.nio.file.Files
import java.util.concurrent.CancellationException

/** 每个包、构建、DEX/ARSC 身份和引擎一个记录；每行按自己的查询、组约束及拓扑依赖匹配。 */
internal object IncrementalMargins {
    private val json = Json { encodeDefaults = true }
    private const val FORMAT = "symbol-rows-v3"
    private const val MAX_BYTES = 32L * 1024 * 1024

    @Serializable
    data class Row(val fingerprint: String, val margin: MatrixCache.Margin?)

    @Serializable
    data class Snapshot(
        val spec: String,
        val table: String,
        val rows: Map<String, Row>,
        val fingerprints: Map<String, String>,
    )

    fun verifiedEntries(
        table: SymbolTable,
        previous: Map<String, String>,
        current: Map<String, String>,
        absent: Set<String>,
    ): Map<String, Resolved> = table.entries.filterKeys {
        it !in absent && current[it]?.let { fingerprint -> previous[it] == fingerprint } == true
    }

    @Serializable
    private data class Record(val key: String, val snapshot: Snapshot, val checksum: String)

    data class Result(val rows: Map<String, Row>, val margins: List<SymbolMargin>, val reused: Int, val computed: Int)

    fun key(engine: String, pkg: String, build: String, dex: String, arsc: String = ""): String =
        MatrixCache.hash(listOf(FORMAT, engine, pkg, build, dex, arsc).joinToString("\u0000"))

    /**
     * 基于拓扑分层迭代计算全目录符号指纹（避免深链栈溢出）：
     * - 自动纳入直接与传递依赖符号指纹；
     * - 自动纳入所属 `coupledGroups` 与 `jointGroups` 组定义，避免耦合/联合约束变更时误命中旧缓存。
     */
    fun fingerprints(spec: Spec): Map<String, String> {
        val problems = spec.catalog.problems()
        require(problems.isEmpty()) { problems.joinToString("\n") }
        val encoded = spec.encode()
        val declarations = encoded.getValue("symbols").jsonArray.associate {
            val fields = it.jsonObject
            // 契约在 Hook 阶段使用，不影响符号解析或余量。
            fields.getValue("id").jsonPrimitive.content to JsonObject(fields - "contract").toString()
        }
        val groupTags = HashMap<String, MutableList<String>>()
        for (group in spec.catalog.coupledGroups) {
            val tag = "coupled:${group.name}:${group.symbolIds.sorted().joinToString(",")}"
            for (memberId in group.symbolIds) {
                groupTags.getOrPut(memberId, ::ArrayList) += tag
            }
        }
        for (group in spec.catalog.jointGroups) {
            val tag = buildString {
                append("joint:").append(group.id).append(':')
                append(group.members.map { it.id }.sorted().joinToString(","))
                append('|')
                append(
                    group.constraints.map { c ->
                        "${c.javaClass.simpleName}:${c.involvedSymbols().joinToString(",") { it.id }}"
                    }.sorted().joinToString(","),
                )
            }
            for (member in group.members) {
                groupTags.getOrPut(member.id, ::ArrayList) += tag
            }
        }
        val memo = HashMap<String, String>(spec.catalog.symbols.size)
        val levels = SymbolGraph.topologicalLevels(spec.catalog.symbols)
        for (level in levels) {
            for (symbol in level) {
                val parts = ArrayList<String>()
                parts += declarations.getValue(symbol.id)
                for ((_, dep) in SymbolGraph.dependencies(symbol)) {
                    val depId = requireNotNull(dep).id
                    parts += memo.getValue(depId)
                }
                groupTags[symbol.id]?.sorted()?.let(parts::addAll)
                memo[symbol.id] = MatrixCache.hash(parts.joinToString("\u0000"))
            }
        }
        return spec.catalog.symbols.associate { it.id to memo.getValue(it.id) }
    }

    fun collect(
        symbols: List<Symbol>,
        fingerprints: Map<String, String>,
        table: SymbolTable,
        previous: Map<String, Row>,
        calculate: (Symbol) -> SymbolMargin?,
    ): Result {
        val rows = LinkedHashMap<String, Row>()
        val margins = ArrayList<SymbolMargin>()
        var reused = 0
        var computed = 0
        for (symbol in symbols) {
            val id = symbol.id
            if (id in table.missing) continue
            val fingerprint = fingerprints.getValue(id)
            val row = previous[id]?.takeIf { it.fingerprint == fingerprint }?.also { reused++ } ?: run {
                computed++
                val margin = calculate(symbol)
                Row(fingerprint, margin?.let { MatrixCache.Margin(id, it.drops.map { d -> MatrixCache.Drop(d.constraint, d.count) }) })
            }
            val report = row.margin?.let { m -> SymbolMargin(id, m.drops.map { SymbolMargin.Drop(it.constraint, it.count) }) }
            if (report != null) margins += report
            if (report == null || report.drops.none { it.count == SymbolMargin.UNKNOWN }) rows[id] = row
        }
        return Result(rows, margins, reused, computed)
    }

    fun read(dir: File, key: String): Snapshot? = try {
        val file = File(dir, "$key.json")
        require(!Files.isSymbolicLink(file.toPath()))
        require(file.length() in 1..MAX_BYTES)
        val record = json.decodeFromString(Record.serializer(), file.readText(Charsets.UTF_8))
        require(record.key == key && checksum(record.snapshot) == record.checksum)
        record.snapshot
    } catch (e: CancellationException) {
        throw e
    } catch (e: VirtualMachineError) {
        throw e
    } catch (_: Exception) {
        null
    }

    /** 改用 `:core` [AtomicFiles] 原子持久化，支持 `ATOMIC_MOVE` 降级与 Windows 只读目标处理。 */
    fun write(dir: File, key: String, snapshot: Snapshot) {
        val text = json.encodeToString(Record.serializer(), Record(key, snapshot, checksum(snapshot)))
        AtomicFiles.writeText(File(dir, "$key.json"), text, fsync = true)
    }

    private fun checksum(snapshot: Snapshot): String = MatrixCache.hash(json.encodeToString(Snapshot.serializer(), snapshot))
}
