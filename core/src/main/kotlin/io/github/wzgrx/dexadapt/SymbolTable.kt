package io.github.wzgrx.dexadapt

import io.github.wzgrx.dexadapt.resolve.ResolutionFunnel
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject

import java.util.concurrent.CancellationException

/** 两个或多个非别名符号命中同一目标的未声明碰撞记录。 */
@Serializable
data class Collision(
    val target: Resolved,
    val symbolIds: List<String>,
    val sameGroup: Boolean,
)

/** 单个符号对应的 DEX 条目级精准证明（用于区分同名类落盘来源及跨版本校验）。 */
@Serializable
data class DexProof(
    val dexEntry: String,
    val dexSha256: String,
)

/**
 * 显式判断该表是否属于分阶段优先扫出的半成品部分表：
 * 优先读取 v0.17.0 新增的显式 [SymbolTable.staged] 字段；旧版表回落到历史 [SymbolTable.partial] 字段，
 * 避免“全量扫完但存在可选符号缺失”与“分阶段扫描未完成”语义混淆。
 */
val SymbolTable.isStagedPartial: Boolean get() = staged ?: partial

/** 一个宿主构建的解析结果（符号表、名字表）：电脑上生成后随模块打包，或手机上本机适配现场生成。 */
@Serializable
data class SymbolTable(
    val versionCode: Long,
    /** 宿主安装包全部 classes*.dex 拼接后的 SHA-256 摘要。 */
    val dexSha256: String,
    val entries: Map<String, Resolved>,
    /** 无法解析的符号及其失败原因；依赖它们的功能保持关闭。 */
    val missing: Map<String, String> = emptyMap(),
    /**
     * 确认这个构建本来就没有的符号（[absentIn] 或 [ChannelScope]，例如国际版没有的入口）：不解析、不算缺失。
     * 运行时据此把用到它们的功能标成“这个版本没有”，而不是“适配失败”。没有时不写进 JSON。
     */
    val absent: List<String> = emptyList(),
    // ---- 以下只有本机适配生成的表才有（内置表不写，JSON 保持原样） ----
    /** 生成时的符号定义指纹（[Catalog.fingerprint] / [Catalog.engineFingerprint]）；模块更新改了查询后，本机表要重扫。 */
    val catalog: String = "",
    /** 生成方式：`dexkit`（手机上本机适配）。 */
    val generator: String = "",
    val generatedAt: Long = 0,
    /** 生成它的模块版本。 */
    val module: String = "",
    /** 宿主安装包身份（路径:大小:更新时间），变了就要重新核对。 */
    val apk: String = "",
    /** 解析用时（秒）和触发原因，给“版本适配”页和扫描报告看。 */
    val seconds: Long = 0,
    val reason: String = "",
    /**
     * 解析不到的符号里推测出的位置（分级回退，设计 10.8）：不在 [entries] 里，运行时只在有契约、观察通过后才用。
     * 符号仍然记在 [missing] 里。
     */
    val guesses: Map<String, Guessed> = emptyMap(),
    /**
     * 按需解析（设计 10.8）先交出去的部分表：只含前几批符号，后面的还在解析；完整表到了会替换它。
     * 模块 App 侧遇到部分表（例如解析中途被杀）要重扫。
     */
    val partial: Boolean = false,
    /** 新表标记宿主包名；空值仅用于兼容旧的内置表。 */
    val packageName: String = "",
    /** 仅用于本次宿主交付的随机代际编号；空表示常规内置或历史表。 */
    val recoveryToken: String = "",
    // ---- v0.15.0 诊断与碰撞扩展（为空时不写入 JSON，保持与旧版表格式 100% 一致） ----
    /** 未声明目标碰撞列表（除非通过 AliasSymbol 或 allowCollisionWith 显式放行）。 */
    val collisions: List<Collision> = emptyList(),
    /** 结构化过滤漏斗诊断（默认仅在 0 命中/多命中/碰撞或显式开启诊断时写入）。 */
    val diagnostics: Map<String, ResolutionFunnel> = emptyMap(),
    // ---- v0.17.0 增量扩展（全部默认空/null，未启用时 JSON 字节级不变） ----
    /** 显式区分分阶段部分表（true=分阶段未完，false=全量完成，null=沿用 partial 语义）。 */
    val staged: Boolean? = null,
    /** 按渠道/版本规则不适用当前构建的符号集合（便于有效覆盖率从分母剔除）。 */
    val notApplicable: Set<String> = emptySet(),
    /** 逐符号 DEX 来源与摘要证明。 */
    val dexProofs: Map<String, DexProof> = emptyMap(),
    /** 多命中符号（[MultiClassSymbol] / [MultiMethodSymbol]）解析出的有序目标列表。 */
    val multiEntries: Map<String, List<Resolved>> = emptyMap(),
    /** 按符号 ID 记录的量化置信度评分（0.0–1.0）。 */
    val confidenceScores: Map<String, Double> = emptyMap(),
    /** 生成该表时的解析器纪元（[DexAdaptEngine.RESOLVER_EPOCH]）。 */
    val engineEpoch: Int? = null,
    /** ART 15–17 高内联风险短方法的调用者签名表（符号 ID → 需同步反优化的调用者签名列表）；为空时不写 JSON。 */
    val deoptimizeCallers: Map<String, List<String>> = emptyMap(),
) {
    /** 推测的位置和推测方法。 */
    @Serializable
    data class Guessed(val at: Resolved, val how: String)

    fun toJson(): String = json.encodeToString(serializer(), this)

    companion object {
        private val json = Json { prettyPrint = true; prettyPrintIndent = "  "; encodeDefaults = false; classDiscriminator = "kind" }

        private val reader = Json { ignoreUnknownKeys = true; classDiscriminator = "kind" }

        /** 认识的条目种类（[Resolved] 各子类的 SerialName）。 */
        private val KINDS = setOf("class", "method", "field")

        private fun isReadableResolved(element: kotlinx.serialization.json.JsonElement): Boolean {
            val kind = ((element as? JsonObject)?.get("kind") as? JsonPrimitive)?.contentOrNull
            if (kind !in KINDS) return false
            return try {
                val _ = reader.decodeFromJsonElement(Resolved.serializer(), element)
                true
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                false
            }
        }

        private fun isReadableGuess(element: kotlinx.serialization.json.JsonElement): Boolean {
            val obj = element as? JsonObject ?: return false
            val at = obj["at"] ?: return false
            if (!isReadableResolved(at)) return false
            return try {
                val _ = reader.decodeFromJsonElement(Guessed.serializer(), element)
                true
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                false
            }
        }

        private fun isReadableCollision(element: kotlinx.serialization.json.JsonElement): Boolean {
            val obj = element as? JsonObject ?: return false
            val target = obj["target"] ?: return false
            if (!isReadableResolved(target)) return false
            return try {
                val _ = reader.decodeFromJsonElement(Collision.serializer(), element)
                true
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                false
            }
        }

        /**
         * 读表。条目的 `kind` 认不出（新版模块写的表、旧版读）或格式坏了时，只把这一条挪进 [missing]（R11），
         * 损坏的 [guesses]/[collisions] 单独剔除隔离，不让整张表解析失败、所有功能都显示“未适配”。
         */
        fun fromJson(text: String): SymbolTable {
            val root = reader.parseToJsonElement(text).jsonObject
            val entries = root["entries"] as? JsonObject
            val multiRaw = root["multiEntries"] as? JsonObject
            val guessesRaw = root["guesses"]
            val collisionsRaw = root["collisions"]
            if (entries == null && multiRaw == null && guessesRaw == null && collisionsRaw == null) {
                return reader.decodeFromJsonElement(serializer(), root)
            }
            val bad = LinkedHashMap<String, String>()
            val patched = LinkedHashMap(root)
            if (entries != null) {
                val good = buildJsonObject {
                    for ((id, e) in entries) {
                        val kind = ((e as? JsonObject)?.get("kind") as? JsonPrimitive)?.contentOrNull
                        if (isReadableResolved(e)) put(id, e) else bad[id] = "unreadable table entry (kind=$kind)"
                    }
                }
                patched["entries"] = good
            }
            if (multiRaw != null) {
                val goodMulti = buildJsonObject {
                    for ((id, arr) in multiRaw) {
                        val items = arr as? JsonArray
                        if (items == null) {
                            bad[id] = "unreadable multiEntries value"
                            continue
                        }
                        val validItems = items.filter(::isReadableResolved)
                        if (validItems.size == items.size) {
                            put(id, buildJsonArray { validItems.forEach(::add) })
                        } else {
                            bad[id] = "unreadable multiEntries item(s)"
                        }
                    }
                }
                patched["multiEntries"] = goodMulti
            }
            if (guessesRaw != null) {
                val obj = guessesRaw as? JsonObject
                patched["guesses"] = if (obj == null) {
                    buildJsonObject {}
                } else {
                    buildJsonObject {
                        for ((id, g) in obj) {
                            if (isReadableGuess(g)) put(id, g)
                        }
                    }
                }
            }
            if (collisionsRaw != null) {
                val arr = collisionsRaw as? JsonArray
                patched["collisions"] = if (arr == null) {
                    buildJsonArray {}
                } else {
                    buildJsonArray {
                        for (c in arr) {
                            if (isReadableCollision(c)) add(c)
                        }
                    }
                }
            }
            val table = reader.decodeFromJsonElement(serializer(), JsonObject(patched))
            return if (bad.isEmpty()) table else table.copy(missing = table.missing + bad)
        }

        /** 模块 APK / core:symbols jar 内的内置表资源路径。 */
        fun resourcePath(versionCode: Long) = "symbols/$versionCode.json"

        /** 本机适配生成的表在 LSPosed 远程文件里的名字（模块 App 写，宿主进程读）。 */
        fun remoteFileName(versionCode: Long) = "symbols-$versionCode.json"

        /** 安装包身份（[SymbolTable.apk]）：路径、大小、更新时间。生成本机表时记下，宿主进程据此认表是不是对着自己生成的。 */
        fun apkIdentity(path: String, size: Long, lastUpdateTime: Long) = "$path:$size:$lastUpdateTime"
    }
}

@Serializable
sealed interface Resolved {
    @Serializable
    @SerialName("class")
    data class Class(val name: String) : Resolved

    /** [params] 与 [returns] 使用 JVM 类型名（`int`、`java.lang.String`、`a.b.C[]`）。 */
    @Serializable
    @SerialName("method")
    data class Method(val owner: String, val name: String, val params: List<String>, val returns: String) : Resolved {
        val isConstructor: Boolean get() = name == "<init>"
    }

    @Serializable
    @SerialName("field")
    data class Field(val owner: String, val name: String, val type: String) : Resolved
}
