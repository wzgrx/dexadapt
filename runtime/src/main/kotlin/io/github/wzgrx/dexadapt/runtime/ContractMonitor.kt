package io.github.wzgrx.dexadapt.runtime

import io.github.wzgrx.dexadapt.Contract
import io.github.wzgrx.dexadapt.Hex
import kotlinx.serialization.builtins.MapSerializer
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.json.Json
import java.security.MessageDigest
import io.github.wzgrx.dexadapt.SymbolTable
import io.github.wzgrx.dexadapt.ValueRule
import java.util.concurrent.CancellationException
import java.util.concurrent.ConcurrentHashMap

/**
 * 观察模式（[Contract]）：本机适配出的新表，带契约的 Hook 点先只记录调用、不改行为；被调用够次数且都满足契约才放开，
 * 有一次不满足就判“未适配”。判定结果按表保存（[Store]），同一张表下次启动不用再观察。
 *
 * 线程安全；[record] 在 Hook 里调用，普通异常视为规则不满足，绝不吞噬取消异常与严重 VM 错误；
 * 持久化通过独立 [persistLock] 串行化快照构造与落盘，杜绝并发旧快照覆写新判定。
 */
class ContractMonitor(
    private val contracts: Map<String, Contract>,
    /** 这张表的身份（[key]）；表换了（热适配）要新建一个。 */
    tableKey: String,
    /** 把 `$id` 类型和类名解析成 Class（宿主的 ClassLoader + 符号表）；解析不了返回 null。 */
    private val classOf: (String) -> Class<*>?,
    private val store: Store? = null,
    private val log: (String) -> Unit = {},
) {
    enum class Verdict { OBSERVING, PASSED, VIOLATED }

    /** 判定结果的持久化（宿主进程自己的文件即可）。 */
    interface Store {
        /** 读这张表已经判定过的：符号 id → 结果（`passed` / `violated:原因`）。 */
        fun load(tableKey: String): Map<String, String>
        fun save(tableKey: String, verdicts: Map<String, String>)
    }

    private class Progress {
        @Volatile var calls = 0
        @Volatile var reason: String? = null
        @Volatile var verdict = Verdict.OBSERVING
    }

    // 老的未绑定规则的判定不能迁移；只重新观察，不需要重新解析DEX。
    val tableKey: String = "$tableKey-rules2-${rulesFingerprint(contracts)}"
    private val progress = ConcurrentHashMap<String, Progress>()
    private val persistLock = Any()
    private val regexCache = ConcurrentHashMap<String, Regex>()

    init {
        val saved = try {
            store?.load(this.tableKey).orEmpty()
        } catch (e: CancellationException) {
            throw e
        } catch (e: VirtualMachineError) {
            throw e
        } catch (_: Exception) {
            emptyMap()
        }
        for ((id, v) in saved) {
            if (id !in contracts) continue
            val p = Progress()
            when {
                v == "passed" -> p.verdict = Verdict.PASSED
                v.startsWith("violated") -> {
                    // 先发布原因再发布终态，避免并发读看到 VIOLATED 但 reason 为空
                    p.reason = v.substringAfter(':', "")
                    p.verdict = Verdict.VIOLATED
                }
            }
            progress[id] = p
        }
    }

    fun contract(id: String): Contract? = contracts[id]

    fun verdict(id: String): Verdict = if (id !in contracts) Verdict.PASSED else progress[id]?.verdict ?: Verdict.OBSERVING

    fun reason(id: String): String? = progress[id]?.reason

    /** 原子读取单个符号的当前契约判定与原因，避免并发切换终态时读取不一致。 */
    internal fun verdictAndReason(id: String): Pair<Verdict, String?> {
        if (id !in contracts) return Verdict.PASSED to null
        val p = progress[id] ?: return Verdict.OBSERVING to null
        return synchronized(p) { p.verdict to p.reason }
    }

    /** 已观察到的满足契约的调用次数。 */
    fun calls(id: String): Int = progress[id]?.calls ?: 0

    /**
     * 记录一次调用（方法正常返回后）。返回记录后的判定；判定变了（通过或违反）时保存。
     * [receiver] 是 this，[result] 是返回值，[onMainThread] 是这次调用是否在主线程。
     */
    fun record(id: String, receiver: Any?, args: List<Any?>, result: Any?, onMainThread: Boolean): Verdict {
        val c = contracts[id] ?: return Verdict.PASSED
        val p = progress.getOrPut(id) { Progress() }
        if (p.verdict != Verdict.OBSERVING) return p.verdict
        val problem = try {
            check(c, receiver, args, result, onMainThread)
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            throw e
        } catch (e: CancellationException) {
            throw e
        } catch (e: VirtualMachineError) {
            throw e
        } catch (e: Exception) {
            "检查出错：${e.message}"
        } catch (e: LinkageError) {
            "检查出错：${e.message}"
        }
        var logLine: String? = null
        val decided = synchronized(p) {
            if (p.verdict != Verdict.OBSERVING) return p.verdict
            if (problem != null) {
                p.reason = problem
                p.verdict = Verdict.VIOLATED
                logLine = "contract $id violated: $problem"
                Verdict.VIOLATED
            } else if (++p.calls >= c.minCalls) {
                p.verdict = Verdict.PASSED
                logLine = "contract $id passed after ${p.calls} calls"
                Verdict.PASSED
            } else {
                return p.verdict
            }
        }
        logLine?.let(::safeLog)
        persist()
        return decided
    }

    private fun safeLog(message: String) {
        try {
            log(message)
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            throw e
        } catch (e: CancellationException) {
            throw e
        } catch (e: VirtualMachineError) {
            throw e
        } catch (_: Exception) {
            // 日志回调失败不得阻断后续持久化
        }
    }

    private fun persist() {
        val targetStore = store ?: return
        synchronized(persistLock) {
            val snapshot = LinkedHashMap<String, String>()
            for ((id, p) in progress) {
                val v = p.verdict
                if (v != Verdict.OBSERVING) {
                    snapshot[id] = if (v == Verdict.PASSED) "passed" else "violated:${p.reason.orEmpty()}"
                }
            }
            try {
                targetStore.save(tableKey, snapshot)
            } catch (e: InterruptedException) {
                Thread.currentThread().interrupt()
                throw e
            } catch (e: CancellationException) {
                throw e
            } catch (e: VirtualMachineError) {
                throw e
            } catch (e: Exception) {
                safeLog("contract verdicts not saved: ${e.message}")
            }
        }
    }

    /** 不满足的原因；满足时为 null。 */
    internal fun check(c: Contract, receiver: Any?, args: List<Any?>, result: Any?, onMainThread: Boolean): String? {
        c.mainThread?.let { want -> if (want != onMainThread) return if (want) "不在主线程被调用" else "在主线程被调用" }
        c.receiver?.let { rule -> fails(rule, receiver)?.let { return "this $it" } }
        for ((i, rule) in c.args) {
            if (i >= args.size) return "参数 $i 不存在（只有 ${args.size} 个）"
            fails(rule, args[i])?.let { return "参数 $i $it" }
        }
        c.returns?.let { rule -> fails(rule, result)?.let { return "返回值 $it" } }
        return null
    }

    private val classCache = ConcurrentHashMap<String, Result<Class<*>>>()

    private fun fails(rule: ValueRule, v: Any?): String? = when (rule) {
        ValueRule.NotNull -> if (v == null) "是 null" else null
        is ValueRule.InstanceOf -> {
            val cached = classCache[rule.of]
            val res = cached ?: run {
                val resolved = try {
                    Result.success(classOf(rule.of) ?: error("找不到类 ${rule.of}"))
                } catch (e: InterruptedException) {
                    Thread.currentThread().interrupt()
                    throw e
                } catch (e: CancellationException) {
                    throw e
                } catch (e: VirtualMachineError) {
                    throw e
                } catch (e: Exception) {
                    Result.failure(e)
                } catch (e: LinkageError) {
                    Result.failure(e)
                }
                classCache.putIfAbsent(rule.of, resolved) ?: resolved
            }
            val cls = res.getOrThrow()
            when {
                v == null -> "是 null，应该是 ${rule.of}"
                !cls.isInstance(v) -> "是 ${v.javaClass.name}，应该是 ${rule.of}"
                else -> null
            }
        }
        is ValueRule.Matches -> {
            val regex = regexCache.computeIfAbsent(rule.regex) { Regex(it) }
            when {
                v == null -> "是 null，应该匹配 /${rule.regex}/"
                !regex.matches(v.toString()) -> "“${v.toString().take(40)}”不匹配 /${rule.regex}/"
                else -> null
            }
        }
        is ValueRule.Range -> {
            val n = when (v) {
                is Number -> v.toDouble()
                is Char -> v.code.toDouble()
                is Boolean -> if (v) 1.0 else 0.0
                else -> null
            }
            when {
                n == null -> "不是数字（${v?.javaClass?.name}）"
                !n.isFinite() -> "不是有限数字"
                n < rule.min || n > rule.max -> "是 $n，不在 ${rule.min}..${rule.max}"
                else -> null
            }
        }
    }

    companion object {
        /** 表的身份：同一份宿主代码（dex 摘要）+ 同一版查询（目录指纹）。 */
        fun key(table: SymbolTable): String = digest(SymbolTable(
            versionCode = table.versionCode,
            dexSha256 = table.dexSha256,
            entries = table.entries.toSortedMap(),
            absent = table.absent.sorted(),
            catalog = table.catalog,
            guesses = table.guesses.toSortedMap(),
            packageName = table.packageName,
        ).toJson())

        private fun rulesFingerprint(contracts: Map<String, Contract>): String {
            val ordered = contracts.toSortedMap().mapValues { (_, c) -> c.copy(args = c.args.toSortedMap()) }
            return digest(Json.encodeToString(MapSerializer(String.serializer(), Contract.serializer()), ordered))
        }

        private fun digest(text: String): String = Hex.of(MessageDigest.getInstance("SHA-256").digest(text.toByteArray(Charsets.UTF_8)))
    }
}
