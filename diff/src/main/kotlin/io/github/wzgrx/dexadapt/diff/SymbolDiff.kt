package io.github.wzgrx.dexadapt.diff

import io.github.wzgrx.dexadapt.Resolved
import io.github.wzgrx.dexadapt.SymbolTable
import io.github.wzgrx.dexadapt.dexlib.DexIndex
import io.github.wzgrx.dexadapt.resolve.AccessFlag
import io.github.wzgrx.dexadapt.resolve.ClassView
import io.github.wzgrx.dexadapt.resolve.MethodView
import io.github.wzgrx.dexadapt.resolve.R8MergeDetector
import kotlinx.serialization.Serializable

/**
 * 模块视角：spec 里每个符号在旧版、新版各解析到哪里。新版解析失败的，按混淆映射给出“推测的新位置”，
 * 方便判断是查询坏了（位置还在、只是特征变了）还是功能没了。
 */
@Serializable
data class SymbolDiff(val rows: List<Row>) {
    @Serializable
    data class Row(
        val id: String,
        val status: Status,
        val old: String?,
        val new: String?,
        /** 新版失败的原因（解析器给的）。 */
        val reason: String? = null,
        /** 新版失败时，按混淆映射推测的位置。 */
        val guess: String? = null,
        /** 方法：新旧操作码序列的相似度（不代表参数/常量/分支语义相同），0～1；低说明“找到了但逻辑可能变了”，要复核 Hook 的写法。 */
        val bodySimilarity: Double? = null,
        /** 方法：Hook 可能不生效的风险（太小可能被 ART 内联、抽象方法……）。 */
        val hookRisk: String? = null,
        val semanticEvidence:List<String> = emptyList(),
        val beforeStringLoads:List<String> = emptyList(),
        val afterStringLoads:List<String> = emptyList(),
        /** 结构化 Hook 风险分类（含 `INLINE_RISK` / `R8_MERGED_CLASS` / `ABSTRACT` / `NATIVE`）。 */
        val riskKinds: List<HookRisk.Kind> = emptyList(),
        /** ART 15–17 高内联风险方法建议同步反优化的调用者签名列表（基于 `DexIndex.callersByCallee`）。 */
        val deoptimizeCandidates: List<String> = emptyList(),
    )

    enum class Status {
        /** 两边位置一样。 */
        SAME,
        /** 名字变了（混淆改名），查询跟上了。 */
        MOVED,
        /** 新版解析不到。 */
        LOST,
        /** 旧版没有、新版有。 */
        GAINED,
        /** 两边都没有。 */
        ABSENT,
    }

    val counts: Map<Status, Int> get() = rows.groupingBy { it.status }.eachCount()

    companion object {
        fun of(old: SymbolTable, new: SymbolTable, mapping: ClassMatcher.Result?, oldIndex: DexIndex? = null, newIndex: DexIndex? = null): SymbolDiff {
            val ids = (old.entries.keys + old.missing.keys + new.entries.keys + new.missing.keys).toSortedSet()
            val methodMap = mapping?.methods?.associate { it.old to it.new }.orEmpty()
            return SymbolDiff(ids.map { id ->
                val a = old.entries[id]
                val b = new.entries[id]
                when {
                    a != null && b != null -> {
                        val ma = (a as? Resolved.Method)?.let { method(oldIndex, it) }
                        val mb = (b as? Resolved.Method)?.let { method(newIndex, it) }
                        val ownerNew = when (b) {
                            is Resolved.Method -> newIndex?.classes?.get(b.owner)
                            is Resolved.Class -> newIndex?.classes?.get(b.name)
                            is Resolved.Field -> newIndex?.classes?.get(b.owner)
                        }
                        val callerList = if (mb != null && newIndex != null) {
                            newIndex.callersOf(mb.signature).map { it.signature }.distinct().sorted()
                        } else {
                            emptyList()
                        }
                        val risk = when {
                            mb != null -> HookRisk.of(mb, callerList.size, ownerNew)
                            b is Resolved.Class && HookRisk.isR8MergedClass(ownerNew) ->
                                "目标类为 R8 水平合并类（含 \$r8\$classId），该物理类承载多个原逻辑类，Hook 时需按 \$r8\$classId 区分分支"
                            else -> null
                        }
                        val kinds = HookRisk.kindsOf(mb, callerList.size, ownerNew)
                        val deoptCands = if (mb != null && HookRisk.Kind.INLINE_RISK in kinds) {
                            callerList.take(HookRisk.MAX_DEOPTIMIZE_CANDIDATES)
                        } else {
                            emptyList()
                        }
                        Row(
                            id, if (a == b) Status.SAME else Status.MOVED, text(a), text(b),
                            bodySimilarity = if (ma != null && mb != null) BodySimilarity.of(ma.opcodes, mb.opcodes) else null,
                            hookRisk = risk,
                            semanticEvidence = if(ma!=null && mb!=null)buildList {
                                if(ma.orderedStrings!=mb.orderedStrings)add("字符串加载顺序变化，需核对extra键/比较值的角色")
                                if(ma.strings!=mb.strings)add("字符串常量集合变化，需核对键/值角色")
                                if(ma.numbers!=mb.numbers)add("数字常量集合变化，需核对开关code/selector")
                                if(ma.calls!=mb.calls)add("调用签名集合变化，可能包含混淆改名；需核对真实调用")
                                if(ma.fieldRefs!=mb.fieldRefs)add("字段引用集合变化，需核对数据流")
                                add("操作码相似度不证明参数含义或分支语义等价")
                            } else emptyList(),
                            beforeStringLoads=if(ma!=null && mb!=null && ma.orderedStrings!=mb.orderedStrings)ma.orderedStrings.take(32).map { it.take(256) } else emptyList(),
                            afterStringLoads=if(ma!=null && mb!=null && ma.orderedStrings!=mb.orderedStrings)mb.orderedStrings.take(32).map { it.take(256) } else emptyList(),
                            riskKinds = kinds,
                            deoptimizeCandidates = deoptCands,
                        )
                    }
                    a != null -> Row(id, Status.LOST, text(a), null, new.missing[id], mapping?.let { guess(a, it.byOld, methodMap) })
                    b != null -> Row(id, Status.GAINED, null, text(b))
                    else -> Row(id, Status.ABSENT, null, null, new.missing[id])
                }
            })
        }

        private fun method(index: DexIndex?, r: Resolved.Method) =
            index?.classes?.get(r.owner)?.methods?.firstOrNull { it.name == r.name && it.params == r.params && it.returns == r.returns }

        fun text(r: Resolved): String = when (r) {
            is Resolved.Class -> r.name
            is Resolved.Method -> "${r.owner}#${r.name}(${r.params.joinToString(",")})${r.returns}"
            is Resolved.Field -> "${r.owner}#${r.name}:${r.type}"
        }

        private fun guess(r: Resolved, classes: Map<String, String>, methods: Map<String, String>): String? = when (r) {
            is Resolved.Class -> classes[r.name]
            is Resolved.Method -> methods["${r.owner}#${r.name}(${r.params.joinToString(",")})${r.returns}"]
                ?: classes[r.owner]?.let { "$it#?（类配上了，方法没有唯一对应）" }
            is Resolved.Field -> classes[r.owner]?.let { "$it#?:${classes[r.type] ?: r.type}" }
        }
    }
}

/** ProGuard 格式的映射（jadx 的“加载映射”、retrace 能直接用）。 */
object MappingWriter {
    /**
     * 旧名 → 新名：在 jadx 里打开新版、加载它，新版的混淆名显示成旧版的名字，旧版里的笔记和理解能直接沿用。
     * [names] 可以再给旧版的类起可读的名字（例如模块的符号 id），有的话用它代替旧名。
     */
    fun proguard(result: ClassMatcher.Result, names: Map<String, String> = emptyMap()): String = buildString {
        val methodsByClass = result.methods.groupBy { it.old.substringBefore('#') }
        for (p in result.classes.sortedBy { it.old }) {
            // 先计算改名方法列表：类名保持不变但内部方法发生改名时仍需保留映射输出
            val renamedMethods = methodsByClass[p.old].orEmpty().mapNotNull { m ->
                val oldName = m.old.substringAfter('#').substringBefore('(')
                val newName = m.new.substringAfter('#').substringBefore('(')
                if (oldName == newName) {
                    null
                } else {
                    val params = m.old.substringAfter('(').substringBefore(')')
                    val ret = m.old.substringAfterLast(')')
                    "    $ret $oldName($params) -> $newName"
                }
            }
            if (p.old == p.new && p.old !in names && renamedMethods.isEmpty()) continue
            appendLine("${names[p.old] ?: p.old} -> ${p.new}:")
            renamedMethods.forEach(::appendLine)
        }
    }
}

/** 两段指令序列的相似度（0～1）：短的用最长公共子序列，长的用操作码直方图。 */
object BodySimilarity {
    fun of(a: List<String>, b: List<String>): Double {
        if (a.isEmpty() && b.isEmpty()) return 1.0
        if (a.isEmpty() || b.isEmpty()) return 0.0
        if (a.size.toLong() * b.size > 4_000_000) {
            val ha = a.groupingBy { it }.eachCount()
            val hb = b.groupingBy { it }.eachCount()
            val inter = (ha.keys + hb.keys).sumOf { minOf(ha[it] ?: 0, hb[it] ?: 0) }
            return 2.0 * inter / (a.size + b.size)
        }
        var prev = IntArray(b.size + 1)
        var cur = IntArray(b.size + 1)
        for (i in 1..a.size) {
            for (j in 1..b.size) cur[j] = if (a[i - 1] == b[j - 1]) prev[j - 1] + 1 else maxOf(prev[j], cur[j - 1])
            val t = prev; prev = cur; cur = t
        }
        return 2.0 * prev[b.size] / (a.size + b.size)
    }
}

/**
 * Hook 可能不生效的风险。LSPosed 一类框架改的是方法入口；ART 编译时把很小的方法内联进调用者，调用者里就不再走入口，
 * Hook 不触发（可以改 Hook 调用者，或让框架对调用者反优化）。抽象方法、native 方法以及 R8 水平合并类同理需要特别注意。
 */
object HookRisk {
    /** 结构化 Hook 风险分类枚举。 */
    @Serializable
    enum class Kind {
        ABSTRACT,
        NATIVE,
        INLINE_RISK,
        R8_MERGED_CLASS,
    }

    /** 指令数在这以内的方法，ART 很可能内联（ART 的内联上限按代码单元算，十几条指令就在范围里）。 */
    const val SMALL = 10
    /** `private` / `final` 非虚方法在单调用者场景下，ART 内联阈值相对更宽。 */
    const val NON_VIRTUAL_SINGLE_CALLER_SMALL = 16
    /** 建议同步反优化的调用者签名输出上限。 */
    const val MAX_DEOPTIMIZE_CANDIDATES = 16
    private const val R8_CLASS_ID_FIELD = R8MergeDetector.CLASS_ID_FIELD

    /** 判断类是否为 R8 水平类合并产物（委托 [R8MergeDetector.isHorizontallyMerged]，同时兼容显式 `$r8$classId` 与混淆鉴别字段）。 */
    fun isR8MergedClass(ownerClass: ClassView?): Boolean =
        ownerClass != null && R8MergeDetector.isHorizontallyMerged(ownerClass)

    private enum class InlineRiskLevel {
        NONE,
        SMALL_BODY,
        NON_VIRTUAL_LOW_CALLERS,
    }

    /** 统一计算内联风险等级，确保告警文本与 `riskKinds` 判定完全一致（统一排除 `<init>`/`<clinit>` 及统一调用者计数）。 */
    private fun inlineRiskLevel(m: MethodView, callers: Int): InlineRiskLevel {
        if ((m.flags and (AccessFlag.ABSTRACT or AccessFlag.NATIVE)) != 0) return InlineRiskLevel.NONE
        if (m.name == "<init>" || m.name == "<clinit>") return InlineRiskLevel.NONE
        if (m.opcodes.size <= SMALL) return InlineRiskLevel.SMALL_BODY
        val isNonVirtual = (m.flags and (AccessFlag.PRIVATE or AccessFlag.FINAL)) != 0
        return if (isNonVirtual && m.opcodes.size <= NON_VIRTUAL_SINGLE_CALLER_SMALL && callers <= 1) {
            InlineRiskLevel.NON_VIRTUAL_LOW_CALLERS
        } else {
            InlineRiskLevel.NONE
        }
    }

    /** 判断方法在 ART 15–17 下是否存在较高内联风险。 */
    fun isInlineRisk(m: MethodView, callers: Int): Boolean =
        inlineRiskLevel(m, callers) != InlineRiskLevel.NONE

    /** 返回目标方法/所属类的结构化风险分类列表。 */
    fun kindsOf(m: MethodView?, callers: Int, ownerClass: ClassView? = null): List<Kind> = buildList {
        if (m != null) {
            if ((m.flags and AccessFlag.ABSTRACT) != 0) {
                add(Kind.ABSTRACT)
            } else if ((m.flags and AccessFlag.NATIVE) != 0) {
                add(Kind.NATIVE)
            } else if (isInlineRisk(m, callers)) {
                add(Kind.INLINE_RISK)
            }
        }
        if (isR8MergedClass(ownerClass)) {
            add(Kind.R8_MERGED_CLASS)
        }
    }

    /** 静态推导高内联风险方法 [m] 在 [index] 中需同步反优化的调用者签名列表。 */
    fun deoptimizeCandidatesOf(m: MethodView, index: DexIndex, limit: Int = MAX_DEOPTIMIZE_CANDIDATES): List<String> {
        val callers = index.callersOf(m.signature)
        if (!isInlineRisk(m, callers.size)) return emptyList()
        return callers.asSequence().map { it.signature }.distinct().sorted().take(limit.coerceAtLeast(0)).toList()
    }

    fun of(m: MethodView, callers: Int, ownerClass: ClassView? = null): String? {
        if (m.flags and AccessFlag.ABSTRACT != 0) {
            return "抽象方法（接口或抽象类）：只调用它没关系；要 Hook 的话得 Hook 实现类"
        }
        if (m.flags and AccessFlag.NATIVE != 0) {
            return "native 方法：Java 层没有方法体，Hook 只拦得到 Java 侧的调用"
        }
        val risks = ArrayList<String>(2)
        val isPrivate = (m.flags and AccessFlag.PRIVATE) != 0
        val isFinal = (m.flags and AccessFlag.FINAL) != 0
        val nonVirtualTag = when {
            isPrivate && isFinal -> "private final 非虚方法"
            isPrivate -> "private 非虚方法"
            isFinal -> "final 非虚方法"
            else -> null
        }
        when (inlineRiskLevel(m, callers)) {
            InlineRiskLevel.SMALL_BODY -> {
                val callerNote = if (callers == 1) "、只有 1 个调用者" else ""
                val modNote = if (nonVirtualTag != null) "、且为 $nonVirtualTag（内联概率更高）" else ""
                risks += "方法体只有 ${m.opcodes.size} 条指令$callerNote$modNote，可能被 ART 内联导致 Hook 不触发"
            }
            InlineRiskLevel.NON_VIRTUAL_LOW_CALLERS -> {
                val tag = nonVirtualTag ?: "非虚方法"
                val callerText = if (callers == 1) "仅 1 个调用者），可能被 ART 单调用点内联导致 Hook 不触发" else "索引中未见调用者），可能被 ART 内联导致 Hook 不触发"
                risks += "$tag 且方法体较短（${m.opcodes.size} 条指令、$callerText"
            }
            InlineRiskLevel.NONE -> Unit
        }
        if (isR8MergedClass(ownerClass)) {
            risks += "所属类为 R8 水平合并类（含 $R8_CLASS_ID_FIELD），Hook 时需按 $R8_CLASS_ID_FIELD 区分具体分支避免误伤同合并类"
        }
        return risks.takeIf { it.isNotEmpty() }?.joinToString("；")
    }
}
