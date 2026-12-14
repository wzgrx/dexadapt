package io.github.wzgrx.dexadapt.resolve

/**
 * 常用消歧与候选筛选公共工具（沉淀自链式图与多路径消歧实战，遵循 fail-closed 原则）。
 */
object QueryHelpers {
    /** 非桥接、非合成、非静态的普通实例方法（排除 `<init>` 与 `<clinit>`）。 */
    fun isConcreteInstance(m: MethodView): Boolean =
        !m.isStatic &&
            m.name != "<init>" &&
            m.name != "<clinit>" &&
            (m.flags and (AccessFlag.BRIDGE or AccessFlag.SYNTHETIC or AccessFlag.ABSTRACT)) == 0

    /** 非桥接、非合成的静态方法（排除 `<clinit>`）。 */
    fun isConcreteStatic(m: MethodView): Boolean =
        m.isStatic &&
            m.name != "<clinit>" &&
            (m.flags and (AccessFlag.BRIDGE or AccessFlag.SYNTHETIC)) == 0

    /** 非合成的构造方法。 */
    fun isConcreteCtor(m: MethodView): Boolean =
        m.name == "<init>" && (m.flags and AccessFlag.SYNTHETIC) == 0

    /**
     * Bridge / Synthetic 消歧：
     * - [includeSynthetic] == `false`：硬排除所有 `BRIDGE | SYNTHETIC` 方法；
     * - [includeSynthetic] == `true`：保留全部候选不做过滤；
     * - [includeSynthetic] == `null`（默认）：仅在多于 1 个候选且存在真实方法时剔除 `BRIDGE | SYNTHETIC`。
     */
    fun preferRealMethods(candidates: List<MethodView>, includeSynthetic: Boolean? = null): List<MethodView> = when (includeSynthetic) {
        true -> candidates
        false -> candidates.filter { (it.flags and (AccessFlag.BRIDGE or AccessFlag.SYNTHETIC)) == 0 }
        null -> {
            if (candidates.size <= 1) candidates
            else {
                val real = candidates.filter { (it.flags and (AccessFlag.BRIDGE or AccessFlag.SYNTHETIC)) == 0 }
                if (real.isEmpty()) candidates else real
            }
        }
    }

    /**
     * 优先在满足 [prefer] 的子集中取唯一元素；若全集合本就唯一则直接返回，多于一个或为空均返回 null。
     */
    fun <T> uniqueOrNull(candidates: List<T>, prefer: (T) -> Boolean = { true }): T? {
        if (candidates.isEmpty()) return null
        if (candidates.size == 1) return candidates[0]
        val preferred = candidates.filter(prefer)
        return if (preferred.size == 1) preferred[0] else null
    }

    /**
     * 唯一最高分消歧（fail-closed）：
     * 对 [candidates] 逐项打分，仅当存在唯一严格最高分且不低于 [minScore] 时返回该候选；
     * 若集合为空、最高分低于 [minScore] 或出现最高分平局（`tied`），一律返回 null，绝不猜测。
     */
    fun <T> uniqueBest(
        candidates: Collection<T>,
        minScore: Double = Double.NEGATIVE_INFINITY,
        score: (T) -> Double,
    ): T? {
        require(!minScore.isNaN()) { "minScore 不能为 NaN" }
        var hasBest = false
        var best: T? = null
        var bestScore = Double.NEGATIVE_INFINITY
        var tied = false
        for (item in candidates) {
            val s = score(item)
            if (s.isNaN() || s < minScore) continue
            when {
                !hasBest || s > bestScore -> {
                    hasBest = true
                    best = item
                    bestScore = s
                    tied = false
                }
                s == bestScore -> {
                    tied = true
                }
            }
        }
        return if (!hasBest || tied) null else best
    }
}

/**
 * R8 Full Mode 水平类合并（`$r8$classId`）静态识别器：
 * - 直接命中名为 `$r8$classId` 的鉴别字段时立即判定为合并类；
 * - 当字段名被二次混淆或重命名时，按结构特征综合判定：
 *   1. 类内存在 `public final int` 或带 `SYNTHETIC` 的非静态整型鉴别字段；
 *   2. 存在带 `int` 参数且写入该鉴别字段（或无字段写元数据记录）的 `<init>` 构造方法；
 *   3. 类内至少一个业务方法包含 `packed-switch` 或 `sparse-switch` 分支指令（且读取该鉴别字段或无字段读记录）。
 */
object R8MergeDetector {
    /** R8 水平类合并默认合成鉴别字段名。 */
    const val CLASS_ID_FIELD: String = "\$r8\$classId"

    /** 判断类是否包含显式 `$r8$classId` 字段。 */
    fun hasClassIdField(cls: ClassView): Boolean =
        cls.fields.any { it.name == CLASS_ID_FIELD }

    /** 判断 [cls] 是否具备 R8 水平类合并特征（兼容混淆重命名后的鉴别字段）。 */
    fun isHorizontallyMerged(cls: ClassView): Boolean {
        if (hasClassIdField(cls)) return true
        val discFields = cls.fields.filter { f ->
            !f.isStatic && f.type == "int" && (
                (f.flags and AccessFlag.SYNTHETIC) != 0 ||
                    ((f.flags and (AccessFlag.PUBLIC or AccessFlag.FINAL)) == (AccessFlag.PUBLIC or AccessFlag.FINAL))
                )
        }
        if (discFields.isEmpty()) return false
        val ctorsWithInt = cls.methods.filter { m -> m.name == "<init>" && "int" in m.params }
        if (ctorsWithInt.isEmpty()) return false
        val discKeys = discFields.mapTo(HashSet()) { "${it.owner}#${it.name}" }
        val ctorWritesDisc = ctorsWithInt.any { ctor ->
            ctor.fieldWrites.any { it in discKeys } ||
                (ctor.fieldWrites.isEmpty() && ctor.fieldRefs.any { it in discKeys }) ||
                (ctor.fieldWrites.isEmpty() && ctor.fieldRefs.isEmpty())
        }
        if (!ctorWritesDisc) return false
        return cls.methods.any { m ->
            m.name != "<init>" && m.name != "<clinit>" &&
                m.opcodes.any { op -> op == "packed-switch" || op == "sparse-switch" } &&
                (
                    m.fieldReads.any { it in discKeys } ||
                        (m.fieldReads.isEmpty() && m.fieldRefs.any { it in discKeys }) ||
                        (m.fieldReads.isEmpty() && m.fieldRefs.isEmpty())
                    )
        }
    }
}
