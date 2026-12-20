package io.github.wzgrx.dexadapt.dexkit

import org.luckypray.dexkit.result.ClassData
import org.luckypray.dexkit.result.ClassDataList
import org.luckypray.dexkit.result.FieldData
import org.luckypray.dexkit.result.FieldDataList
import org.luckypray.dexkit.result.MethodData
import org.luckypray.dexkit.result.MethodDataList

/** 仅接受唯一的类候选。 */
fun ClassDataList.uniqueOrNull(): ClassData? = if (size == 1) this[0] else null

/** 仅接受唯一的方法候选。 */
fun MethodDataList.uniqueOrNull(): MethodData? = if (size == 1) this[0] else null

/** 仅接受唯一的字段候选。 */
fun FieldDataList.uniqueOrNull(): FieldData? = if (size == 1) this[0] else null

// DEX 方法访问标志 ACC_SYNTHETIC 与 ACC_BRIDGE。
private const val SYNTHETIC_OR_BRIDGE = 0x1000 or 0x0040

/** 单命中原样返回。多命中时排除合成及桥接方法，仍有歧义则返回 null。 */
fun MethodDataList.nonSyntheticUniqueOrNull(): MethodData? {
    if (size == 1) return this[0]
    var match: MethodData? = null
    for (i in indices) {
        val candidate = this[i]
        if (candidate.modifiers and SYNTHETIC_OR_BRIDGE != 0) continue
        if (match != null) return null
        match = candidate
    }
    return match
}

/** 单遍选出最小项，同序时保留先遇到的候选。跨 DEX 顺序需稳定时，请用完整签名等唯一字段打破平局。 */
fun <T> List<T>.rankedFirstOrNull(comparator: Comparator<in T>): T? {
    val items = iterator()
    if (!items.hasNext()) return null
    var best = items.next()
    while (items.hasNext()) {
        val candidate = items.next()
        if (comparator.compare(candidate, best) < 0) best = candidate
    }
    return best
}
