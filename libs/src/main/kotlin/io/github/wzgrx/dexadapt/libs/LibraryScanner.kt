package io.github.wzgrx.dexadapt.libs

import io.github.wzgrx.dexadapt.dexlib.ClassInfo
import io.github.wzgrx.dexadapt.dexlib.DexIndex
import kotlinx.serialization.Serializable
import java.util.BitSet
import kotlin.math.abs

/**
 * 认出 APK 里打包的开源库：哪个库、哪个版本、混淆后的类对应库里的哪个类。
 *
 * - **有没有**：库的特征字符串在 APK 里出现的比例（召回）。不相干的 App 偶尔也会有几个同样的字符串，所以要求命中数和比例都够。
 * - **哪个版本**：基于变长 [BitSet] 支持任意数量版本（突破 64 版本限制）；每个版本打分 = 这个版本的字符串在 APK 里出现的个数 −
 *   只有别的版本才有、却出现在 APK 里的个数；分数最高的那些版本作为结果。
 * - **类对应**：库里每个类的特征字符串在 APK 里被哪些类用到，投票；票数够且明显领先第二名直接配对；
 *   若最高票出现平票，则利用父类、接口与字段数结构特征做轻量消歧。
 * - 两个库命中的字符串大部分相同（RxJava 2 和 3、Okio 1 和 2 这类同源的库）时只留分高的那个。
 */
class LibraryScanner(private val db: LibraryDb, private val minHits: Int = MIN_HITS) {
    @Serializable
    data class Detection(
        val id: String,
        val name: String,
        /** 最可能的版本（分数并列的都列出，旧的在前）。 */
        val versions: List<String>,
        /** 最可能版本的特征字符串在 APK 里出现的比例。 */
        val recall: Double,
        val hits: Int,
        val total: Int,
        /** 只有别的版本才有、却出现在 APK 里的字符串数（越少越确定）。 */
        val against: Int,
        val classes: List<ClassMatch>,
        /** 配上的类里名字没变的个数（库没被混淆时等于配上的类数）。 */
        val namesKept: Int,
        /** 库的包 → APK 里的包（按配上的类投票；包名没变的不列）。 */
        val packages: Map<String, String>,
    ) {
        val confidence: String get() = when {
            recall >= 0.6 -> "高"
            recall >= 0.4 -> "中"
            else -> "低"
        }

        /** 展示最可能版本或实际评分并列的版本列表，避免把不连续的并列版本误写成连续区间。 */
        val versionText: String
            get() = when {
                versions.isEmpty() -> "—"
                versions.size == 1 -> versions[0]
                versions.size <= 5 -> versions.joinToString(", ")
                else -> "${versions.take(3).joinToString(", ")}, …, ${versions.last()}（共 ${versions.size} 个并列）"
            }
    }

    @Serializable
    data class ClassMatch(
        val library: String,
        val apk: String,
        /** 投给 [apk] 的字符串数。 */
        val votes: Int,
        /** 库类的特征字符串里在 APK 中还在的个数。 */
        val strings: Int,
    )

    fun scan(index: DexIndex): List<Detection> {
        val pool = index.methodsByString
        val found = db.libraries.mapNotNull { lib ->
            detect(lib, index, pool)?.let { it to lib }
        }.sortedByDescending { it.first.hits }
        // 同源库（命中的字符串大多相同）只留分高的
        val kept = ArrayList<Detection>()
        val hitSets = HashMap<String, Set<String>>()
        for ((d, lib) in found) {
            val mine = lib.features(d.versions.last()).map { it.s }.filter { it in pool }.toSet()
            val dup = kept.any { k -> hitSets.getValue(k.id).let { other -> mine.count { it in other } > mine.size / 2 } }
            if (!dup) {
                kept += d
                hitSets[d.id] = mine
            }
        }
        return kept
    }

    private fun detect(lib: LibraryDb.Library, index: DexIndex, pool: Map<String, List<*>>): Detection? {
        val versionCount = lib.versions.size
        if (versionCount == 0) return null
        val present = lib.features.filter { it.s in pool }
        if (present.size < minHits) return null

        // 使用 BitSet 聚合所有命中特征覆盖的版本集合，彻底消除 64 位 Long 截断限制
        val coveredVersions = BitSet(versionCount)
        val hitCounts = IntArray(versionCount)
        val totalCounts = IntArray(versionCount)
        for (f in lib.features) {
            f.forEachVersionIndex { idx ->
                if (idx in 0 until versionCount) totalCounts[idx]++
            }
        }
        for (f in present) {
            coveredVersions.or(f.versionBitSet())
            f.forEachVersionIndex { idx ->
                if (idx in 0 until versionCount) hitCounts[idx]++
            }
        }
        if (coveredVersions.isEmpty) return null

        data class Score(val index: Int, val version: String, val hits: Int, val total: Int, val against: Int) {
            val score: Int get() = hits - against
            val recall: Double get() = if (total > 0) hits.toDouble() / total.toDouble() else 0.0
        }
        // 先逐版本应用命中与召回门槛，再对合格版本排名与取并列结果，防止低召回新版拖垮高召回旧版
        val eligible = List(versionCount) { i ->
            val h = hitCounts[i]
            Score(i, lib.versions[i], h, totalCounts[i], present.size - h)
        }.filter { it.hits >= minHits && it.recall >= MIN_RECALL }
        if (eligible.isEmpty()) return null

        val bestScore = eligible.maxOf { it.score }
        val best = eligible.filter { it.score == bestScore }
        val top = best.maxWith(compareBy<Score>({ it.recall }, { it.index }))
        val recall = top.recall

        val classes = matchClasses(lib, top.index, index)
        val packages = classes.filter { it.library != it.apk }
            .groupBy { it.library.substringBeforeLast('.', "") }
            .mapValues { (_, ms) ->
                ms.groupingBy { it.apk.substringBeforeLast('.', "") }
                    .eachCount()
                    .entries
                    .sortedWith(compareByDescending<Map.Entry<String, Int>> { it.value }.thenBy { it.key })
                    .first()
                    .key
            }
            .filter { (k, v) -> k != v }
            .toSortedMap()
        return Detection(
            lib.id, lib.name, best.map { it.version }, recall, top.hits, top.total, top.against,
            classes, classes.count { it.library == it.apk }, packages,
        )
    }

    private fun matchClasses(lib: LibraryDb.Library, versionIndex: Int, index: DexIndex): List<ClassMatch> {
        val stringsOf = HashMap<Int, MutableList<String>>()
        // 只看这个版本里有的类（同一个字符串在老版本里可能在别的类）
        for (f in lib.features) {
            if (!f.hasVersion(versionIndex)) continue
            for (c in f.c) {
                if (lib.classHasVersion(c, versionIndex)) {
                    stringsOf.getOrPut(c) { ArrayList() } += f.s
                }
            }
        }
        val out = ArrayList<ClassMatch>()
        for ((ci, strings) in stringsOf) {
            val votes = HashMap<String, Int>()
            // R8 删掉的代码里的字符串不在 APK 里，不算进分母
            val present = strings.count { it in index.methodsByString }
            for (s in strings) {
                val owners = index.methodsByString[s].orEmpty().map { it.owner }.toSet()
                // 太常见的字符串（很多类都用）不投票
                if (owners.size > 3) continue
                owners.forEach { owner -> val _ = votes.merge(owner, 1, Int::plus) }
            }
            val ranked = votes.entries.sortedByDescending { it.value }.toMutableList()
            val name = lib.classes[ci]
            // 名字没改（库没混淆，或 R8 保留了这个类名）：直接认
            if (index.classes.containsKey(name)) {
                out += ClassMatch(name, name, votes[name] ?: 0, present)
                continue
            }
            // 改了名的库类在 APK 里要么是混淆名，要么简单类名不变（被别的 SDK 整体搬到自己的包里）；
            // 别的有意义的名字是 App 自己或别的库的类（库的代码被内联进了它），不算
            val _ = ranked.retainAll { (apk, _) -> plausible(name, apk) }
            val first = ranked.firstOrNull() ?: continue
            val second = ranked.getOrNull(1)?.value ?: 0
            // 票数要够：至少两票且过半（APK 里还在的字符串）；只有一个字符串的类要求它在 APK 里只有一个类用
            val enough = if (present == 1) ranked.size == 1 else first.value >= 2 && first.value * 2 >= present
            if (!enough) continue

            if (first.value > second) {
                out += ClassMatch(name, first.key, first.value, present)
            } else {
                // 平票时利用父类、接口与字段数结构特征做轻量消歧
                val tied = ranked.filter { it.value == first.value }
                val winner = breakTieByStructure(name, lib.classShapes.getOrNull(ci), tied.map { it.key }, index)
                if (winner != null) {
                    out += ClassMatch(name, winner, first.value, present)
                }
            }
        }
        // 一个 APK 类被几个库类认领（R8 把它们的代码内联、合并到了一起）：零分母分数定义为 0.0 杜绝 NaN 抢占，每组只计算一次胜者
        val claimOrder = compareBy<ClassMatch>(
            { it.votes > 0 },
            { if (it.strings > 0) it.votes.toDouble() / it.strings.toDouble() else 0.0 },
            { it.votes },
            { it.library == it.apk },
        ).thenByDescending { it.library }
        val winners = out.groupBy { it.apk }.values.map { group -> group.maxWith(claimOrder) }
        return winners.sortedBy { it.library }
    }

    /**
     * 类投票平票时的轻量结构消歧：比对父类、接口集合与字段数（以及保留短名），
     * 仅当最高分严格领先次优候选时才裁决胜出，否则放弃配对防误配。
     */
    private fun breakTieByStructure(
        libraryClassName: String,
        shape: LibraryDb.ClassShape?,
        candidates: List<String>,
        index: DexIndex,
    ): String? {
        if (candidates.size < 2) return candidates.firstOrNull()
        val libSimple = simpleName(libraryClassName)
        var bestName: String? = null
        var bestScore = Int.MIN_VALUE
        var secondScore = Int.MIN_VALUE

        for (apkName in candidates) {
            val cls = index.classes[apkName] ?: continue
            val score = structuralScore(libSimple, shape, cls)
            if (score > bestScore) {
                secondScore = bestScore
                bestScore = score
                bestName = apkName
            } else if (score > secondScore) {
                secondScore = score
            }
        }
        return if (bestName != null && bestScore > 0 && bestScore > secondScore) bestName else null
    }

    private fun structuralScore(libSimple: String, shape: LibraryDb.ClassShape?, apkClass: ClassInfo): Int {
        var score = 0
        if (simpleName(apkClass.name) == libSimple) score += 2
        if (shape == null) return score

        // 1. 父类匹配（非 java.lang.Object 的具体父类权重更高）
        if (shape.superName != null && apkClass.superName == shape.superName) {
            score += if (shape.superName == "java.lang.Object") 1 else 4
        }
        // 2. 接口匹配（精确重合的稳定接口 + 接口总数一致）
        if (shape.interfaces.isNotEmpty() && apkClass.interfaces.isNotEmpty()) {
            val apkIfaces = apkClass.interfaces.toSet()
            var shared = 0
            for (iface in shape.interfaces) {
                if (iface in apkIfaces) shared++
            }
            score += shared * 3
            if (apkClass.interfaces.size == shape.interfaces.size) score += 1
        } else if (shape.interfaces.isEmpty() && apkClass.interfaces.isEmpty()) {
            score += 1
        }
        // 3. 字段数接近度
        val fieldDiff = abs(apkClass.fields.size - shape.fieldCount)
        when (fieldDiff) {
            0 -> score += 2
            1 -> score += 1
        }
        return score
    }

    private fun simpleName(className: String): String =
        className.substringAfterLast('.').substringAfterLast('$')

    private fun plausible(library: String, apk: String): Boolean {
        val simple = simpleName(apk)
        return simple == simpleName(library) || OBFUSCATED.matches(simple)
    }

    companion object {
        private val OBFUSCATED = Regex("[a-zA-Z]{1,3}\\d{0,3}|\\d+")
        const val MIN_HITS = 8
        const val MIN_RECALL = 0.25
    }
}
