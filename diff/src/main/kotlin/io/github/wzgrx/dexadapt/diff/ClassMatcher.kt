package io.github.wzgrx.dexadapt.diff

import io.github.wzgrx.dexadapt.dexlib.ClassInfo
import io.github.wzgrx.dexadapt.dexlib.DexIndex
import io.github.wzgrx.dexadapt.dexlib.MethodInfo
import kotlinx.serialization.Serializable
import kotlin.math.abs

/** 一对配上的类：旧版名字 → 新版名字，配上的方式和把握。 */
@Serializable
data class ClassPair(
    val old: String,
    val new: String,
    val how: How,
    val confidence: Double,
    /** 旧类或新类是否包含 R8 水平合并特征字段 `$r8$classId`（默认 false 保持旧 JSON 兼容）。 */
    val r8Merged: Boolean = false,
) {
    enum class How {
        /** 名字没混淆，两边同名。 */
        SAME_NAME,
        /** 两边各只有这一个类用到同一个少见的字符串。 */
        RARE_STRING,
        /** 已配上的类的父类、字段类型、方法签名里对应位置上的类。 */
        PROPAGATED,
        /** 结构特征最像，而且明显比第二像的强。 */
        STRUCTURE,
        /** 同一个包被整体改名（多数类都从 P 到了 Q），短名相同、结构也像；或者是已配上的类的内部类。 */
        RELATIVE,
    }
}

/** 一对配上的方法（在配上的类里）。 */
@Serializable
data class MethodPair(val old: String, val new: String)

/**
 * 跨版本的混淆映射：把旧版的类、方法对应到新版（名字被混淆改掉也能认出是同一个）。
 * 借鉴 Quarkslab 的四阶段思路（锚定 → 结构相似 → 方法级），按顺序做，后一步用前一步的结果：
 *
 * 1. **同名**：名字看起来没混淆、两边都有的类，直接配；
 * 2. **稀有字符串**：一个字符串在旧版和新版各只出现在一个类里，这两个类配上（日志、埋点、接口路径都很独特）；
 * 3. **传播**：配上的类，父类 / 接口、按形状唯一对应的方法和字段，其中混淆的类型两两配上；
 * 4. **亲属**：R8 常把整个包改名而保留短名（`zed.c` → `pgd.c`）：按已配上的类投票得出包的对应，同短名、结构像的配上；
 *    已配上的类的内部类，后缀相同、结构像的配上；
 * 5. **结构**：采用抗 R8 合成方法扰动的宽容分桶（方法数 ±2、字段数 ±2 邻近桶，同时防大桶爆炸），
 *    找结构最像且明显领先次优的候选配对；
 * 6. **两阶段方法配对**：先精确规范化签名配对，未配对方法再按独有字符串 + 调用集 Jaccard + 操作码直方图 +
 *    修饰符/参数容错做最大权二分图配对（需明显领先次优候选才配对），容忍参数增删与 R8 枚举拆箱。
 *
 * 只配一对一；拿不准的宁可不配（报告里列为新增 / 删除）。
 */
class ClassMatcher(private val a: DexIndex, private val b: DexIndex) {
    private val pairs = LinkedHashMap<String, ClassPair>() // 旧 → 对
    private val reverse = HashMap<String, String>() // 新 → 旧
    private val ids = HashMap<String, Int>() // 旧类名 → 配对编号（结构特征里用）

    private data class BucketKey(val superKey: String, val methods: Int, val fields: Int)

    fun run(rounds: Int = 4): Result {
        sameName()
        repeat(rounds) {
            val before = pairs.size
            rareStrings()
            propagate()
            relatives()
            structure()
            if (pairs.size == before) return@repeat
        }
        val methods = pairs.values.flatMap { p -> matchMethods(a.classes.getValue(p.old), b.classes.getValue(p.new)) }
        return Result(pairs.values.toList(), methods, a.classes.size, b.classes.size)
    }

    @Serializable
    data class Result(val classes: List<ClassPair>, val methods: List<MethodPair>, val oldClasses: Int, val newClasses: Int) {
        val byOld: Map<String, String> by lazy { classes.associate { it.old to it.new } }
        fun count(how: ClassPair.How) = classes.count { it.how == how }
    }

    private fun pair(old: String, new: String, how: ClassPair.How, confidence: Double): Boolean {
        if (old in pairs || new in reverse) return false
        val merged = isR8Merged(a.classes[old]) || isR8Merged(b.classes[new])
        pairs[old] = ClassPair(old, new, how, confidence, r8Merged = merged)
        reverse[new] = old
        ids[old] = ids.size
        return true
    }

    private fun isR8Merged(c: ClassInfo?): Boolean =
        c != null && c.fields.any { it.name == R8_CLASS_ID_FIELD }

    // ---- 1. 同名 ----

    private fun sameName() {
        for (name in a.classes.keys) {
            if (!Obfuscation.looksObfuscated(name) && name in b.classes) {
                val _ = pair(name, name, ClassPair.How.SAME_NAME, 1.0)
            }
        }
    }

    // ---- 2. 稀有字符串 ----

    /** 字符串 → 用到它的类（只记出现在一个类里的）。 */
    private fun uniqueOwners(index: DexIndex): Map<String, String> {
        val owners = HashMap<String, String>()
        for ((s, methods) in index.methodsByString) {
            if (s.length < 4) continue
            var owner: String? = null
            var multi = false
            for (m in methods) {
                if (owner == null) owner = m.owner else if (owner != m.owner) { multi = true; break }
            }
            if (!multi && owner != null) owners[s] = owner
        }
        return owners
    }

    private val uniqueA by lazy { uniqueOwners(a) }
    private val uniqueB by lazy { uniqueOwners(b) }

    private fun rareStrings() {
        // 旧类 → (新类 → 票数)
        val votes = HashMap<String, HashMap<String, Int>>()
        for ((s, oldOwner) in uniqueA) {
            if (oldOwner in pairs) continue
            val newOwner = uniqueB[s] ?: continue
            if (newOwner in reverse) continue
            val _ = votes.getOrPut(oldOwner) { HashMap() }.merge(newOwner, 1, Int::plus)
        }
        // 票数多的先配；一个旧类的票分给了几个新类时，只有最多的那个明显领先才配。
        val ranked = votes.mapNotNull { (old, m) ->
            val sorted = m.entries.sortedByDescending { it.value }
            val best = sorted[0]
            val second = sorted.getOrNull(1)?.value ?: 0
            if (best.value > second * 2) Triple(old, best.key, best.value) else null
        }.sortedByDescending { it.third }
        for ((old, new, n) in ranked) {
            val _ = pair(old, new, ClassPair.How.RARE_STRING, (0.8 + 0.05 * n).coerceAtMost(1.0))
        }
    }

    // ---- 3. 传播 ----

    private fun propagate() {
        var changed = true
        while (changed) {
            changed = false
            for (p in pairs.values.toList()) {
                val x = a.classes[p.old] ?: continue
                val y = b.classes[p.new] ?: continue
                fun link(ta: String?, tb: String?) {
                    if (ta == null || tb == null) return
                    if (ta in a.classes && tb in b.classes && Obfuscation.looksObfuscated(ta) && pair(ta, tb, ClassPair.How.PROPAGATED, 0.9)) changed = true
                }
                link(x.superName, y.superName)
                if (x.interfaces.size == y.interfaces.size) x.interfaces.zip(y.interfaces).forEach { (i, j) -> link(i, j) }
                for ((m, n) in matchMethods(x, y)) {
                    val mi = methodOf(x, m)
                    val ni = methodOf(y, n)
                    if (mi != null && ni != null && mi.params.size == ni.params.size) {
                        mi.params.zip(ni.params).forEach { (i, j) -> link(elem(i), elem(j)) }
                        link(elem(mi.returns), elem(ni.returns))
                    }
                }
                // 字段：按（规范化后的类型）唯一对应
                val fa = x.fields.groupBy { norm(it.type, true) }
                val fb = y.fields.groupBy { norm(it.type, false) }
                for ((k, list) in fa) {
                    val other = fb[k] ?: continue
                    if (list.size == 1 && other.size == 1) link(elem(list[0].type), elem(other[0].type))
                }
            }
        }
    }

    private fun methodOf(c: ClassInfo, signature: String) = c.methods.firstOrNull { it.signature == signature }

    private fun elem(t: String) = t.removeSuffix("[]").removeSuffix("[]")

    // ---- 4. 亲属：包整体改名、内部类 ----

    private fun relatives() {
        // 包的对应：配上的混淆类按“旧包 → 新包”投票，取明显多数。
        val votes = HashMap<String, HashMap<String, Int>>()
        for (p in pairs.values) {
            if (p.how == ClassPair.How.SAME_NAME) continue
            val _ = votes.getOrPut(pkg(p.old)) { HashMap() }.merge(pkg(p.new), 1, Int::plus)
        }
        val pkgMap = votes.mapNotNull { (o, m) ->
            val sorted = m.entries.sortedByDescending { it.value }
            val best = sorted[0]
            if (best.value >= 2 && best.value > (sorted.getOrNull(1)?.value ?: 0) * 2) o to best.key else null
        }.toMap()
        fun tryPair(old: ClassInfo, newName: String) {
            if (old.name in pairs || newName in reverse) return
            val n = b.classes[newName] ?: return
            if (similarity(features(old, true), features(n, false)) >= RELATIVE_SCORE) {
                val _ = pair(old.name, newName, ClassPair.How.RELATIVE, 0.85)
            }
        }
        for (c in a.classes.values) {
            if (c.name in pairs) continue
            // 已配上的外部类的内部类
            val dollar = c.name.lastIndexOf('$')
            if (dollar > 0) {
                val outerNew = pairs[c.name.substring(0, dollar)]?.new
                if (outerNew != null) { tryPair(c, outerNew + c.name.substring(dollar)); if (c.name in pairs) continue }
            }
            // 包整体改名
            val q = pkgMap[pkg(c.name)] ?: continue
            tryPair(c, q + "." + c.name.substring(pkg(c.name).length + 1))
        }
    }

    private fun pkg(name: String) = name.substringBeforeLast('.', "")

    // ---- 5. 结构 ----

    /**
     * 把一个类型变成可以跨版本比较的样子：基本类型和没混淆的类原样；配上了的混淆类写成编号；
     * 没配上的混淆类只记“某个混淆类”。
     */
    private fun norm(type: String, old: Boolean): String {
        val dims = type.length - type.removeSuffix("[]").removeSuffix("[]").removeSuffix("[]").length
        val base = type.dropLast(dims)
        val n = when {
            !Obfuscation.looksObfuscated(base) || base !in (if (old) a.classes else b.classes) -> base
            old -> ids[base]?.let { "#$it" } ?: "?"
            else -> reverse[base]?.let { ids[it] }?.let { "#$it" } ?: "?"
        }
        return n + type.takeLast(dims)
    }

    private fun features(c: ClassInfo, old: Boolean): Map<String, Int> {
        val f = HashMap<String, Int>()
        fun add(k: String, w: Int = 1) {
            val _ = f.merge(k, w, Int::plus)
        }
        add("super:" + (c.superName?.let { norm(it, old) } ?: "-"), 3)
        c.interfaces.forEach { add("if:" + norm(it, old), 2) }
        add("flags:" + (c.flags and 0x7631))
        if (isR8Merged(c)) add("r8:merged", 2)
        for (fl in c.fields) add("f:" + norm(fl.type, old) + if (fl.isStatic) ":s" else "")
        for (m in c.methods) {
            val shape = m.params.joinToString(",") { norm(it, old) } + ")" + norm(m.returns, old) + if (m.isStatic) ":s" else ""
            add("m:" + (if (Obfuscation.memberObfuscated(m.name)) "" else m.name) + "(" + shape, 2)
            add("ops:" + m.opcodes.size / 8)
            for (call in m.calls) {
                val owner = call.substringBefore('#')
                if (!Obfuscation.looksObfuscated(owner)) add("call:" + call.substringBefore('('))
                else norm(owner, old).let { if (it != "?") add("call:$it#" + call.substringAfter('#').substringBefore('(').let { n -> if (Obfuscation.memberObfuscated(n)) "" else n }) }
            }
            for (s in m.strings) add("str:$s", 3)
        }
        return f
    }

    private fun similarity(x: Map<String, Int>, y: Map<String, Int>): Double {
        var inter = 0
        var union = 0
        for (k in x.keys + y.keys) {
            val p = x[k] ?: 0
            val q = y[k] ?: 0
            inter += minOf(p, q)
            union += maxOf(p, q)
        }
        return if (union == 0) 0.0 else inter.toDouble() / union
    }

    private fun structure() {
        val oldLeft = a.classes.values.filter { it.name !in pairs && Obfuscation.looksObfuscated(it.name) }
        val newLeft = b.classes.values.filter { it.name !in reverse && Obfuscation.looksObfuscated(it.name) }
        if (oldLeft.isEmpty() || newLeft.isEmpty()) return

        // 按 (规范化父类, 方法数, 字段数) 分桶；查询时逐级放宽至方法数 ±2、字段数 ±2 抗 R8 合成方法增删，同时防大桶爆炸。
        fun bucketKey(c: ClassInfo, old: Boolean) = BucketKey(
            superKey = c.superName?.let { norm(it, old) } ?: "-",
            methods = c.methods.size,
            fields = c.fields.size,
        )

        val newBuckets = newLeft.groupBy { bucketKey(it, false) }
        val newFeatures = HashMap<String, Map<String, Int>>()
        val candidates = ArrayList<Triple<String, String, Double>>()

        fun collectPool(superKey: String, mc: Int, fc: Int, radius: Int): List<ClassInfo>? {
            var total = 0
            for (dm in -radius..radius) {
                val nm = mc + dm
                if (nm < 0) continue
                for (df in -radius..radius) {
                    val nf = fc + df
                    if (nf < 0) continue
                    val list = newBuckets[BucketKey(superKey, nm, nf)] ?: continue
                    total += list.size
                    if (total > MAX_BUCKET_POOL) return null
                }
            }
            if (total == 0) return emptyList()
            val out = ArrayList<ClassInfo>(total)
            for (dm in -radius..radius) {
                val nm = mc + dm
                if (nm < 0) continue
                for (df in -radius..radius) {
                    val nf = fc + df
                    if (nf < 0) continue
                    newBuckets[BucketKey(superKey, nm, nf)]?.let { val _ = out.addAll(it) }
                }
            }
            return out
        }

        for (c in oldLeft) {
            val sKey = c.superName?.let { norm(it, true) } ?: "-"
            val pool = collectPool(sKey, c.methods.size, c.fields.size, BUCKET_TOLERANCE)
                ?: collectPool(sKey, c.methods.size, c.fields.size, 1)
                ?: collectPool(sKey, c.methods.size, c.fields.size, 0)
                ?: continue
            if (pool.isEmpty()) continue
            val fx = features(c, true)
            var best: ClassInfo? = null
            var bestScore = 0.0
            var second = 0.0
            for (d in pool) {
                val fy = newFeatures.getOrPut(d.name) { features(d, false) }
                val s = similarity(fx, fy)
                if (s > bestScore) { second = bestScore; bestScore = s; best = d } else if (s > second) second = s
            }
            if (best != null && bestScore >= MIN_SCORE && bestScore - second >= MIN_GAP) {
                candidates += Triple(c.name, best.name, bestScore)
            }
        }
        // 新版那边被两个旧类同时看中的，只给分高的。
        for ((old, new, s) in candidates.sortedByDescending { it.third }) {
            val _ = pair(old, new, ClassPair.How.STRUCTURE, s)
        }
    }

    // ---- 两阶段方法配对 ----

    /**
     * 两阶段方法配对：
     * 1. 第一阶段：按规范化签名精确唯一配对；
     * 2. 第二阶段：对未配对方法结合类内独有字符串 + 调用集 Jaccard + 操作码直方图 + 修饰符/参数容错，
     *    执行最大权二分图配对（需明显领先次优候选才配对，防误配），容忍参数增删与 R8 枚举拆箱。
     */
    private fun matchMethods(x: ClassInfo, y: ClassInfo): List<MethodPair> {
        fun key(m: MethodInfo, old: Boolean): String =
            (if (Obfuscation.memberObfuscated(m.name)) "" else m.name) + "(" + m.params.joinToString(",") { norm(it, old) } + ")" + norm(m.returns, old) + (if (m.isStatic) ":s" else "")

        val ka = x.methods.groupBy { key(it, true) }
        val kb = y.methods.groupBy { key(it, false) }
        val paired = ArrayList<MethodPair>()
        val matchedOld = HashSet<String>()
        val matchedNew = HashSet<String>()

        for ((k, list) in ka) {
            val other = kb[k]
            if (list.size == 1 && other?.size == 1) {
                val oldSig = list[0].signature
                val newSig = other[0].signature
                paired += MethodPair(oldSig, newSig)
                val _ = matchedOld.add(oldSig)
                val _ = matchedNew.add(newSig)
            }
        }

        val remOld = x.methods.filter { it.signature !in matchedOld }
        val remNew = y.methods.filter { it.signature !in matchedNew }
        if (remOld.isEmpty() || remNew.isEmpty()) return paired

        // 统计类内字符串频次，类内独有字符串（仅出现于 1 个方法）赋予更高权重
        val oldStrFreq = HashMap<String, Int>()
        for (m in x.methods) for (s in m.strings) { val _ = oldStrFreq.merge(s, 1, Int::plus) }
        val newStrFreq = HashMap<String, Int>()
        for (m in y.methods) for (s in m.strings) { val _ = newStrFreq.merge(s, 1, Int::plus) }

        val oldCallsNorm = remOld.map { normalizedCalls(it, old = true) }
        val newCallsNorm = remNew.map { normalizedCalls(it, old = false) }
        val oldOpHist = remOld.map { opcodeHistogram(it) }
        val newOpHist = remNew.map { opcodeHistogram(it) }
        val oldParamsNorm = remOld.map { m -> m.params.map { norm(it, true) } }
        val newParamsNorm = remNew.map { m -> m.params.map { norm(it, false) } }
        val oldRetNorm = remOld.map { norm(it.returns, true) }
        val newRetNorm = remNew.map { norm(it.returns, false) }

        val rows = remOld.size
        val cols = remNew.size
        val scores = Array(rows) { DoubleArray(cols) }

        for (i in 0 until rows) {
            val m = remOld[i]
            val mNonObf = !Obfuscation.memberObfuscated(m.name)
            for (j in 0 until cols) {
                val n = remNew[j]
                if (m.isStatic != n.isStatic) continue
                if ((m.name == "<init>") != (n.name == "<init>")) continue
                if ((m.name == "<clinit>") != (n.name == "<clinit>")) continue
                val nNonObf = !Obfuscation.memberObfuscated(n.name)
                if (mNonObf && nNonObf && m.name != n.name) continue

                val s = methodSemanticScore(
                    m = m,
                    n = n,
                    sameNonObfName = mNonObf && nNonObf && m.name == n.name,
                    oldStrFreq = oldStrFreq,
                    newStrFreq = newStrFreq,
                    callsA = oldCallsNorm[i],
                    callsB = newCallsNorm[j],
                    opsA = oldOpHist[i],
                    opsB = newOpHist[j],
                    paramsA = oldParamsNorm[i],
                    paramsB = newParamsNorm[j],
                    retA = oldRetNorm[i],
                    retB = newRetNorm[j],
                )
                scores[i][j] = s
            }
        }

        // 记录每行/每列的次优分数，用于严格防误配守门
        fun secondBestInRow(i: Int, chosenJ: Int): Double {
            var best = 0.0
            for (j in 0 until cols) {
                if (j != chosenJ && scores[i][j] > best) best = scores[i][j]
            }
            return best
        }

        fun secondBestInCol(j: Int, chosenI: Int): Double {
            var best = 0.0
            for (i in 0 until rows) {
                if (i != chosenI && scores[i][j] > best) best = scores[i][j]
            }
            return best
        }

        if (rows <= MAX_HUNGARIAN_SIZE && cols <= MAX_HUNGARIAN_SIZE) {
            val assignment = maxWeightBipartiteMatch(scores)
            for (i in 0 until rows) {
                val j = assignment[i]
                if (j < 0) continue
                val w = scores[i][j]
                if (w >= METHOD_MIN_SCORE &&
                    w - secondBestInRow(i, j) >= METHOD_MIN_GAP &&
                    w - secondBestInCol(j, i) >= METHOD_MIN_GAP
                ) {
                    paired += MethodPair(remOld[i].signature, remNew[j].signature)
                }
            }
        } else {
            val edges = ArrayList<Triple<Int, Int, Double>>()
            for (i in 0 until rows) {
                for (j in 0 until cols) {
                    if (scores[i][j] >= METHOD_MIN_SCORE) {
                        edges += Triple(i, j, scores[i][j])
                    }
                }
            }
            edges.sortByDescending { it.third }
            val usedRow = BooleanArray(rows)
            val usedCol = BooleanArray(cols)
            for ((i, j, w) in edges) {
                if (usedRow[i] || usedCol[j]) continue
                if (w - secondBestInRow(i, j) >= METHOD_MIN_GAP && w - secondBestInCol(j, i) >= METHOD_MIN_GAP) {
                    usedRow[i] = true
                    usedCol[j] = true
                    paired += MethodPair(remOld[i].signature, remNew[j].signature)
                }
            }
        }
        return paired
    }

    private fun normalizedCalls(m: MethodInfo, old: Boolean): Set<String> {
        if (m.calls.isEmpty()) return emptySet()
        val out = HashSet<String>(m.calls.size * 2)
        for (call in m.calls) {
            val prefix = call.substringBefore('(')
            if (prefix == "java.lang.Object#<init>" || prefix.startsWith("kotlin.jvm.internal.Intrinsics#")) continue
            val owner = prefix.substringBefore('#')
            val methodName = prefix.substringAfter('#', "")
            if (!Obfuscation.looksObfuscated(owner)) {
                val _ = out.add(prefix)
            } else {
                val nOwner = norm(owner, old)
                if (nOwner != "?") {
                    val mPart = if (Obfuscation.memberObfuscated(methodName)) "" else methodName
                    val _ = out.add("$nOwner#$mPart")
                }
            }
        }
        return out
    }

    private fun opcodeHistogram(m: MethodInfo): Map<String, Int> {
        val ops = m.opcodes
        if (ops.isEmpty()) return emptyMap()
        val hist = HashMap<String, Int>(ops.size.coerceAtMost(64))
        for (op in ops) {
            val _ = hist.merge(op, 1, Int::plus)
        }
        return hist
    }

    private fun methodSemanticScore(
        m: MethodInfo,
        n: MethodInfo,
        sameNonObfName: Boolean,
        oldStrFreq: Map<String, Int>,
        newStrFreq: Map<String, Int>,
        callsA: Set<String>,
        callsB: Set<String>,
        opsA: Map<String, Int>,
        opsB: Map<String, Int>,
        paramsA: List<String>,
        paramsB: List<String>,
        retA: String,
        retB: String,
    ): Double {
        // 1. 字符串加权 Jaccard（类内独有字符串权 3.0，其余 1.0）
        var strInter = 0.0
        var strUnion = 0.0
        var hasSharedStr = false
        if (m.strings.isNotEmpty() || n.strings.isNotEmpty()) {
            val allStrs = m.strings + n.strings
            for (s in allStrs) {
                val inA = s in m.strings
                val inB = s in n.strings
                val w = if ((inA && (oldStrFreq[s] ?: 0) == 1) || (inB && (newStrFreq[s] ?: 0) == 1)) 3.0 else 1.0
                if (inA && inB) {
                    strInter += w
                    hasSharedStr = true
                }
                strUnion += w
            }
        }
        val strSim = if (strUnion > 0.0) strInter / strUnion else 0.0

        // 2. 调用集 Jaccard
        var callInter = 0
        if (callsA.isNotEmpty() && callsB.isNotEmpty()) {
            for (c in callsA) if (c in callsB) callInter++
        }
        val callUnion = callsA.size + callsB.size - callInter
        val callSim = if (callUnion > 0) callInter.toDouble() / callUnion.toDouble() else 0.0

        // 3. 操作码直方图相似度
        val opSim = if (opsA.isNotEmpty() && opsB.isNotEmpty()) similarity(opsA, opsB) else 0.0

        // 必须具备至少一项真实语义锚点重合（避免无特征空方法被修饰符巧合误配）
        val hasSemanticAnchor = hasSharedStr || callInter > 0 || (opsA.isNotEmpty() && opsB.isNotEmpty() && opSim >= 0.50) || sameNonObfName
        if (!hasSemanticAnchor) return 0.0

        // 4. 修饰符、返回类型与参数容错相似度（容忍参数增删与 R8 枚举拆箱 Enum ↔ int）
        val modMatch = if ((m.flags and METHOD_MOD_MASK) == (n.flags and METHOD_MOD_MASK)) 1.0 else 0.5
        val retMatch = when {
            retA == retB -> 1.0
            isEnumUnboxingPair(retA, retB) -> 0.75
            else -> 0.0
        }
        val paramMatch = paramListSimilarity(paramsA, paramsB)
        val metaSim = (modMatch * 0.25) + (retMatch * 0.35) + (paramMatch * 0.40)

        var weightedSum = metaSim * 1.5
        var totalWeight = 1.5
        if (sameNonObfName) {
            weightedSum += 2.5
            totalWeight += 2.5
        }
        if (strUnion > 0.0) {
            weightedSum += strSim * 4.5
            totalWeight += 4.5
        }
        if (callUnion > 0) {
            weightedSum += callSim * 3.0
            totalWeight += 3.0
        }
        if (opsA.isNotEmpty() || opsB.isNotEmpty()) {
            weightedSum += opSim * 2.0
            totalWeight += 2.0
        }
        return if (totalWeight > 0.0) weightedSum / totalWeight else 0.0
    }

    private fun isEnumUnboxingPair(t1: String, t2: String): Boolean =
        (t1 == "int" && (t2 == "?" || t2.startsWith("#"))) ||
            (t2 == "int" && (t1 == "?" || t1.startsWith("#")))

    /** 容错参数列表相似度：使用带枚举拆箱容忍的 LCS，自然容忍参数增删与枚举拆箱。 */
    private fun paramListSimilarity(a: List<String>, b: List<String>): Double {
        if (a.isEmpty() && b.isEmpty()) return 1.0
        if (a.isEmpty() || b.isEmpty()) return if (abs(a.size - b.size) == 1) 0.3 else 0.0
        val dp = Array(a.size + 1) { DoubleArray(b.size + 1) }
        for (i in 1..a.size) {
            for (j in 1..b.size) {
                val matchScore = when {
                    a[i - 1] == b[j - 1] -> 1.0
                    isEnumUnboxingPair(a[i - 1], b[j - 1]) -> 0.85
                    else -> 0.0
                }
                dp[i][j] = maxOf(
                    dp[i - 1][j],
                    dp[i][j - 1],
                    dp[i - 1][j - 1] + matchScore,
                )
            }
        }
        return (2.0 * dp[a.size][b.size]) / (a.size + b.size).toDouble()
    }

    /**
     * 精确最大权二分图匹配（Kuhn-Munkres / Hungarian 算法，O(N^3)）：
     * 返回长度为 `scores.size` 的数组 `match[i] = j`（未匹配时为 -1）。
     */
    private fun maxWeightBipartiteMatch(scores: Array<DoubleArray>): IntArray {
        val rows = scores.size
        val cols = if (rows == 0) 0 else scores[0].size
        val n = maxOf(rows, cols)
        if (n == 0) return IntArray(0)

        // 转为最小化代价矩阵（负权）的经典势函数匈牙利实现（1-based 索引）
        val cost = Array(n + 1) { DoubleArray(n + 1) }
        for (i in 0 until rows) {
            for (j in 0 until cols) {
                val w = scores[i][j]
                cost[i + 1][j + 1] = if (w > 0.0) -w else 0.0
            }
        }

        val u = DoubleArray(n + 1)
        val v = DoubleArray(n + 1)
        val p = IntArray(n + 1)
        val way = IntArray(n + 1)

        for (i in 1..n) {
            p[0] = i
            var j0 = 0
            val minv = DoubleArray(n + 1) { Double.POSITIVE_INFINITY }
            val used = BooleanArray(n + 1)
            do {
                used[j0] = true
                val i0 = p[j0]
                var delta = Double.POSITIVE_INFINITY
                var j1 = 0
                for (j in 1..n) {
                    if (!used[j]) {
                        val cur = cost[i0][j] - u[i0] - v[j]
                        if (cur < minv[j]) {
                            minv[j] = cur
                            way[j] = j0
                        }
                        if (minv[j] < delta) {
                            delta = minv[j]
                            j1 = j
                        }
                    }
                }
                for (j in 0..n) {
                    if (used[j]) {
                        u[p[j]] += delta
                        v[j] -= delta
                    } else {
                        minv[j] -= delta
                    }
                }
                j0 = j1
            } while (p[j0] != 0)
            do {
                val j1 = way[j0]
                p[j0] = p[j1]
                j0 = j1
            } while (j0 != 0)
        }

        val result = IntArray(rows) { -1 }
        for (j in 1..cols) {
            val row = p[j] - 1
            if (row in 0 until rows && scores[row][j - 1] > 0.0) {
                result[row] = j - 1
            }
        }
        return result
    }

    private companion object {
        const val MIN_SCORE = 0.75
        const val MIN_GAP = 0.08
        /** 亲属配对的结构相似度门槛（已有包或外部类的线索，比纯结构宽松）。 */
        const val RELATIVE_SCORE = 0.55
        /** 阶段 5 宽容分桶允许的方法数/字段数偏移半径（±2）。 */
        const val BUCKET_TOLERANCE = 2
        const val MAX_BUCKET_POOL = 400
        /** 第二阶段方法二分图配对最低分与领先次优的最小间隔。 */
        const val METHOD_MIN_SCORE = 0.55
        const val METHOD_MIN_GAP = 0.10
        const val MAX_HUNGARIAN_SIZE = 64
        const val METHOD_MOD_MASK = 0x053F
        const val R8_CLASS_ID_FIELD = "\$r8\$classId"
    }
}

/** 名字是否像混淆过的（R8 / ProGuard 的短名字）。 */
object Obfuscation {
    private val shortName = Regex("[a-zA-Z]{1,3}\\d{0,3}")
    private val letterSegment = Regex("[a-z]")
    /** 真实存在的顶级包名（R8 把类压进 `sa9`、`mna` 这类三个字母以内的顶级包，和它们区分开）。 */
    private val roots = setOf(
        "com", "org", "net", "android", "androidx", "java", "javax", "kotlin", "kotlinx", "dalvik", "junit", "okhttp3", "okio",
        "retrofit2", "io", "tv", "cn", "me", "de", "fr", "uk", "jp", "app", "dev", "us", "edu", "gov", "info", "biz", "co", "sun", "libcore",
    )

    /**
     * 像混淆过的：没有包名；类名是 1～3 个字母加数字（`g0`、`aa`）；顶级包不是常见的真实包名而且很短（`sa9`、`mna`）；
     * 或者中间某一段是单个字母（`com.xingin.a.b`）。内部类按外部类判断。
     */
    fun looksObfuscated(className: String): Boolean {
        val outer = className.substringBefore('$')
        val parts = outer.split('.')
        if (parts.size <= 1) return true
        if (parts.last().matches(shortName)) return true
        if (parts[0] !in roots && parts[0].length <= 3) return true
        return parts.drop(1).dropLast(1).any { it.matches(letterSegment) }
    }

    /** 成员名是否像混淆过的（`a`、`b0`、`xa`）。 */
    fun memberObfuscated(name: String): Boolean = name.length <= 2 || name.matches(Regex("[a-z]{1,2}\\d{1,3}"))
}
