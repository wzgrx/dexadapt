package io.github.wzgrx.dexadapt.synth

import io.github.wzgrx.dexadapt.ClassQuery
import io.github.wzgrx.dexadapt.ClassSymbol
import io.github.wzgrx.dexadapt.FieldQuery
import io.github.wzgrx.dexadapt.FieldSymbol
import io.github.wzgrx.dexadapt.MethodQuery
import io.github.wzgrx.dexadapt.MethodShape
import io.github.wzgrx.dexadapt.MethodSymbol
import io.github.wzgrx.dexadapt.Resolved
import io.github.wzgrx.dexadapt.Symbol
import io.github.wzgrx.dexadapt.TypeRef
import io.github.wzgrx.dexadapt.dexlib.DexIndex
import io.github.wzgrx.dexadapt.diff.Obfuscation
import io.github.wzgrx.dexadapt.resolve.ClassView
import io.github.wzgrx.dexadapt.resolve.MethodView
import io.github.wzgrx.dexadapt.resolve.ResolutionFunnel
import io.github.wzgrx.dexadapt.resolve.SymbolResolver
import io.github.wzgrx.dexadapt.resolve.SymbolSource
import io.github.wzgrx.dexadapt.type

/**
 * 自动生成查询：给一个已经找到的目标（jadx 里看到的类、方法、字段），挑出能让它**唯一**的、最稳的特征组合写成查询。
 *
 * 按稳定程度从高到低试：没混淆的名字 → 稀有字符串（两个更好，不是单点依赖）→ 源文件名 → 保留的字段名 →
 * 注解 / 数字常量 / 调用的稳定 API → 形状；当正锚点导致 2–8 个兄弟歧义时，接入 [ResolutionFunnel.ambiguityDiffs]
 * 自动合成最小负向排斥约束（`excludeStrings`、`excludeCallsExact`、`excludeSuperclasses`）或关系锚点
 * （`calledBy`、`readIn`/`writeIn`/`accessedIn`）消歧；字段合成额外支持 `readIn`/`writeIn`/`annotations`/`constantValue`。
 *
 * 每个候选都要在 [source] 里唯一命中目标，并且在 [others]（别的版本）里也唯一命中，才算数。
 */
class Suggester(private val source: SymbolSource, private val others: List<SymbolSource> = emptyList()) {
    data class Suggestion(
        /** 生成的查询；null 表示没找到能唯一定位的组合。 */
        val query: Symbol?,
        /** 它依赖的辅助符号（所属类、调用者、访问器等）。 */
        val extra: List<Symbol>,
        /** 用了哪些特征。 */
        val why: String,
    )

    fun suggest(target: Resolved, id: String): Suggestion = when (target) {
        is Resolved.Class -> forClass(target.name, id)
        is Resolved.Method -> forMethod(target, id, allowRelational = true)
        is Resolved.Field -> forField(target, id)
    }

    /** 候选在这个版本唯一命中 [target]、在别的版本也唯一命中。 */
    private fun accepts(candidate: Symbol, target: Resolved): Boolean {
        if (SymbolResolver(source, 0).resolve(candidate).getOrNull() != target) return false
        return others.all { o -> SymbolResolver(o, 0).resolve(candidate).isSuccess }
    }

    /** 在 [source] 上求解并提取结构化诊断漏斗。 */
    private fun resolveWithFunnel(candidate: Symbol): Pair<Resolved?, ResolutionFunnel?> {
        val resolver = SymbolResolver(source, 0)
        val resolved = resolver.resolve(candidate).getOrNull()
        return resolved to resolver.lastDiagnostic(candidate.id)
    }

    /** 提取歧义候选总数（2–8 区间才触发最小排斥消歧，避免海量无锚点池爆炸）。 */
    private fun ambiguousCount(funnel: ResolutionFunnel?): Int? {
        if (funnel == null || funnel.status != "ambiguous") return null
        val fromSummary = CANDIDATE_COUNT_REGEX.find(funnel.summary)?.groupValues?.get(1)?.toIntOrNull()
        val count = fromSummary ?: funnel.ambiguityDiffs.size
        return count.takeIf { it in 2..MAX_AMBIGUITY_SIBLINGS }
    }

    // ---- 类 ----

    private fun forClass(name: String, id: String): Suggestion {
        val c = source.classByName(name) ?: return Suggestion(null, emptyList(), "$name 不在这个版本里")
        val target = Resolved.Class(name)
        val ambiguousBases = ArrayList<Pair<ClassQuery, String>>()

        fun tryQ(q: ClassQuery, why: String): Suggestion? {
            val sym = ClassSymbol(id, q)
            val (hit, funnel) = resolveWithFunnel(sym)
            if (hit == target && others.all { o -> SymbolResolver(o, 0).resolve(sym).isSuccess }) {
                return Suggestion(sym, emptyList(), why)
            }
            if (ambiguousCount(funnel) != null) {
                ambiguousBases += q to why
            }
            return null
        }

        if (!Obfuscation.looksObfuscated(name)) tryQ(ClassQuery(name = name), "没混淆的类名")?.let { return it }
        val rare = rareStrings(c)
        // 两个稀有字符串（去掉任何一个都还唯一，不是单点依赖）
        if (rare.size >= 2) tryQ(ClassQuery(strings = rare.take(2)), "两个稀有字符串")?.let { return it }
        for (s in rare.take(8)) tryQ(ClassQuery(strings = listOf(s)), "稀有字符串")?.let { return it }

        val sup = c.superName?.takeIf { !Obfuscation.looksObfuscated(it) }?.let(::type)
        c.sourceFile?.takeIf { it.length > 3 && !it.startsWith("SourceFile") }?.let { sf ->
            tryQ(ClassQuery(sourceFile = sf, superclass = sup ?: type(c.superName ?: "java.lang.Object")), "源文件名 + 父类")?.let { return it }
        }
        val names = c.fields.map { it.name }.filter { !Obfuscation.memberObfuscated(it) }
        if (names.size >= 2) tryQ(ClassQuery(fieldNames = names.take(4)), "保留的字段名")?.let { return it }

        // 若有共享于 2–8 个类的特征字符串，记录为待负向排斥消歧的正锚点
        val sharedClassStrings = c.methods.flatMap { it.strings }.distinct()
            .filter { it.length >= 4 }
            .map { s -> s to source.methodsUsingString(s).map { it.owner }.distinct().size }
            .filter { (_, ownerCount) -> ownerCount in 2..MAX_AMBIGUITY_SIBLINGS }
            .sortedWith(compareBy<Pair<String, Int>> { it.second }.thenByDescending { it.first.length.coerceAtMost(40) })
        for ((s, _) in sharedClassStrings.take(4)) {
            ambiguousBases += ClassQuery(strings = listOf(s)) to "字符串 \"$s\""
        }

        // 形状：父类、接口、稳定类型的方法形状
        val stableShapes = c.methods.filter { m -> m.params.all(::stableType) && stableType(m.returns) }.take(4)
            .map { m -> MethodShape(name = m.name.takeIf { !Obfuscation.memberObfuscated(it) }, params = m.params.map(::type), returns = type(m.returns)) }
        val ifaces = c.interfaces.filter { !Obfuscation.looksObfuscated(it) }.map(::type)
        if (stableShapes.isNotEmpty() || sup != null || ifaces.isNotEmpty()) {
            tryQ(ClassQuery(superclass = sup, interfaces = ifaces, methods = stableShapes), "形状（父类、接口、方法形状），比较脆弱")?.let { return it }
        }

        // 接入 ResolutionFunnel.ambiguityDiffs：对 2–8 兄弟歧义的正锚点追加最小负向排斥约束
        for ((baseQ, baseWhy) in ambiguousBases.distinctBy { it.first }) {
            disambiguateClass(id, c, target, baseQ, baseWhy)?.let { return it }
        }

        return Suggestion(null, emptyList(), "没找到能唯一定位 $name 的特征组合")
    }

    /** 利用 [ResolutionFunnel.ambiguityDiffs] 为类查询迭代追加最小 `excludeStrings` / `excludeSuperclasses`。 */
    private fun disambiguateClass(
        id: String,
        targetClass: ClassView,
        target: Resolved.Class,
        baseQuery: ClassQuery,
        baseWhy: String,
    ): Suggestion? {
        val targetStrings = targetClass.methods.flatMapTo(HashSet()) { it.strings }
        var cur = baseQuery
        val reasons = ArrayList<String>()

        repeat(MAX_EXCLUSION_STEPS) {
            val sym = ClassSymbol(id, cur)
            val (hit, funnel) = resolveWithFunnel(sym)
            if (hit == target) {
                return if (others.all { o -> SymbolResolver(o, 0).resolve(sym).isSuccess }) {
                    Suggestion(sym, emptyList(), "$baseWhy + ${reasons.joinToString(" + ")}")
                } else {
                    null
                }
            }
            if (ambiguousCount(funnel) == null || funnel == null) return null
            val siblingDiffs = funnel.ambiguityDiffs.filter { it.candidate != targetClass.name }
            if (siblingDiffs.isEmpty()) return null

            val next = pickClassExclusionStep(cur, targetClass, targetStrings, siblingDiffs) ?: return null
            cur = next.first
            reasons += next.second
        }
        val finalSym = ClassSymbol(id, cur)
        return if (accepts(finalSym, target)) {
            Suggestion(finalSym, emptyList(), "$baseWhy + ${reasons.joinToString(" + ")}")
        } else {
            null
        }
    }

    private fun pickClassExclusionStep(
        cur: ClassQuery,
        targetClass: ClassView,
        targetStrings: Set<String>,
        siblingDiffs: List<io.github.wzgrx.dexadapt.resolve.CandidateDiff>,
    ): Pair<ClassQuery, String>? {
        // 1. 优先从 ambiguityDiffs 提取非目标兄弟的独有字符串，选覆盖最多兄弟的最小排除串
        val candidateStrings = LinkedHashMap<String, Int>()
        for (diff in siblingDiffs) {
            for (feat in diff.distinguishingFeatures) {
                if (feat.startsWith("uniqueStrings=")) {
                    for (s in feat.removePrefix("uniqueStrings=").split(',')) {
                        if (s.length >= 3 && s !in targetStrings && s !in cur.excludeStrings) {
                            val _ = candidateStrings.merge(s, 1, Int::plus)
                        }
                    }
                }
            }
            // 若 ambiguityDiffs 摘要未列出字符串，直接补查兄弟类的字符串集合
            val sib = source.classByName(diff.candidate)
            if (sib != null) {
                for (m in sib.methods) {
                    for (s in m.strings) {
                        if (s.length in 4..64 && s !in targetStrings && s !in cur.excludeStrings) {
                            val _ = candidateStrings.merge(s, 1, Int::plus)
                        }
                    }
                }
            }
        }
        val bestStr = candidateStrings.entries
            .sortedWith(compareByDescending<Map.Entry<String, Int>> { it.value }.thenByDescending { it.key.length.coerceAtMost(40) })
            .firstOrNull()?.key
        if (bestStr != null) {
            return cur.copy(excludeStrings = cur.excludeStrings + bestStr) to "排斥字符串 \"$bestStr\""
        }

        // 2. 尝试排斥非目标兄弟的稳定父类（`super=...`）
        val existingExcludedSupers = cur.excludeSuperclasses.filterIsInstance<TypeRef.Exact>().mapTo(HashSet()) { it.name }
        val candidateSupers = LinkedHashMap<String, Int>()
        for (diff in siblingDiffs) {
            val supFromDiff = diff.distinguishingFeatures.firstOrNull { it.startsWith("super=") }?.removePrefix("super=")
                ?: source.classByName(diff.candidate)?.superName
            if (supFromDiff != null &&
                supFromDiff != targetClass.superName &&
                supFromDiff != "java.lang.Object" &&
                !Obfuscation.looksObfuscated(supFromDiff) &&
                supFromDiff !in existingExcludedSupers &&
                !source.hasAncestor(targetClass.name, supFromDiff)
            ) {
                val _ = candidateSupers.merge(supFromDiff, 1, Int::plus)
            }
        }
        val bestSuper = candidateSupers.entries.maxByOrNull { it.value }?.key
        if (bestSuper != null) {
            return cur.copy(excludeSuperclasses = cur.excludeSuperclasses + type(bestSuper)) to "排斥父类 $bestSuper"
        }
        return null
    }

    /** 类里用到、在全 App 里只出现在这个类的字符串，越长越有特征的越靠前。 */
    private fun rareStrings(c: ClassView): List<String> =
        c.methods.flatMap { it.strings }.distinct()
            .filter { it.length >= 4 && source.methodsUsingString(it).all { m -> m.owner == c.name } }
            .sortedWith(compareByDescending<String> { '(' in it && it.endsWith("=") }.thenByDescending { it.length.coerceAtMost(40) })

    private fun stableType(t: String): Boolean {
        val base = t.removeSuffix("[]").removeSuffix("[]")
        return base in PRIMITIVES || !Obfuscation.looksObfuscated(base)
    }

    // ---- 方法 ----

    private fun forMethod(t: Resolved.Method, id: String, allowRelational: Boolean): Suggestion {
        val m = source.classByName(t.owner)?.methods?.firstOrNull { it.name == t.name && it.params == t.params && it.returns == t.returns }
            ?: return Suggestion(null, emptyList(), "${t.owner}#${t.name} 不在这个版本里")

        // 不需要所属类：方法里有全 App 只它用的字符串
        val unique = m.strings.filter { it.length >= 4 && source.methodsUsingString(it).size == 1 }
            .sortedByDescending { it.length.coerceAtMost(40) }
        for (s in unique.take(6)) {
            val q = MethodSymbol(id, MethodQuery(shape = MethodShape(strings = listOf(s))))
            if (accepts(q, t)) return Suggestion(q, emptyList(), "方法里独有的字符串")
        }

        // 若存在仅出现于 2–8 个方法的强字符串，先尝试直接借 ambiguityDiffs 负向排斥消歧（无需所属类）
        val sharedGlobalStrings = m.strings.filter { it.length >= 4 && source.methodsUsingString(it).size in 2..MAX_AMBIGUITY_SIBLINGS }
            .sortedWith(compareBy<String> { source.methodsUsingString(it).size }.thenByDescending { it.length.coerceAtMost(40) })

        val owner = forClass(t.owner, "${id}__owner")
        val ownerSym = owner.query as? ClassSymbol
        if (ownerSym == null) {
            for (s in sharedGlobalStrings.take(4)) {
                disambiguateMethod(id, m, t, MethodQuery(shape = MethodShape(strings = listOf(s))), emptyList(), "字符串 \"$s\"", allowRelational)
                    ?.let { return it }
            }
            return Suggestion(null, emptyList(), "所属类 ${t.owner} 定位不了：${owner.why}")
        }

        val ownerExtras = (owner.extra + ownerSym).distinctBy { it.id }
        val o = TypeRef.Of(ownerSym)
        val ambiguousBases = ArrayList<Pair<MethodQuery, String>>()

        fun tryQ(q: MethodQuery, why: String): Suggestion? {
            val sym = MethodSymbol(id, q)
            val (hit, funnel) = resolveWithFunnel(sym)
            if (hit == t && others.all { other -> SymbolResolver(other, 0).resolve(sym).isSuccess }) {
                return Suggestion(sym, ownerExtras, "所属类（${owner.why}）+ $why")
            }
            if (ambiguousCount(funnel) != null) {
                ambiguousBases += q to "所属类（${owner.why}）+ $why"
            }
            return null
        }

        if (!Obfuscation.memberObfuscated(m.name)) tryQ(MethodQuery(owner = o, shape = MethodShape(name = m.name)), "方法名")?.let { return it }
        for (s in m.strings.sortedByDescending { it.length.coerceAtMost(40) }.take(6)) {
            tryQ(MethodQuery(owner = o, shape = MethodShape(strings = listOf(s))), "字符串")?.let { return it }
        }
        m.annotations.firstOrNull()?.let { a ->
            tryQ(MethodQuery(owner = o, shape = MethodShape(annotations = listOf(a.substringAfter(' ', a)))), "注解")?.let { return it }
        }
        stableCalls(m).take(4).forEach { c ->
            tryQ(MethodQuery(owner = o, callsExact = listOf(c)), "调用了 $c")?.let { return it }
        }
        val params = m.params.map { if (stableType(it)) type(it) else TypeRef.Any }
        val ret = m.returns.takeIf(::stableType)?.let(::type)
        tryQ(MethodQuery(owner = o, shape = MethodShape(params = params, returns = ret, isStatic = m.isStatic)), "方法形状，比较脆弱")?.let { return it }
        m.numbers.filter { it !in COMMON_NUMBERS }.take(3).takeIf { it.isNotEmpty() }?.let { n ->
            tryQ(MethodQuery(owner = o, shape = MethodShape(params = params, numbers = n)), "形状 + 数字常量")?.let { return it }
        }

        // 接入 ResolutionFunnel.ambiguityDiffs：对 2–8 兄弟歧义的正锚点追加最小 excludeStrings / excludeCallsExact 或 calledBy
        for ((baseQ, baseWhy) in ambiguousBases.distinctBy { it.first }) {
            disambiguateMethod(id, m, t, baseQ, ownerExtras, baseWhy, allowRelational)?.let { return it }
        }
        for (s in sharedGlobalStrings.take(3)) {
            disambiguateMethod(id, m, t, MethodQuery(shape = MethodShape(strings = listOf(s))), emptyList(), "字符串 \"$s\"", allowRelational)
                ?.let { return it }
        }

        return Suggestion(null, ownerExtras, "所属类能定位，但类里没有能唯一区分这个方法的特征")
    }

    /**
     * 利用 [ResolutionFunnel.ambiguityDiffs] 为方法查询迭代追加最小 `excludeStrings` / `excludeCallsExact`，
     * 若纯负向排斥无法区分则尝试合成 `calledBy` 关系锚点。
     */
    private fun disambiguateMethod(
        id: String,
        targetMethod: MethodView,
        target: Resolved.Method,
        baseQuery: MethodQuery,
        baseExtra: List<Symbol>,
        baseWhy: String,
        allowRelational: Boolean,
    ): Suggestion? {
        val targetStableCalls = stableCalls(targetMethod).toSet()
        var cur = baseQuery
        val reasons = ArrayList<String>()

        repeat(MAX_EXCLUSION_STEPS) {
            val sym = MethodSymbol(id, cur)
            val (hit, funnel) = resolveWithFunnel(sym)
            if (hit == target) {
                return if (others.all { o -> SymbolResolver(o, 0).resolve(sym).isSuccess }) {
                    Suggestion(sym, baseExtra, "$baseWhy + ${reasons.joinToString(" + ")}")
                } else {
                    null
                }
            }
            if (ambiguousCount(funnel) == null || funnel == null) return@repeat
            val siblingDiffs = funnel.ambiguityDiffs.filter { it.candidate != targetMethod.signature }
            if (siblingDiffs.isEmpty()) return@repeat

            val next = pickMethodExclusionStep(cur, targetMethod, targetStableCalls, siblingDiffs) ?: return@repeat
            cur = next.first
            reasons += next.second
        }

        val finalSym = MethodSymbol(id, cur)
        if (reasons.isNotEmpty() && accepts(finalSym, target)) {
            return Suggestion(finalSym, baseExtra, "$baseWhy + ${reasons.joinToString(" + ")}")
        }

        // 负向排斥未能完全消歧时，尝试用 calledBy 关系锚点区分同形兄弟方法
        if (allowRelational) {
            disambiguateMethodByCaller(id, targetMethod, target, cur, baseExtra, baseWhy)?.let { return it }
        }
        return null
    }

    private fun pickMethodExclusionStep(
        cur: MethodQuery,
        targetMethod: MethodView,
        targetStableCalls: Set<String>,
        siblingDiffs: List<io.github.wzgrx.dexadapt.resolve.CandidateDiff>,
    ): Pair<MethodQuery, String>? {
        val existingExStrings = cur.shape.excludeStrings.toSet()
        val existingExCalls = cur.excludeCallsExact.toSet()

        // 1. 优先从 ambiguityDiffs 的 uniqueStrings 选覆盖兄弟最多的最小排除字符串
        val candidateStrings = LinkedHashMap<String, Int>()
        val candidateCalls = LinkedHashMap<String, Int>()

        for (diff in siblingDiffs) {
            for (feat in diff.distinguishingFeatures) {
                when {
                    feat.startsWith("uniqueStrings=") -> {
                        for (s in feat.removePrefix("uniqueStrings=").split(',')) {
                            if (s.length >= 3 && s !in targetMethod.strings && s !in existingExStrings) {
                                val _ = candidateStrings.merge(s, 1, Int::plus)
                            }
                        }
                    }
                    feat.startsWith("uniqueCalls=") -> {
                        for (rawCall in splitTopLevelCommas(feat.removePrefix("uniqueCalls="))) {
                            val stable = toStableCallPrefix(rawCall)
                            if (stable != null && stable !in targetStableCalls && stable !in existingExCalls) {
                                val _ = candidateCalls.merge(stable, 1, Int::plus)
                            }
                        }
                    }
                }
            }
            val sibView = methodBySignature(diff.candidate)
            if (sibView != null) {
                for (s in sibView.strings) {
                    if (s.length in 4..64 && s !in targetMethod.strings && s !in existingExStrings) {
                        val _ = candidateStrings.merge(s, 1, Int::plus)
                    }
                }
                for (c in stableCalls(sibView)) {
                    if (c !in targetStableCalls && c !in existingExCalls) {
                        val _ = candidateCalls.merge(c, 1, Int::plus)
                    }
                }
            }
        }

        val bestStr = candidateStrings.entries
            .sortedWith(compareByDescending<Map.Entry<String, Int>> { it.value }.thenByDescending { it.key.length.coerceAtMost(40) })
            .firstOrNull()?.key
        if (bestStr != null) {
            val nextShape = cur.shape.copy(excludeStrings = cur.shape.excludeStrings + bestStr)
            return cur.copy(shape = nextShape) to "排斥字符串 \"$bestStr\""
        }

        val bestCall = candidateCalls.entries
            .sortedWith(compareByDescending<Map.Entry<String, Int>> { it.value }.thenBy { it.key })
            .firstOrNull()?.key
        if (bestCall != null) {
            return cur.copy(excludeCallsExact = cur.excludeCallsExact + bestCall) to "排斥调用 $bestCall"
        }
        return null
    }

    private fun disambiguateMethodByCaller(
        id: String,
        targetMethod: MethodView,
        target: Resolved.Method,
        baseQuery: MethodQuery,
        baseExtra: List<Symbol>,
        baseWhy: String,
    ): Suggestion? {
        val callers: List<MethodView> = when (source) {
            is DexIndex -> source.callersOf(targetMethod.signature)
            else -> source.classByName(targetMethod.owner)?.methods
                ?.filter { m -> m.signature != targetMethod.signature && targetMethod.signature in m.calls }
                .orEmpty()
        }
        if (callers.isEmpty()) return null
        // 优先挑选带独特字符串或未混淆名称的调用者，合成辅助调用者符号并注入 calledBy
        val sortedCallers = callers
            .filter { it.signature != targetMethod.signature }
            .sortedWith(
                compareByDescending<MethodView> { it.strings.isNotEmpty() }
                    .thenByDescending { !Obfuscation.memberObfuscated(it.name) }
                    .thenBy { it.calls.size },
            )
        for (caller in sortedCallers.take(6)) {
            val callerResolved = Resolved.Method(caller.owner, caller.name, caller.params, caller.returns)
            val callerSug = forMethod(callerResolved, "${id}__caller", allowRelational = false)
            val callerSym = callerSug.query as? MethodSymbol ?: continue
            val candidate = MethodSymbol(id, baseQuery.copy(calledBy = baseQuery.calledBy + callerSym))
            if (accepts(candidate, target)) {
                val allExtra = (baseExtra + callerSug.extra + callerSym).distinctBy { it.id }
                return Suggestion(candidate, allExtra, "$baseWhy + 被 ${caller.owner}#${caller.name} 调用（calledBy）")
            }
        }
        return null
    }

    private fun methodBySignature(sig: String): MethodView? {
        val owner = sig.substringBefore('#', "")
        if (owner.isEmpty()) return null
        return source.classByName(owner)?.methods?.firstOrNull { it.signature == sig }
    }

    private fun isPlatformType(owner: String): Boolean =
        PLATFORM_PREFIXES.any { owner.startsWith(it) }

    private fun toStableCallPrefix(rawCall: String): String? {
        val prefix = rawCall.trim().substringBefore('(')
        val owner = prefix.substringBefore('#', "")
        if (owner.isEmpty() || (!isPlatformType(owner) && Obfuscation.looksObfuscated(owner))) return null
        if (prefix.endsWith("#<init>") || INSTRUMENTATION.any { prefix.startsWith(it) }) return null
        return prefix
    }

    /** 按括号外顶层逗号切分调用签名列表，避免误切方法参数列表里的逗号。 */
    private fun splitTopLevelCommas(text: String): List<String> {
        if (text.isEmpty()) return emptyList()
        val out = ArrayList<String>()
        var depth = 0
        var start = 0
        for (i in text.indices) {
            when (text[i]) {
                '(' -> depth++
                ')' -> if (depth > 0) depth--
                ',' -> if (depth == 0) {
                    out += text.substring(start, i)
                    start = i + 1
                }
            }
        }
        if (start <= text.length) out += text.substring(start)
        return out
    }

    /** 调用到的没混淆的方法（`owner#name`），框架和 SDK 的调用跨版本很稳。 */
    private fun stableCalls(m: MethodView): List<String> =
        m.calls.mapNotNull(::toStableCallPrefix).distinct()
            .sortedBy { c -> if (c.startsWith("java.lang.Object#") || c.startsWith("kotlin.jvm.internal.")) 1 else 0 }

    // ---- 字段 ----

    private fun forField(t: Resolved.Field, id: String): Suggestion {
        val owner = forClass(t.owner, "${id}__owner")
        val ownerSym = owner.query as? ClassSymbol ?: return Suggestion(null, emptyList(), "所属类 ${t.owner} 定位不了：${owner.why}")
        val ownerExtras = (owner.extra + ownerSym).distinctBy { it.id }
        val o = TypeRef.Of(ownerSym)
        val fieldView = source.classByName(t.owner)?.fields?.firstOrNull { it.name == t.name }
        val stableTypeRef = t.type.takeIf(::stableType)?.let(::type)

        fun tryQ(q: FieldQuery, why: String, extra: List<Symbol> = ownerExtras): Suggestion? =
            FieldSymbol(id, q).takeIf { accepts(it, t) }?.let { Suggestion(it, extra, "所属类（${owner.why}）+ $why") }

        // 1. 未混淆字段名
        if (!Obfuscation.memberObfuscated(t.name)) {
            tryQ(FieldQuery(o, name = t.name), "字段名")?.let { return it }
        }
        // 2. 稳定字段类型
        if (stableTypeRef != null) {
            tryQ(FieldQuery(o, type = stableTypeRef), "字段类型")?.let { return it }
        }
        // 3. 字段注解（如 @SerializedName / Protobuf 字段标签）
        if (fieldView != null && fieldView.annotations.isNotEmpty()) {
            for (anno in fieldView.annotations) {
                val token = anno.substringAfter(' ', anno)
                tryQ(FieldQuery(o, type = stableTypeRef, isStatic = fieldView.isStatic, annotations = listOf(token)), "注解 $token")?.let { return it }
                if (token != anno) {
                    tryQ(FieldQuery(o, type = stableTypeRef, isStatic = fieldView.isStatic, annotations = listOf(anno)), "注解 $anno")?.let { return it }
                }
            }
        }
        // 4. 静态常量字段初始值（const val）
        val constVal = fieldView?.constantValue
        if (fieldView != null && fieldView.isStatic && constVal != null) {
            tryQ(FieldQuery(o, type = stableTypeRef, isStatic = true, constantValue = constVal), "静态常量值 $constVal")?.let { return it }
        }
        // 5. 读写关系锚点：自动利用 readIn / writeIn / accessedIn 区分同类型或混淆类型字段
        val fieldKey = "${t.owner}#${t.name}"
        val touching: List<MethodView> = when (source) {
            is DexIndex -> source.methodsTouchingField(fieldKey)
            else -> source.classByName(t.owner)?.methods?.filter { fieldKey in it.fieldRefs }.orEmpty()
        }
        val rankedAccessors = touching.sortedWith(
            compareBy<MethodView> { m -> m.fieldRefs.count { it.startsWith("${t.owner}#") } }
                .thenByDescending { it.strings.isNotEmpty() }
                .thenByDescending { !Obfuscation.memberObfuscated(it.name) },
        )
        for (acc in rankedAccessors.take(6)) {
            val accResolved = Resolved.Method(acc.owner, acc.name, acc.params, acc.returns)
            val accSug = forMethod(accResolved, "${id}__accessor", allowRelational = false)
            val accSym = accSug.query as? MethodSymbol ?: continue
            val allExtra = (ownerExtras + accSug.extra + accSym).distinctBy { it.id }
            val isRead = fieldKey in acc.fieldReads
            val isWrite = fieldKey in acc.fieldWrites
            val staticHint = fieldView?.isStatic
            if (isRead && !isWrite) {
                tryQ(FieldQuery(o, type = stableTypeRef, isStatic = staticHint, readIn = listOf(accSym)), "在 ${acc.owner}#${acc.name} 中被读取（readIn）", allExtra)?.let { return it }
            }
            if (isWrite && !isRead) {
                tryQ(FieldQuery(o, type = stableTypeRef, isStatic = staticHint, writeIn = listOf(accSym)), "在 ${acc.owner}#${acc.name} 中被写入（writeIn）", allExtra)?.let { return it }
            }
            if (isRead) {
                tryQ(FieldQuery(o, type = stableTypeRef, isStatic = staticHint, readIn = listOf(accSym)), "在 ${acc.owner}#${acc.name} 中被读取（readIn）", allExtra)?.let { return it }
            }
            if (isWrite) {
                tryQ(FieldQuery(o, type = stableTypeRef, isStatic = staticHint, writeIn = listOf(accSym)), "在 ${acc.owner}#${acc.name} 中被写入（writeIn）", allExtra)?.let { return it }
            }
            tryQ(FieldQuery(o, type = stableTypeRef, isStatic = staticHint, accessedIn = listOf(accSym)), "在 ${acc.owner}#${acc.name} 中被读写（accessedIn）", allExtra)?.let { return it }
        }

        return Suggestion(null, ownerExtras, "所属类能定位，但字段没有可唯一区分的特征（名称/类型/注解/常量值/readIn/writeIn 均未能唯一锁定）")
    }

    private companion object {
        const val MAX_AMBIGUITY_SIBLINGS = 8
        const val MAX_EXCLUSION_STEPS = 4
        val CANDIDATE_COUNT_REGEX = Regex("""^(\d+)\s+""")
        val PRIMITIVES = setOf("void", "boolean", "byte", "short", "char", "int", "long", "float", "double")
        val PLATFORM_PREFIXES = listOf("android.", "androidx.", "java.", "javax.", "kotlin.", "kotlinx.", "dalvik.")
        val COMMON_NUMBERS = setOf(-1L, 0L, 1L, 2L, 3L, 4L, 8L, 16L)
        /** 编译器或热修复插桩加进几乎每个方法的调用，不算特征（Robust 的 PatchProxy、Kotlin 的空检查……）。 */
        val INSTRUMENTATION = listOf("com.xingin.robust.", "com.meituan.robust.", "kotlin.jvm.internal.Intrinsics#", "java.lang.Object#<init>")
    }
}
