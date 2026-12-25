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
import io.github.wzgrx.dexadapt.apk.unwrapArsc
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
 * 每个候选都要在 [source] 里唯一命中目标、在 [others]（别的版本）里也唯一命中，并通过可选 [validator] 校验，才算数。
 */
class Suggester @JvmOverloads constructor(
    private val source: SymbolSource,
    private val others: List<SymbolSource> = emptyList(),
    private val validator: ((candidate: Symbol, extra: List<Symbol>) -> Boolean)?,
) {
    /** 兼容 v0.17.0 双参默认构造器及 Kotlin `$default` 桥接签名。 */
    @JvmOverloads
    constructor(
        source: SymbolSource,
        others: List<SymbolSource> = emptyList(),
    ) : this(source, others, validator = null)
    data class Suggestion(
        /** 生成的查询；null 表示没找到能唯一定位的组合。 */
        val query: Symbol?,
        /** 它依赖的辅助符号（所属类、调用者、访问器等）。 */
        val extra: List<Symbol>,
        /** 用了哪些特征（已清洗换行，确保安全作为单行说明）。 */
        val why: String,
    )

    /** 单次 `suggest` 调用期共享解析器会话：避免每试一条候选就新建 `SymbolResolver` 并重复解析 `ownerSym` 20–40 次。 */
    private inner class SuggestSession {
        val primaryResolver = SymbolResolver(source, 0)
        val otherResolvers = others.map { SymbolResolver(it, 0) }
        private var trialSeq = 0

        fun nextTrialSymbol(proto: Symbol): Symbol {
            val tid = "${proto.id}#__try_${++trialSeq}"
            return when (proto) {
                is ClassSymbol -> ClassSymbol(tid, proto.query)
                is MethodSymbol -> MethodSymbol(tid, proto.query)
                is FieldSymbol -> FieldSymbol(tid, proto.query)
                else -> proto
            }
        }

        fun resolveWithFunnel(proto: Symbol): Pair<Resolved?, ResolutionFunnel?> {
            val trial = nextTrialSymbol(proto)
            val resolved = primaryResolver.resolve(trial).getOrNull()
            return resolved to primaryResolver.lastDiagnostic(trial.id)
        }

        fun acceptsOthers(proto: Symbol): Boolean {
            if (otherResolvers.isEmpty()) return true
            val trial = nextTrialSymbol(proto)
            return otherResolvers.all { r -> r.resolve(trial).isSuccess }
        }

        fun accepts(cleanCandidate: Symbol, target: Resolved, extra: List<Symbol> = emptyList(), isTopLevel: Boolean = true): Boolean {
            val trial = nextTrialSymbol(cleanCandidate)
            if (primaryResolver.resolve(trial).getOrNull() != target) return false
            if (!acceptsOthers(cleanCandidate)) return false
            return passesValidator(cleanCandidate, extra, isTopLevel)
        }
    }

    private val activeSession = ThreadLocal<SuggestSession>()

    private fun currentSession(): SuggestSession = activeSession.get() ?: SuggestSession()

    fun suggest(target: Resolved, id: String): Suggestion {
        val created = activeSession.get() == null
        if (created) activeSession.set(SuggestSession())
        return try {
            when (target) {
                is Resolved.Class -> forClass(target.name, id, isTopLevel = true)
                is Resolved.Method -> forMethod(target, id, allowRelational = true, isTopLevel = true)
                is Resolved.Field -> forField(target, id)
            }
        } finally {
            if (created) activeSession.remove()
        }
    }

    /** 候选在 [others] 中均唯一命中。 */
    private fun acceptsOthers(candidate: Symbol): Boolean =
        currentSession().acceptsOthers(candidate)

    /** 顶层目标候选附加外部回归/旧目标校验回调；辅助符号不受顶层校验限制。 */
    private fun passesValidator(candidate: Symbol, extra: List<Symbol>, isTopLevel: Boolean): Boolean =
        if (!isTopLevel) true else validator?.invoke(candidate, extra) ?: true

    /** 候选在这个版本唯一命中 [target]、在别的版本也唯一命中，并通过顶层回归校验。 */
    private fun accepts(candidate: Symbol, target: Resolved, extra: List<Symbol> = emptyList(), isTopLevel: Boolean = true): Boolean =
        currentSession().accepts(candidate, target, extra, isTopLevel)

    /** 在 [source] 上求解并提取结构化诊断漏斗。 */
    private fun resolveWithFunnel(candidate: Symbol): Pair<Resolved?, ResolutionFunnel?> =
        currentSession().resolveWithFunnel(candidate)

    /** 提取歧义候选总数（2–8 区间才触发最小排斥消歧，避免海量无锚点池爆炸）。 */
    private fun ambiguousCount(funnel: ResolutionFunnel?): Int? {
        if (funnel == null || funnel.status != "ambiguous") return null
        val fromSummary = CANDIDATE_COUNT_REGEX.find(funnel.summary)?.groupValues?.get(1)?.toIntOrNull()
        val count = fromSummary ?: funnel.ambiguityDiffs.size
        return count.takeIf { it in 2..MAX_AMBIGUITY_SIBLINGS }
    }

    // ---- 类 ----

    private fun forClass(name: String, id: String, isTopLevel: Boolean): Suggestion {
        val c = source.classByName(name) ?: return Suggestion(null, emptyList(), sanitizeReason("$name 不在这个版本里"))
        val target = Resolved.Class(name)
        val ambiguousBases = ArrayList<Pair<ClassQuery, String>>()

        fun tryQ(q: ClassQuery, why: String): Suggestion? {
            val sym = ClassSymbol(id, q)
            val (hit, funnel) = resolveWithFunnel(sym)
            if (hit == target && acceptsOthers(sym) && passesValidator(sym, emptyList(), isTopLevel)) {
                return Suggestion(sym, emptyList(), sanitizeReason(why))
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
            ambiguousBases += ClassQuery(strings = listOf(s)) to "字符串 \"${sanitizeReason(s)}\""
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
            disambiguateClass(id, c, target, baseQ, baseWhy, isTopLevel)?.let { return it }
        }

        return Suggestion(null, emptyList(), sanitizeReason("没找到能唯一定位 $name 的特征组合"))
    }

    /** 利用 [ResolutionFunnel.ambiguityDiffs] 为类查询迭代追加最小 `excludeStrings` / `excludeSuperclasses`。 */
    private fun disambiguateClass(
        id: String,
        targetClass: ClassView,
        target: Resolved.Class,
        baseQuery: ClassQuery,
        baseWhy: String,
        isTopLevel: Boolean,
    ): Suggestion? {
        val targetStrings = targetClass.methods.flatMapTo(HashSet()) { it.strings }
        var cur = baseQuery
        val reasons = ArrayList<String>()

        var step = 0
        while (step < MAX_EXCLUSION_STEPS) {
            step++
            val sym = ClassSymbol(id, cur)
            val (hit, funnel) = resolveWithFunnel(sym)
            if (hit == target) {
                return if (acceptsOthers(sym) && passesValidator(sym, emptyList(), isTopLevel)) {
                    Suggestion(sym, emptyList(), sanitizeReason("$baseWhy + ${reasons.joinToString(" + ")}"))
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
        return if (accepts(finalSym, target, emptyList(), isTopLevel)) {
            Suggestion(finalSym, emptyList(), sanitizeReason("$baseWhy + ${reasons.joinToString(" + ")}"))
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
        // 1. 直接从每个非目标兄弟类的实际字符串集合采样（每兄弟每串计 1 票），严禁按逗号拆分摘要导致伪造片段
        val existingExcluded = cur.excludeStrings.toSet()
        val candidateStrings = LinkedHashMap<String, Int>()
        for (diff in siblingDiffs) {
            val sib = source.classByName(diff.candidate) ?: continue
            val sibStrings = sib.methods.flatMapTo(HashSet()) { it.strings }
            for (s in sibStrings) {
                if (s.length in 3..64 && s !in targetStrings && s !in existingExcluded) {
                    val _ = candidateStrings.merge(s, 1, Int::plus)
                }
            }
        }
        val bestStr = candidateStrings.entries
            .sortedWith(compareByDescending<Map.Entry<String, Int>> { it.value }.thenByDescending { it.key.length.coerceAtMost(40) }.thenBy { it.key })
            .firstOrNull()?.key
        if (bestStr != null) {
            return cur.copy(excludeStrings = cur.excludeStrings + bestStr) to "排斥字符串 \"${sanitizeReason(bestStr)}\""
        }

        // 2. 尝试排斥非目标兄弟的稳定父类（`super=...`）
        val existingExcludedSupers = cur.excludeSuperclasses.filterIsInstance<TypeRef.Exact>().mapTo(HashSet()) { it.name }
        val candidateSupers = LinkedHashMap<String, Int>()
        for (diff in siblingDiffs) {
            val supFromDiff = source.classByName(diff.candidate)?.superName
                ?: diff.distinguishingFeatures.firstOrNull { it.startsWith("super=") }?.removePrefix("super=")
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
        val bestSuper = candidateSupers.entries
            .sortedWith(compareByDescending<Map.Entry<String, Int>> { it.value }.thenBy { it.key })
            .firstOrNull()?.key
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
        var base = t
        while (base.endsWith("[]")) base = base.dropLast(2)
        return base in PRIMITIVES || !Obfuscation.looksObfuscated(base)
    }

    // ---- 方法 ----

    private fun forMethod(t: Resolved.Method, id: String, allowRelational: Boolean, isTopLevel: Boolean): Suggestion {
        val m = source.classByName(t.owner)?.methods?.firstOrNull { it.name == t.name && it.params == t.params && it.returns == t.returns }
            ?: return Suggestion(null, emptyList(), sanitizeReason("${t.owner}#${t.name} 不在这个版本里"))

        // 不需要所属类：方法里有全 App 只它用的字符串
        val unique = m.strings.filter { it.length >= 4 && source.methodsUsingString(it).size == 1 }
            .sortedByDescending { it.length.coerceAtMost(40) }
        for (s in unique.take(6)) {
            val q = MethodSymbol(id, MethodQuery(shape = MethodShape(strings = listOf(s))))
            if (accepts(q, t, emptyList(), isTopLevel)) return Suggestion(q, emptyList(), "方法里独有的字符串")
        }

        // 若存在仅出现于 2–8 个方法的强字符串，先尝试直接借 ambiguityDiffs 负向排斥消歧（无需所属类）
        val sharedGlobalStrings = m.strings.filter { it.length >= 4 && source.methodsUsingString(it).size in 2..MAX_AMBIGUITY_SIBLINGS }
            .sortedWith(compareBy<String> { source.methodsUsingString(it).size }.thenByDescending { it.length.coerceAtMost(40) })

        val owner = forClass(t.owner, "${id}__owner", isTopLevel = false)
        val ownerSym = owner.query as? ClassSymbol
        if (ownerSym == null) {
            for (s in sharedGlobalStrings.take(4)) {
                disambiguateMethod(
                    id = id,
                    targetMethod = m,
                    target = t,
                    baseQuery = MethodQuery(shape = MethodShape(strings = listOf(s))),
                    baseExtra = emptyList(),
                    baseWhy = "字符串 \"${sanitizeReason(s)}\"",
                    allowRelational = allowRelational,
                    isTopLevel = isTopLevel,
                )?.let { return it }
            }
            return Suggestion(null, emptyList(), sanitizeReason("所属类 ${t.owner} 定位不了：${owner.why}"))
        }

        val ownerExtras = (owner.extra + ownerSym).distinctBy { it.id }
        val o = TypeRef.Of(ownerSym)
        val ambiguousBases = ArrayList<Pair<MethodQuery, String>>()

        fun tryQ(q: MethodQuery, why: String): Suggestion? {
            val sym = MethodSymbol(id, q)
            val (hit, funnel) = resolveWithFunnel(sym)
            if (hit == t && acceptsOthers(sym) && passesValidator(sym, ownerExtras, isTopLevel)) {
                return Suggestion(sym, ownerExtras, sanitizeReason("所属类（${owner.why}）+ $why"))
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
            disambiguateMethod(id, m, t, baseQ, ownerExtras, baseWhy, allowRelational, isTopLevel)?.let { return it }
        }
        for (s in sharedGlobalStrings.take(3)) {
            disambiguateMethod(
                id = id,
                targetMethod = m,
                target = t,
                baseQuery = MethodQuery(shape = MethodShape(strings = listOf(s))),
                baseExtra = emptyList(),
                baseWhy = "字符串 \"${sanitizeReason(s)}\"",
                allowRelational = allowRelational,
                isTopLevel = isTopLevel,
            )?.let { return it }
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
        isTopLevel: Boolean,
    ): Suggestion? {
        val targetStableCalls = stableCalls(targetMethod).toSet()
        var cur = baseQuery
        val reasons = ArrayList<String>()

        var step = 0
        while (step < MAX_EXCLUSION_STEPS) {
            step++
            val sym = MethodSymbol(id, cur)
            val (hit, funnel) = resolveWithFunnel(sym)
            if (hit == target) {
                return if (acceptsOthers(sym) && passesValidator(sym, baseExtra, isTopLevel)) {
                    Suggestion(sym, baseExtra, sanitizeReason("$baseWhy + ${reasons.joinToString(" + ")}"))
                } else {
                    null
                }
            }
            if (ambiguousCount(funnel) == null || funnel == null) break
            val siblingDiffs = funnel.ambiguityDiffs.filter { it.candidate != targetMethod.signature }
            if (siblingDiffs.isEmpty()) break

            val next = pickMethodExclusionStep(cur, targetMethod, targetStableCalls, siblingDiffs) ?: break
            cur = next.first
            reasons += next.second
        }

        val finalSym = MethodSymbol(id, cur)
        if (reasons.isNotEmpty() && accepts(finalSym, target, baseExtra, isTopLevel)) {
            return Suggestion(finalSym, baseExtra, sanitizeReason("$baseWhy + ${reasons.joinToString(" + ")}"))
        }

        // 负向排斥未能完全消歧时，尝试用 calledBy 关系锚点区分同形兄弟方法
        if (allowRelational) {
            disambiguateMethodByCaller(id, targetMethod, target, cur, baseExtra, baseWhy, isTopLevel)?.let { return it }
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

        // 直接从每个非目标兄弟方法的实际字符串与稳定调用集合取候选，每个兄弟对同一候选最多计 1 票
        val candidateStrings = LinkedHashMap<String, Int>()
        val candidateCalls = LinkedHashMap<String, Int>()

        for (diff in siblingDiffs) {
            val sibView = methodBySignature(diff.candidate) ?: continue
            for (s in sibView.strings) {
                if (s.length in 3..64 && s !in targetMethod.strings && s !in existingExStrings) {
                    val _ = candidateStrings.merge(s, 1, Int::plus)
                }
            }
            for (c in stableCalls(sibView)) {
                if (c !in targetStableCalls && c !in existingExCalls) {
                    val _ = candidateCalls.merge(c, 1, Int::plus)
                }
            }
        }

        val bestStr = candidateStrings.entries
            .sortedWith(compareByDescending<Map.Entry<String, Int>> { it.value }.thenByDescending { it.key.length.coerceAtMost(40) }.thenBy { it.key })
            .firstOrNull()?.key
        if (bestStr != null) {
            val nextShape = cur.shape.copy(excludeStrings = cur.shape.excludeStrings + bestStr)
            return cur.copy(shape = nextShape) to "排斥字符串 \"${sanitizeReason(bestStr)}\""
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
        isTopLevel: Boolean,
    ): Suggestion? {
        val rawSource = source.unwrapArsc()
        val callers: List<MethodView> = when (rawSource) {
            is DexIndex -> rawSource.callersOf(targetMethod.signature)
            else -> {
                val fromReverse = source.callerSignaturesOf(targetMethod.signature, limit = 32)
                    .asSequence()
                    .filter { it != targetMethod.signature }
                    .mapNotNull(::methodBySignature)
                    .toList()
                fromReverse.ifEmpty {
                    source.classByName(targetMethod.owner)?.methods
                        ?.filter { m -> m.signature != targetMethod.signature && targetMethod.signature in m.calls }
                        .orEmpty()
                }
            }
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
            val callerSug = forMethod(callerResolved, "${id}__caller", allowRelational = false, isTopLevel = false)
            val callerSym = callerSug.query as? MethodSymbol ?: continue
            val candidate = MethodSymbol(id, baseQuery.copy(calledBy = baseQuery.calledBy + callerSym))
            val allExtra = (baseExtra + callerSug.extra + callerSym).distinctBy { it.id }
            if (accepts(candidate, target, allExtra, isTopLevel)) {
                return Suggestion(candidate, allExtra, sanitizeReason("$baseWhy + 被 ${caller.owner}#${caller.name} 调用（calledBy）"))
            }
        }
        return null
    }

    private fun methodBySignature(sig: String): MethodView? {
        val owner = sig.substringBefore('#', "")
        if (owner.isEmpty()) return null
        return source.classByName(owner)?.methods?.firstOrNull { it.signature == sig }
    }

    private fun collectTouchingMethodsFallback(ownerClass: String, fieldKey: String): List<MethodView> {
        val seen = LinkedHashMap<String, MethodView>()
        source.classByName(ownerClass)?.methods?.forEach { m ->
            if (fieldKey in m.fieldRefs) seen.putIfAbsent(m.signature, m)
        }
        val pkgPrefix = siblingPackagePrefixOf(ownerClass)
        val classesSeq = if (pkgPrefix.isNotEmpty()) source.classesInPackage(pkgPrefix) else return seen.values.toList()
        for (cls in classesSeq.take(2_000)) {
            for (m in cls.methods) {
                if (fieldKey in m.fieldRefs) seen.putIfAbsent(m.signature, m)
            }
        }
        return seen.values.toList()
    }

    private fun siblingPackagePrefixOf(className: String): String {
        val pkg = className.substringBeforeLast('.', "")
        if (pkg.isEmpty()) return ""
        val parts = pkg.split('.')
        return if (parts.size >= 2) "${parts[0]}.${parts[1]}" else pkg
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

    /** 调用到的没混淆的方法（`owner#name`），框架和 SDK 的调用跨版本很稳。 */
    private fun stableCalls(m: MethodView): List<String> =
        m.calls.mapNotNull(::toStableCallPrefix).distinct()
            .sortedBy { c -> if (c.startsWith("java.lang.Object#") || c.startsWith("kotlin.jvm.internal.")) 1 else 0 }

    // ---- 字段 ----

    private fun forField(t: Resolved.Field, id: String): Suggestion {
        val owner = forClass(t.owner, "${id}__owner", isTopLevel = false)
        val ownerSym = owner.query as? ClassSymbol ?: return Suggestion(null, emptyList(), sanitizeReason("所属类 ${t.owner} 定位不了：${owner.why}"))
        val ownerExtras = (owner.extra + ownerSym).distinctBy { it.id }
        val o = TypeRef.Of(ownerSym)
        val ownerFields = source.classByName(t.owner)?.fields.orEmpty()
        // 名称与类型共同定位字段视图，防止同一 DEX 类存在同名不同类型字段时读错注解/常量值/静态标志
        val fieldView = ownerFields.firstOrNull { it.name == t.name && it.type == t.type }
        val hasAmbiguousFieldName = ownerFields.count { it.name == t.name } > 1
        val stableTypeRef = t.type.takeIf(::stableType)?.let(::type)

        fun tryQ(q: FieldQuery, why: String, extra: List<Symbol> = ownerExtras): Suggestion? =
            FieldSymbol(id, q).takeIf { accepts(it, t, extra, isTopLevel = true) }?.let {
                Suggestion(it, extra, sanitizeReason("所属类（${owner.why}）+ $why"))
            }

        // 1. 未混淆字段名（同名不同类型时同步绑定类型避免歧义）
        if (!Obfuscation.memberObfuscated(t.name)) {
            if (!hasAmbiguousFieldName) {
                tryQ(FieldQuery(o, name = t.name), "字段名")?.let { return it }
            } else if (stableTypeRef != null) {
                tryQ(FieldQuery(o, name = t.name, type = stableTypeRef), "字段名 + 字段类型")?.let { return it }
            }
        }
        // 2. 稳定字段类型
        if (stableTypeRef != null) {
            tryQ(FieldQuery(o, type = stableTypeRef), "字段类型")?.let { return it }
        }
        // 3. 字段注解（如 @SerializedName / Protobuf 字段标签）
        if (fieldView != null && fieldView.annotations.isNotEmpty()) {
            for (anno in fieldView.annotations) {
                val token = anno.substringAfter(' ', anno)
                tryQ(FieldQuery(o, type = stableTypeRef, isStatic = fieldView.isStatic, annotations = listOf(token)), "注解 ${sanitizeReason(token)}")?.let { return it }
                if (token != anno) {
                    tryQ(FieldQuery(o, type = stableTypeRef, isStatic = fieldView.isStatic, annotations = listOf(anno)), "注解 ${sanitizeReason(anno)}")?.let { return it }
                }
            }
        }
        // 4. 静态常量字段初始值（const val）
        val constVal = fieldView?.constantValue
        if (fieldView != null && fieldView.isStatic && constVal != null) {
            tryQ(FieldQuery(o, type = stableTypeRef, isStatic = true, constantValue = constVal), "静态常量值 ${sanitizeReason(constVal)}")?.let { return it }
        }
        // 5. 读写关系锚点：当类内无同名歧义字段时利用 readIn / writeIn / accessedIn 区分同类型或混淆类型字段
        if (!hasAmbiguousFieldName) {
            val fieldKey = "${t.owner}#${t.name}"
            val rawSource = source.unwrapArsc()
            val touching: List<MethodView> = when (rawSource) {
                is DexIndex -> rawSource.methodsTouchingField(fieldKey)
                else -> collectTouchingMethodsFallback(t.owner, fieldKey)
            }
            val rankedAccessors = touching.sortedWith(
                compareBy<MethodView> { m -> m.fieldRefs.count { it.startsWith("${t.owner}#") } }
                    .thenByDescending { it.strings.isNotEmpty() }
                    .thenByDescending { !Obfuscation.memberObfuscated(it.name) },
            )
            for (acc in rankedAccessors.take(6)) {
                val accResolved = Resolved.Method(acc.owner, acc.name, acc.params, acc.returns)
                val accSug = forMethod(accResolved, "${id}__accessor", allowRelational = false, isTopLevel = false)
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

        /** 将说明文本中的换行与控制字符转义为单行可见字符，防止多行常量污染下游源码注释或报告。 */
        fun sanitizeReason(text: String): String = buildString(text.length) {
            for (ch in text) {
                when (ch) {
                    '\r' -> append("\\r")
                    '\n' -> append("\\n")
                    '\t' -> append("\\t")
                    else -> if (ch < ' ') append(' ') else append(ch)
                }
            }
        }
    }
}
