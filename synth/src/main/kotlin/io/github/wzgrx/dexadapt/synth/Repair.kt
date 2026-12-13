package io.github.wzgrx.dexadapt.synth

import io.github.wzgrx.dexadapt.Catalog
import io.github.wzgrx.dexadapt.ClassQuery
import io.github.wzgrx.dexadapt.ClassSymbol
import io.github.wzgrx.dexadapt.FieldQuery
import io.github.wzgrx.dexadapt.FieldSymbol
import io.github.wzgrx.dexadapt.MethodQuery
import io.github.wzgrx.dexadapt.MethodShape
import io.github.wzgrx.dexadapt.MethodSymbol
import io.github.wzgrx.dexadapt.MethodVariant
import io.github.wzgrx.dexadapt.Resolved
import io.github.wzgrx.dexadapt.Symbol
import io.github.wzgrx.dexadapt.TypeRef
import io.github.wzgrx.dexadapt.absentIn
import io.github.wzgrx.dexadapt.allowCollisionWith
import io.github.wzgrx.dexadapt.channelScope
import io.github.wzgrx.dexadapt.diff.Obfuscation
import io.github.wzgrx.dexadapt.pin
import io.github.wzgrx.dexadapt.resolve.ClassView
import io.github.wzgrx.dexadapt.resolve.MethodView
import io.github.wzgrx.dexadapt.resolve.ResolutionFunnel
import io.github.wzgrx.dexadapt.resolve.SymbolMargin
import io.github.wzgrx.dexadapt.resolve.SymbolResolver
import io.github.wzgrx.dexadapt.resolve.SymbolSource
import io.github.wzgrx.dexadapt.resolve.forBuild
import io.github.wzgrx.dexadapt.spec.Spec
import io.github.wzgrx.dexadapt.type
import kotlinx.serialization.Serializable

/**
 * 修复：符号在新版本解析不到时，结合 [ResolutionFunnel] 诊断漏斗找出是哪个条件不满足或因何歧义，并给出双版验证后的改法：
 *
 * 1. **多命中歧义消歧（`status == "ambiguous"`）**：利用 `ResolutionFunnel.ambiguityDiffs` 自动追加最小负向排斥约束
 *    （`excludeStrings`、`excludeCallsExact`、`excludeSuperclasses`）并执行新旧双版回归验证；
 * 2. **瓶颈导向放宽（`status == "no_match"`）**：优先定向尝试放宽 `bottleneckStage` 对应的条件变体（与余量分析同一套变体），
 *    在保留最多锚点的前提下通过新旧及回归样本验证；
 * 3. **参数数量漂移专项方案**：当瓶颈位于参数列表（`params` / `paramCount` / `paramsAt`）且推断新目标参数数量发生变化、
 *    单纯去掉参数条件会造成歧义时，自动生成并双版验证 `paramsAt + minParamCount` 或 `MethodVariant` 兼容方案；
 * 4. **按映射重新生成**：利用 [guess]（混淆映射推测的新位置）重新生成两版均唯一的查询（[Suggester]）。
 *
 * 每条建议都在旧版、新版及全部回归样本上验证通过才给出；同等证据落到不同目标时不瞎猜。
 */
class Repair(
    private val oldSource: SymbolSource,
    private val newSource: SymbolSource,
    private val oldVersionCode: Long = 0,
    private val newVersionCode: Long = 0,
    private val oldBuild: String? = null,
    private val newBuild: String? = null,
    private val regression: List<Sample> = emptyList(),
    private val catalog: Catalog? = null,
) {
    data class Sample(val source: SymbolSource, val versionCode: Long, val build: String?)

    @Serializable
    data class Alternative(val removed: String, val newLocation: String, val removedAnchor: Boolean, val retainedAnchors: Int, val retainedConditions: Int)

    @Serializable
    data class Fix(
        val id: String,
        /** 诊断：哪个条件不满足或歧义原因。 */
        val diagnosis: String,
        /** 修复方式：去掉某个条件 / 追加负向排斥 / 生成 paramsAt 或 MethodVariant / 按新位置重新生成。 */
        val action: String,
        /** 修好后在新版命中的位置。 */
        val newLocation: String?,
        /** 修好的查询（YAML 片段，只有这一个符号）。 */
        val yaml: String?,
        val checkedBuilds: List<String> = emptyList(),
        @kotlinx.serialization.Transient val candidate: Symbol? = null,
        @kotlinx.serialization.Transient val extra: List<Symbol> = emptyList(),
        val alternatives: List<Alternative> = emptyList(),
    )

    private val oldResolver = SymbolResolver.forBuild(oldSource, oldVersionCode, oldBuild)
    private val newResolver = SymbolResolver.forBuild(newSource, newVersionCode, newBuild)

    fun repair(symbol: Symbol, guess: Resolved? = null): Fix {
        val before = oldResolver.resolve(symbol).getOrNull()
        val failure = newResolver.resolve(symbol).exceptionOrNull()?.message ?: return Fix(symbol.id, "新版能解析", "不用改", null, null)
        if (before == null && oldBuild !in symbol.absentIn) return Fix(symbol.id, failure, "旧版目标未确认，不自动放宽", null, null)

        val funnel = newResolver.lastDiagnostic(symbol.id)
        val bottleneck = funnel?.bottleneckStage

        // 1. 多命中歧义（status == "ambiguous"）：利用 ambiguityDiffs 追加最小负向排斥并双版回归验证
        if (funnel != null && funnel.status == "ambiguous" && funnel.ambiguityDiffs.isNotEmpty()) {
            repairAmbiguity(symbol, guess, funnel, failure)?.let { return it }
        }

        // 2. 瓶颈导向放宽：优先评估命中 bottleneckStage 的变体，同时完整比较全部可回归变体，同等证据落到不同目标时不猜
        data class Proposal(val symbol: Symbol, val target: Resolved, val evidence: Alternative)
        val rawVariants = SymbolMargin.variants(symbol)
        val orderedVariants = if (bottleneck != null) {
            rawVariants.sortedBy { (label, _) -> if (matchesBottleneck(label, bottleneck)) 0 else 1 }
        } else {
            rawVariants
        }
        val proposals = ArrayList<Proposal>()
        for ((label, variant) in orderedVariants) {
            val relaxed = withQuery(symbol, variant) ?: continue
            val inNew = checkedTarget(relaxed, newSource, newVersionCode, newBuild) ?: continue
            if (guess != null && inNew != guess) continue
            if (!preserves(symbol, relaxed, emptyList())) continue
            val remaining = SymbolMargin.variants(relaxed)
            proposals += Proposal(
                relaxed,
                inNew,
                Alternative(
                    label,
                    text(inNew),
                    SymbolMargin.isAnchor(label),
                    remaining.count { SymbolMargin.isAnchor(it.first) },
                    remaining.size,
                ),
            )
        }
        val ranked = proposals.sortedWith(
            compareBy<Proposal> { it.evidence.removedAnchor }
                .thenByDescending { it.evidence.retainedAnchors }
                .thenByDescending { it.evidence.retainedConditions }
                .thenBy { it.evidence.removed },
        )
        if (ranked.isNotEmpty()) {
            val best = ranked.first()
            val peers = ranked.filter {
                it.evidence.removedAnchor == best.evidence.removedAnchor &&
                    it.evidence.retainedAnchors == best.evidence.retainedAnchors &&
                    it.evidence.retainedConditions == best.evidence.retainedConditions
            }
            if (peers.map { it.target }.distinct().size > 1) {
                return Fix(symbol.id, failure, "多个同等证据的候选指向不同目标，需要核对", null, null, checked(), alternatives = ranked.map { it.evidence })
            }
            return Fix(
                symbol.id,
                "新版里“${best.evidence.removed}”这个条件不满足（$failure）",
                "去掉条件 ${best.evidence.removed}",
                text(best.target),
                yamlOf(best.symbol),
                checked(),
                best.symbol,
                alternatives = ranked.map { it.evidence },
            )
        }

        // 3. 瓶颈为参数列表（params/paramCount/paramsAt）且推断目标参数数量变化时，自动建议 paramsAt + minParamCount 或 MethodVariant
        if (symbol is MethodSymbol && isParamBottleneck(bottleneck)) {
            repairMethodParamDrift(symbol, before, guess, funnel, failure)?.let { return it }
        }

        // 4. 按推测的新位置重新生成
        if (guess != null) {
            val s = Suggester(newSource, others = listOf(oldSource)).suggest(guess, symbol.id)
            if (s.query != null && before != null) {
                val replacement = metadata(symbol, s.query)
                if (SymbolResolver.forBuild(newSource, newVersionCode, newBuild).resolve(rebound(replacement, s.extra)).getOrNull() == guess &&
                    preserves(symbol, replacement, s.extra)
                ) {
                    return Fix(
                        symbol.id,
                        "新版解析失败（$failure），按混淆映射找到了对应位置",
                        "重新生成查询：${s.why}",
                        text(guess),
                        yamlOf(replacement, s.extra),
                        checked(),
                        replacement,
                        s.extra,
                    )
                }
            }
            return Fix(symbol.id, "新版解析失败（$failure），映射推测在 ${text(guess)}", "没生成出两版都唯一的查询，需要人看", text(guess), null)
        }

        val bottleneckHint = bottleneck?.let { "（瓶颈阶段：$it）" }.orEmpty()
        return Fix(symbol.id, "新版解析失败$bottleneckHint（$failure）", "去掉任何一个条件都不行，也没有映射线索；可能功能被删了或重写了", null, null)
    }

    /** 利用 [ResolutionFunnel.ambiguityDiffs] 为多命中歧义追加最小负向排斥约束并双版回归验证。 */
    private fun repairAmbiguity(
        symbol: Symbol,
        guess: Resolved?,
        funnel: ResolutionFunnel,
        failure: String,
    ): Fix? {
        data class AmbigFix(val candidate: Symbol, val target: Resolved, val desc: String, val steps: Int)

        val candidates = ArrayList<AmbigFix>()
        val guessText = guess?.let(::text)

        when (symbol) {
            is ClassSymbol -> {
                for (diff in funnel.ambiguityDiffs) {
                    if (guessText != null && diff.candidate != guessText) continue
                    val targetView = newSource.classByName(diff.candidate) ?: continue
                    val targetResolved = Resolved.Class(targetView.name)
                    val built = buildClassExclusionFix(symbol, targetView, targetResolved) ?: continue
                    candidates += AmbigFix(built.first, targetResolved, built.second, built.third)
                }
            }
            is MethodSymbol -> {
                for (diff in funnel.ambiguityDiffs) {
                    if (guessText != null && diff.candidate != guessText) continue
                    val targetView = findMethodBySignature(newSource, diff.candidate) ?: continue
                    val targetResolved = Resolved.Method(targetView.owner, targetView.name, targetView.params, targetView.returns)
                    val built = buildMethodExclusionFix(symbol, targetView, targetResolved) ?: continue
                    candidates += AmbigFix(built.first, targetResolved, built.second, built.third)
                }
            }
            else -> return null
        }

        if (candidates.isEmpty()) return null
        val sorted = candidates.sortedWith(compareBy<AmbigFix> { it.steps }.thenBy { text(it.target) })
        val distinctTargets = sorted.map { it.target }.distinct()
        if (distinctTargets.size > 1) {
            return Fix(
                id = symbol.id,
                diagnosis = "新版发生多命中歧义（$failure）",
                action = "多个歧义候选均可通过追加负向排斥满足双版回归，需要人工核对目标",
                newLocation = null,
                yaml = null,
                checkedBuilds = checked(),
                alternatives = sorted.map { Alternative(it.desc, text(it.target), removedAnchor = false, retainedAnchors = 1, retainedConditions = 1) },
            )
        }
        val best = sorted.first()
        return Fix(
            id = symbol.id,
            diagnosis = "新版发生多命中歧义（$failure）",
            action = "追加负向排斥（${best.desc}）消歧",
            newLocation = text(best.target),
            yaml = yamlOf(best.candidate),
            checkedBuilds = checked(),
            candidate = best.candidate,
        )
    }

    private fun buildClassExclusionFix(
        original: ClassSymbol,
        targetClass: ClassView,
        targetResolved: Resolved.Class,
    ): Triple<Symbol, String, Int>? {
        val targetStrings = targetClass.methods.flatMapTo(HashSet()) { it.strings }
        var cur = original.query
        val added = ArrayList<String>()

        repeat(MAX_EXCLUSION_STEPS) {
            val cand = metadata(original, ClassSymbol(original.id, cur))
            val resolver = SymbolResolver.forBuild(newSource, newVersionCode, newBuild)
            val hit = resolver.resolve(rebound(cand)).getOrNull()
            if (hit == targetResolved) {
                return if (added.isNotEmpty() && preserves(original, cand, emptyList())) {
                    Triple(cand, added.joinToString(" + "), added.size)
                } else {
                    null
                }
            }
            val f = resolver.lastDiagnostic(original.id)
            if (f == null || f.status != "ambiguous") return null
            val siblings = f.ambiguityDiffs.filter { it.candidate != targetClass.name }
            if (siblings.isEmpty()) return null

            val step = pickClassExclusion(cur, targetClass, targetStrings, siblings) ?: return null
            cur = step.first
            added += step.second
        }
        val finalCand = metadata(original, ClassSymbol(original.id, cur))
        return if (added.isNotEmpty() &&
            checkedTarget(finalCand, newSource, newVersionCode, newBuild) == targetResolved &&
            preserves(original, finalCand, emptyList())
        ) {
            Triple(finalCand, added.joinToString(" + "), added.size)
        } else {
            null
        }
    }

    private fun pickClassExclusion(
        cur: ClassQuery,
        targetClass: ClassView,
        targetStrings: Set<String>,
        siblings: List<io.github.wzgrx.dexadapt.resolve.CandidateDiff>,
    ): Pair<ClassQuery, String>? {
        val strCounts = LinkedHashMap<String, Int>()
        for (diff in siblings) {
            for (feat in diff.distinguishingFeatures) {
                if (feat.startsWith("uniqueStrings=")) {
                    for (s in feat.removePrefix("uniqueStrings=").split(',')) {
                        if (s.length >= 3 && s !in targetStrings && s !in cur.excludeStrings) {
                            val _ = strCounts.merge(s, 1, Int::plus)
                        }
                    }
                }
            }
            val sib = newSource.classByName(diff.candidate)
            if (sib != null) {
                for (m in sib.methods) {
                    for (s in m.strings) {
                        if (s.length in 4..64 && s !in targetStrings && s !in cur.excludeStrings) {
                            val _ = strCounts.merge(s, 1, Int::plus)
                        }
                    }
                }
            }
        }
        val bestStr = strCounts.entries
            .sortedWith(compareByDescending<Map.Entry<String, Int>> { it.value }.thenByDescending { it.key.length.coerceAtMost(40) })
            .firstOrNull()?.key
        if (bestStr != null) {
            return cur.copy(excludeStrings = cur.excludeStrings + bestStr) to "excludeStrings[\"$bestStr\"]"
        }

        val existingSupers = cur.excludeSuperclasses.filterIsInstance<TypeRef.Exact>().mapTo(HashSet()) { it.name }
        val superCounts = LinkedHashMap<String, Int>()
        for (diff in siblings) {
            val sup = diff.distinguishingFeatures.firstOrNull { it.startsWith("super=") }?.removePrefix("super=")
                ?: newSource.classByName(diff.candidate)?.superName
            if (sup != null &&
                sup != targetClass.superName &&
                sup != "java.lang.Object" &&
                !Obfuscation.looksObfuscated(sup) &&
                sup !in existingSupers &&
                !newSource.hasAncestor(targetClass.name, sup)
            ) {
                val _ = superCounts.merge(sup, 1, Int::plus)
            }
        }
        val bestSuper = superCounts.entries.maxByOrNull { it.value }?.key
        if (bestSuper != null) {
            return cur.copy(excludeSuperclasses = cur.excludeSuperclasses + type(bestSuper)) to "excludeSuperclasses[$bestSuper]"
        }
        return null
    }

    private fun buildMethodExclusionFix(
        original: MethodSymbol,
        targetMethod: MethodView,
        targetResolved: Resolved.Method,
    ): Triple<Symbol, String, Int>? {
        val targetCalls = stableCallsOf(targetMethod)
        var cur = original.query
        val added = ArrayList<String>()

        repeat(MAX_EXCLUSION_STEPS) {
            val cand = metadata(original, MethodSymbol(original.id, cur))
            val resolver = SymbolResolver.forBuild(newSource, newVersionCode, newBuild)
            val hit = resolver.resolve(rebound(cand)).getOrNull()
            if (hit == targetResolved) {
                return if (added.isNotEmpty() && preserves(original, cand, emptyList())) {
                    Triple(cand, added.joinToString(" + "), added.size)
                } else {
                    null
                }
            }
            val f = resolver.lastDiagnostic(original.id)
            if (f == null || f.status != "ambiguous") return null
            val siblings = f.ambiguityDiffs.filter { it.candidate != targetMethod.signature }
            if (siblings.isEmpty()) return null

            val step = pickMethodExclusion(cur, targetMethod, targetCalls, siblings) ?: return null
            cur = step.first
            added += step.second
        }
        val finalCand = metadata(original, MethodSymbol(original.id, cur))
        return if (added.isNotEmpty() &&
            checkedTarget(finalCand, newSource, newVersionCode, newBuild) == targetResolved &&
            preserves(original, finalCand, emptyList())
        ) {
            Triple(finalCand, added.joinToString(" + "), added.size)
        } else {
            null
        }
    }

    private fun pickMethodExclusion(
        cur: MethodQuery,
        targetMethod: MethodView,
        targetCalls: Set<String>,
        siblings: List<io.github.wzgrx.dexadapt.resolve.CandidateDiff>,
    ): Pair<MethodQuery, String>? {
        val existingExStrings = cur.shape.excludeStrings.toSet()
        val existingExCalls = cur.excludeCallsExact.toSet()
        val strCounts = LinkedHashMap<String, Int>()
        val callCounts = LinkedHashMap<String, Int>()

        for (diff in siblings) {
            for (feat in diff.distinguishingFeatures) {
                when {
                    feat.startsWith("uniqueStrings=") -> {
                        for (s in feat.removePrefix("uniqueStrings=").split(',')) {
                            if (s.length >= 3 && s !in targetMethod.strings && s !in existingExStrings) {
                                val _ = strCounts.merge(s, 1, Int::plus)
                            }
                        }
                    }
                    feat.startsWith("uniqueCalls=") -> {
                        for (rawCall in splitTopLevelCommas(feat.removePrefix("uniqueCalls="))) {
                            val stable = stableCallPrefix(rawCall)
                            if (stable != null && stable !in targetCalls && stable !in existingExCalls) {
                                val _ = callCounts.merge(stable, 1, Int::plus)
                            }
                        }
                    }
                }
            }
            val sibView = findMethodBySignature(newSource, diff.candidate)
            if (sibView != null) {
                for (s in sibView.strings) {
                    if (s.length in 4..64 && s !in targetMethod.strings && s !in existingExStrings) {
                        val _ = strCounts.merge(s, 1, Int::plus)
                    }
                }
                for (c in stableCallsOf(sibView)) {
                    if (c !in targetCalls && c !in existingExCalls) {
                        val _ = callCounts.merge(c, 1, Int::plus)
                    }
                }
            }
        }

        val bestStr = strCounts.entries
            .sortedWith(compareByDescending<Map.Entry<String, Int>> { it.value }.thenByDescending { it.key.length.coerceAtMost(40) })
            .firstOrNull()?.key
        if (bestStr != null) {
            val nextShape = cur.shape.copy(excludeStrings = cur.shape.excludeStrings + bestStr)
            return cur.copy(shape = nextShape) to "excludeStrings[\"$bestStr\"]"
        }

        val bestCall = callCounts.entries
            .sortedWith(compareByDescending<Map.Entry<String, Int>> { it.value }.thenBy { it.key })
            .firstOrNull()?.key
        if (bestCall != null) {
            return cur.copy(excludeCallsExact = cur.excludeCallsExact + bestCall) to "excludeCallsExact[$bestCall]"
        }
        return null
    }

    /**
     * 当瓶颈阶段为参数列表（`params`/`paramCount`/`paramsAt`）且推断新目标参数数量变化时，
     * 自动构建并双版验证 `paramsAt + minParamCount` 与 `MethodVariant` 修复方案。
     */
    private fun repairMethodParamDrift(
        symbol: MethodSymbol,
        before: Resolved?,
        guess: Resolved?,
        funnel: ResolutionFunnel?,
        failure: String,
    ): Fix? {
        val q = symbol.query
        val oldMethod = before as? Resolved.Method
        val expectedOldCount = q.shape.params?.size ?: q.shape.paramCount ?: oldMethod?.params?.size ?: return null

        val inferredTargets = LinkedHashMap<String, MethodView>()
        if (guess is Resolved.Method) {
            val v = newSource.classByName(guess.owner)?.methods?.firstOrNull {
                it.name == guess.name && it.params == guess.params && it.returns == guess.returns
            }
            if (v != null) inferredTargets[v.signature] = v
        } else if (funnel != null) {
            for (nm in funnel.nearMisses) {
                val v = findMethodBySignature(newSource, nm.candidate) ?: continue
                if (v.params.size != expectedOldCount) {
                    inferredTargets[v.signature] = v
                }
            }
        }
        if (inferredTargets.isEmpty()) return null

        data class ParamProposal(val candidate: Symbol, val target: Resolved.Method, val action: String, val priority: Int)
        val proposals = ArrayList<ParamProposal>()
        val oldParams = oldMethod?.params.orEmpty()

        for (newMethod in inferredTargets.values) {
            if (newMethod.params.size == expectedOldCount) continue
            val targetResolved = Resolved.Method(newMethod.owner, newMethod.name, newMethod.params, newMethod.returns)

            // 方案 A：paramsAt + minParamCount（跨版本抗末尾新增参数）
            val minCount = minOf(expectedOldCount, newMethod.params.size)
            val sharedParamsAt = LinkedHashMap<Int, TypeRef>()
            val existingParams = q.shape.params
            for (idx in 0 until minCount) {
                val newType = newMethod.params[idx]
                val oldType = oldParams.getOrNull(idx)
                val origRef = existingParams?.getOrNull(idx)
                when {
                    origRef != null && origRef != TypeRef.Any && oldType == newType -> sharedParamsAt[idx] = origRef
                    oldType != null && oldType == newType && isStableType(newType) -> sharedParamsAt[idx] = type(newType)
                }
            }
            if (sharedParamsAt.isNotEmpty() || minCount > 0) {
                val shapeA = q.shape.copy(
                    params = null,
                    paramCount = null,
                    minParamCount = minCount,
                    paramsAt = sharedParamsAt,
                )
                val candA = metadata(symbol, MethodSymbol(symbol.id, q.copy(shape = shapeA)))
                if (checkedTarget(candA, newSource, newVersionCode, newBuild) == targetResolved && preserves(symbol, candA, emptyList())) {
                    proposals += ParamProposal(
                        candidate = candA,
                        target = targetResolved,
                        action = "改用 paramsAt + minParamCount($minCount) 兼容参数个数变化（$expectedOldCount → ${newMethod.params.size}）",
                        priority = 0,
                    )
                }
            }

            // 方案 B：MethodVariant 保留旧签名并新增新版本参数签名变体
            val newParamRefs = newMethod.params.mapIndexed { idx, pType ->
                val origRef = existingParams?.getOrNull(idx)
                when {
                    origRef != null && origRef != TypeRef.Any && oldParams.getOrNull(idx) == pType -> origRef
                    isStableType(pType) -> type(pType)
                    else -> TypeRef.Any
                }
            }
            val newShape = q.shape.copy(params = newParamRefs, paramCount = null)
            val variant = MethodVariant(shape = newShape, builds = setOfNotNull(newBuild))
            val candB = metadata(symbol, MethodSymbol(symbol.id, q.copy(variants = q.variants + variant)))
            if (checkedTarget(candB, newSource, newVersionCode, newBuild) == targetResolved && preserves(symbol, candB, emptyList())) {
                proposals += ParamProposal(
                    candidate = candB,
                    target = targetResolved,
                    action = "追加 MethodVariant 兼容参数个数变化（$expectedOldCount → ${newMethod.params.size}）",
                    priority = 1,
                )
            }
        }

        if (proposals.isEmpty()) return null
        val bestPriority = proposals.minOf { it.priority }
        val topTier = proposals.filter { it.priority == bestPriority }
        if (topTier.map { it.target }.distinct().size > 1) {
            return Fix(
                id = symbol.id,
                diagnosis = "新版参数列表发生变化（$failure）",
                action = "多个同等证据的参数兼容候选指向不同目标，需要核对",
                newLocation = null,
                yaml = null,
                checkedBuilds = checked(),
            )
        }
        val best = topTier.first()
        return Fix(
            id = symbol.id,
            diagnosis = "新版里参数列表条件不满足（瓶颈：${funnel?.bottleneckStage}，$failure）",
            action = best.action,
            newLocation = text(best.target),
            yaml = yamlOf(best.candidate),
            checkedBuilds = checked(),
            candidate = best.candidate,
        )
    }

    private fun isParamBottleneck(stage: String?): Boolean {
        if (stage == null) return false
        return stage.startsWith("params(") ||
            stage.startsWith("paramCount") ||
            stage.startsWith("minParamCount") ||
            stage.startsWith("paramsAt[")
    }

    private fun matchesBottleneck(variantLabel: String, bottleneck: String): Boolean {
        val stripped = variantLabel.replace(Regex("""^(?:methods|variants)\[\d+]\."""), "")
        return when {
            bottleneck.startsWith("params(") -> stripped == "params"
            bottleneck.startsWith("paramCount=") -> stripped == "paramCount"
            bottleneck.startsWith("minParamCount=") -> stripped == "minParamCount"
            bottleneck.startsWith("paramsAt[") -> stripped.startsWith(bottleneck.substringBefore(']') + "=")
            bottleneck.startsWith("returns=") -> stripped == "returns"
            bottleneck.startsWith("isStatic=") -> stripped == "isStatic"
            bottleneck.startsWith("superclass(") -> stripped == "superclass"
            bottleneck.startsWith("hasAncestor(") -> stripped == "hasAncestor"
            bottleneck.startsWith("packagePrefix(") -> stripped == "packagePrefix"
            bottleneck.startsWith("sourceFile(") -> stripped == "sourceFile"
            bottleneck.startsWith("opcodes(") -> stripped == "opcodes"
            bottleneck.startsWith("instructionSteps(") -> stripped == "instructionSteps"
            bottleneck.startsWith("minOpcodes") -> stripped == "minOpcodes"
            bottleneck.startsWith("maxOpcodes") -> stripped == "maxOpcodes"
            bottleneck.startsWith("minMethods") -> stripped == "minMethods"
            bottleneck.startsWith("maxMethods") -> stripped == "maxMethods"
            bottleneck.startsWith("minFields") -> stripped == "minFields"
            bottleneck.startsWith("maxFields") -> stripped == "maxFields"
            bottleneck.startsWith("type=") -> stripped == "type"
            bottleneck.startsWith("constantValue=") -> stripped == "constantValue"
            else -> variantLabel == bottleneck || stripped == bottleneck
        }
    }

    private fun findMethodBySignature(src: SymbolSource, sig: String): MethodView? {
        val owner = sig.substringBefore('#', "")
        if (owner.isEmpty()) return null
        return src.classByName(owner)?.methods?.firstOrNull { it.signature == sig }
    }

    private fun isPlatformType(owner: String): Boolean =
        PLATFORM_PREFIXES.any { owner.startsWith(it) }

    private fun stableCallPrefix(rawCall: String): String? {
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

    private fun stableCallsOf(m: MethodView): Set<String> =
        m.calls.mapNotNull(::stableCallPrefix).toSet()

    private fun isStableType(t: String): Boolean {
        val base = t.removeSuffix("[]").removeSuffix("[]")
        return base in PRIMITIVES || !Obfuscation.looksObfuscated(base)
    }

    private fun checked() = (listOf(oldBuild ?: "old:$oldVersionCode", newBuild ?: "new:$newVersionCode") + regression.map { it.build ?: "unknown:${it.versionCode}" }).distinct()

    private fun rebound(symbol: Symbol, extra: List<Symbol> = emptyList()): Symbol {
        val all = catalog ?: return symbol
        return Spec(null, all).withSymbols(extra + symbol).catalog.symbols.single { it.id == symbol.id }
    }

    private fun checkedTarget(symbol: Symbol, source: SymbolSource, code: Long, build: String?): Resolved? =
        SymbolResolver.forBuild(source, code, build).resolve(rebound(symbol)).getOrNull()

    private fun preserves(original: Symbol, replacement: Symbol, extra: List<Symbol>): Boolean {
        val candidate = rebound(replacement, extra)
        val samples = listOf(Sample(oldSource, oldVersionCode, oldBuild)) + regression
        return samples.all { sample ->
            if (sample.build in original.absentIn) true else {
                val expected = SymbolResolver.forBuild(sample.source, sample.versionCode, sample.build).resolve(original).getOrNull()
                expected != null && SymbolResolver.forBuild(sample.source, sample.versionCode, sample.build).resolve(candidate).getOrNull() == expected
            }
        }
    }

    private fun metadata(original: Symbol, replacement: Symbol): Symbol = replacement.apply {
        original.pins.forEach { (build, position) -> val _ = pin(build, position) }
        val _ = absentIn(*original.absentIn.toTypedArray())
        if (!original.channelScope.isDefault) { val _ = channelScope(original.channelScope) }
        if (original.allowCollisionWith.isNotEmpty()) { val _ = allowCollisionWith(*original.allowCollisionWith.toTypedArray()) }
    }

    private fun withQuery(s: Symbol, q: Any): Symbol? = when {
        s is ClassSymbol && q is ClassQuery -> metadata(s, ClassSymbol(s.id, q))
        s is MethodSymbol && q is MethodQuery -> metadata(s, MethodSymbol(s.id, q))
        s is FieldSymbol && q is FieldQuery -> metadata(s, FieldSymbol(s.id, q))
        else -> null
    }

    /** 只写修好的这个符号（和它新生成的辅助符号）；引用的其它符号在 YAML 里是 `$id`，沿用原 spec 里的定义。 */
    private fun yamlOf(s: Symbol, extra: List<Symbol> = emptyList()): String =
        io.github.wzgrx.dexadapt.spec.Spec(null, Catalog(extra + s)).toYaml().lines().dropWhile { !it.startsWith("symbols:") }.joinToString("\n")

    companion object {
        private const val MAX_EXCLUSION_STEPS = 4
        private val PRIMITIVES = setOf("void", "boolean", "byte", "short", "char", "int", "long", "float", "double")
        private val PLATFORM_PREFIXES = listOf("android.", "androidx.", "java.", "javax.", "kotlin.", "kotlinx.", "dalvik.")
        private val INSTRUMENTATION = listOf("com.xingin.robust.", "com.meituan.robust.", "kotlin.jvm.internal.Intrinsics#", "java.lang.Object#<init>")

        fun text(r: Resolved): String = when (r) {
            is Resolved.Class -> r.name
            is Resolved.Method -> "${r.owner}#${r.name}(${r.params.joinToString(",")})${r.returns}"
            is Resolved.Field -> "${r.owner}#${r.name}:${r.type}"
        }
    }
}
