package io.github.wzgrx.dexadapt.resolve

import io.github.wzgrx.dexadapt.ClassQuery
import io.github.wzgrx.dexadapt.ClassSymbol
import io.github.wzgrx.dexadapt.FieldQuery
import io.github.wzgrx.dexadapt.FieldSymbol
import io.github.wzgrx.dexadapt.MethodQuery
import io.github.wzgrx.dexadapt.MethodSymbol
import io.github.wzgrx.dexadapt.resolve.SymbolResolver.Companion.NEAR_MISS_CAP

// ---- 结构化过滤漏斗诊断（复用候选池 + Top-3 剩余谓词通过率排序 + 多命中差分） ----

/** 对前 256 个近邻候选按剩余谓词（从瓶颈阶段起）的通过率降序打分取 Top-3。 */
internal fun <T> SymbolResolver.rankNearMisses(
    candidates: List<T>,
    remainingPredicates: List<Pair<String, (T) -> Boolean>>,
    labelOf: (T) -> String,
): List<CandidateDiff> {
    if (candidates.isEmpty() || remainingPredicates.isEmpty()) return emptyList()
    val capped = candidates.take(NEAR_MISS_CAP)
    data class Scored(val label: String, val passed: Int, val failed: List<String>)
    val scored = capped.map { item ->
        var passed = 0
        val failed = ArrayList<String>()
        for ((predName, pred) in remainingPredicates) {
            if (pred(item)) passed++ else failed += predName
        }
        Scored(labelOf(item), passed, failed)
    }
    return scored
        .sortedWith(compareByDescending<Scored> { it.passed }.thenBy { it.label })
        .take(3)
        .map { CandidateDiff(it.label, failedPredicates = it.failed) }
}

internal fun SymbolResolver.diagnoseClass(
    symbol: ClassSymbol,
    q: ClassQuery,
    startNanos: Long,
    precomputedPool: List<ClassView>? = null,
): ResolutionFunnel {
    val stages = ArrayList<FunnelStage>()
    // 优先复用传入的候选池（绝不退化为全包枚举，也不重复触发前缀/子串全量索引查询）；
    // 仅当传入为空且是多精确字符串交集归零时，回退至精确字符串并集以保留缺失字符串漏斗与近邻排序。
    var pool: List<ClassView> = when {
        precomputedPool != null -> when {
            precomputedPool.isNotEmpty() -> precomputedPool
            q.strings.size > 1 -> classesByAnyStrings(q.strings)
            else -> emptyList()
        }
        q.name != null -> listOfNotNull(source.classByName(q.name))
        q.strings.isNotEmpty() -> classesByAnyStrings(q.strings)
        q.anyStrings.isNotEmpty() -> classesByAnyStrings(q.anyStrings)
        q.stringPrefixes.isNotEmpty() || q.stringContains.isNotEmpty() ->
            methodsUsingPattern(q.stringPrefixes, q.stringContains)
                ?.map { it.owner }?.distinct()?.mapNotNull { source.classByName(it) }
                .orEmpty()
        q.declares.isNotEmpty() -> listOfNotNull(source.classByName(methodView(q.declares.first()).owner))
        q.instantiatedIn.isNotEmpty() ->
            methodView(q.instantiatedIn.first()).calls.asSequence()
                .filter { it.substringAfter('#').startsWith("<init>(") }
                .map { it.substringBefore('#') }.distinct().mapNotNull { source.classByName(it) }.toList()
        q.fieldOf != null -> {
            val holder = typeName(q.fieldOf)
            source.classByName(holder)?.fields.orEmpty().map { it.type }.distinct().mapNotNull { source.classByName(it) }
        }
        q.samePackageAs != null -> source.classesInExactPackage(packageOf(typeName(q.samePackageAs))).toList()
        else -> safeResolveCatch {
            classCandidatePool(q, allowScan = true).distinctBy { it.name }.toList()
        }.getOrDefault(emptyList())
    }.distinctBy { it.name }
    stages += FunnelStage("pool", pool.size, 0)

    val predicates = ArrayList<Pair<String, (ClassView) -> Boolean>>()
    fun pred(label: String, fn: (ClassView) -> Boolean) { predicates += (label to fn) }

    q.name?.let { expected -> pred("name($expected)") { it.name == expected } }
    q.packagePrefix?.let { p -> pred("packagePrefix($p)") { matchesPackagePrefix(it.name, p) } }
    if (q.excludePackagePrefixes.isNotEmpty()) pred("excludePackagePrefixes") { c -> q.excludePackagePrefixes.none { matchesPackagePrefix(c.name, it) } }
    q.samePackageAs?.let { ref -> val pkg = packageOf(typeName(ref)); pred("samePackageAs") { packageOf(it.name) == pkg } }
    q.isInterface?.let { v -> pred("isInterface=$v") { it.isInterface == v } }
    q.isAbstract?.let { v -> pred("isAbstract=$v") { it.isAbstract == v } }
    if (q.requiredModifiers != 0) pred("requiredModifiers") { (it.flags and q.requiredModifiers) == q.requiredModifiers }
    if (q.forbiddenModifiers != 0) pred("forbiddenModifiers") { (it.flags and q.forbiddenModifiers) == 0 }
    q.minMethods?.let { n -> pred("minMethods>=$n") { it.methods.size >= n } }
    q.maxMethods?.let { n -> pred("maxMethods<=$n") { it.methods.size <= n } }
    q.minFields?.let { n -> pred("minFields>=$n") { it.fields.size >= n } }
    q.maxFields?.let { n -> pred("maxFields<=$n") { it.fields.size <= n } }
    // 字符串锚点优先于结构谓词，使缺失字符串被精准识别为瓶颈，并在近邻打分时综合后续字段/方法通过率
    q.strings.forEach { s -> pred("strings[\"$s\"]") { s in classStrings(it) } }
    if (q.anyStrings.isNotEmpty()) pred("anyStrings") { c -> val all = classStrings(c); q.anyStrings.any { it in all } }
    q.stringPrefixes.forEach { p -> pred("stringPrefixes[\"$p\"]") { c -> classStrings(c).any { it.startsWith(p) } } }
    q.stringContains.forEach { sub -> pred("stringContains[\"$sub\"]") { c -> classStrings(c).any { sub in it } } }
    q.stringEndsWith.forEach { suf -> pred("stringEndsWith[\"$suf\"]") { c -> classStrings(c).any { it.endsWith(suf) } } }
    q.excludeStrings.forEach { ex -> pred("excludeStrings[\"$ex\"]") { ex !in classStrings(it) } }
    q.excludeStringContains.forEach { sub -> pred("excludeStringContains[\"$sub\"]") { c -> classStrings(c).none { sub in it } } }
    q.superclass?.let { sc -> pred("superclass($sc)") { it.superName != null && matchesType(it.superName ?: "", sc) } }
    q.hasAncestor?.let { anc -> pred("hasAncestor($anc)") { matchesSubtype(it.name, anc) } }
    q.excludeSuperclasses.forEach { ex ->
        pred("excludeSuperclass($ex)") { c ->
            val sup = c.superName
            (sup == null || !matchesType(sup, ex)) && !matchesSubtype(c.name, ex)
        }
    }
    q.interfaces.forEach { iface -> pred("interface($iface)") { c -> c.interfaces.any { matchesType(it, iface) } } }
    q.fieldNames.forEach { fn -> pred("fieldName($fn)") { c -> c.fields.any { it.name == fn } } }
    q.fieldTypes.forEach { ft -> pred("fieldType($ft)") { c -> c.fields.any { matchesType(it.type, ft) } } }
    q.methods.forEachIndexed { i, sh -> pred("methods[$i]") { c -> c.methods.any { matches(it, sh) } } }
    q.excludeMethods.forEachIndexed { i, sh -> pred("excludeMethods[$i]") { c -> c.methods.none { matches(it, sh) } } }
    q.sourceFile?.let { sf -> pred("sourceFile($sf)") { it.sourceFile == sf } }
    q.annotations.forEach { a -> pred("annotations[\"$a\"]") { c -> c.annotations.any { a in it } } }
    q.declares.forEach { d -> val owner = methodView(d).owner; pred("declares(${d.id})") { it.name == owner } }
    q.instantiatedIn.forEach { m -> val calls = methodView(m).calls; pred("instantiatedIn(${m.id})") { c -> calls.any { it.startsWith(c.name + "#<init>(") } } }

    var lastNonEmpty = pool
    var bottleneck = "pool"
    var bottleneckIdx = -1
    for (i in predicates.indices) {
        if (pool.isEmpty()) break
        val (label, fn) = predicates[i]
        val next = pool.filter(fn)
        stages += FunnelStage(label, next.size, pool.size - next.size)
        if (next.isEmpty() && pool.isNotEmpty()) {
            lastNonEmpty = pool
            bottleneck = label
            bottleneckIdx = i
        }
        pool = next
    }

    val elapsed = (System.nanoTime() - startNanos) / 1000
    return when (pool.size) {
        1 -> {
            val winner = pool.single()
            ResolutionFunnel(
                symbolId = symbol.id,
                status = "resolved",
                confidence = confidenceOf(symbol),
                stages = stages,
                elapsedMicros = elapsed,
                summary = winner.name,
                score = confidenceScore(symbol),
                r8Merged = isR8MergedClass(winner),
            )
        }
        0 -> {
            val near = if (bottleneckIdx >= 0) rankNearMisses(lastNonEmpty, predicates.drop(bottleneckIdx)) { it.name } else emptyList()
            val anyMerged = lastNonEmpty.take(NEAR_MISS_CAP).any(::isR8MergedClass)
            ResolutionFunnel(
                symbolId = symbol.id,
                status = "no_match",
                confidence = Confidence.UNRESOLVED,
                stages = stages,
                nearMisses = near,
                elapsedMicros = elapsed,
                summary = "dropped to 0 at $bottleneck",
                score = 0.0,
                r8Merged = anyMerged,
                r8MergedHint = anyMerged,
            )
        }
        else -> buildClassAmbiguityFunnel(symbol, pool, stages, elapsed)
    }
}

internal fun SymbolResolver.diagnoseMethod(
    symbol: MethodSymbol,
    q: MethodQuery,
    startNanos: Long,
    precomputedPool: List<MethodView>? = null,
): ResolutionFunnel {
    val stages = ArrayList<FunnelStage>()
    var pool: List<MethodView> = when {
        precomputedPool != null -> when {
            precomputedPool.isNotEmpty() -> precomputedPool
            q.shape.strings.size > 1 -> q.shape.strings.flatMap { source.methodsUsingString(it) }
            else -> emptyList()
        }
        q.owner != null -> resolveOwnerClasses(q.owner, q.searchHierarchy).flatMap { it.methods }
        q.shape.strings.isNotEmpty() -> q.shape.strings.flatMap { source.methodsUsingString(it) }
        q.shape.anyStrings.isNotEmpty() -> methodsUsingAny(q.shape.anyStrings).toList()
        else -> methodsUsingPattern(q.shape.stringPrefixes, q.shape.stringContains)
            ?: when {
                q.packagePrefix != null -> source.classesInPackage(q.packagePrefix).flatMap { it.methods.asSequence() }.toList()
                q.calledBy.isNotEmpty() -> methodView(q.calledBy.first()).calls.mapNotNull(::resolveCalledSignature)
                else -> emptyList()
            }
    }.distinctBy { it.signature }

    stages += FunnelStage("pool", pool.size, 0)

    val predicates = ArrayList<Pair<String, (MethodView) -> Boolean>>()
    fun pred(label: String, fn: (MethodView) -> Boolean) { predicates += (label to fn) }

    q.packagePrefix?.let { p -> pred("packagePrefix($p)") { matchesPackagePrefix(it.owner, p) } }
    if (q.excludeOwnerPrefixes.isNotEmpty()) pred("excludeOwnerPrefixes") { m -> q.excludeOwnerPrefixes.none { matchesPackagePrefix(m.owner, it) } }
    val sh = q.shape
    sh.name?.let { n -> pred("name=$n") { it.name == n } }
    sh.isStatic?.let { v -> pred("isStatic=$v") { it.isStatic == v } }
    if (sh.includeSynthetic == false) pred("excludeSynthetic") { (it.flags and (AccessFlag.BRIDGE or AccessFlag.SYNTHETIC)) == 0 }
    if (sh.requiredModifiers != 0) pred("requiredModifiers") { (it.flags and sh.requiredModifiers) == sh.requiredModifiers }
    if (sh.forbiddenModifiers != 0) pred("forbiddenModifiers") { (it.flags and sh.forbiddenModifiers) == 0 }
    sh.exactModifiers?.let { em -> pred("exactModifiers=$em") { it.flags == em } }
    sh.paramCount?.let { pc -> pred("paramCount=$pc") { it.params.size == pc } }
    sh.minParamCount?.let { mc -> pred("minParamCount=$mc") { it.params.size >= mc } }
    sh.params?.let { p ->
        pred("params(${p.size})") { m ->
            m.params.size == p.size && p.indices.none { i -> !matchesType(m.params[i], p[i]) }
        }
    }
    sh.paramsAt.entries.sortedBy { it.key }.forEach { (idx, ref) ->
        pred("paramsAt[$idx]") { m -> idx in m.params.indices && matchesType(m.params[idx], ref) }
    }
    sh.returns?.let { r -> pred("returns=$r") { matchesType(it.returns, r) } }
    sh.strings.forEach { s -> pred("strings[\"$s\"]") { s in it.strings } }
    if (sh.anyStrings.isNotEmpty()) pred("anyStrings") { m -> sh.anyStrings.any { it in m.strings } }
    sh.stringPrefixes.forEach { p -> pred("stringPrefixes[\"$p\"]") { m -> m.strings.any { it.startsWith(p) } } }
    sh.stringContains.forEach { sub -> pred("stringContains[\"$sub\"]") { m -> m.strings.any { sub in it } } }
    sh.excludeStrings.forEach { ex -> pred("excludeStrings[\"$ex\"]") { ex !in it.strings } }
    sh.excludeStringContains.forEach { sub -> pred("excludeStringContains[\"$sub\"]") { m -> m.strings.none { sub in it } } }
    sh.numbers.forEach { n -> pred("numbers[$n]") { n in it.numbers } }
    sh.usesResources.forEach { r -> pred("usesResources[\"$r\"]") { matchesResources(it, listOf(r)) } }
    sh.annotations.forEach { a -> pred("annotations[\"$a\"]") { m -> m.annotations.any { a in it } } }
    sh.minOpcodes?.let { n -> pred("minOpcodes>=$n") { it.opcodes.size >= n } }
    sh.maxOpcodes?.let { n -> pred("maxOpcodes<=$n") { it.opcodes.size <= n } }
    if (sh.opcodes.isNotEmpty()) pred("opcodes(${sh.opcodes.size})") { isSubsequence(sh.opcodes, it.opcodes) }
    if (sh.instructionSteps.isNotEmpty()) pred("instructionSteps(${sh.instructionSteps.size})") { matchesInstructionSteps(it, sh.instructionSteps) }
    q.calls.forEach { c ->
        val target = resolvedMethod(c)
        pred("calls[${c.id}]") { m -> m.calls.any { matchesMethodCall(it, target, allowSubclass = true) } }
    }
    q.excludeCalls.forEach { c ->
        val target = resolvedMethod(c)
        pred("excludeCalls[${c.id}]") { m -> m.calls.none { matchesMethodCall(it, target, allowSubclass = true) } }
    }
    q.callsExact.forEach { ex -> pred("callsExact[$ex]") { m -> m.calls.any { matchesExactCall(it, ex, allowSubclass = true) } } }
    q.excludeCallsExact.forEach { ex -> pred("excludeCallsExact[$ex]") { m -> m.calls.none { matchesExactCall(it, ex, allowSubclass = true) } } }
    q.usesFields.forEach { f -> val fk = fieldKey(f); pred("usesFields[${f.id}]") { fk in it.fieldRefs } }
    q.readsFields.forEach { f -> val fk = fieldKey(f); pred("readsFields[${f.id}]") { fk in it.fieldReads } }
    q.writesFields.forEach { f -> val fk = fieldKey(f); pred("writesFields[${f.id}]") { fk in it.fieldWrites } }
    if (q.onlyTheseFields) {
        val expected = q.usesFields.map(::fieldKey).toSet().size
        pred("onlyTheseFields") { it.fieldRefs.size == expected }
    }
    if (q.noFieldRefs) pred("noFieldRefs") { it.fieldRefs.isEmpty() }
    if (q.excludes.isNotEmpty()) {
        val excluded = q.excludes.mapTo(HashSet(), ::methodSignature)
        pred("excludes") { it.signature !in excluded }
    }
    q.calledBy.forEach { c -> val mv = methodView(c); pred("calledBy[${c.id}]") { invokes(mv, it) } }

    var lastNonEmpty = pool
    var bottleneck = "pool"
    var bottleneckIdx = -1
    for (i in predicates.indices) {
        if (pool.isEmpty()) break
        val (label, fn) = predicates[i]
        val next = pool.filter(fn)
        stages += FunnelStage(label, next.size, pool.size - next.size)
        if (next.isEmpty() && pool.isNotEmpty()) {
            lastNonEmpty = pool
            bottleneck = label
            bottleneckIdx = i
        }
        pool = next
    }

    val real = QueryHelpers.preferRealMethods(pool, sh.includeSynthetic)
    val elapsed = (System.nanoTime() - startNanos) / 1000
    return when (real.size) {
        1 -> ResolutionFunnel(
            symbolId = symbol.id,
            status = "resolved",
            confidence = confidenceOf(symbol),
            stages = stages,
            elapsedMicros = elapsed,
            summary = real.single().signature,
            score = confidenceScore(symbol),
        )
        0 -> {
            val near = if (bottleneckIdx >= 0) rankNearMisses(lastNonEmpty, predicates.drop(bottleneckIdx)) { it.signature } else emptyList()
            ResolutionFunnel(
                symbolId = symbol.id,
                status = "no_match",
                confidence = Confidence.UNRESOLVED,
                stages = stages,
                nearMisses = near,
                elapsedMicros = elapsed,
                summary = "dropped to 0 at $bottleneck",
                score = 0.0,
            )
        }
        else -> buildMethodAmbiguityFunnel(symbol, real, stages, elapsed)
    }
}

internal fun SymbolResolver.diagnoseField(symbol: FieldSymbol, q: FieldQuery, startNanos: Long): ResolutionFunnel {
    val stages = ArrayList<FunnelStage>()
    var pool: List<FieldView> = resolveOwnerClasses(q.owner, q.searchHierarchy).flatMap { it.fields }
    stages += FunnelStage("pool", pool.size, 0)

    val predicates = ArrayList<Pair<String, (FieldView) -> Boolean>>()
    fun pred(label: String, fn: (FieldView) -> Boolean) { predicates += (label to fn) }

    q.name?.let { n -> pred("name=$n") { it.name == n } }
    q.type?.let { t -> pred("type=$t") { matchesType(it.type, t) } }
    q.isStatic?.let { v -> pred("isStatic=$v") { it.isStatic == v } }
    if (q.requiredModifiers != 0) pred("requiredModifiers") { (it.flags and q.requiredModifiers) == q.requiredModifiers }
    if (q.forbiddenModifiers != 0) pred("forbiddenModifiers") { (it.flags and q.forbiddenModifiers) == 0 }
    q.accessedIn.forEach { m -> val refs = methodView(m).fieldRefs; pred("accessedIn[${m.id}]") { "${it.owner}#${it.name}" in refs } }
    q.readIn.forEach { m -> val refs = methodView(m).fieldReads; pred("readIn[${m.id}]") { "${it.owner}#${it.name}" in refs } }
    q.writeIn.forEach { m -> val refs = methodView(m).fieldWrites; pred("writeIn[${m.id}]") { "${it.owner}#${it.name}" in refs } }
    q.annotations.forEach { a -> pred("annotations[\"$a\"]") { f -> f.annotations.any { a in it } } }
    q.constantValue?.let { cv -> pred("constantValue=$cv") { it.constantValue == cv } }

    var lastNonEmpty = pool
    var bottleneck = "pool"
    var bottleneckIdx = -1
    for (i in predicates.indices) {
        if (pool.isEmpty()) break
        val (label, fn) = predicates[i]
        val next = pool.filter(fn)
        stages += FunnelStage(label, next.size, pool.size - next.size)
        if (next.isEmpty() && pool.isNotEmpty()) {
            lastNonEmpty = pool
            bottleneck = label
            bottleneckIdx = i
        }
        pool = next
    }

    val elapsed = (System.nanoTime() - startNanos) / 1000
    return when (pool.size) {
        1 -> ResolutionFunnel(
            symbolId = symbol.id,
            status = "resolved",
            confidence = confidenceOf(symbol),
            stages = stages,
            elapsedMicros = elapsed,
            summary = describe(pool.single()),
            score = confidenceScore(symbol),
        )
        0 -> {
            val near = if (bottleneckIdx >= 0) rankNearMisses(lastNonEmpty, predicates.drop(bottleneckIdx)) { describe(it) } else emptyList()
            ResolutionFunnel(
                symbolId = symbol.id,
                status = "no_match",
                confidence = Confidence.UNRESOLVED,
                stages = stages,
                nearMisses = near,
                elapsedMicros = elapsed,
                summary = "dropped to 0 at $bottleneck",
                score = 0.0,
            )
        }
        else -> buildFieldAmbiguityFunnel(symbol, pool, stages, elapsed)
    }
}

internal fun SymbolResolver.buildClassAmbiguityFunnel(
    symbol: ClassSymbol,
    found: List<ClassView>,
    stages: List<FunnelStage> = emptyList(),
    elapsedMicros: Long = 0,
): ResolutionFunnel {
    val sample = found.take(4)
    val stringSets = sample.associate { it.name to classStrings(it) }
    val diffs = sample.map { c ->
        val otherStrings = stringSets.filterKeys { it != c.name }.values.flatten().toSet()
        val uniqueStrings = stringSets.getValue(c.name).filter { it.length in 3..64 && it !in otherStrings }.sorted().take(2)
        val feats = buildList {
            c.superName?.let { add("super=$it") }
            if (c.sourceFile != null) add("source=${c.sourceFile}")
            if (uniqueStrings.isNotEmpty()) add("uniqueStrings=${uniqueStrings.joinToString(",")}")
            add("methods=${c.methods.size},fields=${c.fields.size}")
        }
        CandidateDiff(c.name, distinguishingFeatures = feats)
    }
    val anyMerged = sample.any(::isR8MergedClass)
    return ResolutionFunnel(
        symbolId = symbol.id,
        status = "ambiguous",
        confidence = Confidence.UNRESOLVED,
        stages = stages,
        ambiguityDiffs = diffs,
        elapsedMicros = elapsedMicros,
        summary = "${found.size} class candidates",
        score = 0.0,
        r8Merged = anyMerged,
        r8MergedHint = anyMerged,
    )
}

internal fun SymbolResolver.buildMethodAmbiguityFunnel(
    symbol: MethodSymbol,
    found: List<MethodView>,
    stages: List<FunnelStage> = emptyList(),
    elapsedMicros: Long = 0,
): ResolutionFunnel = ResolutionFunnel(
    symbolId = symbol.id,
    status = "ambiguous",
    confidence = Confidence.UNRESOLVED,
    stages = stages,
    ambiguityDiffs = methodAmbiguityDiffs(found),
    elapsedMicros = elapsedMicros,
    summary = "${found.size} method candidates",
    score = 0.0,
)

internal fun SymbolResolver.methodAmbiguityDiffs(found: List<MethodView>): List<CandidateDiff> {
    val sample = found.take(4)
    return sample.map { m ->
        val others = sample.filter { it.signature != m.signature }
        val otherStrings = others.flatMapTo(HashSet()) { it.strings }
        val otherCalls = others.flatMapTo(HashSet()) { it.calls }
        val uniqueStrings = m.strings.filter { it.length in 3..64 && it !in otherStrings }.sorted().take(2)
        val uniqueCalls = m.calls.filter { it !in otherCalls }.sorted().take(2)
        val feats = buildList {
            add(if (m.isStatic) "static" else "instance")
            if (uniqueStrings.isNotEmpty()) add("uniqueStrings=${uniqueStrings.joinToString(",")}")
            if (uniqueCalls.isNotEmpty()) add("uniqueCalls=${uniqueCalls.joinToString(",")}")
            if (m.fieldRefs.isNotEmpty()) add("fieldRefs=${m.fieldRefs.size}")
        }
        CandidateDiff(m.signature, distinguishingFeatures = feats)
    }
}

internal fun SymbolResolver.buildFieldAmbiguityFunnel(
    symbol: FieldSymbol,
    found: List<FieldView>,
    stages: List<FunnelStage> = emptyList(),
    elapsedMicros: Long = 0,
): ResolutionFunnel {
    val diffs = found.take(4).map { f ->
        CandidateDiff(describe(f), distinguishingFeatures = listOf("type=${f.type}", if (f.isStatic) "static" else "instance", "flags=0x${f.flags.toString(16)}"))
    }
    return ResolutionFunnel(
        symbolId = symbol.id,
        status = "ambiguous",
        confidence = Confidence.UNRESOLVED,
        stages = stages,
        ambiguityDiffs = diffs,
        elapsedMicros = elapsedMicros,
        summary = "${found.size} field candidates",
        score = 0.0,
    )
}
