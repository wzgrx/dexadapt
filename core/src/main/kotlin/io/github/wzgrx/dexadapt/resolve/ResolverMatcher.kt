package io.github.wzgrx.dexadapt.resolve

import io.github.wzgrx.dexadapt.ClassQuery
import io.github.wzgrx.dexadapt.FieldAccess
import io.github.wzgrx.dexadapt.FieldQuery
import io.github.wzgrx.dexadapt.FieldSymbol
import io.github.wzgrx.dexadapt.InstructionStep
import io.github.wzgrx.dexadapt.MethodQuery
import io.github.wzgrx.dexadapt.MethodShape
import io.github.wzgrx.dexadapt.MethodSymbol
import io.github.wzgrx.dexadapt.Resolved
import io.github.wzgrx.dexadapt.TypeRef
import io.github.wzgrx.dexadapt.resolve.SymbolResolver.Companion.NEAR_MISS_CAP
import io.github.wzgrx.dexadapt.resolve.SymbolResolver.Unresolved

/** [pattern] 按顺序出现在 [ops] 里（中间可以有别的）。 */
internal fun SymbolResolver.isSubsequence(pattern: List<String>, ops: List<String>): Boolean {
    var i = 0
    for (op in ops) if (i < pattern.size && op == pattern[i]) i++
    return i == pattern.size
}

/**
 * ReVanced / Morphe 级结构化指令步骤匹配（多项式 $O(K \cdot M)$ 可达位置 DP，绝无回溯指数爆炸）。
 * - 当数据源提供完整指令流（如桌面 `DexIndex`）时，严格校验每步的操作码+操作数及相邻步 `maxGap` 指令距离；
 * - 当数据源未提供逐指令操作数流（如手机端 DexKit）时，降级校验操作码窗口与方法级操作数集合。
 */
internal fun SymbolResolver.matchesInstructionSteps(m: MethodView, steps: List<InstructionStep>): Boolean {
    if (steps.isEmpty()) return true
    // 先提前解析步骤依赖的符号（确保依赖错误如实抛出而非被误判为普通不匹配）
    val resolvedCalls = arrayOfNulls<Resolved.Method>(steps.size)
    val resolvedFields = arrayOfNulls<String>(steps.size)
    for (i in steps.indices) {
        steps[i].callSymbol?.let { resolvedCalls[i] = resolvedMethod(it) }
        steps[i].fieldSymbol?.let { resolvedFields[i] = fieldKey(it) }
    }

    val insns = m.instructions
    if (insns.isNotEmpty()) {
        return matchStepsOnStream(insns, steps, resolvedCalls, resolvedFields)
    }

    // 数据源无逐指令操作数流时的降级逻辑：
    // 1) 若全部步骤仅用 opcode + maxGap，直接在 m.opcodes 上做精确索引窗口 DP
    val opcodeOnly = steps.all {
        it.string == null && it.stringContains == null && it.number == null &&
            it.callExact == null && it.callSymbol == null && it.fieldSymbol == null && it.fieldAccess == null
    }
    if (opcodeOnly) {
        if (m.opcodes.isEmpty()) return false
        val synthetic = m.opcodes.mapIndexed { idx, op -> MethodInstruction(idx, op) }
        return matchStepsOnStream(synthetic, steps, resolvedCalls, resolvedFields)
    }

    // 2) 含操作数的降级模式（如 DexKit 手机端）：核对操作码序列 + 方法级集合特征
    val requiredOps = steps.mapNotNull { it.opcode }
    if (requiredOps.isNotEmpty() && m.opcodes.isNotEmpty()) {
        var pos = 0
        for (op in m.opcodes) {
            if (pos < requiredOps.size && matchesOpcode(op, requiredOps[pos])) pos++
        }
        if (pos < requiredOps.size) return false
    }
    for (i in steps.indices) {
        val st = steps[i]
        if (st.string != null && st.string !in m.strings) return false
        if (st.stringContains != null && m.strings.none { st.stringContains in it }) return false
        if (st.number != null && st.number !in m.numbers) return false
        if (st.callExact != null && m.calls.none { matchesExactCall(it, st.callExact, allowSubclass = true) }) return false
        val callTarget = resolvedCalls[i]
        if (callTarget != null && m.calls.none { matchesMethodCall(it, callTarget, allowSubclass = true) }) return false
        val fieldTarget = resolvedFields[i]
        if (fieldTarget != null) {
            val ok = when (st.fieldAccess ?: FieldAccess.ANY) {
                FieldAccess.READ -> fieldTarget in m.fieldReads
                FieldAccess.WRITE -> fieldTarget in m.fieldWrites
                FieldAccess.ANY -> fieldTarget in m.fieldRefs
            }
            if (!ok) return false
        } else if (st.fieldAccess != null) {
            val ok = when (st.fieldAccess) {
                FieldAccess.READ -> m.fieldReads.isNotEmpty()
                FieldAccess.WRITE -> m.fieldWrites.isNotEmpty()
                FieldAccess.ANY -> m.fieldRefs.isNotEmpty()
            }
            if (!ok) return false
        }
    }
    return true
}

internal fun SymbolResolver.matchStepsOnStream(
    insns: List<MethodInstruction>,
    steps: List<InstructionStep>,
    resolvedCalls: Array<Resolved.Method?>,
    resolvedFields: Array<String?>,
): Boolean {
    var reachable = ArrayList<Int>()
    for (insn in insns) {
        if (matchesSingleInstruction(insn, steps[0], resolvedCalls[0], resolvedFields[0])) {
            reachable += insn.index
        }
    }
    if (reachable.isEmpty()) return false

    for (s in 1 until steps.size) {
        val step = steps[s]
        val callTarget = resolvedCalls[s]
        val fieldTarget = resolvedFields[s]
        val matched = ArrayList<Int>()
        for (insn in insns) {
            if (matchesSingleInstruction(insn, step, callTarget, fieldTarget)) {
                matched += insn.index
            }
        }
        if (matched.isEmpty()) return false

        val gap = step.maxGap
        val next = ArrayList<Int>()
        if (gap == null) {
            val minPrev = reachable[0]
            for (cur in matched) {
                if (cur > minPrev) next += cur
            }
        } else {
            // 双指针求满足 `1 <= cur - prev <= gap + 1` 的全部可达 cur
            val maxDelta = gap + 1
            var p = 0
            for (cur in matched) {
                val lowerBound = cur - maxDelta
                while (p < reachable.size && reachable[p] < lowerBound) p++
                if (p < reachable.size && reachable[p] < cur) {
                    next += cur
                }
            }
        }
        if (next.isEmpty()) return false
        reachable = next
    }
    return true
}

internal fun SymbolResolver.matchesSingleInstruction(
    insn: MethodInstruction,
    step: InstructionStep,
    callTarget: Resolved.Method?,
    fieldTarget: String?,
): Boolean {
    if (step.opcode != null && !matchesOpcode(insn.opcode, step.opcode)) return false
    if (step.string != null && insn.string != step.string) return false
    if (step.stringContains != null && (insn.string == null || step.stringContains !in insn.string)) return false
    if (step.number != null && insn.number != step.number) return false
    if (step.callExact != null && (insn.call == null || !matchesExactCall(insn.call, step.callExact, allowSubclass = true))) return false
    if (callTarget != null && (insn.call == null || !matchesMethodCall(insn.call, callTarget, allowSubclass = true))) return false
    if (fieldTarget != null && insn.field != fieldTarget) return false
    if (step.fieldAccess != null) {
        val accessOk = when (step.fieldAccess) {
            FieldAccess.READ -> insn.fieldAccess == FieldAccess.READ
            FieldAccess.WRITE -> insn.fieldAccess == FieldAccess.WRITE
            FieldAccess.ANY -> insn.fieldAccess != null
        }
        if (!accessOk) return false
    }
    return true
}

internal fun SymbolResolver.matchesOpcode(actual: String, pattern: String): Boolean =
    actual == pattern || actual.startsWith(pattern)

/** 判断方法体是否引用了所有声明的 Android 资源名（`type/name`）。 */
internal fun SymbolResolver.matchesResources(m: MethodView, resources: List<String>): Boolean {
    if (resources.isEmpty()) return true
    for (res in resources) {
        val slash = res.indexOf('/')
        if (slash <= 0 || slash + 1 >= res.length) return false
        val resType = res.substring(0, slash)
        val resName = res.substring(slash + 1)
        val id = source.resourceId(resType, resName) ?: return false
        if (id.toLong() !in m.numbers) return false
    }
    return true
}

/** [caller] 的方法体调用了 [m]（引用可能写在 m 所属类的子类上，R8 member rebinding）。 */
internal fun SymbolResolver.invokes(caller: MethodView, m: MethodView): Boolean {
    if (m.signature in caller.calls) return true
    if (m.name == "<init>" || m.name == "<clinit>") return false
    val rest = m.signature.substring(m.owner.length)
    return caller.calls.any { it.endsWith(rest) && isSubclassOf(it.dropLast(rest.length), m.owner) }
}

/** 校验调用签名 [callSig] 是否命中已解析目标方法 [target]（支持 R8 member rebinding）。 */
internal fun SymbolResolver.matchesMethodCall(callSig: String, target: Resolved.Method, allowSubclass: Boolean): Boolean {
    val exactSig = MethodView.signature(target.owner, target.name, target.params, target.returns)
    if (callSig == exactSig) return true
    if (!allowSubclass || target.name == "<init>" || target.name == "<clinit>") return false
    val rest = exactSig.substring(target.owner.length)
    if (!callSig.endsWith(rest)) return false
    val callOwner = callSig.dropLast(rest.length)
    return callOwner == target.owner || isSubclassOf(callOwner, target.owner)
}

internal fun SymbolResolver.fieldKey(symbol: FieldSymbol): String {
    val f = resolve(symbol).getOrElse { throw blockedBy(symbol.id, it) } as Resolved.Field
    return "${f.owner}#${f.name}"
}

/** 同时用到 [strings] 全部字符串的方法（按倒排表大小升序求交集，最小表先行，避免高频短串分配大表）。 */
internal fun SymbolResolver.methodsUsingAll(strings: List<String>): Collection<MethodView> {
    if (strings.isEmpty()) return emptyList()
    if (strings.size == 1) return source.methodsUsingString(strings[0])
    val lists = strings.map { source.methodsUsingString(it) }
    if (lists.any { it.isEmpty() }) return emptyList()
    val sorted = lists.sortedBy { it.size }
    var acc = LinkedHashMap<String, MethodView>(sorted[0].size * 2)
    for (m in sorted[0]) acc[m.signature] = m
    for (idx in 1 until sorted.size) {
        val next = LinkedHashMap<String, MethodView>(minOf(acc.size, sorted[idx].size) * 2)
        for (m in sorted[idx]) {
            val sig = m.signature
            if (sig in acc) next[sig] = m
        }
        acc = next
        if (acc.isEmpty()) break
    }
    return acc.values
}

internal fun SymbolResolver.methodsUsingAny(strings: List<String>): Collection<MethodView> {
    val acc = LinkedHashMap<String, MethodView>()
    for (s in strings) {
        for (m in source.methodsUsingString(s)) {
            val _ = acc.putIfAbsent(m.signature, m)
        }
    }
    return acc.values
}

internal fun SymbolResolver.hasMethodStringEntry(shape: MethodShape): Boolean =
    shape.strings.isNotEmpty() || shape.anyStrings.isNotEmpty() ||
        shape.stringPrefixes.isNotEmpty() || shape.stringContains.isNotEmpty()

internal fun SymbolResolver.classStrings(c: ClassView): Set<String> = classStringsCache.computeIfAbsent(c.name) {
    if (c.methods.isEmpty()) emptySet()
    else {
        val set = HashSet<String>()
        for (m in c.methods) set.addAll(m.strings)
        set
    }
}

/**
 * 巨型类字符串见证早停匹配：当类方法较多时无需一口气合并全类字符串大集合，
 * 命中任一负向排斥串即刻返回 false，正见证全部集齐即可提前停止扫描剩余方法。
 */
internal fun SymbolResolver.matchesClassStrings(c: ClassView, q: ClassQuery): Boolean {
    val hasPos = q.strings.isNotEmpty() || q.anyStrings.isNotEmpty() ||
        q.stringPrefixes.isNotEmpty() || q.stringContains.isNotEmpty() || q.stringEndsWith.isNotEmpty()
    val hasNeg = q.excludeStrings.isNotEmpty() || q.excludeStringContains.isNotEmpty()
    if (!hasPos && !hasNeg) return true

    // 若已缓存或小类（<= 24 方法），直接走缓存集合复用
    val cached = classStringsCache[c.name]
    if (cached != null || c.methods.size <= 24) {
        val all = cached ?: classStrings(c)
        if (q.strings.isNotEmpty() && !all.containsAll(q.strings)) return false
        if (q.anyStrings.isNotEmpty() && q.anyStrings.none { it in all }) return false
        if (q.stringPrefixes.isNotEmpty() && !q.stringPrefixes.all { p -> all.any { it.startsWith(p) } }) return false
        if (q.stringContains.isNotEmpty() && !q.stringContains.all { sub -> all.any { sub in it } }) return false
        if (q.stringEndsWith.isNotEmpty() && !q.stringEndsWith.all { suf -> all.any { it.endsWith(suf) } }) return false
        if (q.excludeStrings.isNotEmpty() && q.excludeStrings.any { it in all }) return false
        if (q.excludeStringContains.isNotEmpty() && q.excludeStringContains.any { sub -> all.any { sub in it } }) return false
        return true
    }

    // 大类早停遍历：逐方法更新待见证集合，负向排斥命中即刻中止
    val pendingExact = if (q.strings.isEmpty()) null else HashSet(q.strings)
    var anyOk = q.anyStrings.isEmpty()
    val pendingPrefix = if (q.stringPrefixes.isEmpty()) null else HashSet(q.stringPrefixes)
    val pendingContains = if (q.stringContains.isEmpty()) null else HashSet(q.stringContains)
    val pendingEnds = if (q.stringEndsWith.isEmpty()) null else HashSet(q.stringEndsWith)
    val exExact = if (q.excludeStrings.isEmpty()) null else HashSet(q.excludeStrings)

    for (m in c.methods) {
        val ms = m.strings
        if (ms.isEmpty()) continue
        if (exExact != null && ms.any { it in exExact }) return false
        if (q.excludeStringContains.isNotEmpty() && ms.any { s -> q.excludeStringContains.any { it in s } }) return false
        if (pendingExact != null && pendingExact.isNotEmpty()) {
            val _ = pendingExact.removeAll(ms)
        }
        if (!anyOk && q.anyStrings.any { it in ms }) anyOk = true
        if (pendingPrefix != null && pendingPrefix.isNotEmpty()) {
            val _ = pendingPrefix.removeIf { p -> ms.any { it.startsWith(p) } }
        }
        if (pendingContains != null && pendingContains.isNotEmpty()) {
            val _ = pendingContains.removeIf { sub -> ms.any { sub in it } }
        }
        if (pendingEnds != null && pendingEnds.isNotEmpty()) {
            val _ = pendingEnds.removeIf { suf -> ms.any { it.endsWith(suf) } }
        }
        // 无负向排斥时，只要全部正见证都集齐即可早停！
        if (!hasNeg &&
            (pendingExact == null || pendingExact.isEmpty()) &&
            anyOk &&
            (pendingPrefix == null || pendingPrefix.isEmpty()) &&
            (pendingContains == null || pendingContains.isEmpty()) &&
            (pendingEnds == null || pendingEnds.isEmpty())
        ) {
            return true
        }
    }
    return (pendingExact == null || pendingExact.isEmpty()) &&
        anyOk &&
        (pendingPrefix == null || pendingPrefix.isEmpty()) &&
        (pendingContains == null || pendingContains.isEmpty()) &&
        (pendingEnds == null || pendingEnds.isEmpty())
}

// 空列表表示索引已查过但没有命中。仅在数据源不支持该索引时尝试下一个入口。
internal fun SymbolResolver.methodsUsingPattern(prefixes: List<String>, substrings: List<String>): List<MethodView>? =
    prefixes.firstOrNull()?.let(source::methodsUsingStringPrefix)
        ?: substrings.firstOrNull()?.let(source::methodsUsingStringContains)

internal fun SymbolResolver.findClasses(
    q: ClassQuery,
    allowScan: Boolean = false,
    candidates: Sequence<ClassView> = classCandidatePool(q, allowScan),
): List<ClassView> = candidates.filter { matches(it, q) }.distinctBy { it.name }.toList()

/** 通过一组精确字符串反查同时包含它们的候选类（优先直走 `source.classesUsingString` 批量类缓存）。 */
internal fun SymbolResolver.classesByAllStrings(strings: List<String>): Sequence<ClassView> {
    val directLists = strings.map { source.classesUsingString(it) }
    if (directLists.all { it != null }) {
        val nonNull = directLists.mapNotNull { it }
        if (nonNull.any { it.isEmpty() }) return emptySequence()
        val sorted = nonNull.sortedBy { it.size }
        if (sorted.size == 1) return sorted[0].asSequence()
        var acc = LinkedHashMap<String, ClassView>(sorted[0].size * 2)
        for (c in sorted[0]) acc[c.name] = c
        for (i in 1 until sorted.size) {
            val next = LinkedHashMap<String, ClassView>(minOf(acc.size, sorted[i].size) * 2)
            for (c in sorted[i]) {
                if (c.name in acc) next[c.name] = c
            }
            acc = next
            if (acc.isEmpty()) break
        }
        return acc.values.asSequence()
    }
    val lists = strings.map { source.methodsUsingString(it) }
    if (lists.any { it.isEmpty() }) return emptySequence()
    val sorted = lists.sortedBy { it.size }
    val owners = sorted[0].mapTo(HashSet()) { it.owner }
    for (i in 1 until sorted.size) {
        val next = sorted[i].mapTo(HashSet()) { it.owner }
        val _ = owners.retainAll(next)
        if (owners.isEmpty()) break
    }
    return owners.asSequence().mapNotNull { source.classByName(it) }
}

/** 诊断专用：通过一组字符串的并集快速构建非空候选类池，避免多字符串交集归零时退化为全包扫描。 */
internal fun SymbolResolver.classesByAnyStrings(strings: List<String>): List<ClassView> {
    val out = LinkedHashMap<String, ClassView>()
    for (s in strings) {
        val direct = source.classesUsingString(s)
        if (direct != null) {
            for (c in direct) out.putIfAbsent(c.name, c)
        } else {
            for (m in source.methodsUsingString(s)) {
                if (m.owner !in out) {
                    source.classByName(m.owner)?.let { out[m.owner] = it }
                }
            }
        }
    }
    return out.values.toList()
}

/** 利用 `ClassQuery.methods` 中的强字符串锚点反查候选类，彻底避免全包/全类枚举。 */
internal fun SymbolResolver.classesByMethodStrings(methods: List<MethodShape>): Sequence<ClassView>? {
    val allExact = methods.flatMap { it.strings }.distinct()
    if (allExact.isNotEmpty()) return classesByAllStrings(allExact)
    val firstAny = methods.firstOrNull { it.anyStrings.isNotEmpty() }
    if (firstAny != null) {
        return firstAny.anyStrings.asSequence()
            .flatMap { source.methodsUsingString(it).asSequence() }
            .map { it.owner }.distinct().mapNotNull { source.classByName(it) }
    }
    for (sh in methods) {
        val found = methodsUsingPattern(sh.stringPrefixes, sh.stringContains)
        if (found != null) {
            return found.asSequence().map { it.owner }.distinct().mapNotNull { source.classByName(it) }
        }
    }
    return null
}

internal fun SymbolResolver.classCandidatePool(q: ClassQuery, allowScan: Boolean): Sequence<ClassView> = when {
    q.name != null -> listOfNotNull(source.classByName(q.name)).asSequence()
    q.declares.isNotEmpty() ->
        sequenceOf(methodView(q.declares.first()).owner).mapNotNull { source.classByName(it) }
    q.instantiatedIn.isNotEmpty() ->
        methodView(q.instantiatedIn.first()).calls.asSequence()
            .filter { it.substringAfter('#').startsWith("<init>(") }
            .map { it.substringBefore('#') }.distinct().mapNotNull { source.classByName(it) }
    q.fieldOf != null -> {
        val holder = typeName(q.fieldOf)
        val owner = source.classByName(holder) ?: throw Unresolved("field holder $holder missing")
        owner.fields.asSequence().map { it.type }.distinct().mapNotNull { source.classByName(it) }
    }
    q.strings.isNotEmpty() -> classesByAllStrings(q.strings)
    q.anyStrings.isNotEmpty() ->
        q.anyStrings.asSequence().flatMap { s ->
            source.classesUsingString(s)?.asSequence()
                ?: source.methodsUsingString(s).asSequence().map { it.owner }.distinct().mapNotNull { source.classByName(it) }
        }.distinctBy { it.name }
    else -> methodsUsingPattern(q.stringPrefixes, q.stringContains)?.let { methods ->
        methods.asSequence().map { it.owner }.distinct().mapNotNull { source.classByName(it) }
    } ?: classesByMethodStrings(q.methods)
} ?: when {
    q.samePackageAs != null ->
        source.classesInExactPackage(packageOf(typeName(q.samePackageAs)))
    else -> {
        require(
            allowScan || q.packagePrefix != null || q.superclass != null || q.hasAncestor != null ||
                q.fieldNames.isNotEmpty() || q.methods.isNotEmpty() || q.fieldTypes.isNotEmpty() ||
                q.stringPrefixes.isNotEmpty() || q.stringContains.isNotEmpty() || q.stringEndsWith.isNotEmpty() ||
                q.sourceFile != null || q.annotations.isNotEmpty(),
        ) {
            "class query needs a name, strings, package, superclass, field names or methods"
        }
        Sequence { source.candidateClasses(q, ::typeName).iterator() }
    }
}

internal fun SymbolResolver.matches(c: ClassView, q: ClassQuery): Boolean {
    q.packagePrefix?.let { if (!matchesPackagePrefix(c.name, it)) return false }
    if (q.excludePackagePrefixes.any { matchesPackagePrefix(c.name, it) }) return false
    q.samePackageAs?.let { if (packageOf(c.name) != packageOf(typeName(it))) return false }
    q.fieldOf?.let { holder -> if (source.classByName(typeName(holder))?.fields?.none { it.type == c.name } != false) return false }
    if (q.isInterface != null && c.isInterface != q.isInterface) return false
    if (q.isAbstract != null && c.isAbstract != q.isAbstract) return false
    if (q.requiredModifiers != 0 && (c.flags and q.requiredModifiers) != q.requiredModifiers) return false
    if (q.forbiddenModifiers != 0 && (c.flags and q.forbiddenModifiers) != 0) return false
    q.minMethods?.let { if (c.methods.size < it) return false }
    q.maxMethods?.let { if (c.methods.size > it) return false }
    q.minFields?.let { if (c.fields.size < it) return false }
    q.maxFields?.let { if (c.fields.size > it) return false }
    q.superclass?.let { sc ->
        val sup = c.superName ?: return false
        if (!matchesType(sup, sc)) return false
    }
    q.hasAncestor?.let { anc ->
        if (!matchesSubtype(c.name, anc)) return false
    }
    if (q.excludeSuperclasses.isNotEmpty()) {
        for (ex in q.excludeSuperclasses) {
            val sup = c.superName
            if ((sup != null && matchesType(sup, ex)) || matchesSubtype(c.name, ex)) return false
        }
    }
    if (q.interfaces.any { req -> c.interfaces.none { matchesType(it, req) } }) return false
    if (q.fieldTypes.isNotEmpty()) {
        val types = c.fields.mapTo(HashSet()) { it.type }
        if (q.fieldTypes.any { req -> types.none { matchesType(it, req) } }) return false
    }
    if (q.fieldNames.isNotEmpty()) {
        val names = c.fields.mapTo(HashSet()) { it.name }
        if (!names.containsAll(q.fieldNames)) return false
    }
    if (!matchesClassStrings(c, q)) return false
    if (q.methods.isNotEmpty() && !q.methods.all { shape -> c.methods.any { matches(it, shape) } }) return false
    if (q.excludeMethods.isNotEmpty() && q.excludeMethods.any { shape -> c.methods.any { matches(it, shape) } }) return false
    if (q.declares.isNotEmpty() && !q.declares.all { methodView(it).owner == c.name }) return false
    q.sourceFile?.let { if (c.sourceFile != it) return false }
    if (q.annotations.isNotEmpty() && !q.annotations.all { a -> c.annotations.any { it.contains(a) } }) return false
    return q.instantiatedIn.all { m -> methodView(m).calls.any { it.startsWith(c.name + "#<init>(") } }
}

internal fun SymbolResolver.matchesPackagePrefix(className: String, prefix: String): Boolean =
    if (prefix.isEmpty()) '.' !in className else className.startsWith("$prefix.")

internal fun SymbolResolver.matches(m: MethodView, s: MethodShape): Boolean {
    if (s.name != null && m.name != s.name) return false
    if (s.isStatic != null && m.isStatic != s.isStatic) return false
    if (s.includeSynthetic == false && (m.flags and (AccessFlag.BRIDGE or AccessFlag.SYNTHETIC)) != 0) return false
    if (s.requiredModifiers != 0 && (m.flags and s.requiredModifiers) != s.requiredModifiers) return false
    if (s.forbiddenModifiers != 0 && (m.flags and s.forbiddenModifiers) != 0) return false
    if (s.exactModifiers != null && m.flags != s.exactModifiers) return false
    s.params?.let { p ->
        if (m.params.size != p.size) return false
        if (p.indices.any { i -> !matchesType(m.params[i], p[i]) }) return false
    }
    s.paramCount?.let { if (m.params.size != it) return false }
    s.minParamCount?.let { if (m.params.size < it) return false }
    if (s.paramsAt.isNotEmpty()) {
        for ((idx, ref) in s.paramsAt) {
            if (idx !in m.params.indices) return false
            if (!matchesType(m.params[idx], ref)) return false
        }
    }
    s.returns?.let { if (!matchesType(m.returns, it)) return false }
    if (s.strings.isNotEmpty() && !m.strings.containsAll(s.strings)) return false
    if (s.anyStrings.isNotEmpty() && s.anyStrings.none { it in m.strings }) return false
    if (s.stringPrefixes.isNotEmpty() && !s.stringPrefixes.all { p -> m.strings.any { it.startsWith(p) } }) return false
    if (s.stringContains.isNotEmpty() && !s.stringContains.all { sub -> m.strings.any { sub in it } }) return false
    if (s.excludeStrings.isNotEmpty() && s.excludeStrings.any { it in m.strings }) return false
    if (s.excludeStringContains.isNotEmpty() && s.excludeStringContains.any { sub -> m.strings.any { sub in it } }) return false
    if (s.numbers.isNotEmpty() && !m.numbers.containsAll(s.numbers)) return false
    if (s.usesResources.isNotEmpty() && !matchesResources(m, s.usesResources)) return false
    if (s.annotations.isNotEmpty() && !s.annotations.all { a -> m.annotations.any { it.contains(a) } }) return false
    s.minOpcodes?.let { if (m.opcodes.size < it) return false }
    s.maxOpcodes?.let { if (m.opcodes.size > it) return false }
    if (s.opcodes.isNotEmpty() && !isSubsequence(s.opcodes, m.opcodes)) return false
    return s.instructionSteps.isEmpty() || matchesInstructionSteps(m, s.instructionSteps)
}

internal fun SymbolResolver.checkTypeRefDependencies(t: TypeRef?) {
    when (t) {
        null, TypeRef.Any, is TypeRef.Exact -> {}
        is TypeRef.OneOf -> {
            var anyResolved = false
            var firstError: Unresolved? = null
            for (opt in t.options) {
                try {
                    checkTypeRefDependencies(opt)
                    anyResolved = true
                } catch (e: Unresolved) {
                    if (firstError == null) firstError = e
                }
            }
            if (!anyResolved && firstError != null) throw firstError
        }
        is TypeRef.SubtypeOf -> checkTypeRefDependencies(t.base)
        else -> {
            val _ = typeName(t)
        }
    }
}

internal fun SymbolResolver.checkShapeDependencies(s: MethodShape) {
    s.params?.forEach(::checkTypeRefDependencies)
    s.paramsAt.values.forEach(::checkTypeRefDependencies)
    checkTypeRefDependencies(s.returns)
    s.instructionSteps.forEach { st ->
        st.callSymbol?.let { val _ = resolvedMethod(it) }
        st.fieldSymbol?.let { val _ = fieldKey(it) }
    }
}

internal fun SymbolResolver.methodMatches(q: MethodQuery): List<Pair<String, List<MethodView>>> =
    q.shapesFor(build, source.dexSha256).map { (label, shape) ->
        if (q.variants.isNotEmpty()) checkShapeDependencies(shape)
        label to QueryHelpers.preferRealMethods(findMethods(q.copy(shape = shape, variants = emptyList())), shape.includeSynthetic)
    }

internal fun SymbolResolver.resolveMethod(symbol: MethodSymbol): MethodView {
    val q = symbol.query
    if (q.variants.isEmpty()) {
        val (found, bufferedPool) = findMethodsWithPool(q)
        return singleMethod(symbol, QueryHelpers.preferRealMethods(found, q.shape.includeSynthetic), q, precomputedPool = bufferedPool)
    }
    val branches = methodMatches(q)
    val found = branches.flatMap { it.second }.distinctBy { it.signature }.sortedBy { it.signature }
    if (found.size == 1) return found.single()
    val summary = branches.joinToString("; ") { (label, methods) ->
        "$label=${methods.size}" + methods.map { it.signature }.sorted().take(4)
            .joinToString(prefix = "[", postfix = "]")
    }
    val reason = if (found.isEmpty()) "no match" else "${found.size} matches"
    val funnel = ResolutionFunnel(
        symbolId = symbol.id,
        status = if (found.isEmpty()) "no_match" else "ambiguous",
        confidence = Confidence.UNRESOLVED,
        ambiguityDiffs = if (found.size > 1) methodAmbiguityDiffs(found) else emptyList(),
        summary = "$reason across method shapes: $summary",
        score = 0.0,
    )
    sessionDiagnostics[symbol.id] = funnel
    throw Unresolved("$reason across method shapes: $summary", funnel = funnel)
}

internal fun SymbolResolver.hierarchyClasses(startClass: String): List<ClassView> = source.hierarchy(startClass, maxDepth = 64)

/** 将调用签名解析为实际声明的方法视图（普通方法支持沿继承链向上解析，覆盖 R8 member rebinding 继承方法）。 */
internal fun SymbolResolver.resolveCalledSignature(sig: String): MethodView? {
    val hash = sig.indexOf('#')
    if (hash <= 0) return null
    val owner = sig.substring(0, hash)
    val suffix = sig.substring(hash + 1)
    val direct = source.classByName(owner)?.methods?.firstOrNull { it.signature == sig }
    if (direct != null) return direct
    if (suffix.startsWith("<")) return null
    return hierarchyClasses(owner).firstNotNullOfOrNull { cls ->
        cls.methods.firstOrNull { it.signature.substringAfter('#') == suffix }
    }
}

internal fun SymbolResolver.findMethods(q: MethodQuery): List<MethodView> = findMethodsWithPool(q).first

internal fun SymbolResolver.findMethodsWithPool(q: MethodQuery): Pair<List<MethodView>, List<MethodView>> {
    val owner = q.owner
    val prefix = q.packagePrefix
    val callTargets = q.calls.map(::resolvedMethod)
    val callSigs = callTargets.map { MethodView.signature(it.owner, it.name, it.params, it.returns) }
    val excludedCallTargets = q.excludeCalls.map(::resolvedMethod)
    val excludedCallSigs = excludedCallTargets.map { MethodView.signature(it.owner, it.name, it.params, it.returns) }
    val fields = q.usesFields.map(::fieldKey)
    val readFields = q.readsFields.map(::fieldKey)
    val writeFields = q.writesFields.map(::fieldKey)
    val fieldsSetSize = fields.toSet().size
    val excluded = q.excludes.mapTo(HashSet(), ::methodSignature)
    val callers = q.calledBy.map(::methodView)
    val callerSigs = callers.map { it.signature }

    val candidates: Sequence<MethodView> = when {
        owner != null -> resolveOwnerClasses(owner, q.searchHierarchy).asSequence().flatMap { it.methods.asSequence() }
        q.shape.strings.isNotEmpty() -> methodsUsingAll(q.shape.strings).asSequence()
        q.shape.anyStrings.isNotEmpty() -> methodsUsingAny(q.shape.anyStrings).asSequence()
        else -> methodsUsingPattern(q.shape.stringPrefixes, q.shape.stringContains)?.asSequence()
    } ?: when {
        prefix != null -> source.candidateMethodsInPackage(
            prefix, q, ::typeName, callSigs, fields, readFields, writeFields, excludedCallSigs, callerSigs,
        )
        callers.isNotEmpty() -> callers.first().calls.asSequence().mapNotNull(::resolveCalledSignature)
        else -> throw Unresolved("method query needs an owner, strings, package or callers")
    }

    val bufferedPool = ArrayList<MethodView>()
    val seenPool = HashSet<String>()
    val base = ArrayList<MethodView>()

    for (m in candidates) {
        if (!seenPool.add(m.signature)) continue
        if (bufferedPool.size < NEAR_MISS_CAP) bufferedPool += m
        val ok = (q.packagePrefix == null || matchesPackagePrefix(m.owner, q.packagePrefix)) &&
            q.excludeOwnerPrefixes.none { matchesPackagePrefix(m.owner, it) } &&
            m.signature !in excluded &&
            matches(m, q.shape) &&
            // excludeCalls 对称支持 R8 member rebinding（与 excludeCallsExact 一致）
            (excludedCallTargets.isEmpty() || excludedCallTargets.none { ex -> m.calls.any { matchesMethodCall(it, ex, allowSubclass = true) } }) &&
            (q.excludeCallsExact.isEmpty() || q.excludeCallsExact.none { exact -> m.calls.any { matchesExactCall(it, exact, allowSubclass = true) } }) &&
            m.fieldRefs.containsAll(fields) &&
            (readFields.isEmpty() || m.fieldReads.containsAll(readFields)) &&
            (writeFields.isEmpty() || m.fieldWrites.containsAll(writeFields)) &&
            (!q.onlyTheseFields || m.fieldRefs.size == fieldsSetSize) &&
            (!q.noFieldRefs || m.fieldRefs.isEmpty()) &&
            callers.all { invokes(it, m) }
        if (ok) base += m
    }

    // calls 与 callsExact 合并为联合谓词统一执行严格匹配与子类重绑定回退，避免先按 calls 严格截断丢弃合法组合候选
    val filtered: List<MethodView> = if (callTargets.isEmpty() && q.callsExact.isEmpty()) {
        base
    } else {
        fun accepts(m: MethodView, allowSubclass: Boolean): Boolean =
            callTargets.all { t -> m.calls.any { matchesMethodCall(it, t, allowSubclass) } } &&
                q.callsExact.all { exact -> m.calls.any { matchesExactCall(it, exact, allowSubclass) } }
        base.filter { accepts(it, allowSubclass = false) }
            .ifEmpty { base.filter { accepts(it, allowSubclass = true) } }
    }
    return filtered to bufferedPool
}

/**
 * 精确匹配固定方法调用：
 * - `owner#name`：匹配任意重载（原行为）；
 * - `owner#name(p1,p2)ret`：完整校验参数类型与返回类型描述符；
 * - `owner#name(p1,p2)`：完整校验参数类型列表，返回类型不限。
 */
internal fun SymbolResolver.matchesExactCall(call: String, exact: String, allowSubclass: Boolean): Boolean {
    val hashIdx = exact.indexOf('#')
    if (hashIdx <= 0) return false
    val exactOwner = exact.substring(0, hashIdx)
    val parenIdx = exact.indexOf('(', hashIdx + 1)
    if (parenIdx < 0) {
        // 仅 owner#name：通配参数和返回值
        if (call.startsWith("$exact(")) return true
        if (!allowSubclass) return false
        val exactName = exact.substring(hashIdx + 1)
        if (exactName == "<init>" || exactName == "<clinit>") return false
        return callsViaSubclass(call, exactOwner, exactName, paramAndRetSuffix = null)
    }
    val closeIdx = exact.indexOf(')', parenIdx + 1)
    if (closeIdx < parenIdx) return false
    val hasReturn = closeIdx + 1 < exact.length
    val directMatch = if (hasReturn) call == exact else call.startsWith(exact)
    if (directMatch) return true
    if (!allowSubclass) return false
    val exactName = exact.substring(hashIdx + 1, parenIdx)
    if (exactName == "<init>" || exactName == "<clinit>") return false
    val suffix = exact.substring(parenIdx) // "(p1,p2)ret" or "(p1,p2)"
    return callsViaSubclass(call, exactOwner, exactName, paramAndRetSuffix = suffix, hasReturn = hasReturn)
}

/** [call]（`owner#name(…)…`）是不是 [exactOwner] 上同名（及同描述符）方法、只是引用写在了子类上。 */
internal fun SymbolResolver.callsViaSubclass(
    call: String,
    exactOwner: String,
    exactName: String,
    paramAndRetSuffix: String?,
    hasReturn: Boolean = false,
): Boolean {
    val callHash = call.indexOf('#')
    if (callHash <= 0) return false
    val callOwner = call.substring(0, callHash)
    val callParen = call.indexOf('(', callHash + 1)
    if (callParen <= callHash) return false
    if (call.substring(callHash + 1, callParen) != exactName) return false
    if (paramAndRetSuffix != null) {
        val callSuffix = call.substring(callParen)
        val suffixOk = if (hasReturn) callSuffix == paramAndRetSuffix else callSuffix.startsWith(paramAndRetSuffix)
        if (!suffixOk) return false
    }
    return callOwner == exactOwner || isSubclassOf(callOwner, exactOwner)
}

internal fun SymbolResolver.isSubclassOf(child: String, ancestor: String): Boolean {
    if (child == ancestor) return true
    val key = child to ancestor
    subclassCache[key]?.let { return it }
    val matched = source.hasAncestor(child, ancestor, maxDepth = 64)
    subclassCache[key] = matched
    return matched
}

internal fun SymbolResolver.findFields(q: FieldQuery): List<FieldView> {
    val owners = resolveOwnerClasses(q.owner, q.searchHierarchy)
    return owners.flatMap { it.fields }.filter { fieldMatches(it, q) }
}

internal fun SymbolResolver.fieldMatches(f: FieldView, q: FieldQuery): Boolean {
    val key = "${f.owner}#${f.name}"
    return (q.name == null || f.name == q.name) &&
        (q.type?.let { matchesType(f.type, it) } ?: true) &&
        (q.isStatic == null || f.isStatic == q.isStatic) &&
        (q.requiredModifiers == 0 || (f.flags and q.requiredModifiers) == q.requiredModifiers) &&
        (q.forbiddenModifiers == 0 || (f.flags and q.forbiddenModifiers) == 0) &&
        q.accessedIn.all { m -> key in methodView(m).fieldRefs } &&
        q.readIn.all { m -> key in methodView(m).fieldReads } &&
        q.writeIn.all { m -> key in methodView(m).fieldWrites } &&
        (q.annotations.isEmpty() || q.annotations.all { a -> f.annotations.any { a in it } }) &&
        (q.constantValue == null || f.constantValue == q.constantValue)
}
