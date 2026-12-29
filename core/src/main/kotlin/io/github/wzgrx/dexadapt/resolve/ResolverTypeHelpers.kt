package io.github.wzgrx.dexadapt.resolve

import io.github.wzgrx.dexadapt.ClassSymbol
import io.github.wzgrx.dexadapt.FieldSymbol
import io.github.wzgrx.dexadapt.MethodQuery
import io.github.wzgrx.dexadapt.MethodSymbol
import io.github.wzgrx.dexadapt.Pin
import io.github.wzgrx.dexadapt.Resolved
import io.github.wzgrx.dexadapt.Symbol
import io.github.wzgrx.dexadapt.TypeRef
import io.github.wzgrx.dexadapt.resolve.SymbolResolver.Companion.NEAR_MISS_CAP
import io.github.wzgrx.dexadapt.resolve.SymbolResolver.Unresolved

internal fun SymbolResolver.isR8MergedClass(c: ClassView?): Boolean =
    c != null && R8MergeDetector.isHorizontallyMerged(c)

internal fun SymbolResolver.singleClass(symbol: ClassSymbol): ClassView {
    val q = symbol.query
    val pool = classCandidatePool(q, allowScan = false)
    val found = ArrayList<ClassView>()
    val seen = HashSet<String>()
    val buffered = ArrayList<ClassView>()
    for (c in pool) {
        if (!seen.add(c.name)) continue
        if (buffered.size < NEAR_MISS_CAP) buffered += c
        if (matches(c, q)) found += c
    }
    if (found.size == 1) return found[0]
    if (found.isEmpty()) {
        val funnel = diagnoseClass(symbol, q, System.nanoTime(), precomputedPool = buffered)
        sessionDiagnostics[symbol.id] = funnel
        log("  ${symbol.id}: 0 matches (${funnel.compactSummary()})")
        throw Unresolved("no match (${funnel.compactSummary()})", funnel = funnel)
    }
    val funnel = buildClassAmbiguityFunnel(symbol, found)
    sessionDiagnostics[symbol.id] = funnel
    log("  ${symbol.id}: ${found.size} matches")
    val detail = funnel.compactSummary().takeIf { it.isNotEmpty() }?.let { " ($it)" }.orEmpty()
    throw Unresolved("${found.size} matches: " + found.take(4).joinToString { describe(it) } + detail, funnel = funnel)
}

internal fun SymbolResolver.singleMethod(
    symbol: MethodSymbol,
    found: List<MethodView>,
    q: MethodQuery = symbol.query,
    precomputedPool: List<MethodView>? = null,
): MethodView = when (found.size) {
    1 -> found[0]
    0 -> {
        val funnel = diagnoseMethod(symbol, q, System.nanoTime(), precomputedPool = precomputedPool)
        sessionDiagnostics[symbol.id] = funnel
        log("  ${symbol.id}: 0 matches (${funnel.compactSummary()})")
        throw Unresolved("no match (${funnel.compactSummary()})", funnel = funnel)
    }
    else -> {
        val funnel = buildMethodAmbiguityFunnel(symbol, found)
        sessionDiagnostics[symbol.id] = funnel
        log("  ${symbol.id}: ${found.size} matches")
        val detail = funnel.compactSummary().takeIf { it.isNotEmpty() }?.let { " ($it)" }.orEmpty()
        throw Unresolved("${found.size} matches: " + found.take(4).joinToString { describe(it) } + detail, funnel = funnel)
    }
}

internal fun SymbolResolver.singleField(symbol: FieldSymbol, found: List<FieldView>): FieldView = when (found.size) {
    1 -> found[0]
    0 -> {
        val funnel = diagnoseField(symbol, symbol.query, System.nanoTime())
        sessionDiagnostics[symbol.id] = funnel
        log("  ${symbol.id}: 0 matches (${funnel.compactSummary()})")
        throw Unresolved("no match (${funnel.compactSummary()})", funnel = funnel)
    }
    else -> {
        val funnel = buildFieldAmbiguityFunnel(symbol, found)
        sessionDiagnostics[symbol.id] = funnel
        log("  ${symbol.id}: ${found.size} matches")
        val detail = funnel.compactSummary().takeIf { it.isNotEmpty() }?.let { " ($it)" }.orEmpty()
        throw Unresolved("${found.size} matches: " + found.take(4).joinToString { describe(it) } + detail, funnel = funnel)
    }
}

internal fun <T> SymbolResolver.singleRaw(symbol: Symbol, found: List<T>): T = when (found.size) {
    1 -> found[0]
    0 -> throw Unresolved("no match")
    else -> throw Unresolved("${found.size} matches: " + found.take(4).joinToString { describe(it) })
}.also { if (found.size != 1) log("  ${symbol.id}: ${found.size} matches") }

internal fun SymbolResolver.describe(item: Any?): String = when (item) {
    is ClassView -> item.name
    is MethodView -> item.signature
    is FieldView -> "${item.owner}#${item.name}"
    else -> item.toString()
}

internal fun SymbolResolver.describeResolved(r: Resolved): String = when (r) {
    is Resolved.Class -> r.name
    is Resolved.Method -> "${r.owner}#${r.name}(${r.params.joinToString(",")})${r.returns}"
    is Resolved.Field -> "${r.owner}#${r.name}:${r.type}"
}

/**
 * 钉死的位置：成员必须存在，并且符合查询里不依赖“唯一”的条件（R4）——类要满足类查询，方法要满足形状
 * （名字、参数、返回值、静态）和所属类，字段要满足名字、类型、静态。
 */
internal fun SymbolResolver.checkPin(symbol: Symbol, pin: Pin): Resolved = when (pin) {
    is Pin.Class -> {
        val c = source.classByName(pin.name) ?: throw Unresolved("pinned class ${pin.name} missing")
        if (symbol is ClassSymbol && !matches(c, symbol.query.copy(name = null))) throw Unresolved("pinned class ${pin.name} does not match the query")
        Resolved.Class(c.name)
    }
    is Pin.Method -> {
        val candidates = source.classByName(pin.owner)?.methods.orEmpty().filter { it.name == pin.name && it.params == pin.params }
        if (candidates.isEmpty()) throw Unresolved("pinned method ${pin.owner}#${pin.name}${pin.params} missing")
        val m = if (symbol is MethodSymbol) {
            val q = symbol.query
            val ownerOk = q.owner?.let { ownerMatches(pin.owner, it, q.searchHierarchy) }
                ?: (q.packagePrefix == null || matchesPackagePrefix(pin.owner, q.packagePrefix))
            val shapes = q.shapesFor(build, source.dexSha256)
            if (q.variants.isNotEmpty()) shapes.forEach { (_, s) -> checkShapeDependencies(s) }
            val compatible = if (!ownerOk) emptyList() else candidates.filter { m -> shapes.any { (_, s) -> matches(m, s) } }
            if (compatible.isEmpty()) throw Unresolved("pinned method ${candidates.first().signature} does not match the query")
            singleRaw(symbol, QueryHelpers.preferRealMethods(compatible, q.shape.includeSynthetic))
        } else throw Unresolved("method pin requires a method symbol")
        Resolved.Method(m.owner, m.name, m.params, m.returns)
    }
    is Pin.Field -> {
        val f = source.classByName(pin.owner)?.fields?.firstOrNull { it.name == pin.name }
            ?: throw Unresolved("pinned field ${pin.owner}#${pin.name} missing")
        if (symbol is FieldSymbol) {
            val ownerOk = ownerMatches(f.owner, symbol.query.owner, symbol.query.searchHierarchy)
            if (!ownerOk || !fieldMatches(f, symbol.query)) throw Unresolved("pinned field ${f.owner}#${f.name} does not match the query")
        }
        Resolved.Field(f.owner, f.name, f.type)
    }
}

internal fun SymbolResolver.ownerMatches(actualOwner: String, ownerRef: TypeRef, searchHierarchy: Boolean): Boolean = when (ownerRef) {
    is TypeRef.HierarchyOf -> {
        val child = typeName(TypeRef.Of(ownerRef.symbol))
        actualOwner == child || isSubclassOf(child, actualOwner)
    }
    is TypeRef.OneOf -> evalOneOf(ownerRef.options) { ownerMatches(actualOwner, it, searchHierarchy) }
    is TypeRef.SubtypeOf -> matchesSubtype(actualOwner, ownerRef.base)
    else -> {
        val targetOwner = typeName(ownerRef)
        actualOwner == targetOwner || (searchHierarchy && isSubclassOf(targetOwner, actualOwner))
    }
}

/** 跨版本 `TypeRef.OneOf` 容错求值：任一候选项能正常解析即合法，仅全部候选项均无法解析时才抛出首个依赖异常。 */
internal inline fun SymbolResolver.evalOneOf(options: List<TypeRef>, predicate: (TypeRef) -> Boolean): Boolean {
    var anyResolved = false
    var firstError: Unresolved? = null
    for (opt in options) {
        try {
            val matched = predicate(opt)
            anyResolved = true
            if (matched) return true
        } catch (e: Unresolved) {
            if (firstError == null) firstError = e
        }
    }
    if (!anyResolved && firstError != null) throw firstError
    return false
}

internal fun SymbolResolver.typeName(ref: TypeRef): String = when (ref) {
    TypeRef.Any -> throw Unresolved("TypeRef.Any is only allowed in type-matching positions")
    is TypeRef.Exact -> ref.name
    is TypeRef.Of -> (resolve(ref.symbol).getOrElse { throw blockedBy(ref.symbol.id, it) } as Resolved.Class).name
    is TypeRef.SuperOf -> {
        val child = typeName(TypeRef.Of(ref.symbol))
        source.classByName(child)?.superName ?: throw Unresolved("$child has no known superclass")
    }
    is TypeRef.ReturnOf -> (resolve(ref.symbol).getOrElse { throw blockedBy(ref.symbol.id, it) } as Resolved.Method).returns
    is TypeRef.ParamOf -> {
        val m = resolve(ref.symbol).getOrElse { throw blockedBy(ref.symbol.id, it) } as Resolved.Method
        m.params.getOrNull(ref.index) ?: throw Unresolved("${ref.symbol.id} has ${m.params.size} params, index ${ref.index} out of bounds")
    }
    is TypeRef.OwnerOf -> when (val r = resolve(ref.symbol).getOrElse { throw blockedBy(ref.symbol.id, it) }) {
        is Resolved.Class -> r.name
        is Resolved.Method -> r.owner
        is Resolved.Field -> r.owner
    }
    is TypeRef.FieldTypeOf -> (resolve(ref.symbol).getOrElse { throw blockedBy(ref.symbol.id, it) } as Resolved.Field).type
    is TypeRef.OuterOf -> resolveOuterClass(typeName(TypeRef.Of(ref.symbol)))
    is TypeRef.HierarchyOf -> typeName(TypeRef.Of(ref.symbol))
    is TypeRef.OneOf -> throw Unresolved("TypeRef.OneOf cannot be reduced to a single class name")
    is TypeRef.SubtypeOf -> throw Unresolved("TypeRef.SubtypeOf cannot be reduced to a single class name")
}

/** 解析内部类/协程状态机/Lambda 的外部宿主类（沿 `$` 逐级剥离并优先命中数据源中实际存在的宿主类）。 */
internal fun SymbolResolver.resolveOuterClass(innerName: String): String {
    val lastDollar = innerName.lastIndexOf('$')
    if (lastDollar <= 0) throw Unresolved("$innerName has no enclosing outer class")
    var cur = innerName
    while (true) {
        val idx = cur.lastIndexOf('$')
        if (idx <= 0) break
        val candidate = cur.substring(0, idx)
        if (source.classByName(candidate) != null) return candidate
        cur = candidate
    }
    return innerName.substring(0, lastDollar)
}

/** 通用类型匹配（完整支持 `Any`/`OneOf`/`SubtypeOf`/`OuterOf`/`HierarchyOf` 及全部既有精确 `TypeRef`）。 */
internal fun SymbolResolver.matchesType(actual: String, expected: TypeRef): Boolean = when (expected) {
    TypeRef.Any -> true
    is TypeRef.OneOf -> evalOneOf(expected.options) { matchesType(actual, it) }
    is TypeRef.SubtypeOf -> matchesSubtype(actual, expected.base)
    is TypeRef.HierarchyOf -> {
        val start = typeName(TypeRef.Of(expected.symbol))
        actual == start || isSubclassOf(start, actual)
    }
    else -> actual == typeName(expected)
}

internal fun SymbolResolver.matchesSubtype(actual: String, base: TypeRef): Boolean = when (base) {
    TypeRef.Any -> true
    is TypeRef.OneOf -> evalOneOf(base.options) { matchesSubtype(actual, it) }
    is TypeRef.SubtypeOf -> matchesSubtype(actual, base.base)
    else -> {
        val baseName = typeName(base)
        actual == baseName || isSubclassOf(actual, baseName)
    }
}

/** 展开作为 `MethodQuery.owner` / `FieldQuery.owner` 时的全部目标类视图（支持 `HierarchyOf` 与跨版本容错 `OneOf`）。 */
internal fun SymbolResolver.resolveOwnerClassesOrEmpty(owner: TypeRef, searchHierarchy: Boolean): List<ClassView> = when (owner) {
    is TypeRef.HierarchyOf -> {
        val start = typeName(TypeRef.Of(owner.symbol))
        hierarchyClasses(start)
    }
    is TypeRef.OneOf -> {
        val out = LinkedHashMap<String, ClassView>()
        var anyOptionResolved = false
        var firstError: Unresolved? = null
        for (opt in owner.options) {
            try {
                val found = resolveOwnerClassesOrEmpty(opt, searchHierarchy)
                anyOptionResolved = true
                for (c in found) out.putIfAbsent(c.name, c)
            } catch (e: Unresolved) {
                if (firstError == null) firstError = e
            }
        }
        if (out.isEmpty() && !anyOptionResolved && firstError != null) throw firstError
        out.values.toList()
    }
    else -> {
        val ownerName = typeName(owner)
        if (searchHierarchy) hierarchyClasses(ownerName) else listOfNotNull(source.classByName(ownerName))
    }
}

internal fun SymbolResolver.resolveOwnerClasses(owner: TypeRef, searchHierarchy: Boolean): List<ClassView> {
    val out = resolveOwnerClassesOrEmpty(owner, searchHierarchy)
    if (out.isEmpty()) throw Unresolved("owner $owner missing")
    return out
}

internal fun SymbolResolver.resolvedMethod(symbol: MethodSymbol): Resolved.Method =
    resolve(symbol).getOrElse { throw blockedBy(symbol.id, it) } as Resolved.Method

internal fun SymbolResolver.methodSignature(symbol: MethodSymbol): String {
    val m = resolvedMethod(symbol)
    return MethodView.signature(m.owner, m.name, m.params, m.returns)
}

/** 已解析方法在数据源里的样子（要用它的调用、字段引用）。 */
internal fun SymbolResolver.methodView(symbol: MethodSymbol): MethodView {
    val m = resolvedMethod(symbol)
    return source.classByName(m.owner)?.methods?.firstOrNull { it.name == m.name && it.params == m.params && it.returns == m.returns }
        ?: throw Unresolved("depends on ${symbol.id}: ${m.owner}#${m.name} not in the source", symbol.id)
}
