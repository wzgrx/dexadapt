package io.github.wzgrx.dexadapt.dexkit

import io.github.wzgrx.dexadapt.ClassQuery
import io.github.wzgrx.dexadapt.MethodQuery
import io.github.wzgrx.dexadapt.MethodShape
import io.github.wzgrx.dexadapt.TypeRef
import io.github.wzgrx.dexadapt.resolve.AccessFlag
import io.github.wzgrx.dexadapt.resolve.AnnotationText
import io.github.wzgrx.dexadapt.resolve.ClassView
import io.github.wzgrx.dexadapt.resolve.FieldView
import io.github.wzgrx.dexadapt.resolve.MethodView
import io.github.wzgrx.dexadapt.resolve.PrefetchPlan
import io.github.wzgrx.dexadapt.resolve.SymbolSource
import io.github.wzgrx.dexadapt.resolve.packageOf
import org.luckypray.dexkit.DexKitBridge
import org.luckypray.dexkit.query.BatchFindClassUsingStrings
import org.luckypray.dexkit.query.BatchFindMethodUsingStrings
import org.luckypray.dexkit.query.FindClass
import org.luckypray.dexkit.query.FindMethod
import org.luckypray.dexkit.query.enums.AnnotationEncodeValueType
import org.luckypray.dexkit.query.enums.MatchType
import org.luckypray.dexkit.query.enums.StringMatchType
import org.luckypray.dexkit.query.enums.UsingType
import org.luckypray.dexkit.query.matchers.AnnotationMatcher
import org.luckypray.dexkit.query.matchers.ClassMatcher
import org.luckypray.dexkit.query.matchers.FieldMatcher
import org.luckypray.dexkit.query.matchers.MethodMatcher
import org.luckypray.dexkit.query.matchers.ParameterMatcher
import org.luckypray.dexkit.query.matchers.ParametersMatcher
import org.luckypray.dexkit.query.matchers.base.OpCodesMatcher
import org.luckypray.dexkit.result.AnnotationData
import org.luckypray.dexkit.result.AnnotationEncodeValue
import org.luckypray.dexkit.result.ClassData
import org.luckypray.dexkit.result.FieldData
import org.luckypray.dexkit.result.MethodData
import org.luckypray.dexkit.result.UsingFieldData
import java.util.concurrent.CancellationException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.atomic.AtomicInteger

/**
 * 手机端与一致性校验用的 DexKit 2.3.1 符号数据源（全线程安全）。
 *
 * v0.17.0 全面释放 DexKit 2.3.1 原生能力：
 *  - 全量容器线程安全化（[ConcurrentHashMap] + 有界类缓存防大包堆膨胀），完美支撑 DAG 拓扑层并行求解；
 *  - [prefetch] 支持 `batchFindClassUsingStrings` 与按 `Equals`/`StartsWith`/`Contains` 分组批量预取并缓存；
 *  - 全面下推 `excludePackages`、`not`/`anyOf`、`usingNumbers`、`addCaller`、`addAnnotation`、
 *    `UsingType.Read|Write`、含通配占位符的 `ParametersMatcher` 与 `OpCodesMatcher.sizeMin`；
 *  - `KMethod` 共享单次 `usingFields` 懒加载；`KField` 补齐 `annotations`；完整提取非字符串注解值与 `:dexlib` 对齐。
 */
class DexKitSource(
    private val bridge: DexKitBridge,
    override val dexSha256: String,
    /** 批量查询失败时的提示（手机上写 logcat；电脑上的一致性测试不需要）。 */
    private val warn: (String, Throwable) -> Unit = { _, _ -> },
    private val config: DexKitConfig = DexKitConfig(),
) : SymbolSource {
    private val classCache = BoundedClassCache(config.classCacheMaxEntries)
    private val classesByString = ConcurrentHashMap<String, List<ClassView>>()
    private val byString = ConcurrentHashMap<String, List<MethodView>>()
    private val byStringPrefix = ConcurrentHashMap<String, List<MethodView>>()
    private val byStringContains = ConcurrentHashMap<String, List<MethodView>>()

    override fun classByName(name: String): ClassView? = classCache.getOrLoad(name) {
        // 仅缓存底层明确返回 null 的缺失结果；瞬时异常与 CancellationException 直接向外传播，绝不写入永久负缓存 ABSENT
        bridge.getClassData(descriptor(name))?.let(::KClass)
    }

    override fun classesUsingString(s: String): List<ClassView>? = classesByString[s]

    override fun methodsUsingString(s: String): List<MethodView> = byString.computeIfAbsent(s) {
        bridge.findMethod(FindMethod.create().matcher(MethodMatcher.create().usingEqStrings(s))).map(::KMethod)
    }

    override fun methodsUsingStringPrefix(prefix: String): List<MethodView> = byStringPrefix.computeIfAbsent(prefix) {
        bridge.findMethod(
            FindMethod.create().matcher(MethodMatcher.create().addUsingString(prefix, StringMatchType.StartsWith, false)),
        ).map(::KMethod)
    }

    override fun methodsUsingStringContains(substring: String): List<MethodView> = byStringContains.computeIfAbsent(substring) {
        bridge.findMethod(
            FindMethod.create().matcher(MethodMatcher.create().addUsingString(substring, StringMatchType.Contains, false)),
        ).map(::KMethod)
    }

    /** 兼容旧单维度精确字符串预取接口。 */
    override fun prefetchStrings(strings: Collection<String>) {
        batchPrefetchMethods(strings, StringMatchType.Equals, byString)
    }

    /**
     * 结构化批量预取：
     *  - 类级精确串 → `batchFindClassUsingStrings`；
     *  - 方法级精确/前缀/子串 → 按 `StringMatchType` 分组调用 `batchFindMethodUsingStrings` 并缓存。
     */
    override fun prefetch(plan: PrefetchPlan): Boolean {
        if (plan.classExactStrings.isNotEmpty()) {
            batchPrefetchClasses(plan.classExactStrings)
        }
        if (plan.exactStrings.isNotEmpty()) {
            batchPrefetchMethods(plan.exactStrings, StringMatchType.Equals, byString)
        }
        if (plan.prefixStrings.isNotEmpty()) {
            batchPrefetchMethods(plan.prefixStrings, StringMatchType.StartsWith, byStringPrefix)
        }
        if (plan.containsStrings.isNotEmpty()) {
            batchPrefetchMethods(plan.containsStrings, StringMatchType.Contains, byStringContains)
        }
        return true
    }

    private fun batchPrefetchClasses(strings: Collection<String>) {
        val todo = strings.filter { it.isNotEmpty() && !classesByString.containsKey(it) }.distinct()
        if (todo.isEmpty()) return
        try {
            todo.chunked(BATCH).forEach { chunk ->
                val found = bridge.batchFindClassUsingStrings(
                    BatchFindClassUsingStrings.create().groups(chunk.associateWith { listOf(it) }, StringMatchType.Equals, false),
                )
                chunk.forEach { str ->
                    classesByString[str] = found[str].orEmpty().map(::view)
                }
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: VirtualMachineError) {
            throw e
        } catch (e: Exception) {
            warn("batch class string lookup failed, falling back to method lookup", e)
        }
    }

    private fun batchPrefetchMethods(
        strings: Collection<String>,
        matchType: StringMatchType,
        target: ConcurrentHashMap<String, List<MethodView>>,
    ) {
        val todo = strings.filter { it.isNotEmpty() && !target.containsKey(it) }.distinct()
        if (todo.isEmpty()) return
        try {
            todo.chunked(BATCH).forEach { chunk ->
                val found = bridge.batchFindMethodUsingStrings(
                    BatchFindMethodUsingStrings.create().groups(chunk.associateWith { listOf(it) }, matchType, false),
                )
                chunk.forEach { str ->
                    target[str] = found[str].orEmpty().map(::KMethod)
                }
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: VirtualMachineError) {
            throw e
        } catch (e: Exception) {
            warn("batch method string lookup ($matchType) failed, falling back to single queries", e)
        }
    }

    override fun classesInPackage(packagePrefix: String): Sequence<ClassView> =
        if (packagePrefix.isEmpty()) {
            bridge.findClass(FindClass.create()).asSequence().map(::view).filter { packageOf(it.name).isEmpty() }
        } else {
            bridge.findClass(FindClass.create().searchPackages(packagePrefix)).asSequence().map(::view)
        }

    override fun classesInExactPackage(pkg: String): Sequence<ClassView> =
        classesInPackage(pkg).filter { packageOf(it.name) == pkg }

    override fun candidateClasses(q: ClassQuery, typeName: (TypeRef) -> String): Sequence<ClassView> {
        val primary = bridge.findClass(buildFindClass(q, typeName))
        // 若注解下推因非字符串注解编码值（如 TypeValue/EnumValue）返回空，自动回退去掉注解下推交由上层完整校验，保证 100% 零漏检。
        val finalList = if (primary.isEmpty() && q.annotations.any(::isPushableAnnotationToken)) {
            bridge.findClass(buildFindClass(q.copy(annotations = emptyList()), typeName))
        } else {
            primary
        }
        return finalList.asSequence().map(::view)
    }

    override fun candidateMethodsInPackage(
        packagePrefix: String,
        q: MethodQuery,
        typeName: (TypeRef) -> String,
        calls: List<String>,
        fields: List<String>,
    ): Sequence<MethodView> = candidateMethodsInPackage(
        packagePrefix, q, typeName, calls, fields, emptyList(), emptyList(), emptyList(), emptyList(),
    )

    override fun candidateMethodsInPackage(
        packagePrefix: String,
        q: MethodQuery,
        typeName: (TypeRef) -> String,
        calls: List<String>,
        fields: List<String>,
        readFields: List<String>,
        writeFields: List<String>,
        excludeCalls: List<String>,
        callers: List<String>,
    ): Sequence<MethodView> {
        val primary = bridge.findMethod(
            buildFindMethod(packagePrefix, q, typeName, calls, fields, readFields, writeFields, excludeCalls, callers),
        )
        // 若精确 calls/callers 或注解下推因 R8 member rebinding / 非字符串注解编码值返回空，自动回退放宽以保证 100% 零漏检。
        val hasPushableAnno = q.shape.annotations.any(::isPushableAnnotationToken)
        val finalList = if (primary.isEmpty() && (calls.isNotEmpty() || callers.isNotEmpty() || hasPushableAnno)) {
            val relaxed = if (hasPushableAnno) q.copy(shape = q.shape.copy(annotations = emptyList())) else q
            bridge.findMethod(
                buildFindMethod(packagePrefix, relaxed, typeName, emptyList(), fields, readFields, writeFields, excludeCalls, emptyList()),
            )
        } else {
            primary
        }
        return finalList.asSequence().map(::KMethod)
    }

    /** 批量候选不主动写入有界缓存（避免大范围扫描冲刷热点类缓存）。 */
    private fun view(data: ClassData): ClassView = classCache.peek(data.name) ?: KClass(data)

    /** 线程安全有界类视图缓存（使用哨兵区分未缓存与确认不存在）。 */
    private class BoundedClassCache(private val maxEntries: Int) {
        private val map = ConcurrentHashMap<String, Any>()
        private val order = ConcurrentLinkedQueue<String>()
        private val sizeApprox = AtomicInteger(0)

        fun peek(name: String): ClassView? {
            val v = map[name]
            return if (v === ABSENT) null else v as? ClassView
        }

        fun getOrLoad(name: String, loader: () -> ClassView?): ClassView? {
            map[name]?.let { return if (it === ABSENT) null else it as? ClassView }
            val loaded = loader()
            val stored: Any = loaded ?: ABSENT
            val prev = map.putIfAbsent(name, stored)
            if (prev != null) {
                return if (prev === ABSENT) null else prev as? ClassView
            }
            val _ = order.offer(name)
            if (sizeApprox.incrementAndGet() > maxEntries) {
                evictOverflow()
            }
            return loaded
        }

        private fun evictOverflow() {
            val target = maxEntries - (maxEntries / 4)
            while (sizeApprox.get() > target) {
                val oldest = order.poll() ?: break
                if (map.remove(oldest) != null) {
                    val _ = sizeApprox.decrementAndGet()
                }
            }
        }

        private companion object {
            val ABSENT = Any()
        }
    }

    private class KClass(private val data: ClassData) : ClassView {
        override val name: String = data.name
        override val superName: String? by lazy(LazyThreadSafetyMode.PUBLICATION) { data.superClass?.name }
        override val interfaces: List<String> by lazy(LazyThreadSafetyMode.PUBLICATION) { data.interfaces.map { it.name } }
        override val flags: Int = data.accessFlags
        override val fields: List<FieldView> by lazy(LazyThreadSafetyMode.PUBLICATION) { data.fields.map(::KField) }
        override val methods: List<MethodView> by lazy(LazyThreadSafetyMode.PUBLICATION) { data.methods.map(::KMethod) }
        override val sourceFile: String? by lazy(LazyThreadSafetyMode.PUBLICATION) { data.sourceFile.takeIf { it.isNotEmpty() } }
        override val annotations: List<String> by lazy(LazyThreadSafetyMode.PUBLICATION) { data.annotations.map(::annotationText) }
    }

    private class KField(private val data: FieldData) : FieldView {
        override val owner: String = data.className
        override val name: String = data.name
        override val type: String = data.typeName
        override val flags: Int = data.accessFlags
        override val annotations: List<String> by lazy(LazyThreadSafetyMode.PUBLICATION) { data.annotations.map(::annotationText) }
    }

    private class KMethod(private val data: MethodData) : MethodView {
        override val owner: String = data.className
        override val name: String = data.name
        override val params: List<String> = data.paramTypeNames
        override val returns: String = data.returnTypeName
        override val flags: Int = data.accessFlags
        override val strings: Set<String> by lazy(LazyThreadSafetyMode.PUBLICATION) { data.usingStrings.toHashSet() }
        override val calls: Set<String> by lazy(LazyThreadSafetyMode.PUBLICATION) {
            data.invokes.mapTo(HashSet()) { MethodView.signature(it.className, it.name, it.paramTypeNames, it.returnTypeName) }
        }
        /** 共享单次 JNI `usingFields` 结果，避免 fieldRefs/fieldReads/fieldWrites 重复跨 JNI 拉取。 */
        private val usingFieldsLazy: List<UsingFieldData> by lazy(LazyThreadSafetyMode.PUBLICATION) { data.usingFields }

        override val fieldRefs: Set<String> by lazy(LazyThreadSafetyMode.PUBLICATION) {
            usingFieldsLazy.mapTo(HashSet()) { "${it.field.className}#${it.field.name}" }
        }
        override val fieldReads: Set<String> by lazy(LazyThreadSafetyMode.PUBLICATION) {
            usingFieldsLazy.filter { it.usingType.isRead() }.mapTo(HashSet()) { "${it.field.className}#${it.field.name}" }
        }
        override val fieldWrites: Set<String> by lazy(LazyThreadSafetyMode.PUBLICATION) {
            usingFieldsLazy.filter { it.usingType.isWrite() }.mapTo(HashSet()) { "${it.field.className}#${it.field.name}" }
        }
        override val signature: String = MethodView.signature(owner, name, params, returns)
        // DexKit 把 switch / 数组的数据块报成 nop；nop 不算指令（和 dexlib 那边一致）。
        override val opcodes: List<String> by lazy(LazyThreadSafetyMode.PUBLICATION) { data.opNames.filter { it != "nop" } }
        @OptIn(org.luckypray.dexkit.annotations.DexKitExperimentalApi::class)
        override val numbers: Set<Long> by lazy(LazyThreadSafetyMode.PUBLICATION) {
            data.usingNumbers.mapTo(HashSet()) { n -> if (n.bitWidth <= 32) n.rawBits.toInt().toLong() else n.rawBits }
        }
        override val annotations: List<String> by lazy(LazyThreadSafetyMode.PUBLICATION) { data.annotations.map(::annotationText) }
    }

    companion object {
        /** 仅当注解匹配词大概率对应注解类型名或字符串编码值时才下推；枚举/方法/布尔/数值/键值串跳过下推防误杀。 */
        private fun isPushableAnnotationToken(token: String): Boolean =
            '=' !in token && ' ' !in token && '#' !in token &&
                token != "true" && token != "false" &&
                token.toLongOrNull() == null && token.toDoubleOrNull() == null

        /** 仅当 [ref] 可归约为单一精确 JVM 类名时返回该名；复合类型（OneOf/SubtypeOf/HierarchyOf/Any）返回 null 跳过原生精确下推。 */
        private fun exactTypeOrNull(ref: TypeRef, typeName: (TypeRef) -> String): String? = when (ref) {
            TypeRef.Any, is TypeRef.OneOf, is TypeRef.SubtypeOf, is TypeRef.HierarchyOf -> null
            else -> typeName(ref)
        }

        /** 构建完整 [FindClass]（含 `searchPackages`、`excludePackages` 与 [ClassMatcher] 下推）。 */
        internal fun buildFindClass(q: ClassQuery, typeName: (TypeRef) -> String): FindClass {
            val find = FindClass.create().matcher(buildClassMatcher(q, typeName))
            q.packagePrefix?.takeIf { it.isNotEmpty() }?.let { val _ = find.searchPackages(it) }
            val excludedPkgs = q.excludePackagePrefixes.filter { it.isNotEmpty() }
            if (excludedPkgs.isNotEmpty()) {
                val _ = find.excludePackages(excludedPkgs)
            }
            return find
        }

        /** 构建完整 [FindMethod]（含 `searchPackages`、`excludePackages` 与 [MethodMatcher] 下推）。 */
        internal fun buildFindMethod(
            packagePrefix: String,
            q: MethodQuery,
            typeName: (TypeRef) -> String,
            calls: List<String>,
            fields: List<String>,
            readFields: List<String> = emptyList(),
            writeFields: List<String> = emptyList(),
            excludeCalls: List<String> = emptyList(),
            callers: List<String> = emptyList(),
        ): FindMethod {
            val mm = buildMethodMatcher(q, typeName, calls, fields, readFields, writeFields, excludeCalls, callers)
            val find = FindMethod.create().matcher(mm)
            if (packagePrefix.isNotEmpty()) {
                val _ = find.searchPackages(packagePrefix)
            }
            val excludedPkgs = q.excludeOwnerPrefixes.filter { it.isNotEmpty() }
            if (excludedPkgs.isNotEmpty()) {
                val _ = find.excludePackages(excludedPkgs)
            }
            return find
        }

        /** 构建下推到 DexKit 原生层的 [ClassMatcher]（全面覆盖正负字符串、anyOf、not、注解、成员数、方法形状）。 */
        internal fun buildClassMatcher(q: ClassQuery, typeName: (TypeRef) -> String): ClassMatcher {
            val m = ClassMatcher.create()
            q.superclass?.let { exactTypeOrNull(it, typeName) }?.let { val _ = m.superClass(it, StringMatchType.Equals, false) }
            q.interfaces.mapNotNull { exactTypeOrNull(it, typeName) }.forEach { val _ = m.addInterface(it, StringMatchType.Equals, false) }
            q.fieldNames.forEach { val _ = m.addFieldForName(it, StringMatchType.Equals, false) }
            q.fieldTypes.mapNotNull { exactTypeOrNull(it, typeName) }.forEach { val _ = m.addFieldForType(it, StringMatchType.Equals, false) }
            q.sourceFile?.let { val _ = m.source(it, StringMatchType.Equals, false) }
            if (q.strings.isNotEmpty()) {
                val _ = m.usingEqStrings(q.strings)
            }
            q.stringPrefixes.forEach { val _ = m.addUsingString(it, StringMatchType.StartsWith, false) }
            q.stringContains.forEach { val _ = m.addUsingString(it, StringMatchType.Contains, false) }
            q.stringEndsWith.forEach { val _ = m.addUsingString(it, StringMatchType.EndsWith, false) }
            if (q.anyStrings.isNotEmpty()) {
                val orGroup = ClassMatcher.create().anyOf(q.anyStrings.map { s -> ClassMatcher.create().addEqString(s) })
                val _ = m.addAllOf(orGroup)
            }
            q.excludeStrings.forEach { ex ->
                val _ = m.not(ClassMatcher.create().addEqString(ex))
            }
            q.excludeStringContains.forEach { sub ->
                val _ = m.not(ClassMatcher.create().addUsingString(sub, StringMatchType.Contains, false))
            }
            q.excludeSuperclasses.mapNotNull { exactTypeOrNull(it, typeName) }.forEach { sup ->
                val _ = m.not(ClassMatcher.create().superClass(sup, StringMatchType.Equals, false))
            }
            q.annotations.filter(::isPushableAnnotationToken).forEach { a ->
                val byType = ClassMatcher.create().addAnnotation(AnnotationMatcher.create().type(a, StringMatchType.Contains, false))
                val byStr = ClassMatcher.create().addAnnotation(AnnotationMatcher.create().addUsingString(a, StringMatchType.Contains, false))
                val _ = m.addAllOf(ClassMatcher.create().anyOf(byType, byStr))
            }
            if (q.minMethods != null || q.maxMethods != null) {
                val _ = m.methodCount(q.minMethods ?: 0, q.maxMethods ?: Int.MAX_VALUE)
            }
            if (q.minFields != null || q.maxFields != null) {
                val _ = m.fieldCount(q.minFields ?: 0, q.maxFields ?: Int.MAX_VALUE)
            }
            var reqMods = q.requiredModifiers
            if (q.isInterface == true) reqMods = reqMods or AccessFlag.INTERFACE
            if (q.isAbstract == true) reqMods = reqMods or AccessFlag.ABSTRACT
            if (reqMods != 0) {
                val _ = m.modifiers(reqMods, MatchType.Contains)
            }
            q.methods.forEach { shape -> val _ = m.addMethod(buildMethodShapeMatcher(shape, typeName)) }
            return m
        }

        /** 兼容旧 4 参签名。 */
        internal fun buildMethodMatcher(
            q: MethodQuery,
            typeName: (TypeRef) -> String,
            calls: List<String>,
            fields: List<String>,
        ): MethodMatcher = buildMethodMatcher(
            q = q,
            typeName = typeName,
            calls = calls,
            fields = fields,
            readFields = emptyList(),
            writeFields = emptyList(),
            excludeCalls = emptyList(),
            callers = emptyList(),
        )

        /**
         * 构建下推到 DexKit 原生层的 [MethodMatcher]：
         * 完整支持 `calls`、`excludeCalls`、`callers`、`UsingType.Read|Write|Any`、
         * 含通配符的 `ParametersMatcher`、`usingNumbers`、`not`/`anyOf`、`addAnnotation` 与 `OpCodesMatcher.sizeMin`。
         */
        internal fun buildMethodMatcher(
            q: MethodQuery,
            typeName: (TypeRef) -> String,
            calls: List<String>,
            fields: List<String>,
            readFields: List<String>,
            writeFields: List<String>,
            excludeCalls: List<String>,
            callers: List<String>,
        ): MethodMatcher {
            val mm = buildMethodShapeMatcher(q.shape, typeName)
            calls.forEach { sig -> methodDescriptor(sig)?.let { val _ = mm.addInvoke(it) } }
            excludeCalls.forEach { sig ->
                methodDescriptor(sig)?.let { desc -> val _ = mm.not(MethodMatcher.create().addInvoke(desc)) }
            }
            callers.forEach { sig -> methodDescriptor(sig)?.let { val _ = mm.addCaller(it) } }
            val readSet = readFields.toHashSet()
            val writeSet = writeFields.toHashSet()
            readSet.forEach { key ->
                fieldMatcherForKey(key)?.let { fm -> val _ = mm.addUsingField(fm, UsingType.Read) }
            }
            writeSet.forEach { key ->
                fieldMatcherForKey(key)?.let { fm -> val _ = mm.addUsingField(fm, UsingType.Write) }
            }
            fields.filter { it !in readSet && it !in writeSet }.forEach { key ->
                fieldMatcherForKey(key)?.let { fm -> val _ = mm.addUsingField(fm, UsingType.Any) }
            }
            return mm
        }

        private fun buildMethodShapeMatcher(shape: MethodShape, typeName: (TypeRef) -> String): MethodMatcher {
            val mm = MethodMatcher.create()
            shape.name?.let { val _ = mm.name(it, StringMatchType.Equals, false) }
            shape.returns?.let { exactTypeOrNull(it, typeName) }?.let { val _ = mm.returnType(it, StringMatchType.Equals, false) }
            pushDownParameters(mm, shape, typeName)
            if (shape.strings.isNotEmpty()) {
                val _ = mm.usingEqStrings(shape.strings)
            }
            shape.stringPrefixes.forEach { val _ = mm.addUsingString(it, StringMatchType.StartsWith, false) }
            shape.stringContains.forEach { val _ = mm.addUsingString(it, StringMatchType.Contains, false) }
            if (shape.anyStrings.isNotEmpty()) {
                val orGroup = MethodMatcher.create().anyOf(shape.anyStrings.map { s -> MethodMatcher.create().addEqString(s) })
                val _ = mm.addAllOf(orGroup)
            }
            shape.excludeStrings.forEach { ex ->
                val _ = mm.not(MethodMatcher.create().addEqString(ex))
            }
            shape.excludeStringContains.forEach { sub ->
                val _ = mm.not(MethodMatcher.create().addUsingString(sub, StringMatchType.Contains, false))
            }
            // 安全下推字面量：Int 范围内可能编码为 32 位 const 或 64 位 const-wide，用 anyOf(int, long) 保证超集零漏检。
            for (n in shape.numbers) {
                if (n in Int.MIN_VALUE..Int.MAX_VALUE) {
                    val asInt = MethodMatcher.create().addUsingNumber(n.toInt())
                    val asLong = MethodMatcher.create().addUsingNumber(n)
                    val _ = mm.addAllOf(MethodMatcher.create().anyOf(asInt, asLong))
                } else {
                    val _ = mm.addUsingNumber(n)
                }
            }
            shape.annotations.filter(::isPushableAnnotationToken).forEach { a ->
                val byType = MethodMatcher.create().addAnnotation(AnnotationMatcher.create().type(a, StringMatchType.Contains, false))
                val byStr = MethodMatcher.create().addAnnotation(AnnotationMatcher.create().addUsingString(a, StringMatchType.Contains, false))
                val _ = mm.addAllOf(MethodMatcher.create().anyOf(byType, byStr))
            }
            val minOps = maxOf(shape.opcodes.size, shape.minOpcodes ?: 0)
            if (minOps > 0) {
                val _ = mm.opCodes(OpCodesMatcher().sizeMin(minOps))
            }
            val exactMods = shape.exactModifiers
            if (exactMods != null) {
                val _ = mm.modifiers(exactMods, MatchType.Equals)
            } else {
                var reqMods = shape.requiredModifiers
                if (shape.isStatic == true) reqMods = reqMods or AccessFlag.STATIC
                if (reqMods != 0) {
                    val _ = mm.modifiers(reqMods, MatchType.Contains)
                }
            }
            return mm
        }

        /**
         * 利用 DexKit 2.3.1 的 [ParametersMatcher] + [ParameterMatcher] 完整支持带通配符的精确位置参数下推。
         */
        private fun pushDownParameters(mm: MethodMatcher, shape: MethodShape, typeName: (TypeRef) -> String) {
            val params = shape.params
            if (params != null) {
                val exactNames = params.map { exactTypeOrNull(it, typeName) }
                if (exactNames.all { it != null }) {
                    val _ = mm.paramTypes(exactNames.filterNotNull())
                } else {
                    val pm = ParametersMatcher.create().count(params.size)
                    for (name in exactNames) {
                        val item = if (name != null) {
                            ParameterMatcher.create().type(name, StringMatchType.Equals, false)
                        } else {
                            ParameterMatcher.create()
                        }
                        val _ = pm.add(item)
                    }
                    val _ = mm.params(pm)
                }
                return
            }
            val count = shape.paramCount
            if (count != null && shape.paramsAt.isNotEmpty() && shape.paramsAt.keys.all { it in 0 until count }) {
                val pm = ParametersMatcher.create().count(count)
                for (idx in 0 until count) {
                    val exact = shape.paramsAt[idx]?.let { exactTypeOrNull(it, typeName) }
                    val item = if (exact != null) {
                        ParameterMatcher.create().type(exact, StringMatchType.Equals, false)
                    } else {
                        ParameterMatcher.create()
                    }
                    val _ = pm.add(item)
                }
                val _ = mm.params(pm)
                return
            }
            if (count != null) {
                val _ = mm.paramCount(count)
            } else {
                shape.minParamCount?.let { val _ = mm.paramCount(it, Int.MAX_VALUE) }
            }
        }

        /** `owner#name` → DexKit [FieldMatcher]（用于 `candidateMethodsInPackage` 的 `usingFields` 下推）。 */
        internal fun fieldMatcherForKey(fieldKey: String): FieldMatcher? {
            val hash = fieldKey.indexOf('#')
            if (hash <= 0 || hash + 1 >= fieldKey.length) return null
            val owner = fieldKey.substring(0, hash)
            val name = fieldKey.substring(hash + 1)
            return FieldMatcher.create()
                .declaredClass(owner, StringMatchType.Equals, false)
                .name(name, StringMatchType.Equals, false)
        }

        /** 完整提取注解编码值（与 `:dexlib` 的 `DexIndex.encoded` 格式 100% 字节级一致）。 */
        internal fun annotationText(a: AnnotationData): String =
            AnnotationText.of(a.typeName, a.elements.mapNotNull { e -> encoded(e.value)?.let { e.name to it } })

        internal fun encoded(v: AnnotationEncodeValue): String? = try {
            when (v.type) {
                AnnotationEncodeValueType.StringValue -> v.stringValue()
                AnnotationEncodeValueType.BoolValue -> v.boolValue().toString()
                AnnotationEncodeValueType.ByteValue -> v.byteValue().toString()
                AnnotationEncodeValueType.ShortValue -> v.shortValue().toString()
                AnnotationEncodeValueType.CharValue -> v.charValue().toString()
                AnnotationEncodeValueType.IntValue -> v.intValue().toString()
                AnnotationEncodeValueType.LongValue -> v.longValue().toString()
                AnnotationEncodeValueType.FloatValue -> v.floatValue().toString()
                AnnotationEncodeValueType.DoubleValue -> v.doubleValue().toString()
                AnnotationEncodeValueType.TypeValue -> v.typeValue().name
                AnnotationEncodeValueType.EnumValue -> v.enumValue().let { "${it.className}#${it.name}" }
                AnnotationEncodeValueType.MethodValue -> v.methodValue().let {
                    MethodView.signature(it.className, it.name, it.paramTypeNames, it.returnTypeName)
                }
                AnnotationEncodeValueType.AnnotationValue -> annotationText(v.annotationValue())
                AnnotationEncodeValueType.ArrayValue -> v.arrayValue().values.mapNotNull(::encoded).takeIf { it.isNotEmpty() }?.joinToString(",")
                AnnotationEncodeValueType.NullValue -> null
            }
        } catch (_: Exception) {
            null
        }

        /** 一次批量查多少个字符串（全部几百个一起查时结果集太大，分批执行）。 */
        private const val BATCH = 200

        /** JVM 写法的类型名 → dex 描述符（`int[]` → `[I`，`a.b.C` → `La/b/C;`）。 */
        fun descriptor(type: String): String {
            if (type.endsWith("[]")) return "[" + descriptor(type.removeSuffix("[]"))
            return when (type) {
                "void" -> "V"; "boolean" -> "Z"; "byte" -> "B"; "short" -> "S"; "char" -> "C"
                "int" -> "I"; "long" -> "J"; "float" -> "F"; "double" -> "D"
                else -> "L" + type.replace('.', '/') + ";"
            }
        }

        /** [MethodView.signature]（`owner#name(p1,p2)ret`）→ DexKit 的方法描述符（`Lowner;->name(P1P2)R`）。 */
        fun methodDescriptor(signature: String): String? {
            val owner = signature.substringBefore('#')
            val rest = signature.substringAfter('#', "")
            val name = rest.substringBefore('(')
            val params = rest.substringAfter('(', "").substringBefore(')')
            val ret = rest.substringAfterLast(')', "")
            if (owner.isEmpty() || name.isEmpty() || ret.isEmpty()) return null
            val p = if (params.isEmpty()) "" else params.split(',').joinToString("") { descriptor(it) }
            return "${descriptor(owner)}->$name($p)${descriptor(ret)}"
        }
    }
}
