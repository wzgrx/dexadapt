package io.github.wzgrx.dexadapt.dexlib

import com.android.tools.smali.dexlib2.DexFileFactory
import com.android.tools.smali.dexlib2.Opcodes
import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile
import com.android.tools.smali.dexlib2.iface.Annotation
import com.android.tools.smali.dexlib2.iface.DexFile
import com.android.tools.smali.dexlib2.iface.instruction.NarrowLiteralInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.instruction.WideLiteralInstruction
import com.android.tools.smali.dexlib2.iface.reference.FieldReference
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import com.android.tools.smali.dexlib2.iface.reference.StringReference
import com.android.tools.smali.dexlib2.iface.value.AnnotationEncodedValue
import com.android.tools.smali.dexlib2.iface.value.ArrayEncodedValue
import com.android.tools.smali.dexlib2.iface.value.BooleanEncodedValue
import com.android.tools.smali.dexlib2.iface.value.ByteEncodedValue
import com.android.tools.smali.dexlib2.iface.value.CharEncodedValue
import com.android.tools.smali.dexlib2.iface.value.DoubleEncodedValue
import com.android.tools.smali.dexlib2.iface.value.EncodedValue
import com.android.tools.smali.dexlib2.iface.value.EnumEncodedValue
import com.android.tools.smali.dexlib2.iface.value.FloatEncodedValue
import com.android.tools.smali.dexlib2.iface.value.IntEncodedValue
import com.android.tools.smali.dexlib2.iface.value.LongEncodedValue
import com.android.tools.smali.dexlib2.iface.value.MethodEncodedValue
import com.android.tools.smali.dexlib2.iface.value.ShortEncodedValue
import com.android.tools.smali.dexlib2.iface.value.StringEncodedValue
import com.android.tools.smali.dexlib2.iface.value.TypeEncodedValue
import io.github.wzgrx.dexadapt.ClassQuery
import io.github.wzgrx.dexadapt.FieldAccess
import io.github.wzgrx.dexadapt.Hex
import io.github.wzgrx.dexadapt.MethodQuery
import io.github.wzgrx.dexadapt.Resolved
import io.github.wzgrx.dexadapt.TypeRef
import io.github.wzgrx.dexadapt.resolve.AnnotationText
import io.github.wzgrx.dexadapt.resolve.CandidateLookup
import io.github.wzgrx.dexadapt.resolve.ClassView
import io.github.wzgrx.dexadapt.resolve.DexDigest
import io.github.wzgrx.dexadapt.resolve.FieldView
import io.github.wzgrx.dexadapt.resolve.MethodInstruction
import io.github.wzgrx.dexadapt.resolve.MethodView
import io.github.wzgrx.dexadapt.resolve.SymbolSource
import io.github.wzgrx.dexadapt.resolve.packageOf
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.security.MessageDigest
import java.util.Arrays
import java.util.Locale
import java.util.concurrent.Callable
import java.util.concurrent.CancellationException
import java.util.concurrent.ExecutionException
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger
import java.util.zip.ZipEntry
import java.util.zip.ZipFile

class ClassInfo(
    override val name: String,
    override val superName: String?,
    override val interfaces: List<String>,
    override val flags: Int,
    override val sourceFile: String? = null,
    override val annotations: List<String> = emptyList(),
) : ClassView {
    override val fields = mutableListOf<FieldInfo>()
    override val methods = mutableListOf<MethodInfo>()
}

class FieldInfo(
    override val owner: String,
    override val name: String,
    override val type: String,
    override val flags: Int,
    override val annotations: List<String> = emptyList(),
    override val constantValue: String? = null,
) : FieldView

/**
 * 方法指令稀疏操作数锚点（仅记录含字符串/数字/方法调用/字段访问的指令偏移，与 [MethodInfo.opcodeIds] 下标对齐）。
 * 既大幅压低大包内存与缓存体积，又可在需要 [io.github.wzgrx.dexadapt.InstructionStep] 时无损重构完整指令流。
 */
internal data class InstructionAnchor(
    val index: Int,
    val kind: Byte,
    val text: String? = null,
    val number: Long = 0L,
) {
    companion object {
        const val KIND_STRING: Byte = 1
        const val KIND_CALL: Byte = 2
        const val KIND_FIELD_READ: Byte = 3
        const val KIND_FIELD_WRITE: Byte = 4
        const val KIND_FIELD_ANY: Byte = 5
        const val KIND_NUMBER: Byte = 6
    }
}

class MethodInfo internal constructor(
    override val owner: String,
    override val name: String,
    override val params: List<String>,
    override val returns: String,
    override val flags: Int,
    override val strings: Set<String>,
    /** 调用到的方法签名集合（格式同 [MethodView.signature]）。 */
    override val calls: Set<String>,
    /** 读写到的字段键集合（格式 `owner#name`）。 */
    override val fieldRefs: Set<String>,
    /** 操作码（[OpcodeNames] 的下标），省内存。 */
    internal val opcodeIds: ByteArray = EMPTY_OPS,
    override val numbers: Set<Long> = emptySet(),
    override val annotations: List<String> = emptyList(),
    /** 桌面证据：保留 const-string 的加载顺序，避免把同集合的键/值调换误认为无变化。 */
    val orderedStrings: List<String> = if (strings.isEmpty()) emptyList() else strings.toList(),
    /** 读取（iget/sget）字段集合；未分离时默认与 [fieldRefs] 一致。 */
    override val fieldReads: Set<String> = fieldRefs,
    /** 写入（iput/sput）字段集合；未分离时默认与 [fieldRefs] 一致。 */
    override val fieldWrites: Set<String> = fieldRefs,
    /** 稀疏指令锚点列表（仅记录带操作数的指令位置，服务 [MethodView.instructions]）。 */
    internal val instructionAnchors: List<InstructionAnchor> = emptyList(),
) : MethodView {
    /** 公开构造器保持与 v0.16.0 及外围模块（`:diff`、`:libs`、`:synth`）100% 源码兼容。 */
    constructor(
        owner: String,
        name: String,
        params: List<String>,
        returns: String,
        flags: Int,
        strings: Set<String>,
        calls: Set<String>,
        fieldRefs: Set<String>,
        opcodeIds: ByteArray = EMPTY_OPS,
        numbers: Set<Long> = emptySet(),
        annotations: List<String> = emptyList(),
        orderedStrings: List<String> = if (strings.isEmpty()) emptyList() else strings.toList(),
        fieldReads: Set<String> = fieldRefs,
        fieldWrites: Set<String> = fieldRefs,
    ) : this(owner, name, params, returns, flags, strings, calls, fieldRefs, opcodeIds, numbers, annotations, orderedStrings, fieldReads, fieldWrites, emptyList())

    override val opcodes: List<String> get() = if (opcodeIds.isEmpty()) emptyList() else opcodeIds.map { OpcodeNames.name(it) }

    /** 按需融合 [opcodeIds] 与 [instructionAnchors] 重构带操作数指令流（普通查询零额外分配）。 */
    override val instructions: List<MethodInstruction>
        get() {
            if (opcodeIds.isEmpty()) return emptyList()
            if (instructionAnchors.isEmpty()) {
                return List(opcodeIds.size) { idx -> MethodInstruction(idx, OpcodeNames.name(opcodeIds[idx])) }
            }
            val byIndex = HashMap<Int, MutableList<InstructionAnchor>>(instructionAnchors.size * 2)
            for (a in instructionAnchors) {
                val list = byIndex.getOrPut(a.index) { ArrayList(2) }
                list += a
            }
            return List(opcodeIds.size) { idx ->
                val op = OpcodeNames.name(opcodeIds[idx])
                val list = byIndex[idx]
                if (list == null) {
                    MethodInstruction(idx, op)
                } else {
                    var str: String? = null
                    var num: Long? = null
                    var call: String? = null
                    var field: String? = null
                    var access: FieldAccess? = null
                    for (a in list) {
                        when (a.kind) {
                            InstructionAnchor.KIND_STRING -> str = a.text
                            InstructionAnchor.KIND_NUMBER -> num = a.number
                            InstructionAnchor.KIND_CALL -> call = a.text
                            InstructionAnchor.KIND_FIELD_READ -> {
                                field = a.text
                                access = FieldAccess.READ
                            }
                            InstructionAnchor.KIND_FIELD_WRITE -> {
                                field = a.text
                                access = FieldAccess.WRITE
                            }
                            InstructionAnchor.KIND_FIELD_ANY -> {
                                field = a.text
                                access = FieldAccess.ANY
                            }
                        }
                    }
                    MethodInstruction(idx, op, str, num, call, field, access)
                }
            }
        }

    /** 按需计算签名，避免 200 万+方法在大包解析期常驻堆内存。 */
    override val signature: String get() = MethodView.signature(owner, name, params, returns)

    companion object {
        internal val EMPTY_OPS = ByteArray(0)

        fun signature(owner: String, name: String, params: List<String>, returns: String) = MethodView.signature(owner, name, params, returns)
    }
}

/** 轻量包前缀字典树：将 `classesInPackage(prefix)` 从全表 O(N) 线性扫描降至子树枚举。 */
private class PackageTrie {
    class Node {
        var children: HashMap<String, Node>? = null
        var direct: ArrayList<ClassInfo>? = null
    }

    private val root = Node()

    fun add(cls: ClassInfo) {
        val pkg = packageOf(cls.name)
        var node = root
        if (pkg.isNotEmpty()) {
            var start = 0
            while (true) {
                val dot = pkg.indexOf('.', start)
                val seg = if (dot < 0) pkg.substring(start) else pkg.substring(start, dot)
                val map = node.children ?: HashMap<String, Node>(4).also { node.children = it }
                node = map.getOrPut(seg) { Node() }
                if (dot < 0) break
                start = dot + 1
            }
        }
        val list = node.direct ?: ArrayList<ClassInfo>(4).also { node.direct = it }
        list += cls
    }

    fun classesUnder(prefix: String): Sequence<ClassInfo> {
        if (prefix.isEmpty()) return root.direct?.asSequence() ?: emptySequence()
        var node: Node? = root
        var start = 0
        while (node != null) {
            val dot = prefix.indexOf('.', start)
            val seg = if (dot < 0) prefix.substring(start) else prefix.substring(start, dot)
            node = node.children?.get(seg)
            if (dot < 0) break
            start = dot + 1
        }
        val target = node ?: return emptySequence()
        return sequence {
            val stack = ArrayDeque<Node>()
            stack.addLast(target)
            while (stack.isNotEmpty()) {
                val cur = stack.removeLast()
                cur.direct?.forEach { yield(it) }
                cur.children?.values?.forEach { stack.addLast(it) }
            }
        }
    }
}

/**
 * 桌面端完整内存索引（JVM 类型名写法 `a.b.C`、`int[]`）。
 *
 * v0.17.0 深度索引升级：
 *  - 完整提取非字符串注解值（Int/Long/Boolean/Enum/Type/Method/Array），解锁 Kotlin `@DebugMetadata` 与 `@Metadata`；
 *  - 提取 `FieldInfo.annotations` 与 `constantValue`；
 *  - 提取紧凑方法指令锚点流，原生支撑 ReVanced/Morphe 级 `InstructionStep`；
 *  - 惰性排序字符串数组，前缀查询从 O(N) 降至 O(log N + K)；
 *  - 惰性反向索引 `callersByCallee` 与 `methodsByFieldRef`；
 *  - 新增 `DexIndex.ofDexBytes(...)` 直接支持内存/脱壳 DEX 字节数组解析。
 */
class DexIndex private constructor(
    val classes: Map<String, ClassInfo>,
    /** 字符串常量 → 引用该字符串的方法列表。 */
    val methodsByString: Map<String, List<MethodInfo>>,
    override val dexSha256: String,
    private val classesByExactPackage: Map<String, List<ClassInfo>>,
    private val packageTrie: PackageTrie,
    private val subclassesBySuper: Map<String, List<ClassInfo>>,
    private val implementersByInterface: Map<String, List<ClassInfo>>,
    private val classesBySourceFile: Map<String, List<ClassInfo>>,
    /** 为 true 时表示仅加载了类/字段/方法签名、注解与字符串常量元数据，未加载调用/字段访问/操作码/指令锚点等方法体详情。 */
    val isMetadataOnly: Boolean = false,
) : SymbolSource, CandidateLookup {
    override fun contains(candidate: Resolved): Boolean = when (candidate) {
        is Resolved.Class -> candidate.name in classes
        is Resolved.Method -> classes[candidate.owner]?.methods?.any { m ->
            m.name == candidate.name && m.params == candidate.params && m.returns == candidate.returns
        } == true
        is Resolved.Field -> classes[candidate.owner]?.fields?.any { f ->
            f.name == candidate.name && f.type == candidate.type
        } == true
    }
    /** 惰性字典序字符串数组，将前缀查询复杂度由 O(N) 降至 O(log N + K)。 */
    private val sortedStrings: Array<String> by lazy(LazyThreadSafetyMode.PUBLICATION) {
        methodsByString.keys.toTypedArray().apply { sort() }
    }

    /** 惰性反向调用索引：被调方法签名 → 调用者方法列表（首次访问时单遍构建）。 */
    val callersByCallee: Map<String, List<MethodInfo>> by lazy(LazyThreadSafetyMode.PUBLICATION) {
        val map = HashMap<String, MutableList<MethodInfo>>(maxOf(16, classes.size))
        for (c in classes.values) {
            for (m in c.methods) {
                for (callee in m.calls) {
                    val list = map.getOrPut(callee) { ArrayList(2) }
                    list += m
                }
            }
        }
        map
    }

    /** 惰性反向字段引用索引：`owner#name` → 读写该字段的方法列表（首次访问时单遍构建）。 */
    val methodsByFieldRef: Map<String, List<MethodInfo>> by lazy(LazyThreadSafetyMode.PUBLICATION) {
        val map = HashMap<String, MutableList<MethodInfo>>(maxOf(16, classes.size))
        for (c in classes.values) {
            for (m in c.methods) {
                for (ref in m.fieldRefs) {
                    val list = map.getOrPut(ref) { ArrayList(2) }
                    list += m
                }
            }
        }
        map
    }

    /** 查询调用了 [methodSignature] 的所有方法（基于惰性反向索引 [callersByCallee]）。 */
    fun callersOf(methodSignature: String): List<MethodInfo> = callersByCallee[methodSignature].orEmpty()

    override fun callerSignaturesOf(calleeSignature: String, limit: Int): List<String> =
        if (limit <= 0) emptyList()
        else callersOf(calleeSignature).asSequence().map { it.signature }.distinct().sorted().take(limit).toList()

    /** 查询读写了字段 [fieldKey]（`owner#name`）的所有方法（基于惰性反向索引 [methodsByFieldRef]）。 */
    fun methodsTouchingField(fieldKey: String): List<MethodInfo> = methodsByFieldRef[fieldKey].orEmpty()

    fun classesIn(packagePrefix: String): Sequence<ClassInfo> = packageTrie.classesUnder(packagePrefix)

    override fun classByName(name: String): ClassView? = classes[name]

    override fun methodsUsingString(s: String): List<MethodView> = methodsByString[s].orEmpty()

    override fun methodsUsingStringPrefix(prefix: String): List<MethodView> {
        if (prefix.isEmpty()) return emptyList()
        val keys = sortedStrings
        if (keys.isEmpty()) return emptyList()
        val rawIdx = Arrays.binarySearch(keys, prefix)
        var i = if (rawIdx >= 0) rawIdx else -rawIdx - 1
        val seen = LinkedHashMap<String, MethodView>()
        while (i < keys.size && keys[i].startsWith(prefix)) {
            val ms = methodsByString[keys[i]].orEmpty()
            for (m in ms) {
                val _ = seen.putIfAbsent(m.signature, m)
            }
            i++
        }
        return seen.values.toList()
    }

    override fun methodsUsingStringContains(substring: String): List<MethodView> {
        if (substring.isEmpty()) return emptyList()
        val seen = LinkedHashMap<String, MethodView>()
        for ((k, ms) in methodsByString) {
            if (substring in k) {
                for (m in ms) {
                    val _ = seen.putIfAbsent(m.signature, m)
                }
            }
        }
        return seen.values.toList()
    }

    override fun classesInPackage(packagePrefix: String): Sequence<ClassView> = classesIn(packagePrefix)

    override fun classesInExactPackage(pkg: String): Sequence<ClassView> =
        classesByExactPackage[pkg]?.asSequence() ?: emptySequence()

    /** 直接继承自 [superName] 的类（O(1) 二级索引）。 */
    fun directSubclassesOf(superName: String): List<ClassInfo> = subclassesBySuper[superName].orEmpty()

    /** 直接实现 [interfaceName] 的类（O(1) 二级索引）。 */
    fun directImplementersOf(interfaceName: String): List<ClassInfo> = implementersByInterface[interfaceName].orEmpty()

    /** 按 `SourceFile` 属性查类（O(1) 二级索引）。 */
    fun classesWithSourceFile(sourceFile: String): List<ClassInfo> = classesBySourceFile[sourceFile].orEmpty()

    override fun candidateClasses(q: ClassQuery, typeName: (TypeRef) -> String): Sequence<ClassView> {
        var best: List<ClassInfo>? = null
        fun consider(list: List<ClassInfo>) {
            val current = best
            if (current == null || list.size < current.size) best = list
        }
        fun exactOrNull(ref: TypeRef): String? = when (ref) {
            TypeRef.Any, is TypeRef.OneOf, is TypeRef.SubtypeOf, is TypeRef.HierarchyOf -> null
            else -> typeName(ref)
        }
        q.superclass?.let(::exactOrNull)?.let { consider(subclassesBySuper[it].orEmpty()) }
        for (iface in q.interfaces) exactOrNull(iface)?.let { consider(implementersByInterface[it].orEmpty()) }
        q.sourceFile?.let { consider(classesBySourceFile[it].orEmpty()) }
        q.samePackageAs?.let(::exactOrNull)?.let { consider(classesByExactPackage[packageOf(it)].orEmpty()) }
        best?.let { return it.asSequence() }
        q.packagePrefix?.let { return classesIn(it) }
        return classes.values.asSequence()
    }

    override fun candidateMethodsInPackage(
        packagePrefix: String,
        q: MethodQuery,
        typeName: (TypeRef) -> String,
        calls: List<String>,
        fields: List<String>,
    ): Sequence<MethodView> = classesIn(packagePrefix).flatMap { it.methods.asSequence() }

    companion object {
        /** 手工构造的类组成的索引（解析器单测、合成场景用），与其他入口统一保持 `first-definition-wins` 语义。 */
        fun of(classes: List<ClassInfo>): DexIndex = assemble(classes, "")

        /**
         * 直接从内存 DEX 字节数组列表构建索引（支持脱壳/内存 dump DEX、动态加载 DEX 的离线验证），
         * 遵循 `first-definition-wins` 归并语义；未指定 [dexSha256] 时按与 `DexKitScan.ofDexBytes` 一致的算法计算 SHA-256。
         */
        fun ofDexBytes(dexes: List<ByteArray>, dexSha256: String? = null): DexIndex {
            require(dexes.isNotEmpty()) { "no dex" }
            val digest = dexSha256 ?: run {
                val md = MessageDigest.getInstance("SHA-256")
                dexes.forEach(md::update)
                Hex.of(md.digest())
            }
            val shards = dexes.map { bytes -> parseDexFile(DexBackedDexFile(Opcodes.getDefault(), bytes)) }
            val totalClasses = shards.sumOf { it.size }
            val classes = HashMap<String, ClassInfo>((totalClasses * 1.4f).toInt().coerceAtLeast(16))
            for (shard in shards) {
                for (info in shard) {
                    val _ = classes.putIfAbsent(info.name, info)
                }
            }
            return buildIndex(classes, digest)
        }

        /** 完整代码拆包用于桌面 diff；重复类仍由 base/最先来源定义。 */
        fun combine(sources: List<DexIndex>, identity: String): DexIndex {
            require(sources.isNotEmpty()) { "没有代码索引" }
            val classes = LinkedHashMap<String, ClassInfo>()
            sources.forEach { source ->
                source.classes.forEach { (name, info) ->
                    val _ = classes.putIfAbsent(name, info)
                }
            }
            return buildIndex(classes, identity, isMetadataOnly = sources.any { it.isMetadataOnly })
        }

        /** 拼装（索引记录读回来时用）：构建字符串反查表与轻量二级索引。 */
        internal fun assemble(classes: List<ClassInfo>, dexSha256: String, isMetadataOnly: Boolean = false): DexIndex {
            val map = HashMap<String, ClassInfo>((classes.size * 1.4f).toInt().coerceAtLeast(16))
            for (c in classes) {
                val _ = map.putIfAbsent(c.name, c)
            }
            return buildIndex(map, dexSha256, isMetadataOnly)
        }

        private fun buildIndex(
            classes: Map<String, ClassInfo>,
            dexSha256: String,
            isMetadataOnly: Boolean = false,
        ): DexIndex {
            val byString = HashMap<String, MutableList<MethodInfo>>(maxOf(16, classes.size * 2))
            val byExactPkg = HashMap<String, MutableList<ClassInfo>>(maxOf(16, classes.size / 8))
            val trie = PackageTrie()
            val bySuper = HashMap<String, MutableList<ClassInfo>>(maxOf(16, classes.size / 4))
            val byIface = HashMap<String, MutableList<ClassInfo>>(maxOf(16, classes.size / 8))
            val bySource = HashMap<String, MutableList<ClassInfo>>(maxOf(16, classes.size / 4))

            for (c in classes.values) {
                val pkg = packageOf(c.name)
                byExactPkg.getOrPut(pkg) { ArrayList(4) } += c
                trie.add(c)
                c.superName?.let { sup -> bySuper.getOrPut(sup) { ArrayList(4) } += c }
                for (iface in c.interfaces) byIface.getOrPut(iface) { ArrayList(4) } += c
                c.sourceFile?.let { sf -> bySource.getOrPut(sf) { ArrayList(2) } += c }
                for (m in c.methods) {
                    for (s in m.strings) byString.getOrPut(s) { ArrayList(2) } += m
                }
            }
            return DexIndex(classes, byString, dexSha256, byExactPkg, trie, bySuper, byIface, bySource, isMetadataOnly)
        }

        /**
         * 读一个 APK（或 .dex）的全部代码。先找索引记录（[IndexCache]，同样的代码只解析一次），没有再用 dexlib2 并行解析并写记录。
         * [cache] 为 false 时总是重新解析（不读也不写记录）。
         */
        fun load(apk: File, cache: Boolean = true): DexIndex {
            val digest = computeDigestOrNull(apk)
            return if (cache) loadWithIdentity(apk, digest) else parse(apk, digest, metadataOnly = false)
        }

        /** 调用方已经计算过实际 DEX 摘要；不再次读取 APK 求摘要（彻底消除冷解析重复算两次 DexDigest）。 */
        fun loadWithIdentity(apk: File, digest: String?): DexIndex {
            val key = digest?.let(IndexCache::keyForDigest)
            key?.let { IndexCache.read(it, digest) }?.let { return it }
            return parse(apk, digest, metadataOnly = false).also { index ->
                require(digest == null || index.dexSha256 == digest) { "索引与已核对的 DEX 身份不一致" }
                key?.let { IndexCache.write(it, index) }
            }
        }

        /**
         * 轻量元数据快速模式：仅加载类、字段、方法签名、注解与字符串常量，适用于库识别、包级扫描等无需方法体详情的场景。
         * - [cache] 为 true 且命中 v5 缓存时仅读取 Section 1 并返回 `isMetadataOnly = true`；
         * - 缓存未命中时解析并写入完整 v5 缓存，供后续完整与轻量查询共享复用；
         * - [cache] 为 false 时直接跳过方法体指令解析并返回 `isMetadataOnly = true`。
         */
        fun loadMetadataOnly(apk: File, cache: Boolean = true): DexIndex {
            val digest = computeDigestOrNull(apk)
            return if (cache) loadMetadataOnlyWithIdentity(apk, digest) else parse(apk, digest, metadataOnly = true)
        }

        /** 调用方已经计算过实际 DEX 摘要的轻量元数据加载入口（缓存命中直接读 v5 Section 1）。 */
        fun loadMetadataOnlyWithIdentity(apk: File, digest: String?): DexIndex {
            val key = digest?.let(IndexCache::keyForDigest)
            key?.let { IndexCache.readMetadataOnly(it, digest) }?.let { return it }
            return parse(apk, digest, metadataOnly = false).also { index ->
                require(digest == null || index.dexSha256 == digest) { "索引与已核对的 DEX 身份不一致" }
                key?.let { IndexCache.write(it, index) }
            }
        }

        private fun computeDigestOrNull(apk: File): String? = if (apk.extension.lowercase(Locale.ROOT) != "dex") {
            try {
                DexDigest.of(apk)
            } catch (e: CancellationException) {
                throw e
            } catch (e: VirtualMachineError) {
                throw e
            } catch (_: Exception) {
                null
            }
        } else {
            null
        }

        private fun parse(apk: File, knownDigest: String?, metadataOnly: Boolean = false): DexIndex {
            val isZip = apk.extension.lowercase(Locale.ROOT) != "dex" && isZipFile(apk)
            val shards: List<List<ClassInfo>>
            val digest: String
            if (isZip) {
                digest = knownDigest ?: DexDigest.of(apk)
                shards = ZipFile(apk).use { zip ->
                    val entries = zip.entries().asSequence()
                        .filter { it.name.matches(CLASSES_DEX) }
                        .sortedWith(compareBy({ it.name.length }, { it.name }))
                        .toList()
                    parseZipEntriesParallel(zip, entries, metadataOnly)
                }
            } else {
                val container = DexFileFactory.loadDexContainer(apk, Opcodes.getDefault())
                val entryNames = container.dexEntryNames.sortedWith(compareBy({ it.length }, { it }))
                shards = entryNames.map { entryName ->
                    val entry = container.getEntry(entryName) ?: throw IOException("找不到 DEX 条目 $entryName")
                    parseDexFile(entry.dexFile, metadataOnly)
                }
                digest = knownDigest ?: apk.inputStream().use { input ->
                    val md = MessageDigest.getInstance("SHA-256")
                    val buf = ByteArray(1 shl 16)
                    while (true) {
                        val n = input.read(buf)
                        if (n <= 0) break
                        md.update(buf, 0, n)
                    }
                    Hex.of(md.digest())
                }
            }

            val totalClasses = shards.sumOf { it.size }
            val classes = HashMap<String, ClassInfo>((totalClasses * 1.4f).toInt().coerceAtLeast(16))
            // 严格按 classes.dex, classes2.dex ... 顺序归并，保持 first-definition-wins 语义。
            for (shard in shards) {
                for (info in shard) {
                    val _ = classes.putIfAbsent(info.name, info)
                }
            }
            return buildIndex(classes, digest, isMetadataOnly = metadataOnly)
        }

        private fun isZipFile(file: File): Boolean = try {
            file.inputStream().use { input ->
                val sig = ByteArray(4)
                input.read(sig) == 4 && sig[0] == 0x50.toByte() && sig[1] == 0x4b.toByte()
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: VirtualMachineError) {
            throw e
        } catch (_: Exception) {
            false
        }

        internal const val MAX_DEX_ENTRY_BYTES = 128 * 1024 * 1024

        /** 有界读取 DEX 字节，防止恶意或损坏压缩条目触发 OOM。 */
        internal fun readBoundedBytes(input: InputStream, maxBytes: Int, label: String, declaredSize: Long = -1L): ByteArray {
            if (declaredSize > maxBytes.toLong()) {
                throw IOException("DEX 条目 $label 声明大小（$declaredSize 字节）超出上限（$maxBytes 字节）")
            }
            val initialCapacity = if (declaredSize in 1L..maxBytes.toLong()) {
                minOf(declaredSize.toInt(), 1 shl 20)
            } else {
                1 shl 16
            }
            val out = ByteArrayOutputStream(initialCapacity)
            val buf = ByteArray(1 shl 15)
            var total = 0L
            while (true) {
                val n = input.read(buf)
                if (n <= 0) break
                total += n
                if (total > maxBytes.toLong()) {
                    throw IOException("DEX 条目 $label 展开体积超出上限（$maxBytes 字节）")
                }
                out.write(buf, 0, n)
            }
            return out.toByteArray()
        }

        private fun parseZipEntriesParallel(zip: ZipFile, entries: List<ZipEntry>, metadataOnly: Boolean): List<List<ClassInfo>> {
            fun parseEntry(entry: ZipEntry): List<ClassInfo> {
                val input = zip.getInputStream(entry) ?: throw IOException("找不到 DEX 条目 ${entry.name}")
                val bytes = input.use { readBoundedBytes(it, MAX_DEX_ENTRY_BYTES, entry.name, entry.size) }
                return parseDexFile(DexBackedDexFile(Opcodes.getDefault(), bytes), metadataOnly)
            }
            if (entries.size <= 1) return entries.map(::parseEntry)
            val threads = minOf(entries.size, Runtime.getRuntime().availableProcessors().coerceIn(2, 8))
            val threadIndex = AtomicInteger(1)
            val pool = Executors.newFixedThreadPool(threads) { task ->
                Thread(task, "dex-parse-${threadIndex.getAndIncrement()}").apply { isDaemon = true }
            }
            return try {
                val tasks = entries.map { entry -> Callable { parseEntry(entry) } }
                pool.invokeAll(tasks).map { it.get() }
            } catch (e: InterruptedException) {
                Thread.currentThread().interrupt()
                throw e
            } catch (e: ExecutionException) {
                // 和单条目解析保持相同的异常类型及原始堆栈。
                throw e.cause ?: e
            } finally {
                val _ = pool.shutdownNow()
            }
        }

        private fun parseDexFile(dex: DexFile, metadataOnly: Boolean = false): List<ClassInfo> {
            val interner = HashMap<String, String>(4096)
            fun intern(s: String) = interner.getOrPut(s) { s }
            val out = ArrayList<ClassInfo>(dex.classes.size)
            for (def in dex.classes) {
                val name = intern(jvmName(def.type))
                val ifaces = if (def.interfaces.isEmpty()) emptyList() else def.interfaces.map { intern(jvmName(it)) }
                val annos = if (def.annotations.isEmpty()) emptyList() else def.annotations.map(::annotationText)
                val info = ClassInfo(
                    name,
                    def.superclass?.let { intern(jvmName(it)) },
                    ifaces,
                    def.accessFlags,
                    def.sourceFile?.takeIf { it.isNotEmpty() }?.let(::intern),
                    annos,
                )
                for (f in def.fields) {
                    val fAnnos = if (f.annotations.isEmpty()) emptyList() else f.annotations.map(::annotationText)
                    val constVal = f.initialValue?.let(::encoded)?.let(::intern)
                    info.fields += FieldInfo(name, intern(f.name), intern(jvmName(f.type)), f.accessFlags, fAnnos, constVal)
                }
                for (m in def.methods) {
                    var strings: HashSet<String>? = null
                    var orderedStrings: ArrayList<String>? = null
                    var calls: HashSet<String>? = null
                    var fieldRefs: HashSet<String>? = null
                    var fieldReads: HashSet<String>? = null
                    var fieldWrites: HashSet<String>? = null
                    var numbers: HashSet<Long>? = null
                    var ops: ByteBufferBuilder? = null
                    var anchors: ArrayList<InstructionAnchor>? = null
                    var opIndex = 0
                    if (metadataOnly) {
                        m.implementation?.instructions?.forEach { insn ->
                            if (insn is ReferenceInstruction) {
                                val ref = insn.reference
                                if (ref is StringReference) {
                                    (strings ?: HashSet<String>().also { strings = it }) += intern(ref.string)
                                }
                            }
                        }
                    } else {
                        m.implementation?.instructions?.forEach { insn ->
                            // switch / 数组的数据块（payload）和对齐用的 nop 不算指令（DexKit 把数据块报成 nop，两边都去掉）。
                            val op = insn.opcode.name
                            val isEffectiveOp = op != "nop" && !op.endsWith("-payload")
                            val curIdx = opIndex
                            if (isEffectiveOp) {
                                (ops ?: ByteBufferBuilder().also { ops = it }).add(OpcodeNames.id(op))
                                opIndex++
                            }
                            when (insn) {
                                is WideLiteralInstruction -> {
                                    val lit = insn.wideLiteral
                                    (numbers ?: HashSet<Long>().also { numbers = it }) += lit
                                    if (isEffectiveOp) {
                                        (anchors ?: ArrayList<InstructionAnchor>(4).also { anchors = it }) +=
                                            InstructionAnchor(curIdx, InstructionAnchor.KIND_NUMBER, number = lit)
                                    }
                                }
                                is NarrowLiteralInstruction -> {
                                    val lit = insn.narrowLiteral.toLong()
                                    (numbers ?: HashSet<Long>().also { numbers = it }) += lit
                                    if (isEffectiveOp) {
                                        (anchors ?: ArrayList<InstructionAnchor>(4).also { anchors = it }) +=
                                            InstructionAnchor(curIdx, InstructionAnchor.KIND_NUMBER, number = lit)
                                    }
                                }
                            }
                            if (insn is ReferenceInstruction) {
                                when (val ref = insn.reference) {
                                    is StringReference -> {
                                        val value = intern(ref.string)
                                        (strings ?: HashSet<String>().also { strings = it }) += value
                                        (orderedStrings ?: ArrayList<String>().also { orderedStrings = it }) += value
                                        if (isEffectiveOp) {
                                            (anchors ?: ArrayList<InstructionAnchor>(4).also { anchors = it }) +=
                                                InstructionAnchor(curIdx, InstructionAnchor.KIND_STRING, text = value)
                                        }
                                    }
                                    is MethodReference -> {
                                        val sig = intern(
                                            MethodInfo.signature(
                                                jvmName(ref.definingClass),
                                                ref.name,
                                                ref.parameterTypes.map { jvmName(it.toString()) },
                                                jvmName(ref.returnType),
                                            ),
                                        )
                                        (calls ?: HashSet<String>().also { calls = it }) += sig
                                        if (isEffectiveOp) {
                                            (anchors ?: ArrayList<InstructionAnchor>(4).also { anchors = it }) +=
                                                InstructionAnchor(curIdx, InstructionAnchor.KIND_CALL, text = sig)
                                        }
                                    }
                                    is FieldReference -> {
                                        val key = intern(jvmName(ref.definingClass) + "#" + ref.name)
                                        (fieldRefs ?: HashSet<String>().also { fieldRefs = it }) += key
                                        val kind: Byte = when {
                                            op.startsWith("iget") || op.startsWith("sget") -> {
                                                (fieldReads ?: HashSet<String>().also { fieldReads = it }) += key
                                                InstructionAnchor.KIND_FIELD_READ
                                            }
                                            op.startsWith("iput") || op.startsWith("sput") -> {
                                                (fieldWrites ?: HashSet<String>().also { fieldWrites = it }) += key
                                                InstructionAnchor.KIND_FIELD_WRITE
                                            }
                                            else -> {
                                                (fieldReads ?: HashSet<String>().also { fieldReads = it }) += key
                                                (fieldWrites ?: HashSet<String>().also { fieldWrites = it }) += key
                                                InstructionAnchor.KIND_FIELD_ANY
                                            }
                                        }
                                        if (isEffectiveOp) {
                                            (anchors ?: ArrayList<InstructionAnchor>(4).also { anchors = it }) +=
                                                InstructionAnchor(curIdx, kind, text = key)
                                        }
                                    }
                                }
                            }
                        }
                    }
                    val params = if (m.parameterTypes.isEmpty()) emptyList() else m.parameterTypes.map { intern(jvmName(it.toString())) }
                    val mAnnos = if (m.annotations.isEmpty()) emptyList() else m.annotations.map(::annotationText)
                    val sSet: Set<String> = strings ?: emptySet()
                    val oList: List<String> = orderedStrings ?: emptyList()
                    val fRefs: Set<String> = fieldRefs ?: emptySet()
                    val fReads: Set<String> = if (fRefs.isEmpty()) emptySet() else (fieldReads ?: emptySet())
                    val fWrites: Set<String> = if (fRefs.isEmpty()) emptySet() else (fieldWrites ?: emptySet())
                    info.methods += MethodInfo(
                        owner = name,
                        name = intern(m.name),
                        params = params,
                        returns = intern(jvmName(m.returnType)),
                        flags = m.accessFlags,
                        strings = sSet,
                        calls = calls ?: emptySet(),
                        fieldRefs = fRefs,
                        opcodeIds = ops?.toByteArray() ?: EMPTY_OPS_ARRAY,
                        numbers = numbers ?: emptySet(),
                        annotations = mAnnos,
                        orderedStrings = oList,
                        fieldReads = fReads,
                        fieldWrites = fWrites,
                        instructionAnchors = anchors ?: emptyList(),
                    )
                }
                out += info
            }
            return out
        }

        private class ByteBufferBuilder {
            private var buf = ByteArray(16)
            private var size = 0
            fun add(b: Byte) {
                if (size == buf.size) buf = buf.copyOf(buf.size * 2)
                buf[size++] = b
            }
            fun toByteArray(): ByteArray = if (size == buf.size) buf else buf.copyOf(size)
        }

        private val EMPTY_OPS_ARRAY = ByteArray(0)
        private val CLASSES_DEX = Regex("classes\\d*\\.dex")

        /** 完整提取注解编码值（支持 String/Int/Long/Short/Byte/Char/Float/Double/Boolean/Enum/Type/Method/Array，与 DexKit 完全一致）。 */
        private fun annotationText(a: Annotation): String =
            AnnotationText.of(jvmName(a.type), a.elements.mapNotNull { e -> encoded(e.value)?.let { e.name to it } })

        internal fun encoded(v: EncodedValue): String? = when (v) {
            is StringEncodedValue -> v.value
            is IntEncodedValue -> v.value.toString()
            is LongEncodedValue -> v.value.toString()
            is ShortEncodedValue -> v.value.toString()
            is ByteEncodedValue -> v.value.toString()
            is CharEncodedValue -> v.value.toString()
            is FloatEncodedValue -> v.value.toString()
            is DoubleEncodedValue -> v.value.toString()
            is BooleanEncodedValue -> v.value.toString()
            is TypeEncodedValue -> jvmName(v.value)
            is EnumEncodedValue -> "${jvmName(v.value.definingClass)}#${v.value.name}"
            is MethodEncodedValue -> MethodInfo.signature(
                jvmName(v.value.definingClass),
                v.value.name,
                v.value.parameterTypes.map { jvmName(it.toString()) },
                jvmName(v.value.returnType),
            )
            is AnnotationEncodedValue -> AnnotationText.of(
                jvmName(v.type),
                v.elements.mapNotNull { e -> encoded(e.value)?.let { e.name to it } },
            )
            is ArrayEncodedValue -> v.value.mapNotNull(::encoded).takeIf { it.isNotEmpty() }?.joinToString(",")
            else -> null
        }

        fun jvmName(descriptor: String): String {
            var dims = 0
            while (descriptor[dims] == '[') dims++
            val base = when (val c = descriptor[dims]) {
                'V' -> "void"; 'Z' -> "boolean"; 'B' -> "byte"; 'S' -> "short"; 'C' -> "char"
                'I' -> "int"; 'J' -> "long"; 'F' -> "float"; 'D' -> "double"
                'L' -> descriptor.substring(dims + 1, descriptor.length - 1).replace('/', '.')
                else -> error("bad descriptor $descriptor ($c)")
            }
            return base + "[]".repeat(dims)
        }
    }
}
