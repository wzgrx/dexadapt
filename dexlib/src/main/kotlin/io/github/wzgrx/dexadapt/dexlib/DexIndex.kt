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
import com.android.tools.smali.dexlib2.iface.value.ArrayEncodedValue
import com.android.tools.smali.dexlib2.iface.value.EncodedValue
import com.android.tools.smali.dexlib2.iface.value.StringEncodedValue
import io.github.wzgrx.dexadapt.ClassQuery
import io.github.wzgrx.dexadapt.Hex
import io.github.wzgrx.dexadapt.MethodQuery
import io.github.wzgrx.dexadapt.TypeRef
import io.github.wzgrx.dexadapt.resolve.AnnotationText
import io.github.wzgrx.dexadapt.resolve.ClassView
import io.github.wzgrx.dexadapt.resolve.DexDigest
import io.github.wzgrx.dexadapt.resolve.FieldView
import io.github.wzgrx.dexadapt.resolve.MethodView
import io.github.wzgrx.dexadapt.resolve.SymbolSource
import io.github.wzgrx.dexadapt.resolve.packageOf
import java.io.File
import java.io.IOException
import java.security.MessageDigest
import java.util.concurrent.Callable
import java.util.concurrent.ExecutionException
import java.util.concurrent.Executors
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

class FieldInfo(override val owner: String, override val name: String, override val type: String, override val flags: Int) : FieldView

class MethodInfo(
    override val owner: String,
    override val name: String,
    override val params: List<String>,
    override val returns: String,
    override val flags: Int,
    override val strings: Set<String>,
    /** Invoked methods as [signature] strings. */
    override val calls: Set<String>,
    /** Accessed fields as `owner#name`. */
    override val fieldRefs: Set<String>,
    /** 操作码（[OpcodeNames] 的下标），省内存。 */
    internal val opcodeIds: ByteArray = EMPTY_OPS,
    override val numbers: Set<Long> = emptySet(),
    override val annotations: List<String> = emptyList(),
    /** 桌面证据：保留const-string的加载顺序，避免把同集合的键/值调换误认为无变化。 */
    val orderedStrings: List<String> = if (strings.isEmpty()) emptyList() else strings.toList(),
    /** 读取（iget/sget）字段集合；未分离时默认与 [fieldRefs] 一致。 */
    override val fieldReads: Set<String> = fieldRefs,
    /** 写入（iput/sput）字段集合；未分离时默认与 [fieldRefs] 一致。 */
    override val fieldWrites: Set<String> = fieldRefs,
) : MethodView {
    override val opcodes: List<String> get() = if (opcodeIds.isEmpty()) emptyList() else opcodeIds.map { OpcodeNames.name(it) }

    /** 按需计算签名，避免 200 万+方法在大包解析期常驻堆内存。 */
    override val signature: String get() = MethodView.signature(owner, name, params, returns)

    companion object {
        private val EMPTY_OPS = ByteArray(0)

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
 * Everything the resolver needs from one APK, with JVM-style names (`a.b.C`, `int[]`): the full in-memory index used on the PC.
 *
 * v0.15.0 性能升级：
 *  - 多 DEX 并行解析并按 DEX 顺序归并（保持 first-definition-wins 语义），彻底消除重复 `DexDigest` 计算；
 *  - 内置轻量二级索引（精确包、包前缀 Trie、直接父类、直接接口、SourceFile），大幅降低大包查询延迟；
 *  - 紧凑空集合复写与惰性方法签名，显著降低大 APK 堆峰值。
 */
class DexIndex private constructor(
    val classes: Map<String, ClassInfo>,
    /** string literal → methods that load it */
    val methodsByString: Map<String, List<MethodInfo>>,
    override val dexSha256: String,
    private val classesByExactPackage: Map<String, List<ClassInfo>>,
    private val packageTrie: PackageTrie,
    private val subclassesBySuper: Map<String, List<ClassInfo>>,
    private val implementersByInterface: Map<String, List<ClassInfo>>,
    private val classesBySourceFile: Map<String, List<ClassInfo>>,
) : SymbolSource {
    fun classesIn(packagePrefix: String): Sequence<ClassInfo> = packageTrie.classesUnder(packagePrefix)

    override fun classByName(name: String): ClassView? = classes[name]

    override fun methodsUsingString(s: String): List<MethodView> = methodsByString[s].orEmpty()

    override fun methodsUsingStringPrefix(prefix: String): List<MethodView> {
        if (prefix.isEmpty()) return emptyList()
        val seen = LinkedHashMap<String, MethodView>()
        for ((k, ms) in methodsByString) {
            if (k.startsWith(prefix)) {
                for (m in ms) seen.putIfAbsent(m.signature, m)
            }
        }
        return seen.values.toList()
    }

    override fun methodsUsingStringContains(substring: String): List<MethodView> {
        if (substring.isEmpty()) return emptyList()
        val seen = LinkedHashMap<String, MethodView>()
        for ((k, ms) in methodsByString) {
            if (substring in k) {
                for (m in ms) seen.putIfAbsent(m.signature, m)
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
        q.superclass?.let { consider(subclassesBySuper[typeName(it)].orEmpty()) }
        for (iface in q.interfaces) consider(implementersByInterface[typeName(iface)].orEmpty())
        q.sourceFile?.let { consider(classesBySourceFile[it].orEmpty()) }
        q.samePackageAs?.let { consider(classesByExactPackage[packageOf(typeName(it))].orEmpty()) }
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
        /** 手工构造的类组成的索引（解析器单测、合成场景用）。 */
        fun of(classes: List<ClassInfo>): DexIndex = buildIndex(classes.associateByTo(HashMap(classes.size * 2)) { it.name }, "")

        /** 完整代码拆包用于桌面diff；重复类仍由base/最先来源定义。 */
        fun combine(sources: List<DexIndex>, identity: String): DexIndex {
            require(sources.isNotEmpty()) { "没有代码索引" }
            val classes = LinkedHashMap<String, ClassInfo>()
            sources.forEach { source -> source.classes.forEach { (name, info) -> classes.putIfAbsent(name, info) } }
            return buildIndex(classes, identity)
        }

        /** 拼装（索引记录读回来时用）：构建字符串反查表与轻量二级索引。 */
        internal fun assemble(classes: List<ClassInfo>, dexSha256: String): DexIndex {
            val map = HashMap<String, ClassInfo>((classes.size * 1.4f).toInt().coerceAtLeast(16))
            for (c in classes) map.putIfAbsent(c.name, c)
            return buildIndex(map, dexSha256)
        }

        private fun buildIndex(classes: Map<String, ClassInfo>, dexSha256: String): DexIndex {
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
            return DexIndex(classes, byString, dexSha256, byExactPkg, trie, bySuper, byIface, bySource)
        }

        /**
         * 读一个 APK（或 .dex）的全部代码。先找索引记录（[IndexCache]，同样的代码只解析一次），没有再用 dexlib2 并行解析并写记录。
         * [cache] 为 false 时总是重新解析（不读也不写记录）。
         */
        fun load(apk: File, cache: Boolean = true): DexIndex {
            val digest = if (apk.extension.lowercase() != "dex") runCatching { DexDigest.of(apk) }.getOrNull() else null
            return if (cache) loadWithIdentity(apk, digest) else parse(apk, digest)
        }

        /** 调用方已经计算过实际 DEX 摘要；不再次读取 APK 求摘要（彻底消除冷解析重复算两次 DexDigest）。 */
        fun loadWithIdentity(apk: File, digest: String?): DexIndex {
            val key = digest?.let(IndexCache::keyForDigest)
            key?.let { IndexCache.read(it, digest) }?.let { return it }
            return parse(apk, digest).also { index ->
                require(digest == null || index.dexSha256 == digest) { "索引与已核对的 DEX 身份不一致" }
                key?.let { IndexCache.write(it, index) }
            }
        }

        private fun parse(apk: File, knownDigest: String?): DexIndex {
            val isZip = apk.extension.lowercase() != "dex" && isZipFile(apk)
            val shards: List<List<ClassInfo>>
            val digest: String
            if (isZip) {
                digest = knownDigest ?: DexDigest.of(apk)
                shards = ZipFile(apk).use { zip ->
                    val entries = zip.entries().asSequence()
                        .filter { it.name.matches(CLASSES_DEX) }
                        .sortedWith(compareBy({ it.name.length }, { it.name }))
                        .toList()
                    parseZipEntriesParallel(zip, entries)
                }
            } else {
                val container = DexFileFactory.loadDexContainer(apk, Opcodes.getDefault())
                val entryNames = container.dexEntryNames.sortedWith(compareBy({ it.length }, { it }))
                shards = entryNames.map { entryName ->
                    val entry = container.getEntry(entryName) ?: throw IOException("找不到 DEX 条目 $entryName")
                    parseDexFile(entry.dexFile)
                }
                digest = knownDigest ?: Hex.of(MessageDigest.getInstance("SHA-256").digest(apk.readBytes()))
            }

            val totalClasses = shards.sumOf { it.size }
            val classes = HashMap<String, ClassInfo>((totalClasses * 1.4f).toInt().coerceAtLeast(16))
            // 严格按 classes.dex, classes2.dex ... 顺序归并，保持 first-definition-wins 语义。
            for (shard in shards) {
                for (info in shard) {
                    classes.putIfAbsent(info.name, info)
                }
            }
            return buildIndex(classes, digest)
        }

        private fun isZipFile(file: File): Boolean = runCatching {
            file.inputStream().use { input ->
                val sig = ByteArray(4)
                input.read(sig) == 4 && sig[0] == 0x50.toByte() && sig[1] == 0x4b.toByte()
            }
        }.getOrDefault(false)

        private fun parseZipEntriesParallel(zip: ZipFile, entries: List<ZipEntry>): List<List<ClassInfo>> {
            fun parseEntry(entry: ZipEntry): List<ClassInfo> {
                val input = zip.getInputStream(entry) ?: throw IOException("找不到 DEX 条目 ${entry.name}")
                val bytes = input.use { it.readBytes() }
                return parseDexFile(DexBackedDexFile(Opcodes.getDefault(), bytes))
            }
            if (entries.size <= 1) return entries.map(::parseEntry)
            val threads = minOf(entries.size, Runtime.getRuntime().availableProcessors().coerceIn(2, 8))
            val pool = Executors.newFixedThreadPool(threads) { task ->
                Thread(task, "dexadapt-dex-parse").apply { isDaemon = true }
            }
            return try {
                val tasks = entries.map { entry -> Callable { parseEntry(entry) } }
                pool.invokeAll(tasks).map { it.get() }
            } catch (e: ExecutionException) {
                // 和单条目解析保持相同的异常类型及原始堆栈。
                throw e.cause ?: e
            } finally {
                pool.shutdownNow()
            }
        }

        private fun parseDexFile(dex: DexFile): List<ClassInfo> {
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
                for (f in def.fields) info.fields += FieldInfo(name, intern(f.name), intern(jvmName(f.type)), f.accessFlags)
                for (m in def.methods) {
                    var strings: HashSet<String>? = null
                    var orderedStrings: ArrayList<String>? = null
                    var calls: HashSet<String>? = null
                    var fieldRefs: HashSet<String>? = null
                    var fieldReads: HashSet<String>? = null
                    var fieldWrites: HashSet<String>? = null
                    var numbers: HashSet<Long>? = null
                    var ops: ByteBufferBuilder? = null
                    m.implementation?.instructions?.forEach { insn ->
                        // switch / 数组的数据块（payload）和对齐用的 nop 不算指令（DexKit 把数据块报成 nop，两边都去掉）。
                        val op = insn.opcode.name
                        if (op != "nop" && !op.endsWith("-payload")) {
                            (ops ?: ByteBufferBuilder().also { ops = it }).add(OpcodeNames.id(op))
                        }
                        when (insn) {
                            is WideLiteralInstruction -> (numbers ?: HashSet<Long>().also { numbers = it }) += insn.wideLiteral
                            is NarrowLiteralInstruction -> (numbers ?: HashSet<Long>().also { numbers = it }) += insn.narrowLiteral.toLong()
                        }
                        if (insn is ReferenceInstruction) {
                            when (val ref = insn.reference) {
                                is StringReference -> {
                                    val value = intern(ref.string)
                                    (strings ?: HashSet<String>().also { strings = it }) += value
                                    (orderedStrings ?: ArrayList<String>().also { orderedStrings = it }) += value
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
                                }
                                is FieldReference -> {
                                    val key = intern(jvmName(ref.definingClass) + "#" + ref.name)
                                    (fieldRefs ?: HashSet<String>().also { fieldRefs = it }) += key
                                    when {
                                        op.startsWith("iget") || op.startsWith("sget") ->
                                            (fieldReads ?: HashSet<String>().also { fieldReads = it }) += key
                                        op.startsWith("iput") || op.startsWith("sput") ->
                                            (fieldWrites ?: HashSet<String>().also { fieldWrites = it }) += key
                                        else -> {
                                            (fieldReads ?: HashSet<String>().also { fieldReads = it }) += key
                                            (fieldWrites ?: HashSet<String>().also { fieldWrites = it }) += key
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
                        name,
                        intern(m.name),
                        params,
                        intern(jvmName(m.returnType)),
                        m.accessFlags,
                        sSet,
                        calls ?: emptySet(),
                        fRefs,
                        ops?.toByteArray() ?: EMPTY_OPS_ARRAY,
                        numbers ?: emptySet(),
                        mAnnos,
                        oList,
                        fReads,
                        fWrites,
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

        /** 注解写成 [AnnotationText]：只保留字符串值（含字符串数组），和 DexKit 那边一致。 */
        private val CLASSES_DEX = Regex("classes\\d*\\.dex")

        private fun annotationText(a: Annotation): String =
            AnnotationText.of(jvmName(a.type), a.elements.mapNotNull { e -> encoded(e.value)?.let { e.name to it } })

        private fun encoded(v: EncodedValue): String? = when (v) {
            is StringEncodedValue -> v.value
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
