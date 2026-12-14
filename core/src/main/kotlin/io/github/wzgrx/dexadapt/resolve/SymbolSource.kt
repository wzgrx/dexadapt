package io.github.wzgrx.dexadapt.resolve

import io.github.wzgrx.dexadapt.ClassQuery
import io.github.wzgrx.dexadapt.FieldAccess
import io.github.wzgrx.dexadapt.MethodQuery
import io.github.wzgrx.dexadapt.TypeRef
import java.io.File
import java.security.MessageDigest
import java.util.zip.ZipFile

/**
 * 提取 JVM 类名的包名；默认包（无 `.`）正确返回空串 `""` 而非类名自身。
 */
fun packageOf(className: String): String = className.substringBeforeLast('.', "")

/**
 * 批量预取计划：解析开始前一次性告知数据源所有查询会用到的精确串、类级串、前缀串与子串，
 * 供 DexKit 等原生数据源批量扫一遍 DEX 缓存，消除逐条 JNI 往返。
 */
data class PrefetchPlan(
    /** 方法级精确字符串集合。 */
    val exactStrings: Set<String> = emptySet(),
    /** 类级精确字符串集合（DexKit 可走 `batchFindClassUsingStrings`）。 */
    val classExactStrings: Set<String> = emptySet(),
    /** 前缀匹配字符串集合（DexKit 可走 `StringMatchType.StartsWith` 批查）。 */
    val prefixStrings: Set<String> = emptySet(),
    /** 子串匹配字符串集合（DexKit 可走 `StringMatchType.Contains` 批查）。 */
    val containsStrings: Set<String> = emptySet(),
) {
    val isEmpty: Boolean
        get() = exactStrings.isEmpty() && classExactStrings.isEmpty() && prefixStrings.isEmpty() && containsStrings.isEmpty()
}

/**
 * 方法体的紧凑指令流节点（服务 [io.github.wzgrx.dexadapt.InstructionStep] 顺序与距离窗口匹配）。
 * [index] 为去除 nop 与 payload 数据块后的线性指令位置，与 [MethodView.opcodes] 下标一一对应。
 */
data class MethodInstruction(
    val index: Int,
    val opcode: String,
    val string: String? = null,
    val number: Long? = null,
    val call: String? = null,
    val field: String? = null,
    val fieldAccess: FieldAccess? = null,
)

/**
 * [SymbolResolver] 看到的一个宿主 APK。有两种主实现：电脑上的 dexlib2 全量索引（dexadapt-dexlib 的 DexIndex，
 * 生成内置符号表），手机上的 DexKit 按需查询（dexadapt-dexkit 的 DexKitSource，给没适配的新版本现场生成符号表）。
 * 两边用同一个 [SymbolResolver]，匹配语义一致；数据源只负责“给出候选”，是否匹配由解析器逐条核对。
 * 类型名一律是 JVM 写法（`a.b.C`、`int[]`），构造方法叫 `<init>`。
 */
interface SymbolSource {
    /** 所有 classes*.dex 按文件名顺序拼起来的 SHA-256（符号表记下它，用来认出是不是同一份代码）。 */
    val dexSha256: String

    fun classByName(name: String): ClassView?

    /** 方法体里加载了字符串 [s]（完全相等）的方法。 */
    fun methodsUsingString(s: String): List<MethodView>

    /** 方法体里加载了以 [prefix] 开头字符串的方法；数据源不支持快速前缀索引时返回 null，由解析器回退过滤。 */
    fun methodsUsingStringPrefix(prefix: String): List<MethodView>? = null

    /** 方法体里加载了包含 [substring] 子串字符串的方法；数据源不支持快速子串索引时返回 null，由解析器回退过滤。 */
    fun methodsUsingStringContains(substring: String): List<MethodView>? = null

    /**
     * 类内方法加载了字符串 [s]（完全相等）的候选类；数据源不支持直接类级字符串索引时返回 null，
     * 解析器自动回退到 [methodsUsingString] 反查所属类。
     */
    fun classesUsingString(s: String): List<ClassView>? = null

    /** [packagePrefix] 包及其子包里的类。 */
    fun classesInPackage(packagePrefix: String): Sequence<ClassView>

    /** 正好在 [pkg] 包里（不含子包；默认包传 `""`）的类。 */
    fun classesInExactPackage(pkg: String): Sequence<ClassView>

    /**
     * 类查询既没有类名、字符串、同包类可以起手时的候选。默认是全部类（电脑上的全量索引）；
     * DexKit 把能下推的条件（包、父类、字段、方法形状）交给原生过滤，避免在手机上枚举二十多万个类。
     * 返回的只是候选，解析器还会逐条核对 [q] 的全部条件。
     */
    fun candidateClasses(q: ClassQuery, typeName: (TypeRef) -> String): Sequence<ClassView>

    /** 方法查询只给了包名时的候选（同上，DexKit 会下推名字、参数、返回值、调用和字段条件）。 */
    fun candidateMethodsInPackage(packagePrefix: String, q: MethodQuery, typeName: (TypeRef) -> String, calls: List<String>, fields: List<String>): Sequence<MethodView> =
        classesInPackage(packagePrefix).flatMap { it.methods.asSequence() }

    /**
     * 增强版包内方法候选入口（向后兼容默认委派给 5 参 [candidateMethodsInPackage]）：
     * 额外提供分离的 [readFields]/[writeFields]（支持 `UsingType.Read|Write`）、[excludeCalls] 与 [callers]。
     */
    fun candidateMethodsInPackage(
        packagePrefix: String,
        q: MethodQuery,
        typeName: (TypeRef) -> String,
        calls: List<String>,
        fields: List<String>,
        readFields: List<String>,
        writeFields: List<String>,
        excludeCalls: List<String>,
        callers: List<String>,
    ): Sequence<MethodView> =
        candidateMethodsInPackage(packagePrefix, q, typeName, calls, (fields + readFields + writeFields).distinct())

    /**
     * 解析开始前告诉数据源会用到哪些精确字符串（保留旧接口 100% 向后兼容）。
     */
    fun prefetchStrings(strings: Collection<String>) {}

    /**
     * 批量预取结构化计划（精确方法串、类级串、前缀串、子串）。
     * 返回 `true` 表示本数据源已原生处理该计划（如 `DexKitSource`）；
     * 默认返回 `false`，由调用方自动回退至 [prefetchStrings]（兼容 Kotlin `by` 委托包装类）。
     */
    fun prefetch(plan: PrefetchPlan): Boolean = false

    /**
     * 按资源类型与名称查询 Android 资源整型 ID（如 `resourceId("id", "feed_ad_tag")` → `0x7f0a1234`）。
     * 未接入 ARSC 解析的数据源默认返回 null。
     */
    fun resourceId(type: String, name: String): Int? = null

    /**
     * 查询直接调用了目标方法签名 [calleeSignature] 的调用者方法签名列表（最多返回 [limit] 条）。
     * 具备反向调用索引的数据源（如桌面 `DexIndex`）可覆写此方法，服务 ART 15–17 反优化调用者推导。
     */
    fun callerSignaturesOf(calleeSignature: String, limit: Int = 16): List<String> = emptyList()

    // ---- v0.17.0 默认继承链与引用解析工具（限深 64 防环） ----

    /** 从 [className] 出发沿 `superName` 向上遍历继承链（含自身，限深 [maxDepth] 防环）。 */
    fun hierarchy(className: String, maxDepth: Int = 64): List<ClassView> {
        val limit = maxDepth.coerceAtLeast(1)
        val out = ArrayList<ClassView>()
        val seen = HashSet<String>()
        var cur: String? = className
        while (cur != null && seen.size < limit && seen.add(cur)) {
            val view = classByName(cur) ?: break
            out += view
            cur = view.superName
        }
        return out
    }

    /** 判断 [className] 是否直接或间接继承/实现了 [ancestor]（BFS 限深 [maxDepth] 防环）。 */
    fun hasAncestor(className: String, ancestor: String, maxDepth: Int = 64): Boolean {
        if (className == ancestor) return true
        val limit = maxDepth.coerceAtLeast(1)
        val visited = HashSet<String>()
        val queue = ArrayDeque<Pair<String, Int>>()
        queue.addLast(className to 0)
        while (queue.isNotEmpty()) {
            val (cur, depth) = queue.removeFirst()
            if (depth >= limit || !visited.add(cur)) continue
            val view = classByName(cur) ?: continue
            if (view.superName == ancestor || ancestor in view.interfaces) return true
            val nextDepth = depth + 1
            if (nextDepth < limit) {
                view.superName?.let { queue.addLast(it to nextDepth) }
                for (iface in view.interfaces) queue.addLast(iface to nextDepth)
            }
        }
        return false
    }

    /** 沿 [className] 继承链查找满足 [predicate] 的所有方法（保留子类优先顺序）。 */
    fun findMethodInHierarchy(
        className: String,
        maxDepth: Int = 64,
        predicate: (MethodView) -> Boolean,
    ): List<MethodView> {
        val out = ArrayList<MethodView>()
        for (cls in hierarchy(className, maxDepth)) {
            for (m in cls.methods) {
                if (predicate(m)) out += m
            }
        }
        return out
    }

    /** 沿 [className] 继承链查找满足 [predicate] 的所有字段（保留子类优先顺序）。 */
    fun findFieldInHierarchy(
        className: String,
        maxDepth: Int = 64,
        predicate: (FieldView) -> Boolean,
    ): List<FieldView> {
        val out = ArrayList<FieldView>()
        for (cls in hierarchy(className, maxDepth)) {
            for (f in cls.fields) {
                if (predicate(f)) out += f
            }
        }
        return out
    }

    /** 按结构化 [CallRef] 解析目标方法（构造方法不向父类查找；普通方法支持沿继承链向上解析）。 */
    fun resolve(callRef: CallRef, maxDepth: Int = 64): MethodView? {
        if (callRef.isConstructor || callRef.isStaticInitializer) {
            return classByName(callRef.owner)?.methods?.firstOrNull {
                it.name == callRef.name && it.params == callRef.params && it.returns == callRef.returns
            }
        }
        for (cls in hierarchy(callRef.owner, maxDepth)) {
            val hit = cls.methods.firstOrNull {
                it.name == callRef.name && it.params == callRef.params && it.returns == callRef.returns
            }
            if (hit != null) return hit
        }
        return null
    }

    /** 按结构化 [FieldRef] 解析目标字段（支持沿继承链向上查找）。 */
    fun resolve(fieldRef: FieldRef, maxDepth: Int = 64): FieldView? {
        for (cls in hierarchy(fieldRef.owner, maxDepth)) {
            val hit = cls.fields.firstOrNull { it.name == fieldRef.name }
            if (hit != null) return hit
        }
        return null
    }
}

/**
 * 几个 APK 合成一个数据源（宿主装成 base.apk + 带代码的拆分包时）：按顺序找类，先找到的为准（和类加载器一样，
 * base.apk 在最前面）；按字符串、按包找的结果合并。
 *
 * [dexSha256] 自动聚合所有带代码 split 的复合指纹（[DexDigest.combine]），不再只取第一个 base.apk。
 */
class MultiSource(
    private val sources: List<SymbolSource>,
    private val explicitDexSha256: String? = null,
) : SymbolSource {
    init {
        require(sources.isNotEmpty()) { "no sources" }
    }

    override val dexSha256: String by lazy {
        explicitDexSha256?.takeIf { it.isNotEmpty() } ?: run {
            val digests = sources.map { it.dexSha256 }.filter { it.isNotEmpty() }
            if (digests.isEmpty()) sources.first().dexSha256 else DexDigest.combine(digests)
        }
    }

    override fun classByName(name: String): ClassView? = sources.firstNotNullOfOrNull { it.classByName(name) }

    override fun methodsUsingString(s: String): List<MethodView> =
        sources.flatMap { src -> src.methodsUsingString(s).filter { definedIn(src, it.owner) } }

    override fun classesUsingString(s: String): List<ClassView>? {
        val parts = sources.map { src ->
            val found = src.classesUsingString(s) ?: return null
            found.filter { definedIn(src, it.name) }
        }
        return parts.flatten()
    }

    override fun methodsUsingStringPrefix(prefix: String): List<MethodView>? {
        val parts = sources.map { src ->
            val found = src.methodsUsingStringPrefix(prefix) ?: return null
            found.filter { definedIn(src, it.owner) }
        }
        return parts.flatten()
    }

    override fun methodsUsingStringContains(substring: String): List<MethodView>? {
        val parts = sources.map { src ->
            val found = src.methodsUsingStringContains(substring) ?: return null
            found.filter { definedIn(src, it.owner) }
        }
        return parts.flatten()
    }

    override fun classesInPackage(packagePrefix: String): Sequence<ClassView> = merged { it.classesInPackage(packagePrefix) }

    override fun classesInExactPackage(pkg: String): Sequence<ClassView> = merged { it.classesInExactPackage(pkg) }

    override fun candidateClasses(q: ClassQuery, typeName: (TypeRef) -> String): Sequence<ClassView> = merged { it.candidateClasses(q, typeName) }

    override fun candidateMethodsInPackage(packagePrefix: String, q: MethodQuery, typeName: (TypeRef) -> String, calls: List<String>, fields: List<String>): Sequence<MethodView> =
        sources.asSequence().flatMap { src -> src.candidateMethodsInPackage(packagePrefix, q, typeName, calls, fields).filter { definedIn(src, it.owner) } }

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
    ): Sequence<MethodView> =
        sources.asSequence().flatMap { src ->
            src.candidateMethodsInPackage(packagePrefix, q, typeName, calls, fields, readFields, writeFields, excludeCalls, callers)
                .filter { definedIn(src, it.owner) }
        }

    override fun prefetchStrings(strings: Collection<String>) = sources.forEach { it.prefetchStrings(strings) }

    override fun prefetch(plan: PrefetchPlan): Boolean {
        val fallback by lazy { plan.exactStrings + plan.classExactStrings }
        sources.forEach { src ->
            if (!src.prefetch(plan) && fallback.isNotEmpty()) {
                src.prefetchStrings(fallback)
            }
        }
        return true
    }

    override fun resourceId(type: String, name: String): Int? = sources.firstNotNullOfOrNull { it.resourceId(type, name) }

    override fun callerSignaturesOf(calleeSignature: String, limit: Int): List<String> {
        if (limit <= 0) return emptyList()
        val out = LinkedHashSet<String>()
        for (src in sources) {
            for (sig in src.callerSignaturesOf(calleeSignature, limit)) {
                val owner = sig.substringBefore('#')
                if (definedIn(src, owner)) {
                    val _ = out.add(sig)
                    if (out.size >= limit) return out.toList()
                }
            }
        }
        return out.toList()
    }

    /** 同名类只认最先定义它的来源里的那个（后面拆分包里的同名类不会被加载）。 */
    private fun merged(each: (SymbolSource) -> Sequence<ClassView>): Sequence<ClassView> =
        sources.asSequence().flatMap { src -> each(src).filter { definedIn(src, it.name) } }

    private fun definedIn(src: SymbolSource, className: String): Boolean =
        sources.size == 1 || sources.firstOrNull { it.classByName(className) != null }.let { it == null || it === src }
}

interface ClassView {
    val name: String
    val superName: String?
    val interfaces: List<String>
    val flags: Int
    val fields: List<FieldView>
    val methods: List<MethodView>
    /** `SourceFile` 属性（没有为 null）。 */
    val sourceFile: String? get() = null
    /** 类上的注解，每个写成 [AnnotationText] 的样子。 */
    val annotations: List<String> get() = emptyList()
    val isInterface: Boolean get() = flags and AccessFlag.INTERFACE != 0
    val isAbstract: Boolean get() = flags and AccessFlag.ABSTRACT != 0
}

interface FieldView {
    val owner: String
    val name: String
    val type: String
    val flags: Int
    /** 字段上的注解，每个写成 [AnnotationText] 的样子（默认空，兼容外部实现）。 */
    val annotations: List<String> get() = emptyList()
    /** 静态常量字段的编码初始值字符串表示（如 `const val`，默认 null）。 */
    val constantValue: String? get() = null
    val isStatic: Boolean get() = flags and AccessFlag.STATIC != 0
}

interface MethodView {
    val owner: String
    val name: String
    val params: List<String>
    val returns: String
    val flags: Int
    /** 方法体加载的字符串常量。 */
    val strings: Set<String>
    /** 调用到的方法，写成 [signature]。 */
    val calls: Set<String>
    /** 读写到的字段，写成 `owner#name`。 */
    val fieldRefs: Set<String>
    /** 读取（iget/sget）到的字段，写成 `owner#name`；数据源未分离读写时回退为 [fieldRefs]。 */
    val fieldReads: Set<String> get() = fieldRefs
    /** 写入（iput/sput）到的字段，写成 `owner#name`；数据源未分离读写时回退为 [fieldRefs]。 */
    val fieldWrites: Set<String> get() = fieldRefs
    /** 方法体的操作码，按出现顺序，写成 smali 名字（`const-string`、`invoke-virtual`……）。 */
    val opcodes: List<String> get() = emptyList()
    /** 带操作数锚点的紧凑指令流（服务 [io.github.wzgrx.dexadapt.InstructionStep]；数据源不支持时为空）。 */
    val instructions: List<MethodInstruction> get() = emptyList()
    /** 方法体里的数字常量（整数按有符号值，浮点数按位）。 */
    val numbers: Set<Long> get() = emptySet()
    /** 方法上的注解，每个写成 [AnnotationText] 的样子。 */
    val annotations: List<String> get() = emptyList()
    val isStatic: Boolean get() = flags and AccessFlag.STATIC != 0
    val signature: String get() = signature(owner, name, params, returns)

    companion object {
        fun signature(owner: String, name: String, params: List<String>, returns: String) =
            "$owner#$name(${params.joinToString(",")})$returns"
    }
}

/** 注解在两个数据源里的统一写法：`类型名 名字=值 名字=值`，编码值按统一格式序列化，数组用逗号连起来。 */
object AnnotationText {
    fun of(type: String, elements: List<Pair<String, String>>): String =
        (listOf(type) + elements.map { (k, v) -> "$k=$v" }).joinToString(" ")
}

/** dex 访问标志位（和 dexlib2 AccessFlags、DexKit getAccessFlags 同值）。 */
object AccessFlag {
    const val PUBLIC = 0x1
    const val PRIVATE = 0x2
    const val PROTECTED = 0x4
    const val STATIC = 0x8
    const val FINAL = 0x10
    const val SYNCHRONIZED = 0x20
    /** 编译器生成的桥接方法（如泛型擦除后的 `invoke(Object)`）。 */
    const val BRIDGE = 0x40
    const val VARARGS = 0x80
    const val NATIVE = 0x100
    const val INTERFACE = 0x200
    const val ABSTRACT = 0x400
    const val STRICT = 0x800
    /** 编译器合成的成员（`$default`、`access$`、lambda 体等）。 */
    const val SYNTHETIC = 0x1000
    const val ANNOTATION = 0x2000
    const val ENUM = 0x4000
    const val CONSTRUCTOR = 0x10000
    const val DECLARED_SYNCHRONIZED = 0x20000
}

object DexDigest {
    private val dexName = Regex("classes\\d*\\.dex")

    /** 资源拆包不参与代码摘要；顺序与类加载优先级一致。单代码 APK 沿用原摘要。 */
    fun of(apks: List<File>): String = of(apks, io.github.wzgrx.dexadapt.ScanTiming.NONE)

    fun of(apks: List<File>, timing: io.github.wzgrx.dexadapt.ScanTiming): String =
        combine(apks.filter(::hasCode).map { of(it, timing) })

    fun hasCode(apk: File): Boolean = ZipFile(apk).use { zip ->
        zip.entries().asSequence().any { it.name.matches(dexName) }
    }

    fun combine(digests: List<String>): String {
        require(digests.isNotEmpty()) { "安装包没有DEX代码" }
        if (digests.size == 1) return digests.single()
        val text = "dex-set-v1\n" + digests.joinToString("\n")
        return io.github.wzgrx.dexadapt.Hex.of(MessageDigest.getInstance("SHA-256").digest(text.toByteArray(Charsets.UTF_8)))
    }

    /** [apk] 里 classes*.dex 按文件名（先长度后字典序）拼起来的 SHA-256，和内置符号表的 dexSha256 同一算法。 */
    fun of(apk: File): String = of(apk, io.github.wzgrx.dexadapt.ScanTiming.NONE)

    fun of(apk: File, timing: io.github.wzgrx.dexadapt.ScanTiming): String {
        var readNanos = 0L
        var readCpu = 0L
        var shaNanos = 0L
        var shaCpu = 0L
        val cpuAvailable = timing.cpu() != null
        val digest = MessageDigest.getInstance("SHA-256")
        val openStart = timing.now()
        val openCpu = timing.cpu()
        ZipFile(apk).use { zip ->
            timing.record("zip_open", timing.now() - openStart, openCpu?.let { before -> timing.cpu()?.minus(before) })
            val entries = timing.measure("dex_entry_enumerate") {
                zip.entries().asSequence().filter { it.name.matches(dexName) }
                    .sortedWith(compareBy({ it.name.length }, { it.name })).toList()
            }
            val buf = ByteArray(1 shl 16)
            entries.forEach { e ->
                zip.getInputStream(e).use { input ->
                    while (true) {
                        val r = timing.now(); val rc = timing.cpu()
                        val n = input.read(buf)
                        readNanos += timing.now() - r
                        if (rc != null) readCpu += (timing.cpu() ?: rc) - rc
                        if (n < 0) break
                        val h = timing.now(); val hc = timing.cpu()
                        digest.update(buf, 0, n)
                        shaNanos += timing.now() - h
                        if (hc != null) shaCpu += (timing.cpu() ?: hc) - hc
                    }
                }
            }
        }
        val result = io.github.wzgrx.dexadapt.Hex.of(digest.digest())
        timing.record("zip_read_inflate", readNanos, if (cpuAvailable) readCpu else null)
        timing.record("sha256_update", shaNanos, if (cpuAvailable) shaCpu else null)
        return result
    }
}
