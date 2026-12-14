package io.github.wzgrx.dexadapt.dexlib

import io.github.wzgrx.dexadapt.io.AtomicFiles
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.ByteArrayInputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.InputStream
import java.nio.file.Files
import java.security.DigestOutputStream
import java.security.MessageDigest
import java.util.concurrent.CancellationException
import java.util.zip.ZipFile

/**
 * APK 索引记录文件（设计 11.2 第 4 点）：每个 APK 只用 dexlib2 解析一次，结果写成紧凑的二进制记录，
 * 之后 matrix、diff、suggest、audit 直接读记录。按 APK 里 `classes*.dex` 的实际内容摘要认，
 * 同样的代码换了路径、改了名也能命中；索引的内容或格式变了加 [FORMAT]。
 *
 * v0.18.0（FORMAT 5）两段式单遍流式布局：
 *  - Header（`MAGIC`, `FORMAT = 5`, `dexSha256`）+ Section 1（元数据字符串池、`ClassInfo`、字段、方法签名/标志/参数/返回/注解/`MethodInfo.strings`）+ 32 字节 `section1Sha256`；
 *  - Section 2（增量方法体字符串池、OpCode 表、与 Section 1 严格同序的每方法详情：`calls`, `fieldRefs`, `fieldReads`, `fieldWrites`, `opcodeIds`, `numbers`, `orderedStrings`, `instructionAnchors`）+ 32 字节 `section2Sha256`（链式先喂入 `section1Sha256` 再喂入 Section 2 全部字节）；
 *  - [readMetadataOnly] 读完 Section 1 并校验 `section1Sha256` 后立即关闭流，完全跳过 Section 2 磁盘读取与方法体对象分配；
 *  - 发布前先校验单条记录长度是否超出 [maxBytes] 预算，避免单条超大索引清空其他有效缓存；旧 v1~v4 文件自动淘汰清理。
 */
internal object IndexCache {
    /** 记录格式和索引内容的版本：v5 升级为两段式单遍流式布局与分段 SHA-256 校验，旧 v3/v4 记录自动淘汰。 */
    internal const val FORMAT = 5
    private const val MAGIC = 0x44584149 // "DXAI"
    private const val STREAM_BUF = 1 shl 16
    // 即使缓存文件本身很大，也限制单个数组的元素数。超限记录按未命中处理。
    private const val MAX_ARRAY_LENGTH = 1 shl 24
    private const val DEFAULT_ENTRIES = 64
    private const val DEFAULT_BYTES = 4L * 1024 * 1024 * 1024
    private val LEGACY_VERSION_FILE = Regex("^v[1-4]-.*\\.dxi$")
    private val maxEntries get() = System.getProperty("dexadapt.cache.maxEntries")?.toIntOrNull()?.takeIf { it > 0 }
        ?: System.getenv("DEXADAPT_CACHE_MAX_ENTRIES")?.toIntOrNull()?.takeIf { it > 0 } ?: DEFAULT_ENTRIES
    private val maxBytes get() = System.getProperty("dexadapt.cache.maxBytes")?.toLongOrNull()?.takeIf { it > 0 }
        ?: System.getenv("DEXADAPT_CACHE_MAX_BYTES")?.toLongOrNull()?.takeIf { it > 0 } ?: DEFAULT_BYTES

    /** 仅用于单测注入缓存读取期故障（如验证 `OutOfMemoryError` 原样透传且不删缓存），生产恒为 null。 */
    @Volatile
    internal var readHookForTest: ((File) -> Unit)? = null

    private val dir: File? get() {
        val env = System.getProperty("dexadapt.cache.dir") ?: System.getenv("DEXADAPT_CACHE")
        if (env == "off") return null
        return File(env?.takeIf { it.isNotBlank() } ?: (System.getProperty("user.home") + "/.cache/dexadapt/index"))
    }

    /** CRC 只用于 ZIP 本身；缓存身份必须是实际 DEX 内容摘要，改名/重签不会误失效。 */
    fun key(apk: File, classesDex: Regex): String? = try {
        ZipFile(apk).use { zip ->
            if (zip.entries().asSequence().none { it.name.matches(classesDex) }) return null
        }
        keyForDigest(io.github.wzgrx.dexadapt.resolve.DexDigest.of(apk))
    } catch (e: CancellationException) {
        throw e
    } catch (e: VirtualMachineError) {
        throw e
    } catch (_: Exception) {
        null
    }

    fun keyForDigest(digest: String): String = "v$FORMAT-$digest"

    /** 仅读取 Section 1 元数据并校验 `section1Sha256`，完全跳过 Section 2 方法体。 */
    fun readMetadataOnly(key: String, expectedDigest: String? = null): DexIndex? =
        read(key, expectedDigest, metadataOnly = true)

    /**
     * 单遍流式读取 v5 缓存：
     * - [metadataOnly] 为 true 时仅消费并校验 Section 1（含 32 字节 `section1Sha256`）后立即关闭流返回；
     * - [metadataOnly] 为 false 时顺序读取 Section 1 + Section 2 并逐段核对 `section1Sha256` 与链式 `section2Sha256`。
     */
    fun read(key: String, expectedDigest: String? = null, metadataOnly: Boolean = false): DexIndex? {
        val f = File(dir ?: return null, "$key.dxi")
        // 拒绝符号链接，防止经缓存路径读取或删改目标外文件
        if (Files.isSymbolicLink(f.toPath()) || !f.isFile) return null
        val result = try {
            readHookForTest?.invoke(f)
            FileInputStream(f).use { raw ->
                val length = raw.channel.size()
                check(length > 64L && length <= maxBytes) { "索引记录长度异常" }
                val buffered = BufferedInputStream(raw, STREAM_BUF)
                val sha1 = MessageDigest.getInstance("SHA-256")
                // 预留两段各 32 字节摘要尾部，防止异常超大计数绕过边界检查
                val metered = MeteredDigestInputStream(buffered, remaining = length - 64L, digest = sha1)
                val input = DataInputStream(metered)
                readV5(input, metered, buffered, sha1, expectedDigest, metadataOnly)
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: VirtualMachineError) {
            // 严禁吞噬 OutOfMemoryError 等 VM 致命错误：绝不删除有效缓存，也绝不返回 null 诱导调用方执行更重的全量解析
            throw e
        } catch (_: Exception) {
            val _ = f.delete()
            return null
        }
        val _ = f.setLastModified(System.currentTimeMillis())
        return result
    }

    /** 单遍两段流式写出 + 分段链式 SHA-256 + 发布前预算校验 + 经由 [AtomicFiles.moveReplace] 安全原子替换。 */
    fun write(key: String, index: DexIndex) {
        val d = dir ?: return
        var tmp: File? = null
        val target = File(d, "$key.dxi")
        try {
            val _ = Files.createDirectories(d.toPath())
            val created = Files.createTempFile(d.toPath(), ".dxi-", ".tmp").toFile()
            tmp = created
            val sha1 = MessageDigest.getInstance("SHA-256")
            val sha2 = MessageDigest.getInstance("SHA-256")
            FileOutputStream(created).use { raw ->
                val buffered = BufferedOutputStream(raw, STREAM_BUF)
                val digestStream1 = DigestOutputStream(buffered, sha1)
                val out1 = DataOutputStream(digestStream1)
                val plan = writeSection1(out1, index)
                out1.flush()
                digestStream1.on(false)
                val section1Sha = sha1.digest()
                buffered.write(section1Sha)

                // Section 2 摘要先喂入 section1Sha256 再喂入 Section 2 全部字节，保证两段整体完整性
                sha2.update(section1Sha)
                val digestStream2 = DigestOutputStream(buffered, sha2)
                val out2 = DataOutputStream(digestStream2)
                writeSection2(out2, plan)
                out2.flush()
                digestStream2.on(false)
                buffered.write(sha2.digest())
                buffered.flush()
                raw.fd.sync()
            }
            val budget = maxBytes
            if (created.length() > budget) {
                // 单条记录自身超过总缓存预算时直接放弃发布（finally 负责删除临时文件），绝不清空已有有效缓存
                return
            }
            AtomicFiles.moveReplace(created, target)
            tmp = null

            // 自动淘汰旧格式（v1~v4）文件，并按条数/体积预算清理最旧记录
            val allDxi = d.listFiles { f -> f.name.endsWith(".dxi") }.orEmpty()
            val kept = ArrayList<File>(allDxi.size)
            for (file in allDxi) {
                if (file.name != target.name && LEGACY_VERSION_FILE.matches(file.name)) {
                    val _ = file.delete()
                } else {
                    kept += file
                }
            }
            val files = kept.sortedWith(compareBy<File>({ it.name != target.name }, { -it.lastModified() }))
            var bytes = files.sumOf { it.length() }
            var count = files.size
            for (file in files.asReversed()) {
                if (count <= maxEntries && bytes <= budget) break
                val size = file.length()
                if (file.delete()) {
                    bytes -= size
                    count--
                }
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: VirtualMachineError) {
            throw e
        } catch (_: Exception) {
            // 缓存不可用仍可按实际 APK 继续，原记录不会被半写文件覆盖。
        } finally {
            tmp?.let {
                try {
                    val _ = Files.deleteIfExists(it.toPath())
                } catch (_: Exception) {
                    // 清理临时文件失败不影响主流程
                }
            }
        }
    }

    /**
     * 精确计量且可切换摘要器的输入流：位于 [BufferedInputStream] 之上，
     * 保证每一段只哈希实际消费的精确字节，绝不被下层缓冲预读污染下一段摘要。
     */
    private class MeteredDigestInputStream(
        private val delegate: InputStream,
        var remaining: Long,
        var digest: MessageDigest?,
    ) : InputStream() {
        override fun available(): Int = minOf(remaining, Int.MAX_VALUE.toLong()).toInt()

        override fun read(): Int {
            if (remaining <= 0L) return -1
            val b = delegate.read()
            if (b >= 0) {
                remaining--
                digest?.update(b.toByte())
            }
            return b
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            if (remaining <= 0L) return -1
            val toRead = minOf(len.toLong(), remaining).toInt()
            val n = delegate.read(b, off, toRead)
            if (n > 0) {
                remaining -= n
                digest?.update(b, off, n)
            }
            return n
        }
    }

    private class WritePlan(
        val classList: List<ClassInfo>,
        val strings: LinkedHashMap<String, Int>,
        val metaStringCount: Int,
    )

    // ---- 格式 v5：两段式单遍流式布局（Section 1 元数据 + section1Sha256 + Section 2 方法体 + section2Sha256） ----

    private fun writeSection1(out: DataOutputStream, index: DexIndex): WritePlan {
        val classList = index.classes.values.toList()
        val strings = LinkedHashMap<String, Int>(maxOf(256, classList.size * 4))
        fun intern(s: String) {
            if (s !in strings) strings[s] = strings.size
        }

        // Pass 1a：仅收集 Section 1（元数据段）使用的字符串，避免 metadataOnly 读取海量方法体调用签名串
        for (c in classList) {
            intern(c.name)
            c.superName?.let(::intern)
            c.interfaces.forEach(::intern)
            c.sourceFile?.let(::intern)
            c.annotations.forEach(::intern)
            for (f in c.fields) {
                intern(f.name)
                intern(f.type)
                f.annotations.forEach(::intern)
                f.constantValue?.let(::intern)
            }
            for (m in c.methods) {
                intern(m.name)
                m.params.forEach(::intern)
                intern(m.returns)
                m.annotations.forEach(::intern)
                m.strings.forEach(::intern)
            }
        }
        val metaStringCount = strings.size

        // 写出 Header + Section 1
        out.writeInt(MAGIC)
        out.writeInt(FORMAT)
        out.writeUTF(index.dexSha256)
        out.varint(metaStringCount)
        for (s in strings.keys) out.str(s)

        fun id(s: String): Int = strings.getValue(s)
        fun ids(list: Collection<String>) {
            out.varint(list.size)
            list.forEach { out.varint(id(it)) }
        }

        out.varint(classList.size)
        for (c in classList) {
            out.varint(id(c.name))
            out.varint(c.superName?.let(::id)?.plus(1) ?: 0)
            ids(c.interfaces)
            out.varint(c.flags)
            out.varint(c.sourceFile?.let(::id)?.plus(1) ?: 0)
            ids(c.annotations)
            out.varint(c.fields.size)
            for (f in c.fields) {
                out.varint(id(f.name))
                out.varint(id(f.type))
                out.varint(f.flags)
                ids(f.annotations)
                out.varint(f.constantValue?.let(::id)?.plus(1) ?: 0)
            }
            out.varint(c.methods.size)
            for (m in c.methods) {
                out.varint(id(m.name))
                ids(m.params)
                out.varint(id(m.returns))
                out.varint(m.flags)
                ids(m.annotations)
                ids(m.strings)
            }
        }
        return WritePlan(classList, strings, metaStringCount)
    }

    private fun writeSection2(out: DataOutputStream, plan: WritePlan) {
        val strings = plan.strings
        val bodyOnlyStrings = ArrayList<String>()
        fun internBody(s: String) {
            if (s !in strings) {
                strings[s] = strings.size
                bodyOnlyStrings += s
            }
        }

        // Pass 1b：增量收集仅 Section 2 新增的字符串（元数据池已有字符串直接按原下标复用，零重复）
        for (c in plan.classList) {
            for (m in c.methods) {
                m.calls.forEach(::internBody)
                m.fieldRefs.forEach(::internBody)
                m.fieldReads.forEach(::internBody)
                m.fieldWrites.forEach(::internBody)
                m.orderedStrings.forEach(::internBody)
                for (a in m.instructionAnchors) {
                    a.text?.let(::internBody)
                }
            }
        }
        check(plan.metaStringCount + bodyOnlyStrings.size == strings.size) { "索引字符串表计数不一致" }

        out.varint(bodyOnlyStrings.size)
        for (s in bodyOnlyStrings) out.str(s)

        val usesUnknownOp = plan.classList.any { c -> c.methods.any { m -> OpcodeNames.UNKNOWN_ID in m.opcodeIds } }
        val opNames = OpcodeNames.snapshot(includeUnknownSlot = usesUnknownOp)
        out.varint(opNames.size)
        opNames.forEach(out::writeUTF)

        fun id(s: String): Int = strings.getValue(s)
        fun ids(list: Collection<String>) {
            out.varint(list.size)
            list.forEach { out.varint(id(it)) }
        }

        for (c in plan.classList) {
            for (m in c.methods) {
                ids(m.calls)
                ids(m.fieldRefs)
                ids(m.fieldReads)
                ids(m.fieldWrites)
                val ops = m.opcodeIds
                out.varint(ops.size)
                out.write(ops)
                out.varint(m.numbers.size)
                m.numbers.forEach(out::writeLong)
                ids(m.orderedStrings)
                val anchors = m.instructionAnchors
                out.varint(anchors.size)
                for (a in anchors) {
                    out.varint(a.index)
                    out.writeByte(a.kind.toInt())
                    if (a.kind == InstructionAnchor.KIND_NUMBER) {
                        out.writeLong(a.number)
                    } else {
                        out.varint(a.text?.let(::id)?.plus(1) ?: 0)
                    }
                }
            }
        }
    }

    /** 每项至少占用 [minBytes] 字节，在构造容器前校验数量，避免长度乘法溢出。 */
    private fun DataInputStream.count(minBytes: Int = 1, max: Int = MAX_ARRAY_LENGTH): Int {
        val n = varint()
        if (n == 0) return 0
        check(n in 0..max && n <= available() / minBytes) { "索引记录长度异常：$n" }
        return n
    }

    /** 读取带剩余长度约束的 Modified UTF-8 字符串，无需 `mark`/`reset`，避免重复更新摘要。 */
    private fun DataInputStream.boundedUTF(remainingBytes: () -> Long): String {
        val len = readUnsignedShort()
        check(len.toLong() <= remainingBytes()) { "索引 UTF 字符串超出载荷" }
        val raw = ByteArray(2 + len)
        raw[0] = (len ushr 8).toByte()
        raw[1] = len.toByte()
        readFully(raw, 2, len)
        return DataInputStream(ByteArrayInputStream(raw)).readUTF()
    }

    private fun readV5(
        input: DataInputStream,
        metered: MeteredDigestInputStream,
        buffered: BufferedInputStream,
        sha1: MessageDigest,
        expectedDigest: String?,
        metadataOnly: Boolean,
    ): DexIndex {
        check(input.readInt() == MAGIC && input.readInt() == FORMAT) { "not a DexAdapt v$FORMAT index record" }
        val sha = input.boundedUTF { metered.remaining }
        val metaStrings = Array(input.count()) { input.str() }
        fun metaStringAt(id: Int = input.varint()): String =
            metaStrings.getOrNull(id) ?: error("索引元数据字符串编号越界：$id")
        fun metaOptionalString(): String? = input.varint().let { if (it == 0) null else metaStringAt(it - 1) }
        fun metaIdList(): List<String> = when (val n = input.count()) {
            0 -> emptyList()
            else -> List(n) { metaStringAt() }
        }
        fun metaIdSet(): Set<String> = when (val n = input.count()) {
            0 -> emptySet()
            else -> HashSet<String>(minOf(n, 1024) * 2).apply { repeat(n) { add(metaStringAt()) } }
        }

        // Section 1：类（最短 8B）、字段（最短 5B）、方法元数据（最短 6B）
        val classCount = input.count(minBytes = 8)
        val classes = ArrayList<ClassInfo>(classCount)
        repeat(classCount) {
            val name = metaStringAt()
            val sup = metaOptionalString()
            val ifaces = metaIdList()
            val flags = input.varint()
            val src = metaOptionalString()
            val c = ClassInfo(name, sup, ifaces, flags, src, metaIdList())
            repeat(input.count(minBytes = 5)) {
                val fName = metaStringAt()
                val fType = metaStringAt()
                val fFlags = input.varint()
                val fAnnos = metaIdList()
                val fConst = metaOptionalString()
                c.fields += FieldInfo(name, fName, fType, fFlags, fAnnos, fConst)
            }
            repeat(input.count(minBytes = 6)) {
                val mName = metaStringAt()
                val params = metaIdList()
                val ret = metaStringAt()
                val mFlags = input.varint()
                val annos = metaIdList()
                val ss = metaIdSet()
                c.methods += MethodInfo(
                    owner = name,
                    name = mName,
                    params = params,
                    returns = ret,
                    flags = mFlags,
                    strings = ss,
                    calls = emptySet(),
                    fieldRefs = emptySet(),
                    opcodeIds = MethodInfo.EMPTY_OPS,
                    numbers = emptySet(),
                    annotations = annos,
                    orderedStrings = emptyList(),
                    fieldReads = emptySet(),
                    fieldWrites = emptySet(),
                    instructionAnchors = emptyList(),
                )
            }
            classes += c
        }

        // 校验 Section 1 的 32 字节 SHA-256 摘要
        val remainingSection2 = metered.remaining
        val actualSec1Sha = sha1.digest()
        metered.digest = null
        metered.remaining = 32L
        val expectedSec1Sha = ByteArray(32)
        input.readFully(expectedSec1Sha)
        check(MessageDigest.isEqual(actualSec1Sha, expectedSec1Sha)) { "索引元数据段校验失败" }
        check(expectedDigest == null || sha == expectedDigest) { "索引DEX身份不匹配" }

        if (metadataOnly) {
            return DexIndex.assemble(classes, sha, isMetadataOnly = true)
        }

        // Section 2：链式 SHA-256（先喂入 section1Sha256 再喂入 Section 2 全部字节）
        val sha2 = MessageDigest.getInstance("SHA-256")
        sha2.update(expectedSec1Sha)
        metered.remaining = remainingSection2
        metered.digest = sha2

        val bodyStrings = Array(input.count()) { input.str() }
        fun anyStringAt(id: Int = input.varint()): String = if (id in metaStrings.indices) {
            metaStrings[id]
        } else {
            bodyStrings.getOrNull(id - metaStrings.size) ?: error("索引方法体字符串编号越界：$id")
        }
        fun anyOptionalString(): String? = input.varint().let { if (it == 0) null else anyStringAt(it - 1) }
        fun anyIdList(): List<String> = when (val n = input.count()) {
            0 -> emptyList()
            else -> List(n) { anyStringAt() }
        }
        fun anyIdSet(): Set<String> = when (val n = input.count()) {
            0 -> emptySet()
            else -> HashSet<String>(minOf(n, 1024) * 2).apply { repeat(n) { add(anyStringAt()) } }
        }

        val opRemap = ByteArray(input.count(minBytes = 2, max = 256)) { OpcodeNames.id(input.boundedUTF { metered.remaining }) }
        for (c in classes) {
            for (mi in c.methods.indices) {
                val meta = c.methods[mi]
                val calls = anyIdSet()
                val refs = anyIdSet()
                val reads = anyIdSet()
                val writes = anyIdSet()
                val ops = ByteArray(input.count()).also(input::readFully)
                for (i in ops.indices) {
                    val id = ops[i].toInt() and 0xff
                    check(id < opRemap.size) { "索引操作码编号越界：$id" }
                    ops[i] = opRemap[id]
                }
                val nums = when (val k = input.count(minBytes = Long.SIZE_BYTES)) {
                    0 -> emptySet()
                    else -> HashSet<Long>(minOf(k, 1024) * 2).apply { repeat(k) { add(input.readLong()) } }
                }
                val ordered = anyIdList()
                val anchorCount = input.count(minBytes = 3)
                val anchors = if (anchorCount == 0) {
                    emptyList()
                } else {
                    List(anchorCount) {
                        val idx = input.varint()
                        val kind = input.readByte()
                        if (kind == InstructionAnchor.KIND_NUMBER) {
                            InstructionAnchor(idx, kind, number = input.readLong())
                        } else {
                            InstructionAnchor(idx, kind, text = anyOptionalString())
                        }
                    }
                }
                c.methods[mi] = MethodInfo(
                    owner = meta.owner,
                    name = meta.name,
                    params = meta.params,
                    returns = meta.returns,
                    flags = meta.flags,
                    strings = meta.strings,
                    calls = calls,
                    fieldRefs = refs,
                    opcodeIds = ops,
                    numbers = nums,
                    annotations = meta.annotations,
                    orderedStrings = ordered,
                    fieldReads = reads,
                    fieldWrites = writes,
                    instructionAnchors = anchors,
                )
            }
        }

        // 严格要求 Section 2 载荷精确消费完，并校验末尾 32 字节 section2Sha256 与无多余尾部字节
        check(metered.remaining == 0L) { "索引方法体载荷长度异常" }
        val actualSec2Sha = sha2.digest()
        metered.digest = null
        metered.remaining = 32L
        val expectedSec2Sha = ByteArray(32)
        input.readFully(expectedSec2Sha)
        check(buffered.read() == -1) { "索引尾部有多余字节" }
        check(MessageDigest.isEqual(actualSec2Sha, expectedSec2Sha)) { "索引方法体段校验失败" }

        return DexIndex.assemble(classes, sha, isMetadataOnly = false)
    }

    /**
     * 字符串逐个 char 编码（和 Java 的“修改版 UTF-8”一样，单独的代理字符也能原样保存；标准 UTF-8 会把它变成“?”），
     * 长度不受 writeUTF 的 64 KB 限制。
     */
    private fun DataOutputStream.str(s: String) {
        varint(s.length)
        for (c in s) {
            val x = c.code
            when {
                x in 1..0x7f -> writeByte(x)
                x <= 0x7ff -> { writeByte(0xc0 or (x shr 6)); writeByte(0x80 or (x and 0x3f)) }
                else -> { writeByte(0xe0 or (x shr 12)); writeByte(0x80 or ((x shr 6) and 0x3f)); writeByte(0x80 or (x and 0x3f)) }
            }
        }
    }

    private fun DataInputStream.str(): String {
        val n = count()
        val chars = CharArray(n)
        for (i in 0 until n) {
            val a = readUnsignedByte()
            chars[i] = when {
                a < 0x80 -> a.toChar()
                a < 0xe0 -> (((a and 0x1f) shl 6) or (readUnsignedByte() and 0x3f)).toChar()
                else -> (((a and 0x0f) shl 12) or ((readUnsignedByte() and 0x3f) shl 6) or (readUnsignedByte() and 0x3f)).toChar()
            }
        }
        return String(chars)
    }

    private fun DataOutputStream.varint(v: Int) {
        var x = v
        while (x and 0x7f.inv() != 0) { writeByte((x and 0x7f) or 0x80); x = x ushr 7 }
        writeByte(x)
    }

    private fun DataInputStream.varint(): Int {
        var r = 0; var s = 0
        while (true) {
            check(s < 35) { "索引变长整数超过 5 字节" }
            val b = readUnsignedByte()
            check(s != 28 || b and 0x70 == 0) { "索引变长整数超出 32 位" }
            r = r or ((b and 0x7f) shl s)
            if (b < 0x80) {
                check(s == 0 || b != 0) { "索引变长整数存在冗余字节" }
                return r
            }
            s += 7
        }
    }
}
