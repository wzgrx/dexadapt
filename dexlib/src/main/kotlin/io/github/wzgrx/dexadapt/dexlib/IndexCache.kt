package io.github.wzgrx.dexadapt.dexlib

import io.github.wzgrx.dexadapt.io.AtomicFiles
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.InputStream
import java.nio.file.Files
import java.security.DigestInputStream
import java.security.DigestOutputStream
import java.security.MessageDigest
import java.util.zip.ZipFile

/**
 * APK 索引记录文件（设计 11.2 第 4 点）：每个 APK 只用 dexlib2 解析一次，结果写成紧凑的二进制记录，
 * 之后 matrix、diff、suggest、audit 直接读记录。按 APK 里 classes*.dex 的实际内容摘要认，
 * 同样的代码换了路径、改了名也能命中；索引的内容或格式变了加 [FORMAT]。
 *
 * v0.17.0（FORMAT 4）改进：
 *  - 集成 `:core` 统一加固的 [AtomicFiles.moveReplace] 实现跨平台与 Windows 只读目标安全原子替换；
 *  - 持久化 `FieldInfo.annotations`、`FieldInfo.constantValue` 以及紧凑的 `MethodInfo.instructionAnchors`；
 *  - 旧 v3 缓存因版本号校验自动安全淘汰重建，零污染。
 */
internal object IndexCache {
    /** 记录格式和索引内容的版本：v4 新增字段注解/常量值、非字符串注解完整值与方法指令锚点流，旧 v3 记录自动淘汰。 */
    internal const val FORMAT = 4
    private const val MAGIC = 0x44584149 // "DXAI"
    private const val STREAM_BUF = 1 shl 16
    // 即使缓存文件本身很大，也限制单个数组的元素数。超限记录按未命中处理。
    private const val MAX_ARRAY_LENGTH = 1 shl 24
    private const val DEFAULT_ENTRIES = 64
    private const val DEFAULT_BYTES = 4L * 1024 * 1024 * 1024
    private val maxEntries get() = System.getProperty("dexadapt.cache.maxEntries")?.toIntOrNull()?.takeIf { it > 0 }
        ?: System.getenv("DEXADAPT_CACHE_MAX_ENTRIES")?.toIntOrNull()?.takeIf { it > 0 } ?: DEFAULT_ENTRIES
    private val maxBytes get() = System.getProperty("dexadapt.cache.maxBytes")?.toLongOrNull()?.takeIf { it > 0 }
        ?: System.getenv("DEXADAPT_CACHE_MAX_BYTES")?.toLongOrNull()?.takeIf { it > 0 } ?: DEFAULT_BYTES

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
    } catch (_: Exception) {
        null
    }

    fun keyForDigest(digest: String): String = "v$FORMAT-$digest"

    /** 单遍扫盘：边流式反序列化边增量计算 SHA-256，并在末尾一次性核对 32 字节摘要尾部。 */
    fun read(key: String, expectedDigest: String? = null): DexIndex? {
        val f = File(dir ?: return null, "$key.dxi")
        if (!f.isFile) return null
        val result = try {
            FileInputStream(f).use { raw ->
                val length = raw.channel.size()
                check(length > 32L && length <= maxBytes) { "索引记录长度异常" }
                val payloadLen = length - 32L
                val sha = MessageDigest.getInstance("SHA-256")
                val bounded = BoundedInputStream(raw, payloadLen)
                val digestStream = DigestInputStream(bounded, sha)
                val input = DataInputStream(BufferedInputStream(digestStream, STREAM_BUF))
                val index = read(input)
                // 严格要求载荷刚好读完，不允许尾部夹带多余未消费字节
                check(input.read() == -1 && bounded.remaining == 0L) { "索引载荷长度异常" }
                val expectedTrailer = ByteArray(32)
                DataInputStream(raw).readFully(expectedTrailer)
                check(raw.read() == -1) { "索引尾部有多余字节" }
                check(MessageDigest.isEqual(sha.digest(), expectedTrailer)) { "索引校验失败" }
                check(expectedDigest == null || index.dexSha256 == expectedDigest) { "索引DEX身份不匹配" }
                index
            }
        } catch (_: Exception) {
            val _ = f.delete()
            return null
        } catch (_: OutOfMemoryError) {
            val _ = f.delete()
            return null
        }
        val _ = f.setLastModified(System.currentTimeMillis())
        return result
    }

    /** 单遍流式写出 + 增量 SHA-256 + 经由 [AtomicFiles.moveReplace] 安全原子替换。 */
    fun write(key: String, index: DexIndex) {
        val d = dir ?: return
        var tmp: File? = null
        val target = File(d, "$key.dxi")
        try {
            val _ = Files.createDirectories(d.toPath())
            val created = Files.createTempFile(d.toPath(), ".dxi-", ".tmp").toFile()
            tmp = created
            val sha = MessageDigest.getInstance("SHA-256")
            FileOutputStream(created).use { raw ->
                val digestStream = DigestOutputStream(raw, sha)
                val out = DataOutputStream(BufferedOutputStream(digestStream, STREAM_BUF))
                writeStreaming(out, index)
                out.flush()
                digestStream.on(false)
                raw.write(sha.digest())
                raw.fd.sync()
            }
            AtomicFiles.moveReplace(created, target)
            tmp = null
            // 淘汰超出条数/体积预算的旧记录（顺带清理历史 v3 缓存）
            val files = d.listFiles { f -> f.name.endsWith(".dxi") }.orEmpty().sortedByDescending { it.lastModified() }
            var bytes = files.sumOf { it.length() }
            var count = files.size
            for (file in files.asReversed()) {
                if (count <= maxEntries && bytes <= maxBytes) break
                val size = file.length()
                if (file.delete()) {
                    bytes -= size
                    count--
                }
            }
        } catch (_: Exception) {
            // 缓存不可用仍可按实际 APK 继续，原记录不会被半写文件覆盖。
        } finally {
            tmp?.let {
                try {
                    val _ = Files.deleteIfExists(it.toPath())
                } catch (_: Exception) {
                }
            }
        }
    }

    private class BoundedInputStream(private val delegate: InputStream, var remaining: Long) : InputStream() {
        // 只统计载荷，不含摘要。上层 BufferedInputStream 会再加上已预读但尚未消费的字节。
        override fun available(): Int = minOf(remaining, Int.MAX_VALUE.toLong()).toInt()

        override fun read(): Int {
            if (remaining <= 0L) return -1
            val b = delegate.read()
            if (b >= 0) remaining--
            return b
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            if (remaining <= 0L) return -1
            val toRead = minOf(len.toLong(), remaining).toInt()
            val n = delegate.read(b, off, toRead)
            if (n > 0) remaining -= n
            return n
        }
    }

    // ---- 格式 v4：头、字符串表、操作码名表、类（含字段注解/常量值与方法指令锚点流） ----

    private fun writeStreaming(out: DataOutputStream, index: DexIndex) {
        val strings = LinkedHashMap<String, Int>(maxOf(256, index.classes.size * 4))
        fun intern(s: String): Int = strings.getOrPut(s) { strings.size }

        // Pass 1：仅收集字符串表编号，零 byte 缓冲分配
        for (c in index.classes.values) {
            val _ = intern(c.name)
            c.superName?.let(::intern)
            c.interfaces.forEach(::intern)
            c.sourceFile?.let(::intern)
            c.annotations.forEach(::intern)
            for (f in c.fields) {
                val _ = intern(f.name)
                val _ = intern(f.type)
                f.annotations.forEach(::intern)
                f.constantValue?.let(::intern)
            }
            for (m in c.methods) {
                val _ = intern(m.name)
                m.params.forEach(::intern)
                val _ = intern(m.returns)
                m.strings.forEach(::intern)
                m.calls.forEach(::intern)
                m.fieldRefs.forEach(::intern)
                m.fieldReads.forEach(::intern)
                m.fieldWrites.forEach(::intern)
                m.annotations.forEach(::intern)
                m.orderedStrings.forEach(::intern)
                for (a in m.instructionAnchors) {
                    a.text?.let(::intern)
                }
            }
        }

        // Pass 2：流式顺序直写磁盘
        out.writeInt(MAGIC)
        out.writeInt(FORMAT)
        out.writeUTF(index.dexSha256)
        out.varint(strings.size)
        for (s in strings.keys) out.str(s)
        val opNames = OpcodeNames.snapshot()
        out.varint(opNames.size)
        opNames.forEach(out::writeUTF)

        fun id(s: String): Int = strings.getValue(s)
        fun ids(list: Collection<String>) {
            out.varint(list.size)
            list.forEach { out.varint(id(it)) }
        }
        out.varint(index.classes.size)
        for (c in index.classes.values) {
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
                out.varint(id(m.name)); ids(m.params); out.varint(id(m.returns)); out.varint(m.flags)
                ids(m.strings); ids(m.calls); ids(m.fieldRefs)
                ids(m.fieldReads); ids(m.fieldWrites)
                val ops = m.opcodeIds
                out.varint(ops.size); out.write(ops)
                out.varint(m.numbers.size); m.numbers.forEach(out::writeLong)
                ids(m.annotations); ids(m.orderedStrings)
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

    /** 在缓冲层预读 writeUTF 的无符号长度，不回退底层摘要流。 */
    private fun DataInputStream.boundedUTF(): String {
        mark(Short.SIZE_BYTES)
        val bytes = readUnsignedShort()
        check(bytes <= available()) { "索引 UTF 字符串超出载荷" }
        reset()
        return readUTF()
    }

    private fun read(input: DataInputStream): DexIndex {
        check(input.readInt() == MAGIC && input.readInt() == FORMAT) { "not a DexAdapt v$FORMAT index record" }
        val sha = input.boundedUTF()
        val strings = Array(input.count()) { input.str() }
        val opRemap = ByteArray(input.count(minBytes = 2, max = 255)) { OpcodeNames.id(input.boundedUTF()) }
        fun stringAt(id: Int = input.varint()): String = strings.getOrNull(id) ?: error("索引字符串编号越界：$id")
        fun optionalString(): String? = input.varint().let { if (it == 0) null else stringAt(it - 1) }
        fun idList(): List<String> = when (val n = input.count()) {
            0 -> emptyList()
            else -> List(n) { stringAt() }
        }
        fun idSet(): Set<String> = when (val n = input.count()) {
            0 -> emptySet()
            else -> HashSet<String>(minOf(n, 1024) * 2).apply { repeat(n) { add(stringAt()) } }
        }
        // 类、字段、方法的最短编码分别为 8、5、14 个单字节变长整数。
        val n = input.count(minBytes = 8)
        val classes = ArrayList<ClassInfo>(n)
        repeat(n) {
            val name = stringAt()
            val sup = optionalString()
            val ifaces = idList()
            val flags = input.varint()
            val src = optionalString()
            val c = ClassInfo(name, sup, ifaces, flags, src, idList())
            repeat(input.count(minBytes = 5)) {
                val fName = stringAt()
                val fType = stringAt()
                val fFlags = input.varint()
                val fAnnos = idList()
                val fConst = optionalString()
                c.fields += FieldInfo(name, fName, fType, fFlags, fAnnos, fConst)
            }
            repeat(input.count(minBytes = 14)) {
                val mName = stringAt()
                val params = idList()
                val ret = stringAt()
                val mFlags = input.varint()
                val ss = idSet(); val calls = idSet(); val refs = idSet()
                val reads = idSet(); val writes = idSet()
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
                val annos = idList()
                val ordered = idList()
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
                            InstructionAnchor(idx, kind, text = optionalString())
                        }
                    }
                }
                c.methods += MethodInfo(name, mName, params, ret, mFlags, ss, calls, refs, ops, nums, annos, ordered, reads, writes, anchors)
            }
            classes += c
        }
        return DexIndex.assemble(classes, sha)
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
