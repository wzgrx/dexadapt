package io.github.wzgrx.dexadapt.apk

import io.github.wzgrx.dexadapt.Hex
import java.io.Closeable
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.channels.FileChannel
import java.nio.channels.SeekableByteChannel
import java.nio.file.Files
import java.nio.file.StandardOpenOption
import java.util.zip.ZipEntry
import java.util.zip.ZipFile

/**
 * 流式 / 随机访问 ELF `.so` 解析器（设计 10.10 原生层）：
 * - 通过 [SeekableByteChannel] 按需读取 ELF Header、Program Headers、`PT_DYNAMIC`、`.dynsym`、`.dynstr` 与 `PT_NOTE`，
 *   不再把 80MB–150MB 的 `libapp.so` / `libxwebcore.so` 整文件读入 Java 堆；
 * - 支持 32 / 64 位、大 / 小端；
 * - 节头被 strip 掉时依次回退 `DT_GNU_HASH` 与传统 SysV `DT_HASH`（tag `4`）；
 * - 完整导出 `st_value`（虚拟地址）、`st_size`（符号尺寸）、GNU Build-ID 与 `PT_LOAD` 虚址映射。
 */
class Elf private constructor(
    val is64: Boolean,
    /** soname（DT_SONAME），没有时为 null。 */
    val soname: String?,
    /** 依赖的共享库（DT_NEEDED）。 */
    val needed: List<String>,
    /** 动态符号表里的符号（含 `st_value` 与 `st_size`）。 */
    val symbols: List<Sym>,
    /** `.note.gnu.build-id` 十六进制指纹，没有时为 null。 */
    val buildId: String? = null,
    /** `PT_LOAD` 段映射（用于虚拟地址 → 文件偏移转换）。 */
    val loads: List<LoadSegment> = emptyList(),
) {
    /** `PT_LOAD` 程序段映射。 */
    data class LoadSegment(val vaddr: Long, val offset: Long, val filesz: Long, val memsz: Long)

    /**
     * [name] 导出的（本库定义的）函数和变量；[imported] 为真表示引用别的库的符号（UNDEF）；
     * [value] 对应 ELF `st_value`，[size] 对应 ELF `st_size`。
     */
    data class Sym(
        val name: String,
        val type: Type,
        val binding: Binding,
        val imported: Boolean,
        val value: Long = 0L,
        val size: Long = 0L,
    ) {
        enum class Type { NOTYPE, OBJECT, FUNC, SECTION, FILE, COMMON, TLS, OTHER }
        enum class Binding { LOCAL, GLOBAL, WEAK, OTHER }
    }

    /** 本库导出的全局 / 弱符号名字（给别的库用的）。 */
    val exported: List<String> get() = symbols.filter { !it.imported && it.binding != Sym.Binding.LOCAL && it.name.isNotEmpty() }.map { it.name }

    /** 本库导出的全局 / 弱符号明细（含 `st_value` 与 `st_size`）。 */
    val exportedSymbols: List<Sym> get() = symbols.filter { !it.imported && it.binding != Sym.Binding.LOCAL && it.name.isNotEmpty() }

    /** 从别的库引用的符号名字。 */
    val imported: List<String> get() = symbols.filter { it.imported && it.name.isNotEmpty() }.map { it.name }

    /** 按名字查找符号（优先返回已定义导出符号）。 */
    fun findSymbol(name: String): Sym? =
        symbols.firstOrNull { !it.imported && it.name == name } ?: symbols.firstOrNull { it.name == name }

    /** 按 `PT_LOAD` 将虚拟地址转换为 ELF 文件内相对偏移；无匹配段时返回 null（无 PT_LOAD 时直接返回 vaddr）。 */
    fun vaddrToFileOffset(vaddr: Long): Long? {
        if (loads.isEmpty()) return vaddr.takeIf { it >= 0 }
        for (seg in loads) {
            if (vaddr >= seg.vaddr && vaddr < seg.vaddr + seg.filesz) {
                return seg.offset + (vaddr - seg.vaddr)
            }
        }
        return null
    }

    private interface Reader : Closeable {
        val size: Long
        fun readBytes(offset: Long, length: Int): ByteArray
    }

    private class ByteArrayReader(private val data: ByteArray) : Reader {
        override val size: Long get() = data.size.toLong()
        override fun readBytes(offset: Long, length: Int): ByteArray {
            if (offset < 0 || offset >= data.size || length <= 0) return ByteArray(0)
            val end = minOf(data.size.toLong(), offset + length.toLong()).toInt()
            return data.copyOfRange(offset.toInt(), end)
        }
        override fun close() {}
    }

    private class ChannelReader(
        private val channel: SeekableByteChannel,
        private val baseOffset: Long,
        override val size: Long,
    ) : Reader {
        override fun readBytes(offset: Long, length: Int): ByteArray {
            if (offset < 0 || offset >= size || length <= 0) return ByteArray(0)
            val avail = minOf(length.toLong(), size - offset).toInt()
            val out = ByteArray(avail)
            val buf = ByteBuffer.wrap(out)
            channel.position(baseOffset + offset)
            var total = 0
            while (total < avail) {
                val n = channel.read(buf)
                if (n < 0) break
                total += n
            }
            return if (total == avail) out else out.copyOf(total)
        }
        override fun close() {}
    }

    companion object {
        private const val MAX_DYNSTR_CHUNK = 16 * 1024 * 1024
        private const val MAX_NOTE_BYTES = 64 * 1024
        private const val MAX_GNU_HASH_ENTRIES = 4_000_000
        private const val SYM_BATCH_COUNT = 2048

        /** 兼容旧字节数组入口（轻量场景与单测使用）。 */
        fun parse(bytes: ByteArray): Elf = parseReader(ByteArrayReader(bytes))

        /** 流式随机访问磁盘上的 `.so` 文件，不将整文件读入堆内存。 */
        fun parse(file: File): Elf = FileChannel.open(file.toPath(), StandardOpenOption.READ).use { ch ->
            parse(ch, 0L, ch.size())
        }

        /** 流式随机访问任意 [SeekableByteChannel] 切片（如 APK 中未压缩的 STORED `.so`）。 */
        fun parse(channel: SeekableByteChannel, baseOffset: Long = 0L, length: Long = channel.size() - baseOffset): Elf =
            parseReader(ChannelReader(channel, baseOffset, length))

        /**
         * 直接从 APK / ZIP 中流式解析指定 `.so` 条目：
         * - 若条目为 `STORED`（现代 Android `extractNativeLibs=false` 常见存储），直接定位 APK 内部偏移零拷贝随机读取；
         * - 若条目为 `DEFLATED`，按 64KB 块流式解压到临时文件再用 `FileChannel` 随机读取并立即清理，避免 80MB+ 堆峰值。
         */
        fun parseFromZip(apkFile: File, entryName: String): Elf =
            withZipEntryChannel(apkFile, entryName) { ch, baseOffset, len -> parse(ch, baseOffset, len) }

        /** 对 APK / ZIP 中的单个条目提供零堆爆炸的随机访问通道视图。 */
        fun <T> withZipEntryChannel(apkFile: File, entryName: String, block: (SeekableByteChannel, Long, Long) -> T): T {
            val storedLoc = findStoredEntrySlice(apkFile, entryName)
            if (storedLoc != null) {
                FileChannel.open(apkFile.toPath(), StandardOpenOption.READ).use { ch ->
                    return block(ch, storedLoc.first, storedLoc.second)
                }
            }
            val tmp = Files.createTempFile("dexadapt-elf-", ".so")
            return try {
                ZipFile(apkFile).use { zip ->
                    val entry = zip.getEntry(entryName) ?: error("$entryName not found in ${apkFile.name}")
                    zip.getInputStream(entry).use { input ->
                        Files.newOutputStream(tmp).use { output ->
                            val buf = ByteArray(1 shl 16)
                            while (true) {
                                val n = input.read(buf)
                                if (n < 0) break
                                output.write(buf, 0, n)
                            }
                        }
                    }
                }
                FileChannel.open(tmp, StandardOpenOption.READ).use { ch ->
                    block(ch, 0L, ch.size())
                }
            } finally {
                Files.deleteIfExists(tmp)
            }
        }

        /** 解析 ZIP Central Directory，找到未压缩（STORED）条目在文件内的精确数据起始偏移和长度。 */
        private fun findStoredEntrySlice(zipFile: File, entryName: String): Pair<Long, Long>? = runCatching {
            val targetBytes = entryName.toByteArray(Charsets.UTF_8)
            FileChannel.open(zipFile.toPath(), StandardOpenOption.READ).use { ch ->
                val fileSize = ch.size()
                if (fileSize < 22L) return null
                // 从尾部找 EOCD（0x06054b50），最多回看 65557 字节
                val tailLen = minOf(fileSize, 65557L).toInt()
                val tailBuf = ByteArray(tailLen)
                readFully(ch, fileSize - tailLen, tailBuf)
                var eocdPos = -1
                for (i in tailLen - 22 downTo 0) {
                    if (tailBuf[i] == 0x50.toByte() && tailBuf[i + 1] == 0x4b.toByte() &&
                        tailBuf[i + 2] == 0x05.toByte() && tailBuf[i + 3] == 0x06.toByte()
                    ) {
                        eocdPos = i
                        break
                    }
                }
                if (eocdPos < 0) return null
                val eocd = ByteBuffer.wrap(tailBuf, eocdPos, 22).order(ByteOrder.LITTLE_ENDIAN)
                val cdSize = eocd.getInt(12).toLong() and 0xffffffffL
                val cdOffset = eocd.getInt(16).toLong() and 0xffffffffL
                if (cdSize == 0xffffffffL || cdOffset == 0xffffffffL || cdOffset + cdSize > fileSize || cdSize > 32L * 1024 * 1024) {
                    return null // ZIP64 或超大目录直接回退 ZipFile 流式解压
                }
                val cdBytes = ByteArray(cdSize.toInt())
                readFully(ch, cdOffset, cdBytes)
                val cd = ByteBuffer.wrap(cdBytes).order(ByteOrder.LITTLE_ENDIAN)
                var p = 0
                while (p + 46 <= cdBytes.size) {
                    if (cd.getInt(p) != 0x02014b50) break
                    val method = cd.getShort(p + 10).toInt() and 0xffff
                    val compSize = cd.getInt(p + 20).toLong() and 0xffffffffL
                    val uncompSize = cd.getInt(p + 24).toLong() and 0xffffffffL
                    val nameLen = cd.getShort(p + 28).toInt() and 0xffff
                    val extraLen = cd.getShort(p + 30).toInt() and 0xffff
                    val commentLen = cd.getShort(p + 32).toInt() and 0xffff
                    val localHeaderOff = cd.getInt(p + 42).toLong() and 0xffffffffL
                    if (nameLen == targetBytes.size && p + 46 + nameLen <= cdBytes.size) {
                        var eq = true
                        for (k in 0 until nameLen) {
                            if (cdBytes[p + 46 + k] != targetBytes[k]) { eq = false; break }
                        }
                        if (eq) {
                            if (method != ZipEntry.STORED || compSize != uncompSize || compSize == 0xffffffffL) return null
                            val lfhBytes = ByteArray(30)
                            readFully(ch, localHeaderOff, lfhBytes)
                            val lfh = ByteBuffer.wrap(lfhBytes).order(ByteOrder.LITTLE_ENDIAN)
                            if (lfh.getInt(0) != 0x04034b50) return null
                            val lfhNameLen = lfh.getShort(26).toInt() and 0xffff
                            val lfhExtraLen = lfh.getShort(28).toInt() and 0xffff
                            val dataOff = localHeaderOff + 30L + lfhNameLen + lfhExtraLen
                            if (dataOff + uncompSize > fileSize) return null
                            return dataOff to uncompSize
                        }
                    }
                    p += 46 + nameLen + extraLen + commentLen
                }
                null
            }
        }.getOrNull()

        private fun readFully(ch: SeekableByteChannel, offset: Long, dst: ByteArray) {
            val buf = ByteBuffer.wrap(dst)
            ch.position(offset)
            while (buf.hasRemaining()) {
                val n = ch.read(buf)
                if (n < 0) break
            }
        }

        private fun parseReader(reader: Reader): Elf {
            val hdrBytes = reader.readBytes(0L, 64)
            require(
                hdrBytes.size >= 52 &&
                    hdrBytes[0] == 0x7f.toByte() && hdrBytes[1] == 'E'.code.toByte() &&
                    hdrBytes[2] == 'L'.code.toByte() && hdrBytes[3] == 'F'.code.toByte(),
            ) { "not an ELF file" }

            val is64 = hdrBytes[4].toInt() == 2
            require(!is64 || hdrBytes.size >= 64) { "truncated ELF64 header" }
            val order = if (hdrBytes[5].toInt() == 2) ByteOrder.BIG_ENDIAN else ByteOrder.LITTLE_ENDIAN
            val hdr = ByteBuffer.wrap(hdrBytes).order(order)

            val phoff = if (is64) hdr.getLong(0x20) else hdr.getInt(0x1c).toLong() and 0xffffffffL
            val shoff = if (is64) hdr.getLong(0x28) else hdr.getInt(0x20).toLong() and 0xffffffffL
            val phentsize = hdr.getShort(if (is64) 0x36 else 0x2a).toInt() and 0xffff
            val phnum = hdr.getShort(if (is64) 0x38 else 0x2c).toInt() and 0xffff
            val shentsize = hdr.getShort(if (is64) 0x3a else 0x2e).toInt() and 0xffff
            val shnum = hdr.getShort(if (is64) 0x3c else 0x30).toInt() and 0xffff

            // 1. 按需读节头表（若存在且未 strip）
            var dynsym: Pair<Long, Long>? = null
            var dynamic: Pair<Long, Long>? = null
            val noteRanges = ArrayList<Pair<Long, Long>>()
            if (shoff > 0 && shnum > 0 && shentsize >= (if (is64) 0x28 else 0x18)) {
                val shTableSize = shnum.toLong() * shentsize
                if (shTableSize in 1..(16L * 1024 * 1024) && shoff + shTableSize <= reader.size) {
                    val shBytes = reader.readBytes(shoff, shTableSize.toInt())
                    val shBuf = ByteBuffer.wrap(shBytes).order(order)
                    for (i in 0 until shnum) {
                        val sh = i * shentsize
                        if (sh + shentsize > shBytes.size) break
                        val type = shBuf.getInt(sh + 4)
                        val off = if (is64) shBuf.getLong(sh + 0x18) else shBuf.getInt(sh + 0x10).toLong() and 0xffffffffL
                        val size = if (is64) shBuf.getLong(sh + 0x20) else shBuf.getInt(sh + 0x14).toLong() and 0xffffffffL
                        when (type) {
                            11 -> dynsym = off to size // SHT_DYNSYM
                            6 -> dynamic = off to size // SHT_DYNAMIC
                            7 -> if (size in 12..MAX_NOTE_BYTES) noteRanges += off to size // SHT_NOTE
                        }
                    }
                }
            }

            // 2. 按需读程序头表（PT_LOAD / PT_DYNAMIC / PT_NOTE）
            val loads = ArrayList<LoadSegment>()
            if (phoff > 0 && phnum > 0 && phentsize >= (if (is64) 0x30 else 0x20)) {
                val phTableSize = phnum.toLong() * phentsize
                if (phTableSize in 1..(4L * 1024 * 1024) && phoff + phTableSize <= reader.size) {
                    val phBytes = reader.readBytes(phoff, phTableSize.toInt())
                    val phBuf = ByteBuffer.wrap(phBytes).order(order)
                    for (i in 0 until phnum) {
                        val ph = i * phentsize
                        if (ph + phentsize > phBytes.size) break
                        val type = phBuf.getInt(ph)
                        val off = if (is64) phBuf.getLong(ph + 0x08) else phBuf.getInt(ph + 0x04).toLong() and 0xffffffffL
                        val vaddr = if (is64) phBuf.getLong(ph + 0x10) else phBuf.getInt(ph + 0x08).toLong() and 0xffffffffL
                        val filesz = if (is64) phBuf.getLong(ph + 0x20) else phBuf.getInt(ph + 0x10).toLong() and 0xffffffffL
                        val memsz = if (is64) phBuf.getLong(ph + 0x28) else phBuf.getInt(ph + 0x14).toLong() and 0xffffffffL
                        when (type) {
                            1 -> loads += LoadSegment(vaddr, off, filesz, memsz) // PT_LOAD
                            2 -> if (dynamic == null) dynamic = off to filesz // PT_DYNAMIC
                            4 -> if (filesz in 12..MAX_NOTE_BYTES) noteRanges += off to filesz // PT_NOTE
                        }
                    }
                }
            }

            fun toOffset(vaddr: Long): Long {
                for (seg in loads) {
                    if (vaddr >= seg.vaddr && vaddr < seg.vaddr + seg.filesz) return seg.offset + (vaddr - seg.vaddr)
                }
                return vaddr
            }

            // 3. 解析 Build-ID（NT_GNU_BUILD_ID = 3）
            var buildId: String? = null
            for ((nOff, nSize) in noteRanges) {
                buildId = parseBuildId(reader.readBytes(nOff, nSize.toInt()), order)
                if (buildId != null) break
            }

            // 4. 按需读 .dynamic（支持 DT_HASH + DT_GNU_HASH + DT_STRTAB/STRSZ + DT_SYMTAB + DT_NEEDED/SONAME）
            var strtabVa = 0L
            var symtabVa = 0L
            var gnuHashVa = 0L
            var sysvHashVa = 0L
            var strsz = 0L
            val neededOffsets = ArrayList<Long>()
            var sonameOffset = -1L

            dynamic?.let { (off, size) ->
                val entSize = if (is64) 16 else 8
                val dynLen = size.coerceIn(0L, 4L * 1024 * 1024).toInt()
                val dynBytes = reader.readBytes(off, dynLen)
                val dynBuf = ByteBuffer.wrap(dynBytes).order(order)
                var p = 0
                while (p + entSize <= dynBytes.size) {
                    val tag = if (is64) dynBuf.getLong(p) else dynBuf.getInt(p).toLong()
                    val value = if (is64) dynBuf.getLong(p + 8) else dynBuf.getInt(p + 4).toLong() and 0xffffffffL
                    when (tag) {
                        0L -> break // DT_NULL
                        1L -> neededOffsets += value // DT_NEEDED
                        4L -> sysvHashVa = value // DT_HASH (SysV hash!)
                        5L -> strtabVa = value // DT_STRTAB
                        6L -> symtabVa = value // DT_SYMTAB
                        10L -> strsz = value // DT_STRSZ
                        14L -> sonameOffset = value // DT_SONAME
                        0x6ffffef5L -> gnuHashVa = value // DT_GNU_HASH
                    }
                    p += entSize
                }
            }

            // 5. 字符串表按 DT_STRSZ 一次性读出（仅几 KB~几 MB，绝不读代码段）；无 DT_STRSZ 时按需小块读
            val strtabOff = toOffset(strtabVa)
            val strtabBytes: ByteArray? = if (strtabVa != 0L && strsz in 1..MAX_DYNSTR_CHUNK) {
                reader.readBytes(strtabOff, strsz.toInt())
            } else null

            fun readCString(idx: Long): String {
                if (idx < 0 || (strsz > 0 && idx >= strsz)) return ""
                if (strtabBytes != null) {
                    if (idx >= strtabBytes.size) return ""
                    val start = idx.toInt()
                    var end = start
                    while (end < strtabBytes.size && strtabBytes[end].toInt() != 0) end++
                    return String(strtabBytes, start, end - start, Charsets.UTF_8)
                }
                val absOff = strtabOff + idx
                if (absOff < 0 || absOff >= reader.size) return ""
                val chunk = reader.readBytes(absOff, 512)
                var end = 0
                while (end < chunk.size && chunk[end].toInt() != 0) end++
                return String(chunk, 0, end, Charsets.UTF_8)
            }

            val soname = if (sonameOffset >= 0) readCString(sonameOffset).ifEmpty { null } else null
            val needed = neededOffsets.map(::readCString).filter { it.isNotEmpty() }

            // 6. 符号总数：优先 SHT_DYNSYM，其次 DT_GNU_HASH，再次传统 SysV DT_HASH（nchain）
            val symEntSize = if (is64) 24 else 16
            val symOff = dynsym?.first ?: if (symtabVa != 0L) toOffset(symtabVa) else -1L
            // 先按切片中的完整条目数限界，再缩窄为 Int。节头和哈希表的计数均不可信。
            val maxSymbols = if (symOff in 0L until reader.size) {
                minOf((reader.size - symOff) / symEntSize, Int.MAX_VALUE.toLong()).toInt()
            } else 0
            val symCount = when {
                maxSymbols == 0 -> 0
                dynsym != null -> (dynsym.second / symEntSize).coerceIn(0L, maxSymbols.toLong()).toInt()
                gnuHashVa != 0L -> gnuHashSymCount(reader, toOffset(gnuHashVa), is64, order, maxSymbols)
                sysvHashVa != 0L -> sysvHashSymCount(reader, toOffset(sysvHashVa), order)
                else -> 0
            }.coerceAtMost(maxSymbols)

            // 7. 分批流式读取 .dynsym，提取 name / type / binding / imported / st_value / st_size
            val symbols = ArrayList<Sym>(minOf(symCount, 65536))
            if (symOff >= 0 && symCount > 0) {
                var i = 0
                while (i < symCount) {
                    val batch = minOf(SYM_BATCH_COUNT, symCount - i)
                    val batchOff = symOff + i.toLong() * symEntSize
                    val batchBytes = reader.readBytes(batchOff, batch * symEntSize)
                    if (batchBytes.size < symEntSize) break
                    val buf = ByteBuffer.wrap(batchBytes).order(order)
                    val actualBatch = batchBytes.size / symEntSize
                    for (j in 0 until actualBatch) {
                        val s = j * symEntSize
                        val nameIdx = buf.getInt(s).toLong() and 0xffffffffL
                        val info: Int
                        val shndx: Int
                        val value: Long
                        val symSize: Long
                        if (is64) {
                            info = batchBytes[s + 4].toInt() and 0xff
                            shndx = buf.getShort(s + 6).toInt() and 0xffff
                            value = buf.getLong(s + 8)
                            symSize = buf.getLong(s + 16)
                        } else {
                            value = buf.getInt(s + 4).toLong() and 0xffffffffL
                            symSize = buf.getInt(s + 8).toLong() and 0xffffffffL
                            info = batchBytes[s + 12].toInt() and 0xff
                            shndx = buf.getShort(s + 14).toInt() and 0xffff
                        }
                        val name = readCString(nameIdx)
                        if (name.isEmpty()) continue
                        val type = when (info and 0xf) {
                            0 -> Sym.Type.NOTYPE; 1 -> Sym.Type.OBJECT; 2 -> Sym.Type.FUNC; 3 -> Sym.Type.SECTION
                            4 -> Sym.Type.FILE; 5 -> Sym.Type.COMMON; 6 -> Sym.Type.TLS; else -> Sym.Type.OTHER
                        }
                        val binding = when (info shr 4) {
                            0 -> Sym.Binding.LOCAL; 1 -> Sym.Binding.GLOBAL; 2 -> Sym.Binding.WEAK; else -> Sym.Binding.OTHER
                        }
                        symbols += Sym(name, type, binding, imported = shndx == 0, value = value, size = symSize)
                    }
                    i += actualBatch
                    if (actualBatch < batch) break
                }
            }

            return Elf(is64, soname, needed, symbols, buildId, loads)
        }

        private fun parseBuildId(bytes: ByteArray, order: ByteOrder): String? {
            if (bytes.size < 12) return null
            val buf = ByteBuffer.wrap(bytes).order(order)
            var p = 0L
            while (p + 12 <= bytes.size) {
                val namesz = buf.getInt(p.toInt()).toLong() and 0xffffffffL
                val descsz = buf.getInt(p.toInt() + 4).toLong() and 0xffffffffL
                val type = buf.getInt(p.toInt() + 8)
                val nameAligned = (namesz + 3L) and -4L
                val descAligned = (descsz + 3L) and -4L
                val nameOff = p + 12
                val descOff = nameOff + nameAligned
                if (descOff + descsz > bytes.size) break
                val name = String(bytes, nameOff.toInt(), namesz.toInt(), Charsets.UTF_8).trimEnd('\u0000')
                if (name == "GNU" && type == 3 && descsz > 0) {
                    return Hex.of(bytes.copyOfRange(descOff.toInt(), (descOff + descsz).toInt()))
                }
                p = descOff + descAligned
            }
            return null
        }

        /** SysV `DT_HASH`（tag 4）：前 8 字节为 `nbucket(4)` + `nchain(4)`，`nchain` 即 `.dynsym` 总条目数。 */
        private fun sysvHashSymCount(reader: Reader, off: Long, order: ByteOrder): Int {
            val head = reader.readBytes(off, 8)
            if (head.size < 8) return 0
            val buf = ByteBuffer.wrap(head).order(order)
            return buf.getInt(4).coerceAtLeast(0)
        }

        /** `DT_GNU_HASH` 里最大的符号下标 + 1（流式按需读取 buckets 与尾部 chain，不读整文件）。 */
        private fun gnuHashSymCount(reader: Reader, off: Long, is64: Boolean, order: ByteOrder, maxSymbols: Int): Int {
            val headBytes = reader.readBytes(off, 16)
            if (headBytes.size < 16) return 0
            val head = ByteBuffer.wrap(headBytes).order(order)
            val nbuckets = head.getInt(0)
            val symoffset = head.getInt(4)
            val bloomSize = head.getInt(8)
            if (nbuckets !in 1..MAX_GNU_HASH_ENTRIES || bloomSize !in 1..MAX_GNU_HASH_ENTRIES ||
                symoffset !in 0..maxSymbols
            ) return 0
            val bloomEntry = if (is64) 8L else 4L
            val bucketsOff = off + 16L + bloomSize.toLong() * bloomEntry
            val bucketsLength = nbuckets * 4
            if (bucketsOff < 0 || bucketsOff > reader.size - bucketsLength) return 0
            val bucketsBytes = reader.readBytes(bucketsOff, bucketsLength)
            if (bucketsBytes.size < bucketsLength) return 0
            val bucketsBuf = ByteBuffer.wrap(bucketsBytes).order(order)
            var maxBucket = 0
            for (i in 0 until nbuckets) {
                val b = bucketsBuf.getInt(i * 4)
                if (b < 0 || b >= maxSymbols) return 0
                if (b > maxBucket) maxBucket = b
            }
            if (maxBucket < symoffset) return symoffset
            val chainOff = bucketsOff + bucketsLength
            var idx = maxBucket
            // 按小块向前扫描直到 chain 末尾位 (h & 1 == 1)
            while (idx < maxSymbols) {
                val chunkStart = chainOff + (idx - symoffset).toLong() * 4L
                val chunk = reader.readBytes(chunkStart, minOf(64, maxSymbols - idx) * 4)
                if (chunk.size < 4) break
                val cBuf = ByteBuffer.wrap(chunk).order(order)
                val count = chunk.size / 4
                for (k in 0 until count) {
                    val h = cBuf.getInt(k * 4)
                    idx++
                    if (h and 1 == 1) return idx
                }
            }
            return idx
        }
    }
}
