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
import java.util.concurrent.CancellationException
import java.util.zip.ZipEntry
import java.util.zip.ZipFile

/**
 * 流式 / 随机访问 ELF `.so` 解析器（设计 10.10 原生层）：
 * - 通过 [SeekableByteChannel] 按需读取 ELF Header、Program Headers、Section Headers（含 `.shstrtab`）、
 *   `PT_DYNAMIC`、`.dynsym`、`.dynstr`、PLT 重定位表（`.rela.plt`/`.rel.plt` 与 `DT_JMPREL`）及 `PT_NOTE`，
 *   不将 80MB–150MB 的 `libapp.so` / `libxwebcore.so` 整文件读入 Java 堆；
 * - 支持 32 / 64 位、大 / 小端；
 * - 节头被 strip 掉时仍可通过 `.dynamic`（`DT_GNU_HASH`/`DT_HASH`/`DT_JMPREL`）完整还原符号表与 PLT 导入表；
 * - 导出 `machine` / `machineName`、`sections`、`pltImports`、`LoadSegment.flags`、`fileOffsetToVaddr`
 *   以及轻量 C++ Itanium ABI Demangler。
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
    /** `PT_LOAD` 段映射（用于虚拟地址 ↔ 文件偏移转换与权限判定）。 */
    val loads: List<LoadSegment> = emptyList(),
    /** ELF `e_machine` 架构编号（如 `EM_AARCH64 = 183`、`EM_ARM = 40`、`EM_X86_64 = 62`、`EM_386 = 3`）。 */
    val machine: Int = 0,
    /** 节头表（未 strip 时通过 `.shstrtab` 解析出节名与偏移范围）。 */
    val sections: List<Section> = emptyList(),
    /** PLT 重定位表（优先通过 `DT_JMPREL` / `.rela.plt` / `.rel.plt` 流式解析）。 */
    val pltImports: List<PltRelocation> = emptyList(),
    /** 是否小端字节序。 */
    val isLittleEndian: Boolean = true,
    /** `.dynamic` 中发现的 `DT_RELA` 文件偏移与字节大小（供内部重定位辅助扫描使用）。 */
    internal val relaDynSlice: Pair<Long, Long>? = null,
) {
    /** `PT_LOAD` 程序段映射（`flags` 默认 0 保持向后兼容，位定义为 `PF_X=1, PF_W=2, PF_R=4`）。 */
    data class LoadSegment(
        val vaddr: Long,
        val offset: Long,
        val filesz: Long,
        val memsz: Long,
        val flags: Int = 0,
        val align: Long = 0L,
    ) {
        // 保留旧构造器、copy 及其 Kotlin 默认参数入口。
        constructor(vaddr: Long, offset: Long, filesz: Long, memsz: Long, flags: Int = 0) :
            this(vaddr, offset, filesz, memsz, flags, 0L)

        fun copy(
            vaddr: Long = this.vaddr, offset: Long = this.offset, filesz: Long = this.filesz,
            memsz: Long = this.memsz, flags: Int = this.flags,
        ): LoadSegment = LoadSegment(vaddr, offset, filesz, memsz, flags, align)

        val isExecutable: Boolean get() = (flags and PF_X) != 0
        val isWritable: Boolean get() = (flags and PF_W) != 0
        val isReadable: Boolean get() = (flags and PF_R) != 0
    }

    /** 仅当 ELF64 存在 PT_LOAD 且所有段都满足 16 KiB 页对齐要求时为真。 */
    val is16KbPageAligned: Boolean
        get() = is64 && loads.isNotEmpty() && loads.all {
            it.align >= PAGE_SIZE_16K && it.offset % PAGE_SIZE_16K == it.vaddr % PAGE_SIZE_16K
        }

    /** ELF 节头元数据（识别 `.text` / `.rodata` / `.plt` / `.got` / `.init_array` / `.rela.plt` / `.rel.plt` 等）。 */
    data class Section(
        val name: String,
        val type: Int,
        val flags: Long,
        val vaddr: Long,
        val offset: Long,
        val size: Long,
        val entsize: Long = 0L,
    ) {
        val isExecutable: Boolean get() = (flags and SHF_EXECINSTR) != 0L
        val isWritable: Boolean get() = (flags and SHF_WRITE) != 0L
        val isAlloc: Boolean get() = (flags and SHF_ALLOC) != 0L
    }

    /** PLT 延迟绑定重定位条目（`symbolName` → GOT 槽位虚拟地址 `offset`）。 */
    data class PltRelocation(
        val symbolName: String,
        val offset: Long,
        val type: Int,
        val addend: Long = 0L,
    )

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

    /** 可读架构名称（如 `AARCH64`、`ARM`、`X86_64`、`X86`）。 */
    val machineName: String get() = machineNameOf(machine)

    /** 本库导出的全局 / 弱符号名字（给别的库用的）。 */
    val exported: List<String> get() = symbols.filter { !it.imported && it.binding != Sym.Binding.LOCAL && it.name.isNotEmpty() }.map { it.name }

    /** 本库导出的全局 / 弱符号明细（含 `st_value` 与 `st_size`）。 */
    val exportedSymbols: List<Sym> get() = symbols.filter { !it.imported && it.binding != Sym.Binding.LOCAL && it.name.isNotEmpty() }

    /** 从别的库引用的符号名字。 */
    val imported: List<String> get() = symbols.filter { it.imported && it.name.isNotEmpty() }.map { it.name }

    /** 按名称查找节头（例如 `section(".text")`、`section(".rodata")`）。 */
    fun section(name: String): Section? = sections.firstOrNull { it.name == name }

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

    /** 按 `PT_LOAD` 将 ELF 文件内相对偏移转换为虚拟地址；无匹配段时返回 null（无 PT_LOAD 时直接返回 fileOffset）。 */
    fun fileOffsetToVaddr(fileOffset: Long): Long? {
        if (loads.isEmpty()) return fileOffset.takeIf { it >= 0 }
        for (seg in loads) {
            if (fileOffset >= seg.offset && fileOffset < seg.offset + seg.filesz) {
                return seg.vaddr + (fileOffset - seg.offset)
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
            val _ = channel.position(baseOffset + offset)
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

    private data class RawSection(
        val nameIdx: Int,
        val type: Int,
        val flags: Long,
        val vaddr: Long,
        val offset: Long,
        val size: Long,
        val entsize: Long,
    )

    companion object {
        private const val PAGE_SIZE_16K = 16384L
        const val EM_386: Int = 3
        const val EM_MIPS: Int = 8
        const val EM_ARM: Int = 40
        const val EM_X86_64: Int = 62
        const val EM_AARCH64: Int = 183
        const val EM_RISCV: Int = 243

        const val PF_X: Int = 1
        const val PF_W: Int = 2
        const val PF_R: Int = 4

        const val SHF_WRITE: Long = 0x1L
        const val SHF_ALLOC: Long = 0x2L
        const val SHF_EXECINSTR: Long = 0x4L

        const val SHT_STRTAB: Int = 3
        const val SHT_RELA: Int = 4
        const val SHT_DYNAMIC: Int = 6
        const val SHT_NOTE: Int = 7
        const val SHT_REL: Int = 9
        const val SHT_DYNSYM: Int = 11

        private const val MAX_DYNSTR_CHUNK = 16 * 1024 * 1024
        private const val MAX_NOTE_BYTES = 64 * 1024
        private const val MAX_GNU_HASH_ENTRIES = 4_000_000
        private const val MAX_PLT_RELOCS = 262_144
        private const val SYM_BATCH_COUNT = 2048
        private const val RELOC_BATCH_COUNT = 2048

        /** 将 ELF `e_machine` 数值映射为标准架构名称。 */
        fun machineNameOf(machine: Int): String = when (machine) {
            EM_AARCH64 -> "AARCH64"
            EM_ARM -> "ARM"
            EM_X86_64 -> "X86_64"
            EM_386 -> "X86"
            EM_RISCV -> "RISCV"
            EM_MIPS -> "MIPS"
            else -> "MACHINE_$machine"
        }

        /** 轻量 C++ Itanium ABI 符号还原（无法识别时原样安全返回）。 */
        fun demangle(name: String): String = ItaniumDemangler.demangle(name)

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
                val _ = Files.deleteIfExists(tmp)
            }
        }

        /** 解析 ZIP Central Directory，找到未压缩（STORED）条目在文件内的精确数据起始偏移和长度。 */
        internal fun findStoredEntrySlice(zipFile: File, entryName: String): Pair<Long, Long>? = try {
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
                        val commentLen = (tailBuf[i + 20].toInt() and 0xff) or ((tailBuf[i + 21].toInt() and 0xff) shl 8)
                        if (i + 22 + commentLen == tailLen) {
                            eocdPos = i
                            break
                        }
                    }
                }
                if (eocdPos < 0) return null
                val eocd = ByteBuffer.wrap(tailBuf, eocdPos, 22).slice().order(ByteOrder.LITTLE_ENDIAN)
                val cdSize = eocd.getInt(12).toLong() and 0xffffffffL
                val cdOffsetRaw = eocd.getInt(16).toLong() and 0xffffffffL
                if (cdSize == 0L || cdSize == 0xffffffffL || cdOffsetRaw == 0xffffffffL || cdSize > 32L * 1024 * 1024) {
                    return null // 空目录、ZIP64 或超大目录直接回退 ZipFile 流式解压
                }
                val eocdFilePos = fileSize - tailLen + eocdPos
                val zipBaseDelta = (eocdFilePos - (cdOffsetRaw + cdSize)).coerceAtLeast(0L)
                val cdOffset = when {
                    cdOffsetRaw + cdSize <= fileSize && hasMagicAt(ch, cdOffsetRaw, 0x02014b50) -> cdOffsetRaw
                    zipBaseDelta > 0L && cdOffsetRaw + zipBaseDelta + cdSize <= fileSize &&
                        hasMagicAt(ch, cdOffsetRaw + zipBaseDelta, 0x02014b50) -> cdOffsetRaw + zipBaseDelta
                    else -> return null
                }
                val actualDelta = cdOffset - cdOffsetRaw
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
                    val localHeaderOff = (cd.getInt(p + 42).toLong() and 0xffffffffL) + actualDelta
                    if (nameLen == targetBytes.size && p + 46 + nameLen <= cdBytes.size) {
                        var eq = true
                        for (k in 0 until nameLen) {
                            if (cdBytes[p + 46 + k] != targetBytes[k]) { eq = false; break }
                        }
                        if (eq) {
                            if (method != ZipEntry.STORED || compSize != uncompSize || compSize == 0xffffffffL) return null
                            if (localHeaderOff < 0L || localHeaderOff + 30L > fileSize) return null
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
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            null
        }

        private fun hasMagicAt(ch: SeekableByteChannel, offset: Long, expectedMagic: Int): Boolean {
            if (offset < 0L || offset + 4L > ch.size()) return false
            val raw = ByteArray(4)
            readFully(ch, offset, raw)
            return ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN).getInt(0) == expectedMagic
        }

        private fun readFully(ch: SeekableByteChannel, offset: Long, dst: ByteArray) {
            val buf = ByteBuffer.wrap(dst)
            val _ = ch.position(offset)
            while (buf.hasRemaining()) {
                val n = ch.read(buf)
                if (n < 0) break
            }
        }

        private fun readNullTermString(bytes: ByteArray, offset: Int): String {
            if (offset < 0 || offset >= bytes.size) return ""
            var end = offset
            while (end < bytes.size && bytes[end].toInt() != 0) end++
            return String(bytes, offset, end - offset, Charsets.UTF_8)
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
            val isLittleEndian = hdrBytes[5].toInt() != 2
            val order = if (isLittleEndian) ByteOrder.LITTLE_ENDIAN else ByteOrder.BIG_ENDIAN
            val hdr = ByteBuffer.wrap(hdrBytes).order(order)

            val machine = hdr.getShort(0x12).toInt() and 0xffff
            val phoff = if (is64) hdr.getLong(0x20) else hdr.getInt(0x1c).toLong() and 0xffffffffL
            val shoff = if (is64) hdr.getLong(0x28) else hdr.getInt(0x20).toLong() and 0xffffffffL
            val phentsize = hdr.getShort(if (is64) 0x36 else 0x2a).toInt() and 0xffff
            val phnum = hdr.getShort(if (is64) 0x38 else 0x2c).toInt() and 0xffff
            val shentsize = hdr.getShort(if (is64) 0x3a else 0x2e).toInt() and 0xffff
            val shnum = hdr.getShort(if (is64) 0x3c else 0x30).toInt() and 0xffff
            val shstrndx = hdr.getShort(if (is64) 0x3e else 0x32).toInt() and 0xffff

            // 1. 按需读节头表（若存在且未 strip）并解析 `.shstrtab`
            var dynsym: Pair<Long, Long>? = null
            var dynamic: Pair<Long, Long>? = null
            val noteRanges = ArrayList<Pair<Long, Long>>()
            val rawSections = ArrayList<RawSection>()
            if (shoff > 0 && shnum > 0 && shentsize >= (if (is64) 0x28 else 0x18)) {
                val shTableSize = shnum.toLong() * shentsize
                if (shTableSize in 1..(16L * 1024 * 1024) && shoff + shTableSize <= reader.size) {
                    val shBytes = reader.readBytes(shoff, shTableSize.toInt())
                    val shBuf = ByteBuffer.wrap(shBytes).order(order)
                    for (i in 0 until shnum) {
                        val sh = i * shentsize
                        if (sh + shentsize > shBytes.size) break
                        val nameIdx = shBuf.getInt(sh)
                        val type = shBuf.getInt(sh + 4)
                        val flags = if (is64) shBuf.getLong(sh + 0x08) else shBuf.getInt(sh + 0x08).toLong() and 0xffffffffL
                        val vaddr = if (is64) shBuf.getLong(sh + 0x10) else shBuf.getInt(sh + 0x0c).toLong() and 0xffffffffL
                        val off = if (is64) shBuf.getLong(sh + 0x18) else shBuf.getInt(sh + 0x10).toLong() and 0xffffffffL
                        val size = if (is64) shBuf.getLong(sh + 0x20) else shBuf.getInt(sh + 0x14).toLong() and 0xffffffffL
                        val entsize = when {
                            is64 && shentsize >= 0x40 -> shBuf.getLong(sh + 0x38)
                            !is64 && shentsize >= 0x28 -> shBuf.getInt(sh + 0x24).toLong() and 0xffffffffL
                            else -> 0L
                        }
                        rawSections += RawSection(nameIdx, type, flags, vaddr, off, size, entsize)
                        when (type) {
                            SHT_DYNSYM -> dynsym = off to size
                            SHT_DYNAMIC -> dynamic = off to size
                            SHT_NOTE -> if (size in 12..MAX_NOTE_BYTES) noteRanges += off to size
                        }
                    }
                }
            }

            val shstrBytes: ByteArray? = if (shstrndx in 1 until rawSections.size) {
                val shstr = rawSections[shstrndx]
                if (shstr.type == SHT_STRTAB && shstr.size in 1..MAX_DYNSTR_CHUNK && shstr.offset in 0 until reader.size) {
                    reader.readBytes(shstr.offset, minOf(shstr.size, reader.size - shstr.offset).toInt())
                } else {
                    null
                }
            } else {
                null
            }
            val sections = rawSections.map { rs ->
                val secName = if (shstrBytes != null && rs.nameIdx >= 0) readNullTermString(shstrBytes, rs.nameIdx) else ""
                Section(secName, rs.type, rs.flags, rs.vaddr, rs.offset, rs.size, rs.entsize)
            }

            // 2. 按需读程序头表（PT_LOAD 含 p_flags / PT_DYNAMIC / PT_NOTE）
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
                        val flags = if (is64) phBuf.getInt(ph + 0x04) else phBuf.getInt(ph + 0x18)
                        val off = if (is64) phBuf.getLong(ph + 0x08) else phBuf.getInt(ph + 0x04).toLong() and 0xffffffffL
                        val vaddr = if (is64) phBuf.getLong(ph + 0x10) else phBuf.getInt(ph + 0x08).toLong() and 0xffffffffL
                        val filesz = if (is64) phBuf.getLong(ph + 0x20) else phBuf.getInt(ph + 0x10).toLong() and 0xffffffffL
                        val memsz = if (is64) phBuf.getLong(ph + 0x28) else phBuf.getInt(ph + 0x14).toLong() and 0xffffffffL
                        when (type) {
                            1 -> { // PT_LOAD
                                val align = when {
                                    !is64 -> phBuf.getInt(ph + 0x1c).toLong() and 0xffffffffL
                                    phentsize >= 0x38 -> phBuf.getLong(ph + 0x30)
                                    else -> 0L
                                }
                                loads += LoadSegment(vaddr, off, filesz, memsz, flags, align)
                            }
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

            // 4. 按需读 .dynamic（支持 DT_HASH / DT_GNU_HASH / DT_STRTAB / DT_SYMTAB / DT_JMPREL / DT_PLTRELSZ / DT_PLTREL / DT_RELA）
            var strtabVa = 0L
            var symtabVa = 0L
            var gnuHashVa = 0L
            var sysvHashVa = 0L
            var strsz = 0L
            var jmprelVa = 0L
            var pltrelsz = 0L
            var pltrelKind = 0L
            var relaVa = 0L
            var relasz = 0L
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
                        2L -> pltrelsz = value // DT_PLTRELSZ
                        4L -> sysvHashVa = value // DT_HASH
                        5L -> strtabVa = value // DT_STRTAB
                        6L -> symtabVa = value // DT_SYMTAB
                        7L -> relaVa = value // DT_RELA
                        8L -> relasz = value // DT_RELASZ
                        10L -> strsz = value // DT_STRSZ
                        14L -> sonameOffset = value // DT_SONAME
                        20L -> pltrelKind = value // DT_PLTREL (7=DT_RELA, 17=DT_REL)
                        23L -> jmprelVa = value // DT_JMPREL
                        0x6ffffef5L -> gnuHashVa = value // DT_GNU_HASH
                    }
                    p += entSize
                }
            }

            // 5. 字符串表按 DT_STRSZ 一次性读出（仅几 KB~几 MB，绝不读代码段）；无 DT_STRSZ 时按需小块读
            val strtabOff = toOffset(strtabVa)
            val strtabBytes: ByteArray? = if (strtabVa != 0L && strsz in 1..MAX_DYNSTR_CHUNK) {
                reader.readBytes(strtabOff, strsz.toInt())
            } else {
                null
            }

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
            val maxSymbols = if (symOff in 0L until reader.size) {
                minOf((reader.size - symOff) / symEntSize, Int.MAX_VALUE.toLong()).toInt()
            } else {
                0
            }
            val symCount = when {
                maxSymbols == 0 -> 0
                dynsym != null -> (dynsym.second / symEntSize).coerceIn(0L, maxSymbols.toLong()).toInt()
                gnuHashVa != 0L -> gnuHashSymCount(reader, toOffset(gnuHashVa), is64, order, maxSymbols)
                sysvHashVa != 0L -> sysvHashSymCount(reader, toOffset(sysvHashVa), order)
                else -> 0
            }.coerceAtMost(maxSymbols)

            // 7. 分批流式读取 .dynsym，同步维护下标 → 符号名映射供 PLT 重定位解析
            val symbols = ArrayList<Sym>(minOf(symCount, 65536))
            val symNamesByIndex = arrayOfNulls<String>(symCount)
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
                        val globalIdx = i + j
                        if (globalIdx in symNamesByIndex.indices) symNamesByIndex[globalIdx] = name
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

            fun resolveSymNameByIndex(symIdx: Int): String {
                if (symIdx <= 0) return ""
                if (symIdx in symNamesByIndex.indices) return symNamesByIndex[symIdx].orEmpty()
                if (symOff < 0 || symIdx >= maxSymbols) return ""
                val entryOff = symOff + symIdx.toLong() * symEntSize
                val raw = reader.readBytes(entryOff, 4)
                if (raw.size < 4) return ""
                val nameIdx = ByteBuffer.wrap(raw).order(order).getInt(0).toLong() and 0xffffffffL
                return readCString(nameIdx)
            }

            // 8. 流式解析 PLT 重定位表（优先 .dynamic 的 DT_JMPREL/DT_PLTRELSZ/DT_PLTREL，回退 .rela.plt / .rel.plt 节）
            val pltSection = sections.firstOrNull { it.name == ".rela.plt" || it.name == ".rel.plt" }
            val pltOff: Long
            val pltSize: Long
            val pltIsRela: Boolean
            if (jmprelVa != 0L && pltrelsz > 0L) {
                pltOff = toOffset(jmprelVa)
                pltSize = pltrelsz
                pltIsRela = when (pltrelKind) {
                    7L -> true // DT_RELA
                    17L -> false // DT_REL
                    else -> pltSection?.type == SHT_RELA || is64
                }
            } else if (pltSection != null && pltSection.size > 0L) {
                pltOff = pltSection.offset
                pltSize = pltSection.size
                pltIsRela = pltSection.type == SHT_RELA || pltSection.name == ".rela.plt"
            } else {
                pltOff = -1L
                pltSize = 0L
                pltIsRela = is64
            }

            val pltImports = parsePltRelocations(
                reader = reader,
                offset = pltOff,
                size = pltSize,
                is64 = is64,
                isRela = pltIsRela,
                order = order,
                symName = ::resolveSymNameByIndex,
            )

            val relaDynSlice = if (relaVa != 0L && relasz > 0L) {
                toOffset(relaVa) to relasz
            } else {
                sections.firstOrNull { it.name == ".rela.dyn" && it.size > 0L }?.let { it.offset to it.size }
            }

            return Elf(
                is64 = is64,
                soname = soname,
                needed = needed,
                symbols = symbols,
                buildId = buildId,
                loads = loads,
                machine = machine,
                sections = sections,
                pltImports = pltImports,
                isLittleEndian = isLittleEndian,
                relaDynSlice = relaDynSlice,
            )
        }

        private fun parsePltRelocations(
            reader: Reader,
            offset: Long,
            size: Long,
            is64: Boolean,
            isRela: Boolean,
            order: ByteOrder,
            symName: (Int) -> String,
        ): List<PltRelocation> {
            if (offset < 0 || size <= 0 || offset >= reader.size) return emptyList()
            val entSize = when {
                is64 && isRela -> 24
                is64 -> 16
                isRela -> 12
                else -> 8
            }
            val availBytes = minOf(size, reader.size - offset)
            val count = minOf(availBytes / entSize, MAX_PLT_RELOCS.toLong()).toInt()
            if (count <= 0) return emptyList()

            val out = ArrayList<PltRelocation>(minOf(count, 4096))
            var i = 0
            while (i < count) {
                val batch = minOf(RELOC_BATCH_COUNT, count - i)
                val batchBytes = reader.readBytes(offset + i.toLong() * entSize, batch * entSize)
                if (batchBytes.size < entSize) break
                val buf = ByteBuffer.wrap(batchBytes).order(order)
                val actual = batchBytes.size / entSize
                for (j in 0 until actual) {
                    val p = j * entSize
                    val rOffset: Long
                    val symIdx: Int
                    val rType: Int
                    val rAddend: Long
                    if (is64) {
                        rOffset = buf.getLong(p)
                        val rInfo = buf.getLong(p + 8)
                        symIdx = (rInfo ushr 32).toInt()
                        rType = (rInfo and 0xffffffffL).toInt()
                        rAddend = if (isRela) buf.getLong(p + 16) else 0L
                    } else {
                        rOffset = buf.getInt(p).toLong() and 0xffffffffL
                        val rInfo = buf.getInt(p + 4).toLong() and 0xffffffffL
                        symIdx = (rInfo ushr 8).toInt()
                        rType = (rInfo and 0xffL).toInt()
                        rAddend = if (isRela) buf.getInt(p + 8).toLong() else 0L
                    }
                    val name = symName(symIdx)
                    if (name.isNotEmpty()) {
                        out += PltRelocation(name, rOffset, rType, rAddend)
                    }
                }
                i += actual
                if (actual < batch) break
            }
            return out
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

/**
 * 轻量 C++ Itanium ABI Demangler：
 * - 支持 `_Z` 前缀、嵌套命名空间/类 `N...E`、简单长度前缀名、构造/析构（`C1/C2/C3/D0/D1/D2`）、
 *   标准缩写（`St`/`Sa`/`Sb`/`Ss`/`Si`/`So`/`Sd`）、替换回引（`S_`/`S<n>_`）、简单模板 `I...E`
 *   以及常见内置类型与指针/引用/const 修饰符（`i`/`l`/`j`/`m`/`b`/`c`/`v`/`PKc`/`RKSs` 等）；
 * - 遇到无法识别的符号或超深嵌套时零异常安全原样返回。
 */
object ItaniumDemangler {
    private const val MAX_DEPTH = 32

    /** 尝试将 Itanium ABI 修饰名还原为可读 C++ 签名；无法识别时返回原串 [name]。 */
    fun demangle(name: String): String {
        val start = when {
            name.startsWith("_Z") -> 2
            name.startsWith("__Z") -> 3
            else -> return name
        }
        if (start >= name.length) return name
        val parser = Parser(name, start)
        return parser.parseRoot() ?: name
    }

    private class Parser(private val src: String, start: Int) {
        private var pos: Int = start
        private val subs = ArrayList<String>()

        fun parseRoot(): String? {
            if (pos >= src.length) return null
            // 虚表/类型信息等特殊前缀（TV / TI / TS）
            if (src[pos] == 'T' && pos + 1 < src.length) {
                val prefix = when (src[pos + 1]) {
                    'V' -> "vtable for "
                    'I' -> "typeinfo for "
                    'S' -> "typeinfo name for "
                    else -> null
                }
                if (prefix != null) {
                    pos += 2
                    val typeName = parseType(0) ?: return null
                    return if (pos == src.length) prefix + typeName else null
                }
            }
            val parsedName = parseName(0) ?: return null
            if (pos == src.length) return parsedName.full
            // 若函数名是模板，先消耗返回类型仅当标准规则需要时（此处主流常规函数直接跟参数列表）
            val params = ArrayList<String>()
            while (pos < src.length) {
                val t = parseType(0) ?: return null
                params += t
            }
            val paramText = if (params.size == 1 && params[0] == "void") "" else params.joinToString(", ")
            return "${parsedName.full}($paramText)${parsedName.cvSuffix}"
        }

        private data class ParsedName(val full: String, val cvSuffix: String = "")

        private fun parseName(depth: Int): ParsedName? {
            if (depth > MAX_DEPTH || pos >= src.length) return null
            return when (src[pos]) {
                'N' -> parseNestedName(depth + 1)
                'S' -> {
                    if (pos + 1 < src.length && src[pos + 1] == 't') {
                        pos += 2
                        val id = parseUnqualifiedName(null, depth + 1) ?: return null
                        val withTpl = maybeTemplateArgs("std::$id", depth + 1) ?: return null
                        ParsedName(withTpl)
                    } else {
                        val sub = parseSubstitution() ?: return null
                        ParsedName(sub)
                    }
                }
                else -> {
                    val id = parseUnqualifiedName(null, depth + 1) ?: return null
                    val withTpl = maybeTemplateArgs(id, depth + 1) ?: return null
                    ParsedName(withTpl)
                }
            }
        }

        private fun parseNestedName(depth: Int): ParsedName? {
            if (depth > MAX_DEPTH || pos >= src.length || src[pos] != 'N') return null
            pos++ // 跳过 'N'
            val cv = StringBuilder()
            while (pos < src.length) {
                when (src[pos]) {
                    'K' -> { cv.append(" const"); pos++ }
                    'V' -> { cv.append(" volatile"); pos++ }
                    'r' -> { cv.append(" restrict"); pos++ }
                    else -> break
                }
            }
            val parts = ArrayList<String>()
            var lastClass: String? = null
            var prefixAccum = ""
            while (pos < src.length && src[pos] != 'E') {
                val isFirst = parts.isEmpty()
                val isSubstitution = src[pos] == 'S'
                val seg = when {
                    isSubstitution -> parseSubstitution() ?: return null
                    src[pos] == 'I' -> {
                        if (parts.isEmpty()) return null
                        val tpl = parseTemplateArgs(depth + 1) ?: return null
                        parts[parts.lastIndex] = parts.last() + tpl
                        prefixAccum = parts.joinToString("::")
                        if (pos < src.length && src[pos] != 'E') {
                            addSub(prefixAccum)
                        }
                        continue
                    }
                    else -> parseUnqualifiedName(lastClass, depth + 1) ?: return null
                }
                parts += seg
                if (!seg.startsWith("~") && seg != lastClass) {
                    lastClass = seg
                }
                prefixAccum = parts.joinToString("::")
                // 记录除最后一个限定段外的前缀替换表；首个组件为标准缩写或替换引用时不得再次入表
                if (!(isFirst && isSubstitution) && pos < src.length && src[pos] != 'E') {
                    addSub(prefixAccum)
                }
            }
            if (pos >= src.length || src[pos] != 'E' || parts.isEmpty()) return null
            pos++ // 跳过 'E'
            return ParsedName(parts.joinToString("::"), cv.toString())
        }

        private fun parseUnqualifiedName(className: String?, depth: Int): String? {
            if (depth > MAX_DEPTH || pos >= src.length) return null
            val ch = src[pos]
            if (ch in '0'..'9') {
                return parseLengthPrefixed()
            }
            if (ch == 'C' && pos + 1 < src.length && src[pos + 1] in '1'..'3' && className != null) {
                pos += 2
                return className
            }
            if (ch == 'D' && pos + 1 < src.length && src[pos + 1] in '0'..'2' && className != null) {
                pos += 2
                return "~$className"
            }
            return null
        }

        private fun parseLengthPrefixed(): String? {
            var len = 0
            val startDigits = pos
            while (pos < src.length && src[pos] in '0'..'9') {
                len = len * 10 + (src[pos] - '0')
                if (len > 4096) return null
                pos++
            }
            if (pos == startDigits || len <= 0 || pos + len > src.length) return null
            val ident = src.substring(pos, pos + len)
            pos += len
            return ident
        }

        private fun maybeTemplateArgs(base: String, depth: Int): String? {
            if (pos >= src.length || src[pos] != 'I') return base
            val tpl = parseTemplateArgs(depth + 1) ?: return null
            val combined = base + tpl
            addSub(combined)
            return combined
        }

        private fun parseTemplateArgs(depth: Int): String? {
            if (depth > MAX_DEPTH || pos >= src.length || src[pos] != 'I') return null
            pos++ // 跳过 'I'
            val args = ArrayList<String>()
            while (pos < src.length && src[pos] != 'E') {
                val arg = parseType(depth + 1) ?: return null
                args += arg
            }
            if (pos >= src.length || src[pos] != 'E' || args.isEmpty()) return null
            pos++ // 跳过 'E'
            return "<${args.joinToString(", ")}>"
        }

        private fun parseType(depth: Int): String? {
            if (depth > MAX_DEPTH || pos >= src.length) return null
            return when (src[pos]) {
                'v' -> { pos++; "void" }
                'b' -> { pos++; "bool" }
                'c' -> { pos++; "char" }
                'a' -> { pos++; "signed char" }
                'h' -> { pos++; "unsigned char" }
                's' -> { pos++; "short" }
                't' -> { pos++; "unsigned short" }
                'i' -> { pos++; "int" }
                'j' -> { pos++; "unsigned int" }
                'l' -> { pos++; "long" }
                'm' -> { pos++; "unsigned long" }
                'x' -> { pos++; "long long" }
                'y' -> { pos++; "unsigned long long" }
                'f' -> { pos++; "float" }
                'd' -> { pos++; "double" }
                'e' -> { pos++; "long double" }
                'w' -> { pos++; "wchar_t" }
                'z' -> { pos++; "..." }
                'K' -> {
                    pos++
                    val inner = parseType(depth + 1) ?: return null
                    val res = "const $inner"
                    addSub(res)
                    res
                }
                'V' -> {
                    pos++
                    val inner = parseType(depth + 1) ?: return null
                    val res = "volatile $inner"
                    addSub(res)
                    res
                }
                'P' -> {
                    pos++
                    val inner = parseType(depth + 1) ?: return null
                    val res = "$inner*"
                    addSub(res)
                    res
                }
                'R' -> {
                    pos++
                    val inner = parseType(depth + 1) ?: return null
                    val res = "$inner&"
                    addSub(res)
                    res
                }
                'O' -> {
                    pos++
                    val inner = parseType(depth + 1) ?: return null
                    val res = "$inner&&"
                    addSub(res)
                    res
                }
                'N' -> {
                    val nested = parseNestedName(depth + 1) ?: return null
                    addSub(nested.full)
                    nested.full
                }
                'S' -> {
                    val sub = parseSubstitution() ?: return null
                    maybeTemplateArgs(sub, depth + 1)
                }
                in '0'..'9' -> {
                    val ident = parseLengthPrefixed() ?: return null
                    if (pos < src.length && src[pos] == 'I') {
                        addSub(ident)
                        maybeTemplateArgs(ident, depth + 1)
                    } else {
                        addSub(ident)
                        ident
                    }
                }
                else -> null
            }
        }

        private fun parseSubstitution(): String? {
            if (pos >= src.length || src[pos] != 'S') return null
            if (pos + 1 >= src.length) return null
            when (src[pos + 1]) {
                't' -> { pos += 2; return "std" }
                'a' -> { pos += 2; return "std::allocator" }
                'b' -> { pos += 2; return "std::basic_string" }
                's' -> { pos += 2; return "std::string" }
                'i' -> { pos += 2; return "std::istream" }
                'o' -> { pos += 2; return "std::ostream" }
                'd' -> { pos += 2; return "std::iostream" }
                '_' -> {
                    pos += 2
                    return subs.getOrNull(0)
                }
            }
            // S<base36>_：下标 = base36 + 1
            var p = pos + 1
            var idx = 0
            while (p < src.length && src[p] != '_') {
                val d = when (val c = src[p]) {
                    in '0'..'9' -> c - '0'
                    in 'A'..'Z' -> c - 'A' + 10
                    else -> return null
                }
                idx = idx * 36 + d
                if (idx > 65536) return null
                p++
            }
            if (p >= src.length || src[p] != '_') return null
            pos = p + 1
            return subs.getOrNull(idx + 1)
        }

        private fun addSub(value: String) {
            if (value.isNotEmpty() && subs.size < 512) {
                subs += value
            }
        }
    }
}
