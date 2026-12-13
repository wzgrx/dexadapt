package io.github.wzgrx.dexadapt.apk

import io.github.wzgrx.dexadapt.resolve.SymbolSource
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.InputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.concurrent.CancellationException
import java.util.zip.ZipFile

/**
 * 轻量流式 Android `resources.arsc` 二进制资源表解析器：
 * - 解析 `RES_TABLE_TYPE`、`RES_STRING_POOL_TYPE`、`RES_TABLE_PACKAGE_TYPE`、
 *   `RES_TABLE_TYPE_SPEC_TYPE` 与 `RES_TABLE_TYPE_TYPE`；
 * - 同时支持 UTF-8 与 UTF-16 字符串池，兼容标准条目、`FLAG_SPARSE`、`FLAG_OFFSET16` 与 Android 14+ `FLAG_COMPACT` 紧凑条目；
 * - 内置字节上限保护（防畸形压缩炸弹），跳过与资源名无关的全局值字符串池，低内存快速提取 `type/name ↔ resId` 映射。
 */
class ArscTable private constructor(
    private val byTypeAndName: Map<String, Int>,
    private val byPkgTypeAndName: Map<String, Int>,
    private val nameById: Map<Int, String>,
    private val fullNameById: Map<Int, String>,
    /** 表中解析出的全部包名集合。 */
    val packageNames: Set<String>,
) {
    /** 已索引的资源 ID 总数。 */
    val size: Int get() = nameById.size

    /** 按资源类型与名称查询整型资源 ID（例如 `idOf("id", "feed_ad_tag") -> 0x7f0a1234`）。 */
    fun idOf(type: String, name: String): Int? {
        if (type.isEmpty() || name.isEmpty()) return null
        return byTypeAndName["$type/$name"]
    }

    /**
     * 按资源规格串查询整型资源 ID：
     * - 支持 `"id/name"`（默认匹配首个包，通常是宿主 `0x7f` 包）；
     * - 支持 `"pkg:id/name"`（精确限定包名）；
     * - 容忍可选前缀 `"@"`（如 `"@id/name"`）。
     */
    fun idOf(spec: String): Int? {
        val clean = spec.trim().removePrefix("@")
        val slash = clean.indexOf('/')
        if (slash <= 0 || slash + 1 >= clean.length) return null
        val colon = clean.indexOf(':')
        return if (colon in 1 until slash) {
            byPkgTypeAndName[clean]
        } else if (colon < 0) {
            byTypeAndName[clean]
        } else {
            null
        }
    }

    /** 按整型资源 ID 反查 `"type/name"`（例如 `0x7f0a1234 -> "id/feed_ad_tag"`）。 */
    fun nameOf(resId: Int): String? = nameById[resId]

    /** 按整型资源 ID 反查带包名全称 `"pkg:type/name"`。 */
    fun fullNameOf(resId: Int): String? = fullNameById[resId]

    companion object {
        private const val RES_STRING_POOL_TYPE = 0x0001
        private const val RES_TABLE_TYPE = 0x0002
        private const val RES_TABLE_PACKAGE_TYPE = 0x0200
        private const val RES_TABLE_TYPE_TYPE = 0x0201
        private const val RES_TABLE_TYPE_SPEC_TYPE = 0x0202

        private const val UTF8_FLAG = 1 shl 8
        private const val TYPE_FLAG_SPARSE = 0x01
        private const val TYPE_FLAG_OFFSET16 = 0x02
        private const val ENTRY_FLAG_COMPACT = 0x0008
        private const val NO_ENTRY = -1
        private const val NO_ENTRY_16 = 0xFFFF

        /** 默认最大允许读取的 `resources.arsc` 字节数（128 MiB），防止畸形压缩炸弹触发 OOM。 */
        const val DEFAULT_MAX_BYTES: Int = 128 * 1024 * 1024

        /** 从 `resources.arsc` 原始字节解析资源映射表。 */
        fun parse(bytes: ByteArray, maxBytes: Int = DEFAULT_MAX_BYTES): ArscTable {
            require(maxBytes > 0) { "maxBytes 必须 > 0：$maxBytes" }
            require(bytes.size <= maxBytes) { "resources.arsc 超过字节上限：${bytes.size} > $maxBytes" }
            require(bytes.size >= 12) { "resources.arsc 内容过短：${bytes.size}" }

            val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
            val rootType = buf.getShort(0).toInt() and 0xffff
            val rootHeaderSize = buf.getShort(2).toInt() and 0xffff
            val rootSize = buf.getInt(4)
            require(rootType == RES_TABLE_TYPE) { "不是合法的 resources.arsc（chunk type=0x${rootType.toString(16)}）" }
            require(rootHeaderSize >= 12 && rootSize >= rootHeaderSize) { "resources.arsc 头部尺寸无效" }

            val limit = minOf(rootSize.toLong() and 0xffffffffL, bytes.size.toLong()).toInt()
            val byTypeAndName = LinkedHashMap<String, Int>()
            val byPkgTypeAndName = LinkedHashMap<String, Int>()
            val nameById = LinkedHashMap<Int, String>()
            val fullNameById = LinkedHashMap<Int, String>()
            val pkgNames = LinkedHashSet<String>()

            var pos = rootHeaderSize
            while (pos + 8 <= limit) {
                val type = buf.getShort(pos).toInt() and 0xffff
                val hdrSize = buf.getShort(pos + 2).toInt() and 0xffff
                val chunkSize = buf.getInt(pos + 4)
                if (hdrSize < 8 || chunkSize < hdrSize || pos.toLong() + chunkSize.toLong() > limit.toLong()) break
                if (type == RES_TABLE_PACKAGE_TYPE) {
                    parsePackage(
                        buf = buf,
                        pkgStart = pos,
                        pkgHeaderSize = hdrSize,
                        pkgEnd = pos + chunkSize,
                        byTypeAndName = byTypeAndName,
                        byPkgTypeAndName = byPkgTypeAndName,
                        nameById = nameById,
                        fullNameById = fullNameById,
                        pkgNames = pkgNames,
                    )
                }
                pos += chunkSize
            }
            return ArscTable(byTypeAndName, byPkgTypeAndName, nameById, fullNameById, pkgNames)
        }

        /** 从单个 APK 中解析 `resources.arsc`；不包含或不可读时返回 null。 */
        fun fromApk(apk: File, maxBytes: Int = DEFAULT_MAX_BYTES): ArscTable? {
            if (!apk.isFile) return null
            return try {
                ZipFile(apk).use { zip ->
                    val entry = zip.getEntry("resources.arsc") ?: return null
                    if (entry.size > maxBytes.toLong()) {
                        throw IllegalArgumentException("resources.arsc 超过字节上限：${entry.size} > $maxBytes")
                    }
                    val bytes = zip.getInputStream(entry).use { readLimited(it, maxBytes) }
                    parse(bytes, maxBytes)
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: VirtualMachineError) {
                throw e
            } catch (e: IllegalArgumentException) {
                throw e
            } catch (_: Exception) {
                null
            }
        }

        /** 从 [ApkSet] 解析并合并各拆分包的 `resources.arsc`（`base.apk` 优先）；全部不含时返回 null。 */
        fun fromApkSet(set: ApkSet, maxBytes: Int = DEFAULT_MAX_BYTES): ArscTable? {
            val tables = ArrayList<ArscTable>()
            for (apk in set.files) {
                val table = fromApk(apk, maxBytes)
                if (table != null) tables += table
            }
            if (tables.isEmpty()) return null
            if (tables.size == 1) return tables.single()
            val byTypeAndName = LinkedHashMap<String, Int>()
            val byPkgTypeAndName = LinkedHashMap<String, Int>()
            val nameById = LinkedHashMap<Int, String>()
            val fullNameById = LinkedHashMap<Int, String>()
            val pkgNames = LinkedHashSet<String>()
            for (t in tables) {
                for ((k, v) in t.byTypeAndName) {
                    val _ = byTypeAndName.putIfAbsent(k, v)
                }
                for ((k, v) in t.byPkgTypeAndName) {
                    val _ = byPkgTypeAndName.putIfAbsent(k, v)
                }
                for ((k, v) in t.nameById) {
                    val _ = nameById.putIfAbsent(k, v)
                }
                for ((k, v) in t.fullNameById) {
                    val _ = fullNameById.putIfAbsent(k, v)
                }
                val _ = pkgNames.addAll(t.packageNames)
            }
            return ArscTable(byTypeAndName, byPkgTypeAndName, nameById, fullNameById, pkgNames)
        }

        private fun readLimited(input: InputStream, maxBytes: Int): ByteArray {
            val out = ByteArrayOutputStream()
            val buf = ByteArray(16 * 1024)
            var total = 0
            while (true) {
                val n = input.read(buf)
                if (n < 0) break
                total += n
                require(total <= maxBytes) { "resources.arsc 解压流超过字节上限：$maxBytes" }
                out.write(buf, 0, n)
            }
            return out.toByteArray()
        }

        private fun parsePackage(
            buf: ByteBuffer,
            pkgStart: Int,
            pkgHeaderSize: Int,
            pkgEnd: Int,
            byTypeAndName: MutableMap<String, Int>,
            byPkgTypeAndName: MutableMap<String, Int>,
            nameById: MutableMap<Int, String>,
            fullNameById: MutableMap<Int, String>,
            pkgNames: MutableSet<String>,
        ) {
            if (pkgHeaderSize < 284 || pkgStart + pkgHeaderSize > pkgEnd) return
            val pkgId = buf.getInt(pkgStart + 8) and 0xff
            val pkgName = readUtf16Fixed(buf, pkgStart + 12, 128)
            if (pkgName.isNotEmpty()) {
                val _ = pkgNames.add(pkgName)
            }
            val typeStringsOff = buf.getInt(pkgStart + 268)
            val keyStringsOff = buf.getInt(pkgStart + 276)
            val typeIdOffset = if (pkgHeaderSize >= 288) buf.getInt(pkgStart + 284).coerceAtLeast(0) else 0

            val typeStrings = if (typeStringsOff >= pkgHeaderSize && pkgStart + typeStringsOff + 28 <= pkgEnd) {
                parseStringPoolAt(buf, pkgStart + typeStringsOff, pkgEnd)
            } else {
                emptyList()
            }
            val keyStrings = if (keyStringsOff >= pkgHeaderSize && pkgStart + keyStringsOff + 28 <= pkgEnd) {
                parseStringPoolAt(buf, pkgStart + keyStringsOff, pkgEnd)
            } else {
                emptyList()
            }

            // 扫描包内子块：识别 RES_TABLE_TYPE_SPEC_TYPE（校验跳过）与 RES_TABLE_TYPE_TYPE（提取具体条目）
            var pos = pkgStart + pkgHeaderSize
            val knownTypes = HashSet<Int>()
            while (pos + 8 <= pkgEnd) {
                val chunkType = buf.getShort(pos).toInt() and 0xffff
                val hdrSize = buf.getShort(pos + 2).toInt() and 0xffff
                val chunkSize = buf.getInt(pos + 4)
                if (hdrSize < 8 || chunkSize < hdrSize || pos.toLong() + chunkSize.toLong() > pkgEnd.toLong()) break
                when (chunkType) {
                    RES_TABLE_TYPE_SPEC_TYPE -> {
                        if (hdrSize >= 16) {
                            val typeId = buf.get(pos + 8).toInt() and 0xff
                            val _ = knownTypes.add(typeId)
                        }
                    }
                    RES_TABLE_TYPE_TYPE -> {
                        parseTypeChunk(
                            buf = buf,
                            chunkStart = pos,
                            hdrSize = hdrSize,
                            chunkEnd = pos + chunkSize,
                            pkgId = pkgId,
                            pkgName = pkgName,
                            typeIdOffset = typeIdOffset,
                            typeStrings = typeStrings,
                            keyStrings = keyStrings,
                            byTypeAndName = byTypeAndName,
                            byPkgTypeAndName = byPkgTypeAndName,
                            nameById = nameById,
                            fullNameById = fullNameById,
                        )
                    }
                }
                pos += chunkSize
            }
        }

        private fun parseTypeChunk(
            buf: ByteBuffer,
            chunkStart: Int,
            hdrSize: Int,
            chunkEnd: Int,
            pkgId: Int,
            pkgName: String,
            typeIdOffset: Int,
            typeStrings: List<String>,
            keyStrings: List<String>,
            byTypeAndName: MutableMap<String, Int>,
            byPkgTypeAndName: MutableMap<String, Int>,
            nameById: MutableMap<Int, String>,
            fullNameById: MutableMap<Int, String>,
        ) {
            if (hdrSize < 20 || chunkStart + hdrSize > chunkEnd) return
            val typeId = buf.get(chunkStart + 8).toInt() and 0xff
            val flags = buf.get(chunkStart + 9).toInt() and 0xff
            val entryCount = buf.getInt(chunkStart + 12)
            val entriesStart = buf.getInt(chunkStart + 16)
            if (typeId <= 0 || entryCount <= 0 || entriesStart < hdrSize) return

            val typeIdxAdjusted = (typeId - 1) - typeIdOffset
            val typeName = typeStrings.getOrNull(typeIdxAdjusted)?.takeIf { it.isNotEmpty() }
                ?: typeStrings.getOrNull(typeId - 1)?.takeIf { it.isNotEmpty() }
                ?: return

            val isSparse = (flags and TYPE_FLAG_SPARSE) != 0
            val isOffset16 = !isSparse && (flags and TYPE_FLAG_OFFSET16) != 0
            val tableStart = chunkStart + hdrSize
            val dataBase = chunkStart + entriesStart
            if (dataBase > chunkEnd) return

            val offsetItemSize = if (isOffset16) 2 else 4
            val maxOffsets = ((chunkEnd - tableStart) / offsetItemSize).coerceAtLeast(0)
            val count = minOf(entryCount, maxOffsets)

            for (i in 0 until count) {
                val entryId: Int
                val entryRelOffset: Int
                when {
                    isSparse -> {
                        val p = tableStart + i * 4
                        entryId = buf.getShort(p).toInt() and 0xffff
                        val off16 = buf.getShort(p + 2).toInt() and 0xffff
                        if (off16 == NO_ENTRY_16) continue
                        entryRelOffset = off16 * 4
                    }
                    isOffset16 -> {
                        entryId = i
                        val off16 = buf.getShort(tableStart + i * 2).toInt() and 0xffff
                        if (off16 == NO_ENTRY_16) continue
                        entryRelOffset = off16 * 4
                    }
                    else -> {
                        entryId = i
                        val off32 = buf.getInt(tableStart + i * 4)
                        if (off32 == NO_ENTRY || off32 < 0) continue
                        entryRelOffset = off32
                    }
                }
                val entryPosLong = dataBase.toLong() + entryRelOffset.toLong()
                if (entryPosLong < dataBase.toLong() || entryPosLong + 8L > chunkEnd.toLong()) continue
                val entryPos = entryPosLong.toInt()
                val entryFlags = buf.getShort(entryPos + 2).toInt() and 0xffff
                val keyIndex = if ((entryFlags and ENTRY_FLAG_COMPACT) != 0) {
                    buf.getShort(entryPos).toInt() and 0xffff
                } else {
                    buf.getInt(entryPos + 4)
                }
                val entryName = keyStrings.getOrNull(keyIndex)?.takeIf { it.isNotEmpty() } ?: continue
                val resId = (pkgId shl 24) or (typeId shl 16) or (entryId and 0xffff)
                val shortKey = "$typeName/$entryName"
                val _ = nameById.putIfAbsent(resId, shortKey)
                val _ = byTypeAndName.putIfAbsent(shortKey, resId)
                if (pkgName.isNotEmpty()) {
                    val fullKey = "$pkgName:$shortKey"
                    val _ = fullNameById.putIfAbsent(resId, fullKey)
                    val _ = byPkgTypeAndName.putIfAbsent(fullKey, resId)
                }
            }
        }

        private fun parseStringPoolAt(buf: ByteBuffer, start: Int, limit: Int): List<String> {
            if (start < 0 || start + 28 > limit) return emptyList()
            val type = buf.getShort(start).toInt() and 0xffff
            val hdrSize = buf.getShort(start + 2).toInt() and 0xffff
            val chunkSize = buf.getInt(start + 4)
            if (type != RES_STRING_POOL_TYPE || hdrSize < 28 || chunkSize < hdrSize) return emptyList()
            val poolEnd = minOf(limit.toLong(), start.toLong() + (chunkSize.toLong() and 0xffffffffL)).toInt()
            val count = buf.getInt(start + 8)
            val flags = buf.getInt(start + 16)
            val stringsStart = buf.getInt(start + 20)
            if (count <= 0 || stringsStart < hdrSize) return emptyList()
            val offsetsBase = start + hdrSize
            val maxEntries = ((poolEnd - offsetsBase) / 4).coerceAtLeast(0)
            val safeCount = minOf(count, maxEntries)
            val dataBase = start + stringsStart
            if (dataBase >= poolEnd) return emptyList()
            val utf8 = (flags and UTF8_FLAG) != 0

            val out = ArrayList<String>(safeCount)
            for (i in 0 until safeCount) {
                val rel = buf.getInt(offsetsBase + i * 4)
                if (rel < 0) {
                    out += ""
                    continue
                }
                var p = dataBase + rel
                if (p < dataBase || p >= poolEnd) {
                    out += ""
                    continue
                }
                if (utf8) {
                    // UTF-16 字符长度（1~2 字节，跳过）
                    val charLenFirst = buf.get(p).toInt() and 0xff
                    p += if ((charLenFirst and 0x80) != 0) 2 else 1
                    if (p >= poolEnd) {
                        out += ""
                        continue
                    }
                    // UTF-8 字节长度（1~2 字节）
                    var byteLen = buf.get(p).toInt() and 0xff
                    if ((byteLen and 0x80) != 0) {
                        if (p + 1 >= poolEnd) {
                            out += ""
                            continue
                        }
                        byteLen = ((byteLen and 0x7f) shl 8) or (buf.get(p + 1).toInt() and 0xff)
                        p += 2
                    } else {
                        p += 1
                    }
                    if (p + byteLen > poolEnd) {
                        out += ""
                        continue
                    }
                    val bytes = ByteArray(byteLen)
                    for (k in 0 until byteLen) bytes[k] = buf.get(p + k)
                    out += String(bytes, Charsets.UTF_8)
                } else {
                    if (p + 2 > poolEnd) {
                        out += ""
                        continue
                    }
                    var charLen = buf.getShort(p).toInt() and 0xffff
                    if ((charLen and 0x8000) != 0) {
                        if (p + 4 > poolEnd) {
                            out += ""
                            continue
                        }
                        charLen = ((charLen and 0x7fff) shl 16) or (buf.getShort(p + 2).toInt() and 0xffff)
                        p += 4
                    } else {
                        p += 2
                    }
                    val byteLen = charLen.toLong() * 2L
                    if (charLen < 0 || p.toLong() + byteLen > poolEnd.toLong()) {
                        out += ""
                        continue
                    }
                    val chars = CharArray(charLen) { k -> buf.getChar(p + k * 2) }
                    out += String(chars)
                }
            }
            return out
        }

        private fun readUtf16Fixed(buf: ByteBuffer, start: Int, maxChars: Int): String {
            val sb = StringBuilder()
            for (i in 0 until maxChars) {
                val c = buf.getChar(start + i * 2)
                if (c == '\u0000') break
                sb.append(c)
            }
            return sb.toString()
        }
    }
}

/**
 * 为任意 [SymbolSource] 挂载 [ArscTable]，打通 [SymbolSource.resourceId] 与
 * `:core` `MethodShape.usesResources` 的资源名反查通道。
 */
fun SymbolSource.withArsc(arsc: ArscTable): SymbolSource = ArscSymbolSource(this, arsc)

private class ArscSymbolSource(
    private val delegate: SymbolSource,
    private val arsc: ArscTable,
) : SymbolSource by delegate {
    override fun resourceId(type: String, name: String): Int? {
        val hit = if (':' in type) arsc.idOf("$type/$name") else arsc.idOf(type, name)
        return hit ?: delegate.resourceId(type, name)
    }
}
