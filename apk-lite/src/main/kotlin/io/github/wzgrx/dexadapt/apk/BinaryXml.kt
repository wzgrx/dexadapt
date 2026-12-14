package io.github.wzgrx.dexadapt.apk

import java.nio.ByteBuffer
import java.nio.ByteOrder

/** 解析后的 XML 元素：属性按名字存（`android:` 前缀去掉），值是可读的文字。 */
data class XmlElement(val name: String, val attrs: Map<String, String>, val children: List<XmlElement>) {
    fun child(name: String): XmlElement? = children.firstOrNull { it.name == name }
    fun all(name: String): List<XmlElement> = children.filter { it.name == name }
}

/**
 * Android 编译后的二进制 XML（`AndroidManifest.xml`、`res/layout/...`）解析器，只依赖格式本身（`ResXMLTree`）。
 * 资源混淆（AndResGuard 一类）会把属性名的字符串清空，此时按资源映射表里的系统属性 ID 还原常用属性名。
 */
object BinaryXml {
    private const val RES_STRING_POOL = 0x0001
    private const val RES_XML = 0x0003
    private const val RES_XML_START_ELEMENT = 0x0102
    private const val RES_XML_END_ELEMENT = 0x0103
    private const val RES_XML_RESOURCE_MAP = 0x0180
    private const val UTF8_FLAG = 1 shl 8

    /** 系统属性 ID → 名字（属性名字符串被混淆清空时用于兜底还原）。 */
    private val ATTR_IDS = mapOf(
        0x01010003 to "name", 0x01010001 to "label", 0x01010002 to "icon", 0x01010006 to "permission",
        0x0101000f to "debuggable", 0x01010010 to "exported", 0x01010011 to "process", 0x01010012 to "taskAffinity",
        0x0101000e to "enabled", 0x01010018 to "authorities", 0x01010024 to "value", 0x01010025 to "resource",
        0x01010026 to "mimeType", 0x01010027 to "scheme", 0x01010028 to "host", 0x01010029 to "port", 0x0101002a to "path",
        0x0101002b to "pathPrefix", 0x0101002c to "pathPattern", 0x0101021b to "versionCode", 0x0101021c to "versionName",
        0x0101020c to "minSdkVersion", 0x01010270 to "targetSdkVersion", 0x01010271 to "maxSdkVersion",
        0x01010202 to "targetActivity", 0x01010000 to "theme", 0x0101001d to "launchMode", 0x0101022b to "installLocation",
        0x01010572 to "compileSdkVersion", 0x01010573 to "compileSdkVersionCodename", 0x01010576 to "versionCodeMajor",
        0x0101000c to "hasCode", 0x0101021d to "sharedUserId", 0x01010447 to "isSplitRequired",
        0x010104ea to "extractNativeLibs", 0x01010490 to "split",
    )

    fun parse(bytes: ByteArray): XmlElement {
        require(bytes.size >= 8) { "not a binary XML file" }
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        require(buf.short.toInt() and 0xffff == RES_XML) { "not a binary XML file" }
        val headerSize = buf.short.toInt() and 0xffff
        val total = buf.int.toLong() and 0xffffffffL
        require(headerSize >= 8 && total >= headerSize.toLong()) { "not a binary XML file" }
        val limit = minOf(total, bytes.size.toLong()).toInt()
        var strings: List<String> = emptyList()
        var resIds = IntArray(0)
        val root = Node("#root")
        val stack = ArrayDeque<Node>().apply { addLast(root) }
        var pos = headerSize
        while (pos.toLong() + 8L <= limit.toLong()) {
            val type = buf.getShort(pos).toInt() and 0xffff
            val hdr = buf.getShort(pos + 2).toInt() and 0xffff
            val size = buf.getInt(pos + 4).toLong() and 0xffffffffL
            if (hdr < 8 || size < hdr.toLong() || pos.toLong() + size > limit.toLong()) break
            val chunkEnd = (pos.toLong() + size).toInt()
            when (type) {
                RES_STRING_POOL -> strings = stringPool(buf, pos, chunkEnd)
                RES_XML_RESOURCE_MAP -> {
                    val count = ((size - hdr.toLong()) / 4L).toInt()
                    resIds = IntArray(count) { buf.getInt(pos + hdr + it * 4) }
                }
                RES_XML_START_ELEMENT -> {
                    val ext = pos.toLong() + hdr.toLong()
                    if (ext + 14L <= chunkEnd.toLong()) {
                        val extInt = ext.toInt()
                        val name = str(strings, buf.getInt(extInt + 4))
                        val attrStart = buf.getShort(extInt + 8).toInt() and 0xffff
                        val attrSize = buf.getShort(extInt + 10).toInt() and 0xffff
                        val attrCount = buf.getShort(extInt + 12).toInt() and 0xffff
                        val attrs = LinkedHashMap<String, String>()
                        if (attrSize >= 20) {
                            for (i in 0 until attrCount) {
                                val aLong = ext + attrStart.toLong() + i.toLong() * attrSize.toLong()
                                if (aLong < ext || aLong + 20L > chunkEnd.toLong()) break
                                val a = aLong.toInt()
                                val nameIdx = buf.getInt(a + 4)
                                val attrName = str(strings, nameIdx).ifEmpty {
                                    resIds.getOrNull(nameIdx)?.let(ATTR_IDS::get) ?: "attr$nameIdx"
                                }
                                val raw = buf.getInt(a + 8)
                                val dataType = buf.get(a + 15).toInt() and 0xff
                                val data = buf.getInt(a + 16)
                                attrs[attrName] = value(strings, raw, dataType, data)
                            }
                        }
                        val node = Node(name, attrs)
                        stack.last().children += node
                        stack.addLast(node)
                    }
                }
                RES_XML_END_ELEMENT -> if (stack.size > 1) {
                    val _ = stack.removeLast()
                }
            }
            pos = chunkEnd
        }
        return root.children.firstOrNull()?.freeze() ?: error("empty XML")
    }

    private class Node(val name: String, val attrs: Map<String, String> = emptyMap(), val children: MutableList<Node> = ArrayList()) {
        fun freeze(): XmlElement = XmlElement(name, attrs, children.map { it.freeze() })
    }

    private fun str(strings: List<String>, i: Int) = if (i < 0 || i >= strings.size) "" else strings[i]

    private fun value(strings: List<String>, raw: Int, type: Int, data: Int): String = when (type) {
        0x03 -> str(strings, if (raw >= 0) raw else data) // TYPE_STRING
        0x12 -> (data != 0).toString() // TYPE_INT_BOOLEAN
        0x10 -> data.toString() // TYPE_INT_DEC
        0x11 -> "0x" + Integer.toHexString(data) // TYPE_INT_HEX
        0x01 -> "@0x" + Integer.toHexString(data) // TYPE_REFERENCE
        0x02 -> "?0x" + Integer.toHexString(data) // TYPE_ATTRIBUTE
        0x04 -> java.lang.Float.intBitsToFloat(data).toString() // TYPE_FLOAT
        else -> if (raw >= 0) str(strings, raw) else "0x" + Integer.toHexString(data)
    }

    private fun stringPool(buf: ByteBuffer, start: Int, limit: Int): List<String> {
        if (start < 0 || start.toLong() + 28L > limit.toLong()) return emptyList()
        val hdrSize = buf.getShort(start + 2).toInt() and 0xffff
        val count = buf.getInt(start + 8).toLong() and 0xffffffffL
        val flags = buf.getInt(start + 16)
        val stringsStart = buf.getInt(start + 20).toLong() and 0xffffffffL
        if (hdrSize < 28 || count <= 0L || stringsStart < hdrSize.toLong()) return emptyList()
        val offsetsBase = start.toLong() + hdrSize.toLong()
        val dataBase = start.toLong() + stringsStart
        val limitLong = limit.toLong()
        if (offsetsBase > limitLong || dataBase < offsetsBase || dataBase >= limitLong) return emptyList()
        val safeCount = minOf(count, ((limitLong - offsetsBase) / 4L).coerceAtLeast(0L)).toInt()
        val utf8 = (flags and UTF8_FLAG) != 0
        return List(safeCount) { i ->
            val rel = buf.getInt((offsetsBase + i.toLong() * 4L).toInt()).toLong() and 0xffffffffL
            var p = dataBase + rel
            if (p < dataBase || p >= limitLong) return@List ""
            if (utf8) {
                // UTF-16 字符长度（跳过）和 UTF-8 字节长度，各 1～2 字节
                p += if (buf.get(p.toInt()).toInt() and 0x80 != 0) 2L else 1L
                if (p >= limitLong) return@List ""
                var len = buf.get(p.toInt()).toInt() and 0xff
                if (len and 0x80 != 0) {
                    if (p + 1L >= limitLong) return@List ""
                    len = ((len and 0x7f) shl 8) or (buf.get((p + 1L).toInt()).toInt() and 0xff)
                    p += 2L
                } else {
                    p += 1L
                }
                if (len < 0 || p + len.toLong() > limitLong) return@List ""
                val pInt = p.toInt()
                val b = ByteArray(len)
                for (k in 0 until len) b[k] = buf.get(pInt + k)
                String(b, Charsets.UTF_8)
            } else {
                if (p + 2L > limitLong) return@List ""
                var len = buf.getShort(p.toInt()).toInt() and 0xffff
                if (len and 0x8000 != 0) {
                    if (p + 4L > limitLong) return@List ""
                    len = ((len and 0x7fff) shl 16) or (buf.getShort((p + 2L).toInt()).toInt() and 0xffff)
                    p += 4L
                } else {
                    p += 2L
                }
                val byteLen = len.toLong() * 2L
                if (len < 0 || p + byteLen > limitLong) return@List ""
                val pInt = p.toInt()
                val c = CharArray(len) { k -> buf.getChar(pInt + k * 2) }
                String(c)
            }
        }
    }
}
