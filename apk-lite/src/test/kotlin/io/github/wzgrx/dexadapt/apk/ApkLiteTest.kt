package io.github.wzgrx.dexadapt.apk

import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/**
 * `:apk-lite` 模块单元测试：覆盖 P1-18（ARSC `typeIdOffset`）、P1-S4（32 位偏移溢出防护）与 [ApkLiteInspector]。
 */
class ApkLiteTest {
    @get:Rule
    val temp = TemporaryFolder()

    @Before
    fun setup() {
        ApkLiteInspector.clearCache()
    }

    @After
    fun tearDown() {
        ApkLiteInspector.clearCache()
    }

    private fun buildStringPoolChunk(strings: List<String>, utf8: Boolean): ByteArray {
        val data = ByteArrayOutputStream()
        val offsets = IntArray(strings.size)
        for (i in strings.indices) {
            offsets[i] = data.size()
            val s = strings[i]
            if (utf8) {
                val raw = s.toByteArray(Charsets.UTF_8)
                data.write(s.length)
                data.write(raw.size)
                data.write(raw)
                data.write(0)
            } else {
                data.write(s.length and 0xff)
                data.write((s.length ushr 8) and 0xff)
                for (ch in s) {
                    data.write(ch.code and 0xff)
                    data.write((ch.code ushr 8) and 0xff)
                }
                data.write(0)
                data.write(0)
            }
        }
        while (data.size() % 4 != 0) data.write(0)
        val headerSize = 28
        val stringsStart = headerSize + strings.size * 4
        val total = stringsStart + data.size()
        val out = ByteArray(total)
        val buf = ByteBuffer.wrap(out).order(ByteOrder.LITTLE_ENDIAN)
        buf.putShort(0, 0x0001)
        buf.putShort(2, headerSize.toShort())
        buf.putInt(4, total)
        buf.putInt(8, strings.size)
        buf.putInt(12, 0)
        buf.putInt(16, if (utf8) (1 shl 8) else 0)
        buf.putInt(20, stringsStart)
        buf.putInt(24, 0)
        for (i in offsets.indices) buf.putInt(headerSize + i * 4, offsets[i])
        System.arraycopy(data.toByteArray(), 0, out, stringsStart, data.size())
        return out
    }

    private data class BuiltArsc(
        val bytes: ByteArray,
        val pkgOffset: Int,
        val typePoolOffset: Int,
        val keyPoolOffset: Int,
        val firstTypeChunkOffset: Int,
    )

    private fun buildSyntheticArsc(
        packageName: String,
        packageId: Int,
        typeIdOffset: Int,
        types: List<String>,
        keys: List<String>,
        entriesByTypeId: Map<Int, List<Pair<Int, Int>>>,
    ): BuiltArsc {
        val typePool = buildStringPoolChunk(types, utf8 = true)
        val keyPool = buildStringPoolChunk(keys, utf8 = true)
        val typeChunks = ByteArrayOutputStream()
        var firstTypeChunkRel = -1

        for ((typeId, items) in entriesByTypeId) {
            val maxEntryId = (items.maxOfOrNull { it.first } ?: 0) + 1
            val specSize = 16 + maxEntryId * 4
            val spec = ByteArray(specSize)
            ByteBuffer.wrap(spec).order(ByteOrder.LITTLE_ENDIAN).apply {
                putShort(0, 0x0202)
                putShort(2, 16)
                putInt(4, specSize)
                put(8, typeId.toByte())
                putInt(12, maxEntryId)
            }
            typeChunks.write(spec)

            if (firstTypeChunkRel < 0) firstTypeChunkRel = typeChunks.size()
            val typeHdrSize = 64
            val entryBytes = ByteArrayOutputStream()
            val offsetMap = HashMap<Int, Int>()
            for ((eid, keyIdx) in items) {
                offsetMap[eid] = entryBytes.size()
                val eBuf = ByteArray(16)
                ByteBuffer.wrap(eBuf).order(ByteOrder.LITTLE_ENDIAN).apply {
                    putShort(0, 8)
                    putShort(2, 0)
                    putInt(4, keyIdx)
                    putShort(8, 8)
                    put(11, 0x10)
                    putInt(12, 0)
                }
                entryBytes.write(eBuf)
            }
            val entriesStart = typeHdrSize + maxEntryId * 4
            val totalTypeSize = entriesStart + entryBytes.size()
            val tChunk = ByteArray(totalTypeSize)
            ByteBuffer.wrap(tChunk).order(ByteOrder.LITTLE_ENDIAN).apply {
                putShort(0, 0x0201)
                putShort(2, typeHdrSize.toShort())
                putInt(4, totalTypeSize)
                put(8, typeId.toByte())
                put(9, 0)
                putInt(12, maxEntryId)
                putInt(16, entriesStart)
                for (eid in 0 until maxEntryId) {
                    putInt(typeHdrSize + eid * 4, offsetMap[eid] ?: -1)
                }
            }
            System.arraycopy(entryBytes.toByteArray(), 0, tChunk, entriesStart, entryBytes.size())
            typeChunks.write(tChunk)
        }

        val pkgHdrSize = 288
        val typeStringsOff = pkgHdrSize
        val keyStringsOff = typeStringsOff + typePool.size
        val bodyBytes = typeChunks.toByteArray()
        val pkgSize = keyStringsOff + keyPool.size + bodyBytes.size
        val pkgChunk = ByteArray(pkgSize)
        ByteBuffer.wrap(pkgChunk).order(ByteOrder.LITTLE_ENDIAN).apply {
            putShort(0, 0x0200)
            putShort(2, pkgHdrSize.toShort())
            putInt(4, pkgSize)
            putInt(8, packageId)
            for (i in packageName.indices) putChar(12 + i * 2, packageName[i])
            putInt(268, typeStringsOff)
            putInt(272, types.size)
            putInt(276, keyStringsOff)
            putInt(280, keys.size)
            putInt(284, typeIdOffset)
        }
        System.arraycopy(typePool, 0, pkgChunk, typeStringsOff, typePool.size)
        System.arraycopy(keyPool, 0, pkgChunk, keyStringsOff, keyPool.size)
        System.arraycopy(bodyBytes, 0, pkgChunk, keyStringsOff + keyPool.size, bodyBytes.size)

        val globalPool = buildStringPoolChunk(listOf("global"), utf8 = true)
        val pkgOffset = 12 + globalPool.size
        val total = pkgOffset + pkgChunk.size
        val out = ByteArray(total)
        ByteBuffer.wrap(out).order(ByteOrder.LITTLE_ENDIAN).apply {
            putShort(0, 0x0002)
            putShort(2, 12)
            putInt(4, total)
            putInt(8, 1)
        }
        System.arraycopy(globalPool, 0, out, 12, globalPool.size)
        System.arraycopy(pkgChunk, 0, out, pkgOffset, pkgChunk.size)
        return BuiltArsc(
            bytes = out,
            pkgOffset = pkgOffset,
            typePoolOffset = pkgOffset + typeStringsOff,
            keyPoolOffset = pkgOffset + keyStringsOff,
            firstTypeChunkOffset = pkgOffset + keyStringsOff + keyPool.size + firstTypeChunkRel,
        )
    }

    /** 构造带完整字段（含 `versionCodeMajor` 与 `<uses-sdk>`）的二进制 `AndroidManifest.xml`。 */
    private fun buildManifestXml(
        packageName: String,
        versionCode: Int,
        versionCodeMajor: Int?,
        versionName: String,
        minSdk: Int? = null,
        targetSdk: Int? = null,
        compileSdk: Int? = null,
        obfuscateAttrNames: Boolean = false,
    ): ByteArray {
        // 索引 0..5 对应资源 ID 映射表，便于测试混淆后按系统属性 ID 还原
        val resIds = intArrayOf(
            0x0101021b, // 0: versionCode
            0x01010576, // 1: versionCodeMajor
            0x0101021c, // 2: versionName
            0x0101020c, // 3: minSdkVersion
            0x01010270, // 4: targetSdkVersion
            0x01010572, // 5: compileSdkVersion
        )
        val strings = ArrayList<String>()
        val attrNames = listOf("versionCode", "versionCodeMajor", "versionName", "minSdkVersion", "targetSdkVersion", "compileSdkVersion")
        for (name in attrNames) {
            strings += if (obfuscateAttrNames) "" else name
        }
        val idxManifest = strings.size; strings += "manifest"
        val idxPackage = strings.size; strings += "package"
        val idxPkgVal = strings.size; strings += packageName
        val idxVerNameVal = strings.size; strings += versionName
        val idxUsesSdk = strings.size; strings += "uses-sdk"

        val pool = buildStringPoolChunk(strings, utf8 = true)

        val resMapSize = 8 + resIds.size * 4
        val resMap = ByteArray(resMapSize)
        ByteBuffer.wrap(resMap).order(ByteOrder.LITTLE_ENDIAN).apply {
            putShort(0, 0x0180)
            putShort(2, 8)
            putInt(4, resMapSize)
            resIds.forEachIndexed { i, id -> putInt(8 + i * 4, id) }
        }

        fun makeStartElement(nameIdx: Int, attrs: List<Triple<Int, Int, Pair<Int, Int>>>): ByteArray {
            val size = 16 + 20 + attrs.size * 20
            val raw = ByteArray(size)
            ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN).apply {
                putShort(0, 0x0102)
                putShort(2, 16)
                putInt(4, size)
                putInt(8, 1)
                putInt(12, -1)
                putInt(16, -1)
                putInt(20, nameIdx)
                putShort(24, 20)
                putShort(26, 20)
                putShort(28, attrs.size.toShort())
                attrs.forEachIndexed { i, (aName, rawStr, typed) ->
                    val p = 36 + i * 20
                    putInt(p, -1)
                    putInt(p + 4, aName)
                    putInt(p + 8, rawStr)
                    putShort(p + 12, 8)
                    put(p + 14, 0)
                    put(p + 15, typed.first.toByte())
                    putInt(p + 16, typed.second)
                }
            }
            return raw
        }

        fun makeEndElement(nameIdx: Int): ByteArray {
            val raw = ByteArray(24)
            ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN).apply {
                putShort(0, 0x0103)
                putShort(2, 16)
                putInt(4, 24)
                putInt(8, 1)
                putInt(12, -1)
                putInt(16, -1)
                putInt(20, nameIdx)
            }
            return raw
        }

        val manifestAttrs = ArrayList<Triple<Int, Int, Pair<Int, Int>>>()
        manifestAttrs += Triple(idxPackage, idxPkgVal, 0x03 to idxPkgVal)
        manifestAttrs += Triple(0, -1, 0x10 to versionCode)
        if (versionCodeMajor != null) {
            manifestAttrs += Triple(1, -1, 0x10 to versionCodeMajor)
        }
        manifestAttrs += Triple(2, idxVerNameVal, 0x03 to idxVerNameVal)
        if (compileSdk != null) {
            manifestAttrs += Triple(5, -1, 0x10 to compileSdk)
        }

        val chunks = ByteArrayOutputStream()
        chunks.write(pool)
        chunks.write(resMap)
        chunks.write(makeStartElement(idxManifest, manifestAttrs))
        if (minSdk != null || targetSdk != null) {
            val sdkAttrs = ArrayList<Triple<Int, Int, Pair<Int, Int>>>()
            if (minSdk != null) sdkAttrs += Triple(3, -1, 0x10 to minSdk)
            if (targetSdk != null) sdkAttrs += Triple(4, -1, 0x10 to targetSdk)
            chunks.write(makeStartElement(idxUsesSdk, sdkAttrs))
            chunks.write(makeEndElement(idxUsesSdk))
        }
        chunks.write(makeEndElement(idxManifest))

        val body = chunks.toByteArray()
        val total = 8 + body.size
        val out = ByteArray(total)
        ByteBuffer.wrap(out).order(ByteOrder.LITTLE_ENDIAN).apply {
            putShort(0, 0x0003)
            putShort(2, 8)
            putInt(4, total)
        }
        System.arraycopy(body, 0, out, 8, body.size)
        return out
    }

    private fun writeZip(file: File, vararg entries: Pair<String, ByteArray>) {
        ZipOutputStream(file.outputStream()).use { z ->
            for ((name, data) in entries) {
                z.putNextEntry(ZipEntry(name))
                z.write(data)
                z.closeEntry()
            }
        }
    }

    @Test
    fun `ArscTable 正确处理拆分资源包的 typeIdOffset 并拒绝越界偏移`() {
        // P1-18：类型字符串池仍按局部 typeId-1 索引，最终 resId 的 type 字节应叠加 typeIdOffset
        val built = buildSyntheticArsc(
            packageName = "com.demo.feature",
            packageId = 0x7f,
            typeIdOffset = 5,
            types = listOf("id", "string"),
            keys = listOf("split_btn", "split_title"),
            entriesByTypeId = mapOf(
                1 to listOf(0x0010 to 0),
                2 to listOf(0x0003 to 1),
            ),
        )
        val table = ArscTable.parse(built.bytes)
        assertEquals(0x7f060010, table.idOf("id", "split_btn"))
        assertEquals(0x7f070003, table.idOf("string", "split_title"))
        assertEquals("id/split_btn", table.nameOf(0x7f060010))
        assertEquals("string/split_title", table.nameOf(0x7f070003))
        assertEquals("com.demo.feature:id/split_btn", table.fullNameOf(0x7f060010))
        // 旧错误 ID（未叠加 typeIdOffset）不得出现
        assertNull(table.nameOf(0x7f010010))
        assertNull(table.nameOf(0x7f020003))

        // 超出 1..255 的 actualTypeId 安全跳过，不生成非法资源 ID
        val overflowType = buildSyntheticArsc(
            packageName = "com.demo.badtype",
            packageId = 0x7f,
            typeIdOffset = 255,
            types = listOf("id"),
            keys = listOf("k"),
            entriesByTypeId = mapOf(1 to listOf(0 to 0)),
        )
        assertEquals(0, ArscTable.parse(overflowType.bytes).size)
    }

    @Test
    fun `ArscTable 对畸形超大 32 位偏移做 Long 溢出防护不抛 IndexOutOfBoundsException`() {
        // P1-S4：所有 32 位偏移字段设为 Int.MAX_VALUE / 无符号超大值时必须安全忽略而非越界崩溃
        val base = buildSyntheticArsc(
            packageName = "com.demo.fuzz",
            packageId = 0x7f,
            typeIdOffset = 0,
            types = listOf("id"),
            keys = listOf("ok_key"),
            entriesByTypeId = mapOf(1 to listOf(0 to 0)),
        )
        assertEquals(1, ArscTable.parse(base.bytes).size)

        fun mutateAndParse(label: String, mutate: (ByteBuffer) -> Unit) {
            val copy = base.bytes.copyOf()
            mutate(ByteBuffer.wrap(copy).order(ByteOrder.LITTLE_ENDIAN))
            val parsed = ArscTable.parse(copy)
            assertTrue("$label 解析不应崩溃", parsed.size >= 0)
        }

        // 1. entriesStart 溢出（chunkStart + entriesStart 32 位绕回负值）
        mutateAndParse("entriesStart=Int.MAX_VALUE") { buf ->
            buf.putInt(base.firstTypeChunkOffset + 16, Int.MAX_VALUE)
        }
        // 2. stringsStart 溢出（start + stringsStart 32 位绕回负值）
        mutateAndParse("stringsStart=Int.MAX_VALUE") { buf ->
            buf.putInt(base.keyPoolOffset + 20, Int.MAX_VALUE)
        }
        // 3. 字符串相对偏移 rel 溢出（dataBase + rel 32 位绕回负值）
        mutateAndParse("stringRel=Int.MAX_VALUE") { buf ->
            buf.putInt(base.keyPoolOffset + 28, Int.MAX_VALUE)
        }
        // 4. typeStringsOff / keyStringsOff 溢出
        mutateAndParse("typeStringsOff=Int.MAX_VALUE") { buf ->
            buf.putInt(base.pkgOffset + 268, Int.MAX_VALUE)
        }
        mutateAndParse("keyStringsOff=Int.MAX_VALUE") { buf ->
            buf.putInt(base.pkgOffset + 276, Int.MAX_VALUE)
        }
        // 5. UTF-8 两字节 byteLen 远超 poolEnd
        mutateAndParse("utf8ByteLenOverflow") { buf ->
            val stringsStart = buf.getInt(base.keyPoolOffset + 20)
            val strDataPos = base.keyPoolOffset + stringsStart
            buf.put(strDataPos, 0x05)
            buf.put(strDataPos + 1, 0xFF.toByte())
            buf.put(strDataPos + 2, 0xFF.toByte())
        }
    }

    @Test
    fun `ApkLiteInspector 支持 hasDex、codeApks、64 位清单缓存失效与 readResources`() {
        val codeApk = temp.newFile("base.apk")
        val splitCodeApk = temp.newFile("split_feature.apk")
        val resOnlyApk = temp.newFile("split_res.apk")
        val nonZip = temp.newFile("not_zip.apk").apply { writeText("plain text") }
        val missing = File(temp.root, "missing.apk")

        val manifestV1 = buildManifestXml(
            packageName = "com.demo.lite",
            versionCode = 0x80000005.toInt(),
            versionCodeMajor = 3,
            versionName = "3.1.0",
            minSdk = 24,
            targetSdk = 36,
            compileSdk = 36,
            obfuscateAttrNames = true,
        )
        val arsc = buildSyntheticArsc(
            packageName = "com.demo.lite",
            packageId = 0x7f,
            typeIdOffset = 0,
            types = listOf("id"),
            keys = listOf("btn_ok"),
            entriesByTypeId = mapOf(1 to listOf(0x0007 to 0)),
        )
        writeZip(
            codeApk,
            "AndroidManifest.xml" to manifestV1,
            "classes.dex" to byteArrayOf(1, 2, 3),
            "resources.arsc" to arsc.bytes,
        )
        writeZip(
            splitCodeApk,
            "classes2.dex" to byteArrayOf(4, 5, 6),
        )
        writeZip(
            resOnlyApk,
            "assets/plugin.dex" to byteArrayOf(7, 8, 9),
        )

        // hasDex 与 codeApks
        assertTrue(ApkLiteInspector.hasDex(codeApk))
        assertTrue(ApkLiteInspector.hasDex(splitCodeApk))
        assertFalse(ApkLiteInspector.hasDex(resOnlyApk))
        assertFalse(ApkLiteInspector.hasDex(nonZip))
        assertFalse(ApkLiteInspector.hasDex(missing))
        assertEquals(listOf(codeApk, splitCodeApk), ApkLiteInspector.codeApks(listOf(codeApk, resOnlyApk, splitCodeApk, nonZip)))

        // 64 位 versionCodeMajor + versionCode 与系统属性 ID 还原
        val expectedLongCode = (3L shl 32) or 0x80000005L
        val summary1 = ApkLiteInspector.readManifestSummary(codeApk)
        assertNotNull(summary1)
        assertEquals("com.demo.lite", summary1?.packageName)
        assertEquals(expectedLongCode, summary1?.versionCode)
        assertEquals("3.1.0", summary1?.versionName)
        assertEquals(24, summary1?.minSdk)
        assertEquals(36, summary1?.targetSdk)
        assertEquals(36, summary1?.compileSdk)

        // 命中缓存且受 maxBytes 限制保护（防 ZIP 炸弹）
        assertEquals(summary1, ApkLiteInspector.readManifestSummary(codeApk))
        assertNull(ApkLiteInspector.readManifestSummary(codeApk, maxBytes = 16))
        assertNull(ApkLiteInspector.readManifestSummary(resOnlyApk))
        assertNull(ApkLiteInspector.readManifestSummary(missing))

        // 修改文件内容/时间戳后缓存自动失效并重新读取
        val manifestV2 = buildManifestXml(
            packageName = "com.demo.lite",
            versionCode = 999,
            versionCodeMajor = null,
            versionName = "4.0.0-updated",
            minSdk = 26,
            targetSdk = 36,
            compileSdk = 36,
        )
        val oldModified = codeApk.lastModified()
        writeZip(
            codeApk,
            "AndroidManifest.xml" to manifestV2,
            "classes.dex" to byteArrayOf(1, 2, 3, 4),
            "resources.arsc" to arsc.bytes,
        )
        val _ = codeApk.setLastModified(oldModified + 5_000L)
        val summary2 = ApkLiteInspector.readManifestSummary(codeApk)
        assertNotNull(summary2)
        assertEquals(999L, summary2?.versionCode)
        assertEquals("4.0.0-updated", summary2?.versionName)
        assertEquals(26, summary2?.minSdk)

        // readResources
        val res = ApkLiteInspector.readResources(codeApk)
        assertNotNull(res)
        assertEquals(0x7f010007, res?.idOf("id/btn_ok"))
        assertNull(ApkLiteInspector.readResources(resOnlyApk))
    }
}
