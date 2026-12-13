package io.github.wzgrx.dexadapt.apk

import io.github.wzgrx.dexadapt.AbiMode
import io.github.wzgrx.dexadapt.MethodQuery
import io.github.wzgrx.dexadapt.MethodShape
import io.github.wzgrx.dexadapt.MethodSymbol
import io.github.wzgrx.dexadapt.NativeQuery
import io.github.wzgrx.dexadapt.NativeSymbol
import io.github.wzgrx.dexadapt.Resolved
import io.github.wzgrx.dexadapt.TypeRef
import io.github.wzgrx.dexadapt.resolve.ClassView
import io.github.wzgrx.dexadapt.resolve.FieldView
import io.github.wzgrx.dexadapt.resolve.MethodView
import io.github.wzgrx.dexadapt.resolve.SymbolResolver
import io.github.wzgrx.dexadapt.resolve.SymbolSource
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.zip.CRC32
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class ApkV017EnhancementsTest {
    @get:Rule
    val temp = TemporaryFolder()

    private fun zipEntries(file: File, vararg entries: Pair<String, ByteArray>) {
        ZipOutputStream(file.outputStream()).use { z ->
            for ((name, data) in entries) {
                z.putNextEntry(
                    ZipEntry(name).apply {
                        method = ZipEntry.STORED
                        size = data.size.toLong()
                        compressedSize = data.size.toLong()
                        crc = CRC32().apply { update(data) }.value
                    },
                )
                z.write(data)
                z.closeEntry()
            }
        }
    }

    private fun minimalApkBytes(withDex: Boolean, withManifest: Boolean = true, extra: List<Pair<String, ByteArray>> = emptyList()): ByteArray {
        val out = ByteArrayOutputStream()
        ZipOutputStream(out).use { z ->
            if (withManifest) {
                z.putNextEntry(ZipEntry("AndroidManifest.xml"))
                z.write(SplitApkInspectorTest.minimalManifestXml("com.demo.bundle", 101, "1.0.1"))
                z.closeEntry()
            }
            if (withDex) {
                z.putNextEntry(ZipEntry("classes.dex"))
                z.write(byteArrayOf('d'.code.toByte(), 'e'.code.toByte(), 'x'.code.toByte(), '\n'.code.toByte()))
                z.closeEntry()
            }
            for ((name, bytes) in extra) {
                z.putNextEntry(
                    ZipEntry(name).apply {
                        method = ZipEntry.STORED
                        size = bytes.size.toLong()
                        compressedSize = bytes.size.toLong()
                        crc = CRC32().apply { update(bytes) }.value
                    },
                )
                z.write(bytes)
                z.closeEntry()
            }
        }
        return out.toByteArray()
    }

    // ---- 1. bundletool splits/*.apk + 快路径缓存校验 + hasDex ----

    @Test
    fun `bundletool splits apk archive and directory open cleanly and reject unsafe paths`() {
        val cache = temp.newFolder("bundle-cache")
        val apksFile = temp.newFile("bundletool.apks")
        val baseApk = minimalApkBytes(withDex = true)
        val abiApk = minimalApkBytes(withDex = false, withManifest = false)
        val dpiApk = minimalApkBytes(withDex = false, withManifest = false)
        zipEntries(
            apksFile,
            "splits/base-xxhdpi.apk" to dpiApk,
            "splits/base-master.apk" to baseApk,
            "splits/base-arm64_v8a.apk" to abiApk,
        )

        val opened = ApkSet.open(apksFile, cache)
        assertEquals("base-master.apk", opened.base.name)
        assertEquals(3, opened.files.size)
        assertTrue(ApkInspector.hasDex(opened.base))
        assertFalse(ApkInspector.hasDex(opened.files[1]))

        // 快路径复用同一目录，strictExtract=true 同样通过
        val fastAgain = ApkSet.open(apksFile, cache, strictExtract = false)
        assertEquals(opened.files, fastAgain.files)
        val strictSet = ApkSet.open(apksFile, cache, strictExtract = true)
        assertEquals(3, strictSet.files.size)
        assertArrayEquals(baseApk, strictSet.base.readBytes())

        // 目录模式递归发现 splits/*.apk
        val unpackedDir = temp.newFolder("unpacked")
        val splitsSub = File(unpackedDir, "splits").apply { val _ = mkdirs() }
        File(splitsSub, "base-master.apk").writeBytes(baseApk)
        File(splitsSub, "base-arm64_v8a.apk").writeBytes(abiApk)
        val fromDir = ApkSet.open(unpackedDir)
        assertEquals("base-master.apk", fromDir.base.name)
        assertEquals(2, fromDir.files.size)

        // 严格拒绝越界路径、反斜杠、跨目录重名/大小写冲突
        val badCache = temp.newFolder("bad-cache")
        val evilTraversal = temp.newFile("traversal.apks")
        zipEntries(evilTraversal, "splits/../evil.apk" to baseApk)
        assertThrows(IllegalArgumentException::class.java) { ApkSet.open(evilTraversal, badCache) }

        val dupLeaf = temp.newFile("dupleaf.apks")
        zipEntries(dupLeaf, "a/split.apk" to abiApk, "b/SPLIT.apk" to dpiApk)
        assertThrows(IllegalArgumentException::class.java) { ApkSet.open(dupLeaf, badCache) }
        assertTrue(badCache.listFiles().orEmpty().isEmpty())
    }

    // ---- 2. ArscTable 二进制解析与 SymbolSource.withArsc / MethodShape.usesResources 联动 ----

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
        buf.putShort(0, 0x0001) // RES_STRING_POOL_TYPE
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

    private fun buildSyntheticArsc(
        packageName: String,
        packageId: Int,
        utf8Pools: Boolean,
        types: List<String>,
        keys: List<String>,
        entriesByTypeId: Map<Int, List<Pair<Int, Int>>>, // typeId(1-based) -> listOf(entryId to keyIndex)
        useCompactEntry: Boolean = false,
        useSparseType: Boolean = false,
    ): ByteArray {
        val typePool = buildStringPoolChunk(types, utf8 = utf8Pools)
        val keyPool = buildStringPoolChunk(keys, utf8 = utf8Pools)

        val typeChunks = ByteArrayOutputStream()
        for ((typeId, items) in entriesByTypeId) {
            val maxEntryId = (items.maxOfOrNull { it.first } ?: 0) + 1
            // RES_TABLE_TYPE_SPEC_TYPE (16B header + maxEntryId * 4)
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

            // RES_TABLE_TYPE_TYPE (header 64B = 20B + 44B config)
            val typeHdrSize = 64
            val entryBytes = ByteArrayOutputStream()
            val offsetMap = HashMap<Int, Int>()
            for ((eid, keyIdx) in items) {
                offsetMap[eid] = entryBytes.size()
                val eBuf = ByteArray(16)
                ByteBuffer.wrap(eBuf).order(ByteOrder.LITTLE_ENDIAN).apply {
                    if (useCompactEntry) {
                        putShort(0, keyIdx.toShort())
                        putShort(2, 0x0008) // FLAG_COMPACT
                        putInt(4, 0)
                    } else {
                        putShort(0, 8)
                        putShort(2, 0)
                        putInt(4, keyIdx)
                        putShort(8, 8)
                        put(11, 0x10)
                        putInt(12, 0)
                    }
                }
                entryBytes.write(eBuf, 0, if (useCompactEntry) 8 else 16)
            }
            val offsetTableSize = if (useSparseType) items.size * 4 else maxEntryId * 4
            val entriesStart = typeHdrSize + offsetTableSize
            val totalTypeSize = entriesStart + entryBytes.size()
            val tChunk = ByteArray(totalTypeSize)
            ByteBuffer.wrap(tChunk).order(ByteOrder.LITTLE_ENDIAN).apply {
                putShort(0, 0x0201) // RES_TABLE_TYPE_TYPE
                putShort(2, typeHdrSize.toShort())
                putInt(4, totalTypeSize)
                put(8, typeId.toByte())
                put(9, (if (useSparseType) 0x01 else 0).toByte())
                putInt(12, if (useSparseType) items.size else maxEntryId)
                putInt(16, entriesStart)
                if (useSparseType) {
                    items.forEachIndexed { i, (eid, _) ->
                        putShort(typeHdrSize + i * 4, eid.toShort())
                        putShort(typeHdrSize + i * 4 + 2, (offsetMap.getValue(eid) / 4).toShort())
                    }
                } else {
                    for (eid in 0 until maxEntryId) {
                        putInt(typeHdrSize + eid * 4, offsetMap[eid] ?: -1)
                    }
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
            putShort(0, 0x0200) // RES_TABLE_PACKAGE_TYPE
            putShort(2, pkgHdrSize.toShort())
            putInt(4, pkgSize)
            putInt(8, packageId)
            for (i in packageName.indices) putChar(12 + i * 2, packageName[i])
            putInt(268, typeStringsOff)
            putInt(272, types.size)
            putInt(276, keyStringsOff)
            putInt(280, keys.size)
            putInt(284, 0)
        }
        System.arraycopy(typePool, 0, pkgChunk, typeStringsOff, typePool.size)
        System.arraycopy(keyPool, 0, pkgChunk, keyStringsOff, keyPool.size)
        System.arraycopy(bodyBytes, 0, pkgChunk, keyStringsOff + keyPool.size, bodyBytes.size)

        val globalPool = buildStringPoolChunk(listOf("global_value"), utf8 = utf8Pools)
        val total = 12 + globalPool.size + pkgChunk.size
        val out = ByteArray(total)
        ByteBuffer.wrap(out).order(ByteOrder.LITTLE_ENDIAN).apply {
            putShort(0, 0x0002) // RES_TABLE_TYPE
            putShort(2, 12)
            putInt(4, total)
            putInt(8, 1) // packageCount
        }
        System.arraycopy(globalPool, 0, out, 12, globalPool.size)
        System.arraycopy(pkgChunk, 0, out, 12 + globalPool.size, pkgChunk.size)
        return out
    }

    @Test
    fun `ArscTable parses UTF-8, UTF-16, sparse and compact entries and links usesResources`() {
        val arscUtf8 = buildSyntheticArsc(
            packageName = "com.demo.app",
            packageId = 0x7f,
            utf8Pools = true,
            types = listOf("id", "string"),
            keys = listOf("feed_ad_tag", "app_name"),
            entriesByTypeId = mapOf(
                1 to listOf(0x0012 to 0), // 0x7f010012 -> id/feed_ad_tag
                2 to listOf(0x0005 to 1), // 0x7f020005 -> string/app_name
            ),
        )
        val table = ArscTable.parse(arscUtf8)
        assertEquals(0x7f010012, table.idOf("id", "feed_ad_tag"))
        assertEquals(0x7f010012, table.idOf("id/feed_ad_tag"))
        assertEquals(0x7f010012, table.idOf("com.demo.app:id/feed_ad_tag"))
        assertEquals("id/feed_ad_tag", table.nameOf(0x7f010012))
        assertEquals("string/app_name", table.nameOf(0x7f020005))
        assertThrows(IllegalArgumentException::class.java) { ArscTable.parse(arscUtf8, maxBytes = 64) }

        // UTF-16 + FLAG_SPARSE + Android 14+ FLAG_COMPACT
        val arscCompact = buildSyntheticArsc(
            packageName = "com.demo.compact",
            packageId = 0x7f,
            utf8Pools = false,
            types = listOf("id"),
            keys = listOf("btn_skip"),
            entriesByTypeId = mapOf(1 to listOf(0x0123 to 0)),
            useCompactEntry = true,
            useSparseType = true,
        )
        val compactTable = ArscTable.parse(arscCompact)
        assertEquals(0x7f010123, compactTable.idOf("id", "btn_skip"))
        assertEquals("id/btn_skip", compactTable.nameOf(0x7f010123))

        // fromApk & fromApkSet + SymbolSource.withArsc -> SymbolResolver(usesResources)
        val apkFile = temp.newFile("arsc-test.apk")
        apkFile.writeBytes(minimalApkBytes(withDex = true, extra = listOf("resources.arsc" to arscUtf8)))
        val fromSet = ArscTable.fromApkSet(ApkSet.open(apkFile))
        assertNotNull(fromSet)
        assertEquals(0x7f010012, fromSet?.idOf("id/feed_ad_tag"))

        val mHit = object : MethodView {
            override val owner = "com.demo.FeedView"
            override val name = "bind"
            override val params = emptyList<String>()
            override val returns = "void"
            override val flags = 1
            override val strings = emptySet<String>()
            override val calls = emptySet<String>()
            override val fieldRefs = emptySet<String>()
            override val numbers = setOf(0x7f010012L)
        }
        val mOther = object : MethodView {
            override val owner = "com.demo.FeedView"
            override val name = "other"
            override val params = emptyList<String>()
            override val returns = "void"
            override val flags = 1
            override val strings = emptySet<String>()
            override val calls = emptySet<String>()
            override val fieldRefs = emptySet<String>()
            override val numbers = setOf(0x7f020005L)
        }
        val cls = object : ClassView {
            override val name = "com.demo.FeedView"
            override val superName = "java.lang.Object"
            override val interfaces = emptyList<String>()
            override val flags = 1
            override val fields = emptyList<FieldView>()
            override val methods = listOf(mHit, mOther)
        }
        val baseSource = object : SymbolSource {
            override val dexSha256 = "0".repeat(64)
            override fun classByName(name: String) = if (name == cls.name) cls else null
            override fun methodsUsingString(s: String) = emptyList<MethodView>()
            override fun classesInPackage(packagePrefix: String) = sequenceOf(cls)
            override fun classesInExactPackage(pkg: String) = sequenceOf(cls)
            override fun candidateClasses(q: io.github.wzgrx.dexadapt.ClassQuery, typeName: (TypeRef) -> String) = sequenceOf(cls)
        }

        val arscSource = baseSource.withArsc(table)
        val sym = MethodSymbol(
            "feed.bindAdTag",
            MethodQuery(owner = TypeRef.Exact("com.demo.FeedView"), shape = MethodShape(usesResources = listOf("id/feed_ad_tag"))),
        )
        val resolved = SymbolResolver(arscSource, 1L).resolve(sym).getOrThrow()
        assertEquals(Resolved.Method("com.demo.FeedView", "bind", emptyList(), "void"), resolved)
    }

    // ---- 3. 完整 ELF（节头 / PLT / e_machine / Demangler / AOB / Aho-Corasick / ARM64 Xref / RegisterNatives） ----

    private fun encodeAdrp(pc: Long, targetPage: Long, rd: Int): Int {
        val imm21 = ((targetPage - (pc and -4096L)) shr 12).toInt()
        val immlo = imm21 and 0x3
        val immhi = (imm21 ushr 2) and 0x7FFFF
        return 0x90000000.toInt() or (immlo shl 29) or (immhi shl 5) or (rd and 0x1F)
    }

    private fun encodeAddImm12(rd: Int, rn: Int, imm12: Int): Int =
        0x91000000.toInt() or ((imm12 and 0xFFF) shl 10) or ((rn and 0x1F) shl 5) or (rd and 0x1F)

    private fun encodeLdr64Imm(rt: Int, rn: Int, byteOffset: Int): Int =
        0xF9400000.toInt() or (((byteOffset ushr 3) and 0xFFF) shl 10) or ((rn and 0x1F) shl 5) or (rt and 0x1F)

    private data class RichElfLayout(
        val bytes: ByteArray,
        val textVaddr: Long,
        val rodataVaddr: Long,
        val dataVaddr: Long,
        val aobVaddr: Long,
        val xrefAddVaddr: Long,
        val xrefLdrVaddr: Long,
        val jniFnVaddr: Long,
        val pltGotOffset: Long,
    )

    private fun buildRichArm64Elf(
        machine: Int = Elf.EM_AARCH64,
        includeSections: Boolean = true,
        includeDartSnapshot: Boolean = false,
        dartHash: String = "0123456789abcdef0123456789abcdef",
    ): RichElfLayout {
        // 内存布局（vaddr == fileOff，方便精准断言，且带独立 .text / .rodata / .data 节）
        val totalSize = 0x9000
        val bytes = ByteArray(totalSize)
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)

        val strOff = 0x0400
        val symOff = 0x0800
        val hashOff = 0x0c00
        val relaPltOff = 0x0e00
        val dynOff = 0x1000
        val textOff = 0x2000
        val textSize = 0x1000
        val rodataOff = 0x4000
        val rodataSize = 0x1000
        val dataOff = 0x5000
        val dataSize = 0x1000
        val shstrOff = 0x6000
        val shdrOff = 0x7000
        val pltGotOffset = 0x5800L

        // 字符串表（.dynstr）
        val dynStr = ByteArrayOutputStream().apply { write(0) }
        fun addDynStr(s: String): Int {
            val o = dynStr.size()
            dynStr.write(s.toByteArray(Charsets.UTF_8))
            dynStr.write(0)
            return o
        }
        val sonameOff = addDynStr("librich.so")
        val neededOff = addDynStr("libc.so")
        val symExportOff = addDynStr("_ZN4demo6Engine4initEPKc")
        val symPltOff = addDynStr("dlopen")
        val symVmDataOff = if (includeDartSnapshot) addDynStr(FlutterSnapshotInspector.SYM_VM_DATA) else 0
        val symIsoDataOff = if (includeDartSnapshot) addDynStr(FlutterSnapshotInspector.SYM_ISOLATE_DATA) else 0
        val symIsoInstrOff = if (includeDartSnapshot) addDynStr(FlutterSnapshotInspector.SYM_ISOLATE_INSTRUCTIONS) else 0
        val dynStrBytes = dynStr.toByteArray()
        System.arraycopy(dynStrBytes, 0, bytes, strOff, dynStrBytes.size)

        // .rodata 字符串
        val xrefStr1 = "secret_xref_token"
        val xrefStr2 = "ldr_target_tag"
        val jniMethodName = "nativeDecrypt"
        val jniMethodSig = "(Ljava/lang/String;I)[B"
        val xrefStr1Off = rodataOff + 0x120 // page 0x4000, imm12 0x120
        val xrefStr2Off = rodataOff + 0x208 // page 0x4000, 8-byte aligned for LDR Xt
        val jniNameOff = rodataOff + 0x300
        val jniSigOff = rodataOff + 0x340
        System.arraycopy((xrefStr1 + "\u0000").toByteArray(Charsets.US_ASCII), 0, bytes, xrefStr1Off, xrefStr1.length + 1)
        System.arraycopy((xrefStr2 + "\u0000").toByteArray(Charsets.US_ASCII), 0, bytes, xrefStr2Off, xrefStr2.length + 1)
        System.arraycopy((jniMethodName + "\u0000").toByteArray(Charsets.US_ASCII), 0, bytes, jniNameOff, jniMethodName.length + 1)
        System.arraycopy((jniMethodSig + "\u0000").toByteArray(Charsets.US_ASCII), 0, bytes, jniSigOff, jniMethodSig.length + 1)

        // .text 可执行段：放 AOB 字节序列 + ARM64 ADRP+ADD / ADRP+LDR 序列 + JNI 函数地址
        val aobOff = textOff + 0x40
        val aobPatternBytes = byteArrayOf(0xFD.toByte(), 0x7B, 0xBF.toByte(), 0xA9.toByte(), 0xFE.toByte(), 0x03, 0x00, 0x91.toByte())
        System.arraycopy(aobPatternBytes, 0, bytes, aobOff, aobPatternBytes.size)

        val adrp1Pc = (textOff + 0x100).toLong()
        val add1Pc = adrp1Pc + 8L // 中间插 1 条 NOP 指令（距离 2 <= 4）
        buf.putInt(adrp1Pc.toInt(), encodeAdrp(adrp1Pc, 0x4000L, rd = 8))
        buf.putInt((adrp1Pc + 4).toInt(), 0xD503201F.toInt()) // NOP
        buf.putInt(add1Pc.toInt(), encodeAddImm12(rd = 0, rn = 8, imm12 = 0x120))

        val adrp2Pc = (textOff + 0x140).toLong()
        val ldr2Pc = adrp2Pc + 4L
        buf.putInt(adrp2Pc.toInt(), encodeAdrp(adrp2Pc, 0x4000L, rd = 9))
        buf.putInt(ldr2Pc.toInt(), encodeLdr64Imm(rt = 1, rn = 9, byteOffset = 0x208))

        val jniFnOff = (textOff + 0x200).toLong()
        // 可选 Flutter AOT 指令段 AOB 特征与快照数据
        val flutterInstrOff = textOff + 0x400
        val flutterInstrSize = 0x100L
        val flutterInstrSig = byteArrayOf(0xAA.toByte(), 0xBB.toByte(), 0x11, 0x22, 0xCC.toByte(), 0xDD.toByte())
        if (includeDartSnapshot) {
            System.arraycopy(flutterInstrSig, 0, bytes, flutterInstrOff + 0x20, flutterInstrSig.size)
            val snapPayload = ByteArray(128)
            ByteBuffer.wrap(snapPayload).order(ByteOrder.LITTLE_ENDIAN).apply {
                putInt(0, FlutterSnapshotInspector.DART_SNAPSHOT_MAGIC)
                putLong(4, snapPayload.size.toLong())
                putLong(12, 3L)
            }
            System.arraycopy(dartHash.toByteArray(Charsets.US_ASCII), 0, snapPayload, 20, 32)
            val feat = "product arm64-sysv\u0000flutter.hook.anchor\u0000".toByteArray(Charsets.UTF_8)
            System.arraycopy(feat, 0, snapPayload, 52, feat.size)
            System.arraycopy(snapPayload, 0, bytes, rodataOff + 0x600, snapPayload.size)
            System.arraycopy(snapPayload, 0, bytes, rodataOff + 0x700, snapPayload.size)
        }

        // .data 静态 JNINativeMethod 表 (64位 24字节：namePtr, sigPtr, fnPtr)
        val tableOff = dataOff + 0x80
        buf.putLong(tableOff, jniNameOff.toLong())
        buf.putLong(tableOff + 8, jniSigOff.toLong())
        buf.putLong(tableOff + 16, jniFnOff)

        // .dynsym：idx 0=UNDEF, 1=export, 2=dlopen(UNDEF), [3..5=Dart symbols]
        val symEntries = ArrayList<Triple<Int, Pair<Long, Long>, Int>>() // (nameOff, (val, size), shndx)
        symEntries += Triple(symExportOff, aobOff.toLong() to 128L, 1)
        symEntries += Triple(symPltOff, 0L to 0L, 0) // index 2 = dlopen
        if (includeDartSnapshot) {
            symEntries += Triple(symVmDataOff, (rodataOff + 0x600).toLong() to 128L, 2)
            symEntries += Triple(symIsoDataOff, (rodataOff + 0x700).toLong() to 128L, 2)
            symEntries += Triple(symIsoInstrOff, flutterInstrOff.toLong() to flutterInstrSize, 1)
        }
        symEntries.forEachIndexed { idx, (nameOff, vs, shndx) ->
            val p = symOff + (idx + 1) * 24
            buf.putInt(p, nameOff)
            bytes[p + 4] = ((1 shl 4) or 2).toByte() // GLOBAL FUNC
            buf.putShort(p + 6, shndx.toShort())
            buf.putLong(p + 8, vs.first)
            buf.putLong(p + 16, vs.second)
        }

        // SysV DT_HASH
        buf.putInt(hashOff, 1)
        buf.putInt(hashOff + 4, symEntries.size + 1)

        // .rela.plt (1 entry for symIdx=2 "dlopen")
        buf.putLong(relaPltOff, pltGotOffset)
        buf.putLong(relaPltOff + 8, (2L shl 32) or 1026L) // R_AARCH64_JUMP_SLOT
        buf.putLong(relaPltOff + 16, 0L)

        // .dynamic
        val dynItems = listOf(
            14L to sonameOff.toLong(), // DT_SONAME
            1L to neededOff.toLong(), // DT_NEEDED
            5L to strOff.toLong(), // DT_STRTAB
            10L to dynStrBytes.size.toLong(), // DT_STRSZ
            6L to symOff.toLong(), // DT_SYMTAB
            4L to hashOff.toLong(), // DT_HASH
            23L to relaPltOff.toLong(), // DT_JMPREL
            2L to 24L, // DT_PLTRELSZ
            20L to 7L, // DT_PLTREL = DT_RELA
            0L to 0L,
        )
        dynItems.forEachIndexed { i, (t, v) ->
            buf.putLong(dynOff + i * 16, t)
            buf.putLong(dynOff + i * 16 + 8, v)
        }

        // ELF64 Header
        bytes[0] = 0x7f; bytes[1] = 'E'.code.toByte(); bytes[2] = 'L'.code.toByte(); bytes[3] = 'F'.code.toByte()
        bytes[4] = 2; bytes[5] = 1; bytes[6] = 1
        buf.putShort(0x10, 3)
        buf.putShort(0x12, machine.toShort())
        buf.putInt(0x14, 1)
        buf.putLong(0x20, 0x40L) // phoff
        buf.putShort(0x34, 64)
        buf.putShort(0x36, 56)
        buf.putShort(0x38, 4) // 3 PT_LOAD + 1 PT_DYNAMIC

        fun putPhdr(idx: Int, type: Int, flags: Int, off: Long, vaddr: Long, size: Long) {
            val p = 0x40 + idx * 56
            buf.putInt(p, type)
            buf.putInt(p + 4, flags)
            buf.putLong(p + 8, off)
            buf.putLong(p + 16, vaddr)
            buf.putLong(p + 24, vaddr)
            buf.putLong(p + 32, size)
            buf.putLong(p + 40, size)
            buf.putLong(p + 48, 0x1000L)
        }
        putPhdr(0, 1, Elf.PF_R or Elf.PF_X, 0L, 0L, 0x4000L) // RX segment covering headers + .text
        putPhdr(1, 1, Elf.PF_R, rodataOff.toLong(), rodataOff.toLong(), rodataSize.toLong()) // RO segment
        putPhdr(2, 1, Elf.PF_R or Elf.PF_W, dataOff.toLong(), dataOff.toLong(), dataSize.toLong()) // RW segment
        putPhdr(3, 2, Elf.PF_R or Elf.PF_W, dynOff.toLong(), dynOff.toLong(), (dynItems.size * 16).toLong()) // PT_DYNAMIC

        if (includeSections) {
            val shStr = ByteArrayOutputStream().apply { write(0) }
            fun addShName(s: String): Int {
                val o = shStr.size()
                shStr.write(s.toByteArray(Charsets.US_ASCII))
                shStr.write(0)
                return o
            }
            val nText = addShName(".text")
            val nRodata = addShName(".rodata")
            val nData = addShName(".data")
            val nRelaPlt = addShName(".rela.plt")
            val nShstr = addShName(".shstrtab")
            val shStrBytes = shStr.toByteArray()
            System.arraycopy(shStrBytes, 0, bytes, shstrOff, shStrBytes.size)

            fun putShdr(idx: Int, nameIdx: Int, type: Int, flags: Long, vaddr: Long, off: Long, size: Long, entSize: Long = 0L) {
                val p = shdrOff + idx * 64
                buf.putInt(p, nameIdx)
                buf.putInt(p + 4, type)
                buf.putLong(p + 8, flags)
                buf.putLong(p + 16, vaddr)
                buf.putLong(p + 24, off)
                buf.putLong(p + 32, size)
                buf.putLong(p + 56, entSize)
            }
            // 0: SHT_NULL
            putShdr(1, nText, 1, Elf.SHF_ALLOC or Elf.SHF_EXECINSTR, textOff.toLong(), textOff.toLong(), textSize.toLong())
            putShdr(2, nRodata, 1, Elf.SHF_ALLOC, rodataOff.toLong(), rodataOff.toLong(), rodataSize.toLong())
            putShdr(3, nData, 1, Elf.SHF_ALLOC or Elf.SHF_WRITE, dataOff.toLong(), dataOff.toLong(), dataSize.toLong())
            putShdr(4, nRelaPlt, Elf.SHT_RELA, Elf.SHF_ALLOC, relaPltOff.toLong(), relaPltOff.toLong(), 24L, 24L)
            putShdr(5, nShstr, Elf.SHT_STRTAB, 0L, 0L, shstrOff.toLong(), shStrBytes.size.toLong())

            buf.putLong(0x28, shdrOff.toLong()) // e_shoff
            buf.putShort(0x3a, 64)
            buf.putShort(0x3c, 6)
            buf.putShort(0x3e, 5) // e_shstrndx
        }

        return RichElfLayout(
            bytes = bytes,
            textVaddr = textOff.toLong(),
            rodataVaddr = rodataOff.toLong(),
            dataVaddr = dataOff.toLong(),
            aobVaddr = aobOff.toLong(),
            xrefAddVaddr = add1Pc,
            xrefLdrVaddr = ldr2Pc,
            jniFnVaddr = jniFnOff,
            pltGotOffset = pltGotOffset,
        )
    }

    @Test
    fun `Elf parses machine, sections, stripped PLT, LoadSegment flags, and Itanium C++ names`() {
        val rich = buildRichArm64Elf(includeSections = true)
        val elf = Elf.parse(rich.bytes)
        assertEquals(Elf.EM_AARCH64, elf.machine)
        assertEquals("AARCH64", elf.machineName)
        assertNotNull(elf.section(".text"))
        assertNotNull(elf.section(".rodata"))
        assertNotNull(elf.section(".rela.plt"))
        assertTrue(elf.loads.first().isExecutable)
        assertEquals(rich.aobVaddr, elf.fileOffsetToVaddr(rich.aobVaddr))
        assertEquals(1, elf.pltImports.size)
        assertEquals("dlopen", elf.pltImports.single().symbolName)
        assertEquals(rich.pltGotOffset, elf.pltImports.single().offset)

        // 剥离节头后仍可从 .dynamic 的 DT_JMPREL 还原 PLT 重定位表
        val stripped = Elf.parse(buildRichArm64Elf(includeSections = false).bytes)
        assertTrue(stripped.sections.isEmpty())
        assertEquals(listOf("dlopen"), stripped.pltImports.map { it.symbolName })
        assertEquals(rich.pltGotOffset, stripped.pltImports.single().offset)

        // C++ Itanium Demangler
        assertEquals("foo()", Elf.demangle("_Z3foov"))
        assertEquals("foo(int, bool)", Elf.demangle("_Z3fooib"))
        assertEquals("demo::Engine::init(const char*)", Elf.demangle("_ZN4demo6Engine4initEPKc"))
        assertEquals("demo::Engine::Engine(const std::string&)", Elf.demangle("_ZN4demo6EngineC1ERKSs"))
        assertEquals("demo::Engine::~Engine()", Elf.demangle("_ZN4demo6EngineD2Ev"))
        assertEquals("plain_c_symbol", Elf.demangle("plain_c_symbol"))
        assertEquals("_Z99999bad", Elf.demangle("_Z99999bad"))
    }

    @Test
    fun `ElfPatternScanner AOB crosses 128KB boundary and ByteAhoCorasick matches multi patterns`() {
        val pat = BytePattern.parse("FD 7B ?? A9 ?? ?? 00 91")
        val compact = BytePattern.parse("fd7b??a9????0091")
        assertEquals(pat, compact)

        val window = ElfPatternScanner.SCAN_WINDOW_SIZE
        val big = ByteArray(window + 64)
        val crossOff = window - 3
        byteArrayOf(0xFD.toByte(), 0x7B, 0x33, 0xA9.toByte(), 0x11, 0x22, 0x00, 0x91.toByte()).copyInto(big, crossOff)
        val hits = Arm64XrefScanner.ByteArrayChannel(big).use { ch ->
            ElfPatternScanner.scanRegion(ch, 0L, 0L, big.size.toLong(), pat)
        }
        assertEquals(listOf(crossOff.toLong()), hits)

        val ac = ByteAhoCorasick.compile(listOf("alpha", "alpha_beta", "beta", "gamma").map { it.toByteArray() })
        val found = ac.findAllPatternIndices("prefix alpha_beta suffix".toByteArray())
        assertEquals(setOf(0, 1, 2), found)
    }

    @Test
    fun `Arm64XrefScanner finds ADRP+ADD and ADRP+LDR xrefs and RegisterNatives table`() {
        val rich = buildRichArm64Elf(includeSections = true)
        val xrefs = Arm64XrefScanner.scanStringXrefs(rich.bytes, listOf("secret_xref_token", "ldr_target_tag", "absent_str"))
        assertEquals(listOf(rich.xrefAddVaddr), xrefs.getValue("secret_xref_token").map { it.refVaddr })
        assertEquals(listOf(rich.xrefLdrVaddr), xrefs.getValue("ldr_target_tag").map { it.refVaddr })
        assertNull(xrefs["absent_str"])

        val natives = Arm64XrefScanner.scanRegisterNatives(rich.bytes)
        assertEquals(1, natives.size)
        val cand = natives.single()
        assertEquals("nativeDecrypt", cand.name)
        assertEquals("(Ljava/lang/String;I)[B", cand.signature)
        assertEquals(rich.jniFnVaddr, cand.fnVaddr)
    }

    @Test
    fun `FlutterSnapshotInspector extracts libflutter version and NativeSymbolResolver supports ALL_PRESENT and offsets`() {
        val fakeFlutter = ("prefix\u0000Dart VM 3.5.3 (stable) (Wed Sep 11 2024)\u0000engine_revision: " +
            "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678\u0000").toByteArray(Charsets.UTF_8)
        val eng = FlutterSnapshotInspector.inspectLibFlutter(fakeFlutter)
        assertEquals("3.5.3 (stable)", eng.dartSdkVersion)
        assertEquals("a1b2c3d4e5f60718293a4b5c6d7e8f9012345678", eng.engineVersion)

        val dartHash = "8ee4ef7a67df9845fba331734198a953"
        val arm64Rich = buildRichArm64Elf(machine = Elf.EM_AARCH64, includeSections = true, includeDartSnapshot = true, dartHash = dartHash)
        val arm32Rich = buildRichArm64Elf(machine = Elf.EM_ARM, includeSections = true, includeDartSnapshot = false)

        val apkDir = temp.newFolder("native-v17")
        File(apkDir, "base.apk").writeBytes(minimalApkBytes(withDex = true))
        File(apkDir, "split_native.apk").writeBytes(
            minimalApkBytes(
                withDex = false,
                withManifest = false,
                extra = listOf(
                    "lib/arm64-v8a/libapp.so" to arm64Rich.bytes,
                    "lib/arm64-v8a/libflutter.so" to fakeFlutter,
                    "lib/armeabi-v7a/libapp.so" to arm32Rich.bytes,
                ),
            ),
        )
        val set = ApkSet.open(apkDir)

        // 1. FlutterSnapshotInspector.inspectApk 同时提取引擎版本与指令 AOB 偏移
        val snap = FlutterSnapshotInspector.inspectApk(
            set,
            requiredStrings = listOf("flutter.hook.anchor"),
            instructionPatterns = mapOf("dartEntry" to "AA BB ?? 22 CC DD"),
        )
        assertNotNull(snap)
        assertEquals("3.5.3 (stable)", snap?.dartSdkVersion)
        assertEquals("a1b2c3d4e5f60718293a4b5c6d7e8f9012345678", snap?.flutterEngineVersion)
        assertEquals(0x2420L, snap?.instructionOffsets?.get("dartEntry"))

        // 2. NativeSymbolResolver 批量校验（同 .so 分组去重 + 深度字段 + ALL_PRESENT 多 ABI）
        val deepArm64Sym = NativeSymbol(
            "native.deep",
            NativeQuery(
                library = "libapp.so",
                abi = "arm64-v8a",
                expectedMachine = "AARCH64",
                exportedSymbols = listOf("_ZN4demo6Engine4initEPKc"),
                pltImports = listOf("dlopen"),
                rodataStrings = listOf("secret_xref_token"),
                bytePatterns = mapOf("prologue" to "FD 7B ?? A9 ?? ?? 00 91"),
                arm64StringXrefs = listOf("secret_xref_token"),
                flutterSnapshotRequired = true,
                expectedSnapshotHash = dartHash,
                requiredSnapshotStrings = listOf("flutter.hook.anchor"),
                flutterInstructionPatterns = mapOf("dartEntry" to "AA BB ?? 22 CC DD"),
            ),
        )
        val allAbiPass = NativeSymbol(
            "native.allAbiPass",
            NativeQuery(
                library = "libapp.so",
                abiMode = AbiMode.ALL_PRESENT,
                exportedSymbols = listOf("_ZN4demo6Engine4initEPKc"),
                pltImports = listOf("dlopen"),
            ),
        )
        val allAbiFailOnArm32 = NativeSymbol(
            "native.allAbiFail",
            NativeQuery(
                library = "libapp.so",
                abiMode = AbiMode.ALL_PRESENT,
                expectedMachine = "AARCH64",
            ),
        )

        val res = NativeSymbolResolver.verify(set, listOf(deepArm64Sym, allAbiPass, allAbiFailOnArm32))
        assertFalse(res.ok)
        val deep = res.resolved.getValue("native.deep")
        assertEquals("AARCH64", deep.machine)
        assertEquals(arm64Rich.aobVaddr, deep.resolvedOffsets["prologue"])
        assertEquals(0x2420L, deep.resolvedOffsets["dartEntry"])
        assertEquals(arm64Rich.pltGotOffset, deep.resolvedPlt["dlopen"])
        assertEquals(listOf(arm64Rich.xrefAddVaddr), deep.resolvedXrefs["secret_xref_token"])
        assertEquals("3.5.3 (stable)", deep.dartSdkVersion)
        assertEquals("a1b2c3d4e5f60718293a4b5c6d7e8f9012345678", deep.flutterEngineVersion)

        val multi = res.resolved.getValue("native.allAbiPass")
        assertEquals(setOf("arm64-v8a", "armeabi-v7a"), multi.perAbi.keys)
        assertEquals("ARM", multi.perAbi.getValue("armeabi-v7a").machine)
        assertTrue(res.missing.getValue("native.allAbiFail").contains("machine mismatch"))
    }
}
