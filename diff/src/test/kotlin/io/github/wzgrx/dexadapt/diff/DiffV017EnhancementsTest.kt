package io.github.wzgrx.dexadapt.diff

import io.github.wzgrx.dexadapt.Resolved
import io.github.wzgrx.dexadapt.SymbolTable
import io.github.wzgrx.dexadapt.apk.FlutterSnapshotInspector
import io.github.wzgrx.dexadapt.dexlib.ClassInfo
import io.github.wzgrx.dexadapt.dexlib.DexIndex
import io.github.wzgrx.dexadapt.dexlib.FieldInfo
import io.github.wzgrx.dexadapt.dexlib.MethodInfo
import io.github.wzgrx.dexadapt.resolve.AccessFlag
import io.github.wzgrx.dexadapt.resolve.MethodView
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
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

class DiffV017EnhancementsTest {
    @get:Rule
    val temp = TemporaryFolder()

    private fun fakeMethodView(
        owner: String,
        name: String,
        flags: Int,
        opcodes: List<String>,
    ): MethodView = object : MethodView {
        override val owner = owner
        override val name = name
        override val params = emptyList<String>()
        override val returns = "void"
        override val flags = flags
        override val strings = emptySet<String>()
        override val calls = emptySet<String>()
        override val fieldRefs = emptySet<String>()
        override val opcodes = opcodes
    }

    private fun buildElfWithBuildIdAndSizes(
        buildId: ByteArray,
        exports: List<Pair<String, Long>>,
        flutterHash: String? = null,
    ): ByteArray {
        val strOut = ByteArrayOutputStream().apply { write(0) }
        fun addStr(s: String): Int {
            val o = strOut.size()
            strOut.write(s.toByteArray(Charsets.UTF_8))
            strOut.write(0)
            return o
        }
        val symSpecs = ArrayList<Triple<Int, Long, Long>>() // (nameOff, vaddr, size)
        exports.forEachIndexed { i, (n, sz) ->
            symSpecs += Triple(addStr(n), (0x2000 + i * 0x100).toLong(), sz)
        }
        if (flutterHash != null) {
            symSpecs += Triple(addStr(FlutterSnapshotInspector.SYM_VM_DATA), 0x3000L, 128L)
            symSpecs += Triple(addStr(FlutterSnapshotInspector.SYM_ISOLATE_DATA), 0x3100L, 128L)
        }
        val strBytes = strOut.toByteArray()

        val totalSize = 0x3800
        val bytes = ByteArray(totalSize)
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        val noteOff = 0x200
        val strOff = 0x400
        val symOff = 0x800
        val hashOff = 0x1000
        val dynOff = 0x1200

        bytes[0] = 0x7f; bytes[1] = 'E'.code.toByte(); bytes[2] = 'L'.code.toByte(); bytes[3] = 'F'.code.toByte()
        bytes[4] = 2; bytes[5] = 1; bytes[6] = 1
        buf.putShort(0x10, 3); buf.putShort(0x12, 183); buf.putInt(0x14, 1)
        buf.putLong(0x20, 0x40L)
        buf.putShort(0x34, 64); buf.putShort(0x36, 56); buf.putShort(0x38, 3)

        // PT_NOTE Build-ID
        buf.putInt(noteOff, 4)
        buf.putInt(noteOff + 4, buildId.size)
        buf.putInt(noteOff + 8, 3)
        "GNU\u0000".toByteArray().copyInto(bytes, noteOff + 12)
        buildId.copyInto(bytes, noteOff + 16)
        val noteLen = 16 + ((buildId.size + 3) and 3.inv())

        strBytes.copyInto(bytes, strOff)
        symSpecs.forEachIndexed { i, (nOff, v, sz) ->
            val p = symOff + (i + 1) * 24
            buf.putInt(p, nOff)
            bytes[p + 4] = ((1 shl 4) or 2).toByte()
            buf.putShort(p + 6, 1)
            buf.putLong(p + 8, v)
            buf.putLong(p + 16, sz)
        }
        buf.putInt(hashOff, 1)
        buf.putInt(hashOff + 4, symSpecs.size + 1)

        val dynEntries = listOf(
            5L to strOff.toLong(),
            10L to strBytes.size.toLong(),
            6L to symOff.toLong(),
            4L to hashOff.toLong(),
            0L to 0L,
        )
        dynEntries.forEachIndexed { i, (t, v) ->
            buf.putLong(dynOff + i * 16, t)
            buf.putLong(dynOff + i * 16 + 8, v)
        }

        fun putPhdr(idx: Int, type: Int, off: Long, size: Long) {
            val p = 0x40 + idx * 56
            buf.putInt(p, type)
            buf.putInt(p + 4, 5)
            buf.putLong(p + 8, off)
            buf.putLong(p + 16, off)
            buf.putLong(p + 24, off)
            buf.putLong(p + 32, size)
            buf.putLong(p + 40, size)
            buf.putLong(p + 48, 0x1000L)
        }
        putPhdr(0, 1, 0L, totalSize.toLong())
        putPhdr(1, 2, dynOff.toLong(), (dynEntries.size * 16).toLong())
        putPhdr(2, 4, noteOff.toLong(), noteLen.toLong())

        if (flutterHash != null) {
            for (snapOff in listOf(0x3000, 0x3100)) {
                buf.putInt(snapOff, FlutterSnapshotInspector.DART_SNAPSHOT_MAGIC)
                buf.putLong(snapOff + 4, 128L)
                buf.putLong(snapOff + 12, 3L)
                flutterHash.toByteArray(Charsets.US_ASCII).copyInto(bytes, snapOff + 20)
            }
        }
        return bytes
    }

    private fun packApk(file: File, entryName: String, content: ByteArray) {
        ZipOutputStream(file.outputStream()).use { z ->
            z.putNextEntry(
                ZipEntry(entryName).apply {
                    method = ZipEntry.STORED
                    size = content.size.toLong()
                    compressedSize = content.size.toLong()
                    crc = CRC32().apply { update(content) }.value
                },
            )
            z.write(content)
            z.closeEntry()
        }
    }

    @Test
    fun `NativeDiff detects buildId changes, st_size drift and libapp flutter snapshot drift in single pass`() {
        val oldSo = buildElfWithBuildIdAndSizes(
            buildId = byteArrayOf(0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88.toByte()),
            exports = listOf("Java_com_demo_Sign_run" to 120L, "small_jitter" to 200L),
            flutterHash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        )
        val newSo = buildElfWithBuildIdAndSizes(
            buildId = byteArrayOf(0xaa.toByte(), 0xbb.toByte(), 0xcc.toByte(), 0xdd.toByte(), 0x55, 0x66, 0x77, 0x88.toByte()),
            exports = listOf("Java_com_demo_Sign_run" to 280L, "small_jitter" to 204L),
            flutterHash = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        )
        val apkA = temp.newFile("old.apk").also { packApk(it, "lib/arm64-v8a/libapp.so", oldSo) }
        val apkB = temp.newFile("new.apk").also { packApk(it, "lib/arm64-v8a/libapp.so", newSo) }

        val diff = NativeDiff.of(listOf(apkA), listOf(apkB))
        assertEquals(1, diff.changed.size)
        val line = diff.changed.single()
        assertTrue(line.contains("Build-ID 变化"))
        assertTrue(line.contains("Java_com_demo_Sign_run(120→280)"))
        assertFalse("忽略微小的对齐尺寸抖动", line.contains("small_jitter"))
        assertTrue(line.contains("Flutter AOT snapshot_hash 变化"))
        assertTrue(NativeDiff.of(listOf(apkA), listOf(apkA)).empty)
    }

    @Test
    fun `ClassMatcher tolerant buckets match across synthetic method additions and two-phase matches param and enum drift`() {
        val oldCls = ClassInfo("ab.e", "java.lang.Object", listOf("java.lang.Runnable"), AccessFlag.PUBLIC).apply {
            fields += FieldInfo("ab.e", "f1", "long", AccessFlag.PRIVATE)
            fields += FieldInfo("ab.e", "f2", "java.lang.String", AccessFlag.PRIVATE)
            fields += FieldInfo("ab.e", "\$r8\$classId", "int", AccessFlag.PUBLIC or AccessFlag.FINAL)
            // 稳定方法 + 两个在升级时签名变化的方法（一个新增参数，一个枚举拆箱）
            methods += MethodInfo("ab.e", "run", emptyList(), "void", AccessFlag.PUBLIC, emptySet(), setOf("android.util.Log#i(java.lang.String,java.lang.String)int"), emptySet())
            methods += MethodInfo("ab.e", "a", listOf("java.lang.String"), "void", AccessFlag.PUBLIC, setOf("attachImageBrowser"), setOf("android.util.Log#d(java.lang.String,java.lang.String)int"), emptySet())
            methods += MethodInfo("ab.e", "b", listOf("ab.x"), "int", AccessFlag.PUBLIC, setOf("mode_dispatch_tag"), setOf("java.lang.Integer#valueOf(int)java.lang.Integer"), emptySet())
        }
        val oldEnum = ClassInfo("ab.x", "java.lang.Enum", emptyList(), AccessFlag.PUBLIC or AccessFlag.ENUM)

        // 新版：方法数 +2（R8 合成方法），字段数 +1，a 新增 boolean 参数，b 枚举参数拆箱为 int
        val newCls = ClassInfo("zq.n", "java.lang.Object", listOf("java.lang.Runnable"), AccessFlag.PUBLIC).apply {
            fields += FieldInfo("zq.n", "f1", "long", AccessFlag.PRIVATE)
            fields += FieldInfo("zq.n", "f2", "java.lang.String", AccessFlag.PRIVATE)
            fields += FieldInfo("zq.n", "\$r8\$classId", "int", AccessFlag.PUBLIC or AccessFlag.FINAL)
            fields += FieldInfo("zq.n", "synF", "int", AccessFlag.PRIVATE or AccessFlag.SYNTHETIC)
            methods += MethodInfo("zq.n", "run", emptyList(), "void", AccessFlag.PUBLIC, emptySet(), setOf("android.util.Log#i(java.lang.String,java.lang.String)int"), emptySet())
            methods += MethodInfo("zq.n", "x1", listOf("java.lang.String", "boolean"), "void", AccessFlag.PUBLIC, setOf("attachImageBrowser"), setOf("android.util.Log#d(java.lang.String,java.lang.String)int"), emptySet())
            methods += MethodInfo("zq.n", "x2", listOf("int"), "int", AccessFlag.PUBLIC, setOf("mode_dispatch_tag"), setOf("java.lang.Integer#valueOf(int)java.lang.Integer"), emptySet())
            methods += MethodInfo("zq.n", "syn1", emptyList(), "int", AccessFlag.SYNTHETIC, emptySet(), emptySet(), emptySet())
            methods += MethodInfo("zq.n", "syn2", emptyList(), "long", AccessFlag.SYNTHETIC, emptySet(), emptySet(), emptySet())
        }

        // 同时构造另一个仅靠 ±2 容错结构分桶（无稀有字符串）的类
        val oldStruct = ClassInfo("ab.s", "android.view.View", listOf("java.io.Closeable"), AccessFlag.PUBLIC).apply {
            fields += FieldInfo("ab.s", "a", "int", AccessFlag.PRIVATE)
            fields += FieldInfo("ab.s", "b", "java.lang.String", AccessFlag.PRIVATE)
            fields += FieldInfo("ab.s", "c", "long", AccessFlag.PRIVATE)
            methods += MethodInfo("ab.s", "close", emptyList(), "void", AccessFlag.PUBLIC, emptySet(), setOf("android.util.Log#e(java.lang.String,java.lang.String)int", "java.lang.System#currentTimeMillis()long"), emptySet())
            methods += MethodInfo("ab.s", "m1", listOf("int", "long"), "boolean", AccessFlag.PUBLIC, emptySet(), setOf("java.lang.Math#max(int,int)int"), emptySet())
            methods += MethodInfo("ab.s", "m2", listOf("java.lang.String"), "int", AccessFlag.PUBLIC, emptySet(), setOf("java.lang.String#length()int"), emptySet())
        }
        val newStruct = ClassInfo("zq.s", "android.view.View", listOf("java.io.Closeable"), AccessFlag.PUBLIC).apply {
            fields += FieldInfo("zq.s", "a", "int", AccessFlag.PRIVATE)
            fields += FieldInfo("zq.s", "b", "java.lang.String", AccessFlag.PRIVATE)
            fields += FieldInfo("zq.s", "c", "long", AccessFlag.PRIVATE)
            fields += FieldInfo("zq.s", "d", "boolean", AccessFlag.PRIVATE) // 字段 +1
            methods += MethodInfo("zq.s", "close", emptyList(), "void", AccessFlag.PUBLIC, emptySet(), setOf("android.util.Log#e(java.lang.String,java.lang.String)int", "java.lang.System#currentTimeMillis()long"), emptySet())
            methods += MethodInfo("zq.s", "k1", listOf("int", "long"), "boolean", AccessFlag.PUBLIC, emptySet(), setOf("java.lang.Math#max(int,int)int"), emptySet())
            methods += MethodInfo("zq.s", "k2", listOf("java.lang.String"), "int", AccessFlag.PUBLIC, emptySet(), setOf("java.lang.String#length()int"), emptySet())
            methods += MethodInfo("zq.s", "k3", emptyList(), "void", AccessFlag.SYNTHETIC, emptySet(), emptySet(), emptySet()) // 方法 +1
        }

        val r = ClassMatcher(DexIndex.of(listOf(oldCls, oldEnum, oldStruct)), DexIndex.of(listOf(newCls, newStruct))).run()
        val byOld = r.classes.associateBy { it.old }
        assertEquals("zq.n", byOld.getValue("ab.e").new)
        assertTrue(byOld.getValue("ab.e").r8Merged)
        assertEquals("zq.s", byOld.getValue("ab.s").new)
        assertEquals(ClassPair.How.STRUCTURE, byOld.getValue("ab.s").how)

        // 两阶段方法配对：参数增加的 a -> x1 与枚举拆箱的 b -> x2 均准确配对
        assertTrue(r.methods.any { it.old == "ab.e#a(java.lang.String)void" && it.new == "zq.n#x1(java.lang.String,boolean)void" })
        assertTrue(r.methods.any { it.old == "ab.e#b(ab.x)int" && it.new == "zq.n#x2(int)int" })
    }

    @Test
    fun `HookRisk flags R8 merged classes and refines private and final inline risks`() {
        val mergedOwner = ClassInfo("ab.m", "java.lang.Object", emptyList(), AccessFlag.PUBLIC).apply {
            fields += FieldInfo("ab.m", "\$r8\$classId", "int", AccessFlag.PUBLIC or AccessFlag.FINAL)
            methods += MethodInfo(
                "ab.m", "tiny", emptyList(), "void",
                AccessFlag.PRIVATE or AccessFlag.FINAL,
                emptySet(), emptySet(), emptySet(),
            )
            methods += MethodInfo(
                "ab.m", "caller", emptyList(), "void",
                AccessFlag.PUBLIC,
                emptySet(), setOf("ab.m#tiny()void"), emptySet(),
            )
        }
        val idx = DexIndex.of(listOf(mergedOwner))
        val tinyRisk = HookRisk.of(
            fakeMethodView("ab.m", "tiny", AccessFlag.PRIVATE or AccessFlag.FINAL, listOf("const/4", "return-void")),
            callers = 2,
            ownerClass = mergedOwner,
        )
        assertNotNull(tinyRisk)
        assertTrue(tinyRisk!!.contains("private final 非虚方法"))
        assertTrue(tinyRisk.contains("\$r8\$classId"))

        val mediumSingleRisk = HookRisk.of(
            fakeMethodView("ab.m", "mediumSingle", AccessFlag.PRIVATE, List(12) { "add-int" }),
            callers = 1,
            ownerClass = mergedOwner,
        )
        assertNotNull(mediumSingleRisk)
        assertTrue(mediumSingleRisk!!.contains("private 非虚方法"))
        assertTrue(mediumSingleRisk.contains("单调用点内联"))
        assertTrue(mediumSingleRisk.contains("\$r8\$classId"))

        val table = SymbolTable(
            versionCode = 1,
            dexSha256 = "",
            entries = mapOf(
                "cls.merged" to Resolved.Class("ab.m"),
                "mtd.tiny" to Resolved.Method("ab.m", "tiny", emptyList(), "void"),
            ),
        )
        val diff = SymbolDiff.of(table, table, null, idx, idx)
        val clsRow = diff.rows.first { it.id == "cls.merged" }
        assertTrue(clsRow.hookRisk?.contains("\$r8\$classId") == true)
        val mtdRow = diff.rows.first { it.id == "mtd.tiny" }
        assertTrue(mtdRow.hookRisk?.contains("private final 非虚方法") == true)
        assertTrue(mtdRow.hookRisk?.contains("\$r8\$classId") == true)
    }
}
