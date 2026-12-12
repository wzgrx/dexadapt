package io.github.wzgrx.dexadapt.apk

import io.github.wzgrx.dexadapt.NativeQuery
import io.github.wzgrx.dexadapt.NativeSymbol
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

class StreamingElfAndFlutterTest {
    @get:Rule
    val temp = TemporaryFolder()

    private data class SymSpec(
        val name: String,
        val value: Long,
        val size: Long,
        val type: Int = 2, // STT_FUNC
        val binding: Int = 1, // STB_GLOBAL
        val shndx: Int = 1, // 0 = UNDEF
    )

    /** 构造合法的 64 位 stripped ELF（无节头，支持选择 SysV `DT_HASH` 或 `DT_GNU_HASH` + BuildId + 可选负载段）。 */
    private fun buildStrippedElf64(
        soname: String? = "libtest.so",
        needed: List<String> = listOf("libc.so", "liblog.so"),
        syms: List<SymSpec>,
        useSysvHashOnly: Boolean = false,
        buildIdBytes: ByteArray? = byteArrayOf(0xde.toByte(), 0xad.toByte(), 0xbe.toByte(), 0xef.toByte(), 0x12, 0x34, 0x56, 0x78),
        extraPayloadOffset: Int = 0x2000,
        extraPayload: ByteArray = ByteArray(0),
    ): ByteArray {
        val strOut = ByteArrayOutputStream().apply { write(0) }
        fun addStr(s: String): Int {
            val off = strOut.size()
            strOut.write(s.toByteArray(Charsets.UTF_8))
            strOut.write(0)
            return off
        }
        val sonameOff = soname?.let(::addStr)
        val neededOffs = needed.map(::addStr)
        val symNameOffs = syms.map { addStr(it.name) }
        val strtab = strOut.toByteArray()

        // 布局（identity mapped PT_LOAD vaddr == file offset）：
        // 0x0000: ELF64 header (64B)
        // 0x0040: Program Headers (3 * 56 = 168B: PT_LOAD, PT_DYNAMIC, PT_NOTE)
        // 0x0200: .note.gnu.build-id
        // 0x0300: .dynstr
        // 0x0800: .dynsym (entry 0 is STN_UNDEF + syms)
        // 0x1000: .hash (DT_HASH) or .gnu.hash
        // 0x1400: .dynamic
        // extraPayloadOffset: extra payload (e.g. Flutter snapshot data)
        val noteOff = 0x0200
        val strOff = 0x0300
        val symOff = 0x0800
        val hashOff = 0x1000
        val dynOff = 0x1400
        val totalSize = maxOf(0x2000, extraPayloadOffset + extraPayload.size + 64)
        val bytes = ByteArray(totalSize)
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)

        // ELF64 header
        bytes[0] = 0x7f; bytes[1] = 'E'.code.toByte(); bytes[2] = 'L'.code.toByte(); bytes[3] = 'F'.code.toByte()
        bytes[4] = 2 // ELFCLASS64
        bytes[5] = 1 // ELFDATA2LSB
        bytes[6] = 1 // EV_CURRENT
        buf.putShort(0x10, 3) // ET_DYN
        buf.putShort(0x12, 183) // EM_AARCH64
        buf.putInt(0x14, 1)
        buf.putLong(0x20, 0x40L) // e_phoff
        buf.putLong(0x28, 0L) // e_shoff = 0 (stripped!)
        buf.putShort(0x34, 64) // e_ehsize
        buf.putShort(0x36, 56) // e_phentsize
        buf.putShort(0x38, if (buildIdBytes != null) 3 else 2) // e_phnum

        // Note payload
        var noteLen = 0
        if (buildIdBytes != null) {
            buf.putInt(noteOff, 4) // namesz ("GNU\0")
            buf.putInt(noteOff + 4, buildIdBytes.size)
            buf.putInt(noteOff + 8, 3) // NT_GNU_BUILD_ID
            bytes[noteOff + 12] = 'G'.code.toByte()
            bytes[noteOff + 13] = 'N'.code.toByte()
            bytes[noteOff + 14] = 'U'.code.toByte()
            bytes[noteOff + 15] = 0
            System.arraycopy(buildIdBytes, 0, bytes, noteOff + 16, buildIdBytes.size)
            noteLen = 16 + ((buildIdBytes.size + 3) and 3.inv())
        }

        // .dynstr
        System.arraycopy(strtab, 0, bytes, strOff, strtab.size)

        // .dynsym (entry 0 is zeroed null symbol)
        val totalSyms = syms.size + 1
        syms.forEachIndexed { idx, s ->
            val p = symOff + (idx + 1) * 24
            buf.putInt(p, symNameOffs[idx])
            bytes[p + 4] = ((s.binding shl 4) or (s.type and 0xf)).toByte()
            bytes[p + 5] = 0
            buf.putShort(p + 6, s.shndx.toShort())
            buf.putLong(p + 8, s.value)
            buf.putLong(p + 16, s.size)
        }

        // Hash table
        if (useSysvHashOnly) {
            buf.putInt(hashOff, 1) // nbucket
            buf.putInt(hashOff + 4, totalSyms) // nchain == total dynsym count!
        } else {
            // DT_GNU_HASH: nbuckets=1, symoffset=1, bloom_size=1, bloom_shift=1
            buf.putInt(hashOff, 1)
            buf.putInt(hashOff + 4, 1)
            buf.putInt(hashOff + 8, 1)
            buf.putInt(hashOff + 12, 1)
            buf.putLong(hashOff + 16, 0L) // bloom[0]
            buf.putInt(hashOff + 24, 1) // bucket[0] = 1
            for (k in 0 until syms.size) {
                val isLast = k == syms.lastIndex
                buf.putInt(hashOff + 28 + k * 4, if (isLast) 1 else 0)
            }
        }

        // .dynamic
        val dynEntries = ArrayList<Pair<Long, Long>>()
        sonameOff?.let { dynEntries += 14L to it.toLong() } // DT_SONAME
        neededOffs.forEach { dynEntries += 1L to it.toLong() } // DT_NEEDED
        dynEntries += 5L to strOff.toLong() // DT_STRTAB
        dynEntries += 10L to strtab.size.toLong() // DT_STRSZ
        dynEntries += 6L to symOff.toLong() // DT_SYMTAB
        if (useSysvHashOnly) dynEntries += 4L to hashOff.toLong() // DT_HASH
        else dynEntries += 0x6ffffef5L to hashOff.toLong() // DT_GNU_HASH
        dynEntries += 0L to 0L // DT_NULL

        dynEntries.forEachIndexed { idx, (tag, v) ->
            val p = dynOff + idx * 16
            buf.putLong(p, tag)
            buf.putLong(p + 8, v)
        }
        val dynSize = (dynEntries.size * 16).toLong()

        // Program Headers
        fun putPhdr(index: Int, type: Int, off: Long, vaddr: Long, filesz: Long) {
            val p = 0x40 + index * 56
            buf.putInt(p, type)
            buf.putInt(p + 4, 5) // PF_R | PF_X
            buf.putLong(p + 8, off)
            buf.putLong(p + 16, vaddr)
            buf.putLong(p + 24, vaddr)
            buf.putLong(p + 32, filesz)
            buf.putLong(p + 40, filesz)
            buf.putLong(p + 48, 0x1000L)
        }
        putPhdr(0, 1, 0L, 0L, totalSize.toLong()) // PT_LOAD
        putPhdr(1, 2, dynOff.toLong(), dynOff.toLong(), dynSize) // PT_DYNAMIC
        if (buildIdBytes != null) putPhdr(2, 4, noteOff.toLong(), noteOff.toLong(), noteLen.toLong()) // PT_NOTE

        if (extraPayload.isNotEmpty()) {
            System.arraycopy(extraPayload, 0, bytes, extraPayloadOffset, extraPayload.size)
        }
        return bytes
    }

    private fun buildDartSnapshotPayload(hashHex32: String, features: String, strings: List<String>): ByteArray {
        val body = strings.joinToString("\u0000", prefix = "\u0000", postfix = "\u0000").toByteArray(Charsets.UTF_8)
        val featBytes = (features + "\u0000").toByteArray(Charsets.UTF_8)
        val total = 52 + featBytes.size + body.size
        val out = ByteArray(total)
        val buf = ByteBuffer.wrap(out).order(ByteOrder.LITTLE_ENDIAN)
        buf.putInt(0, FlutterSnapshotInspector.DART_SNAPSHOT_MAGIC)
        buf.putLong(4, total.toLong())
        buf.putLong(12, 3L) // FullAOT
        System.arraycopy(hashHex32.toByteArray(Charsets.US_ASCII), 0, out, 20, 32)
        System.arraycopy(featBytes, 0, out, 52, featBytes.size)
        System.arraycopy(body, 0, out, 52 + featBytes.size, body.size)
        return out
    }

    @Test
    fun `streaming Elf supports stripped DT_HASH, st_value, st_size, buildId and STORED plus DEFLATED zip entries`() {
        val elfBytes = buildStrippedElf64(
            soname = "libnormsg.so",
            needed = listOf("libc.so", "libdl.so"),
            syms = listOf(
                SymSpec("Java_com_demo_Native_init", value = 0x12340L, size = 256L, shndx = 1),
                SymSpec("exported_helper", value = 0x12500L, size = 64L, binding = 2, shndx = 1),
                SymSpec("dlopen", value = 0L, size = 0L, shndx = 0), // imported UNDEF
            ),
            useSysvHashOnly = true,
        )

        // 1. Direct bytes + FileChannel parse
        val fromBytes = Elf.parse(elfBytes)
        val soFile = temp.newFile("libnormsg.so").apply { writeBytes(elfBytes) }
        val fromFile = Elf.parse(soFile)

        for (elf in listOf(fromBytes, fromFile)) {
            assertTrue(elf.is64)
            assertEquals("libnormsg.so", elf.soname)
            assertEquals(listOf("libc.so", "libdl.so"), elf.needed)
            assertEquals("deadbeef12345678", elf.buildId)
            assertEquals(listOf("Java_com_demo_Native_init", "exported_helper"), elf.exported)
            assertEquals(listOf("dlopen"), elf.imported)
            val jni = elf.findSymbol("Java_com_demo_Native_init")
            assertNotNull(jni)
            assertEquals(0x12340L, jni!!.value)
            assertEquals(256L, jni.size)
        }

        // 2. STORED (uncompressed zero-copy) and DEFLATED APK entries
        val apk = temp.newFile("native.apk")
        ZipOutputStream(apk.outputStream()).use { z ->
            val storedEntry = ZipEntry("lib/arm64-v8a/libstored.so").apply {
                method = ZipEntry.STORED
                size = elfBytes.size.toLong()
                compressedSize = elfBytes.size.toLong()
                crc = CRC32().apply { update(elfBytes) }.value
            }
            z.putNextEntry(storedEntry); z.write(elfBytes); z.closeEntry()

            val deflatedEntry = ZipEntry("lib/arm64-v8a/libdeflated.so").apply {
                method = ZipEntry.DEFLATED
            }
            z.putNextEntry(deflatedEntry); z.write(elfBytes); z.closeEntry()
        }

        val storedElf = Elf.parseFromZip(apk, "lib/arm64-v8a/libstored.so")
        val deflatedElf = Elf.parseFromZip(apk, "lib/arm64-v8a/libdeflated.so")
        assertEquals(fromFile.exported, storedElf.exported)
        assertEquals(fromFile.exported, deflatedElf.exported)
        assertEquals(0x12340L, storedElf.findSymbol("Java_com_demo_Native_init")!!.value)
        assertEquals(256L, deflatedElf.findSymbol("Java_com_demo_Native_init")!!.size)
    }

    @Test
    fun `FlutterSnapshotInspector and NativeSymbolResolver inspect libapp AOT snapshots and verify NativeSymbols`() {
        val snapHash = "8ee4ef7a67df9845fba331734198a953"
        val vmSnap = buildDartSnapshotPayload(snapHash, "product no-dwarf_stack_traces_mode arm64-sysv", listOf("vm_boot_marker"))
        val isoSnap = buildDartSnapshotPayload(snapHash, "product arm64-sysv", listOf("oa.flutter.channel", "search.notifyFromFlutter"))
        val vmOff = 0x2000
        val isoOff = vmOff + vmSnap.size + 16
        val combinedPayload = ByteArray((isoOff - vmOff) + isoSnap.size)
        System.arraycopy(vmSnap, 0, combinedPayload, 0, vmSnap.size)
        System.arraycopy(isoSnap, 0, combinedPayload, isoOff - vmOff, isoSnap.size)

        val libappBytes = buildStrippedElf64(
            soname = "libapp.so",
            needed = listOf("libc.so"),
            syms = listOf(
                SymSpec(FlutterSnapshotInspector.SYM_VM_DATA, value = vmOff.toLong(), size = vmSnap.size.toLong(), type = 1),
                SymSpec(FlutterSnapshotInspector.SYM_ISOLATE_DATA, value = isoOff.toLong(), size = isoSnap.size.toLong(), type = 1),
                SymSpec(FlutterSnapshotInspector.SYM_VM_INSTRUCTIONS, value = 0x1000L, size = 128L, type = 2),
                SymSpec(FlutterSnapshotInspector.SYM_ISOLATE_INSTRUCTIONS, value = 0x1080L, size = 256L, type = 2),
            ),
            useSysvHashOnly = false,
            extraPayloadOffset = vmOff,
            extraPayload = combinedPayload,
        )

        val snap = FlutterSnapshotInspector.inspect(
            libappBytes,
            abi = "arm64-v8a",
            requiredStrings = listOf("oa.flutter.channel", "search.notifyFromFlutter", "absent.marker"),
        )
        assertTrue(snap.isValidAotSnapshot)
        assertEquals(snapHash, snap.snapshotHash)
        assertEquals("FullAOT", snap.vmSnapshotData?.snapshotKind)
        assertTrue(snap.features!!.contains("arm64-sysv"))
        assertEquals(listOf("oa.flutter.channel", "search.notifyFromFlutter"), snap.matchedStrings)
        assertEquals(listOf("absent.marker"), snap.missingStrings)

        // NativeSymbolResolver end-to-end verification on a synthetic split APK set
        val apkDir = temp.newFolder("flutter-splits")
        File(apkDir, "base.apk").also { f ->
            ZipOutputStream(f.outputStream()).use { z ->
                z.putNextEntry(ZipEntry("classes.dex")); z.write(byteArrayOf(1)); z.closeEntry()
            }
        }
        File(apkDir, "split_config.arm64_v8a.apk").also { f ->
            ZipOutputStream(f.outputStream()).use { z ->
                val e = ZipEntry("lib/arm64-v8a/libapp.so").apply {
                    method = ZipEntry.STORED
                    size = libappBytes.size.toLong()
                    compressedSize = libappBytes.size.toLong()
                    crc = CRC32().apply { update(libappBytes) }.value
                }
                z.putNextEntry(e); z.write(libappBytes); z.closeEntry()
                z.putNextEntry(ZipEntry("lib/arm64-v8a/libflutter.so")); z.write(byteArrayOf(0x7f, 'E'.code.toByte(), 'L'.code.toByte(), 'F'.code.toByte())); z.closeEntry()
            }
        }

        val apkSet = ApkSet.open(apkDir)
        val apkSnap = FlutterSnapshotInspector.inspectApk(apkSet, requiredStrings = listOf("oa.flutter.channel"))
        assertNotNull(apkSnap)
        assertTrue(apkSnap!!.libFlutterPresent)
        assertEquals(snapHash, apkSnap.snapshotHash)

        val goodSym = NativeSymbol(
            "flutter.app",
            NativeQuery(
                library = "libapp.so",
                exportedSymbols = listOf(FlutterSnapshotInspector.SYM_ISOLATE_DATA, FlutterSnapshotInspector.SYM_VM_DATA),
                neededLibs = listOf("libc.so"),
                minSymbolSize = mapOf(FlutterSnapshotInspector.SYM_ISOLATE_DATA to 64L),
                flutterSnapshotRequired = true,
                expectedSnapshotHash = snapHash,
                requiredSnapshotStrings = listOf("oa.flutter.channel"),
            ),
        )
        val badHashSym = NativeSymbol(
            "flutter.badHash",
            NativeQuery(library = "libapp.so", flutterSnapshotRequired = true, expectedSnapshotHash = "0".repeat(32)),
        )
        val verification = NativeSymbolResolver.verify(apkSet, listOf(goodSym, badHashSym))
        assertFalse(verification.ok)
        assertTrue("flutter.app" in verification.resolved)
        assertEquals(snapHash, verification.resolved.getValue("flutter.app").flutterSnapshotHash)
        assertEquals(isoSnap.size.toLong(), verification.resolved.getValue("flutter.app").resolvedExports.getValue(FlutterSnapshotInspector.SYM_ISOLATE_DATA).size)
        assertTrue(verification.missing.getValue("flutter.badHash").contains("snapshot_hash mismatch"))
    }
}
