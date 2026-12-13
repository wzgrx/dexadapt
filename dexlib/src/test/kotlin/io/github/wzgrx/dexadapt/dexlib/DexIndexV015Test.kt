package io.github.wzgrx.dexadapt.dexlib

import com.android.tools.smali.dexlib2.AccessFlags
import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.Opcodes
import com.android.tools.smali.dexlib2.builder.MutableMethodImplementation
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction21c
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction22c
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction10x
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction11x
import com.android.tools.smali.dexlib2.immutable.ImmutableClassDef
import com.android.tools.smali.dexlib2.immutable.ImmutableField
import com.android.tools.smali.dexlib2.immutable.ImmutableMethod
import com.android.tools.smali.dexlib2.immutable.ImmutableMethodImplementation
import com.android.tools.smali.dexlib2.immutable.ImmutableMethodParameter
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableFieldReference
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableStringReference
import com.android.tools.smali.dexlib2.writer.io.MemoryDataStore
import com.android.tools.smali.dexlib2.writer.pool.DexPool
import io.github.wzgrx.dexadapt.ClassQuery
import io.github.wzgrx.dexadapt.FieldQuery
import io.github.wzgrx.dexadapt.FieldSymbol
import io.github.wzgrx.dexadapt.MethodQuery
import io.github.wzgrx.dexadapt.MethodSymbol
import io.github.wzgrx.dexadapt.Resolved
import io.github.wzgrx.dexadapt.TypeRef
import io.github.wzgrx.dexadapt.resolve.SymbolResolver
import io.github.wzgrx.dexadapt.type
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class DexIndexV015Test {
    private lateinit var dir: File
    private var oldCacheDir: String? = null

    @Before
    fun setup() {
        dir = kotlin.io.path.createTempDirectory("dexindex-v015-").toFile()
        oldCacheDir = System.getProperty("dexadapt.cache.dir")
        System.setProperty("dexadapt.cache.dir", File(dir, "cache").path)
    }

    @After
    fun cleanup() {
        if (oldCacheDir == null) System.clearProperty("dexadapt.cache.dir")
        else System.setProperty("dexadapt.cache.dir", oldCacheDir)
        dir.deleteRecursively()
    }

    private fun buildDex(classes: List<ImmutableClassDef>): ByteArray {
        val pool = DexPool(Opcodes.getDefault())
        classes.forEach(pool::internClass)
        val store = MemoryDataStore()
        pool.writeTo(store)
        return store.data.copyOf(store.size)
    }

    @Test
    fun `并行解析损坏条目时抛出与单条目相同的异常`() {
        fun loadBroken(count: Int): RuntimeException {
            val file = File(dir, "broken-$count.apk")
            ZipOutputStream(file.outputStream()).use { zip ->
                repeat(count) { i ->
                    zip.putNextEntry(ZipEntry(if (i == 0) "classes.dex" else "classes${i + 1}.dex"))
                    zip.write(ByteArray(128))
                    zip.closeEntry()
                }
            }
            return assertThrows(RuntimeException::class.java) { DexIndex.load(file, cache = false) }
        }
        val single = loadBroken(1)
        val parallel = loadBroken(2)
        assertEquals(single.javaClass, parallel.javaClass)
        assertEquals(single.message, parallel.message)
    }

    private fun buildMultiDexApk(): File {
        val fieldRef = ImmutableFieldReference("Lcom/demo/pkg/Box;", "value", "I")
        val getterImpl = MutableMethodImplementation(2).apply {
            addInstruction(BuilderInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("box_read_v1")))
            addInstruction(BuilderInstruction22c(Opcode.IGET, 0, 1, fieldRef))
            addInstruction(BuilderInstruction11x(Opcode.RETURN, 0))
        }
        val setterImpl = MutableMethodImplementation(3).apply {
            addInstruction(BuilderInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("box_write_v1")))
            addInstruction(BuilderInstruction22c(Opcode.IPUT, 2, 1, fieldRef))
            addInstruction(BuilderInstruction10x(Opcode.RETURN_VOID))
        }

        // DEX 1: Box (version 1) + default-package RootA
        val boxV1 = ImmutableClassDef(
            "Lcom/demo/pkg/Box;",
            AccessFlags.PUBLIC.value,
            "Lcom/demo/pkg/BaseBox;",
            listOf("Ljava/lang/Runnable;"),
            "Box.kt",
            null,
            listOf(ImmutableField("Lcom/demo/pkg/Box;", "value", "I", AccessFlags.PUBLIC.value, null, null, null)),
            listOf(
                ImmutableMethod("Lcom/demo/pkg/Box;", "getVal", emptyList(), "I", AccessFlags.PUBLIC.value, null, null, ImmutableMethodImplementation.of(getterImpl)),
                ImmutableMethod("Lcom/demo/pkg/Box;", "setVal", listOf(ImmutableMethodParameter("I", null, "v")), "V", AccessFlags.PUBLIC.value, null, null, ImmutableMethodImplementation.of(setterImpl)),
            ),
        )
        val rootA = ImmutableClassDef("La;", AccessFlags.PUBLIC.value, "Ljava/lang/Object;", emptyList(), null, null, emptyList(), emptyList())

        // DEX 2: Duplicate Box (must be ignored by first-definition-wins!) + BaseBox + default-package RootB
        val boxV2 = ImmutableClassDef(
            "Lcom/demo/pkg/Box;",
            AccessFlags.PUBLIC.value,
            "Ljava/lang/Object;",
            emptyList(),
            "WrongBox.kt",
            null,
            emptyList(),
            emptyList(),
        )
        val baseBox = ImmutableClassDef("Lcom/demo/pkg/BaseBox;", AccessFlags.PUBLIC.value, "Ljava/lang/Object;", emptyList(), "BaseBox.kt", null, emptyList(), emptyList())
        val rootB = ImmutableClassDef("Lb;", AccessFlags.PUBLIC.value, "Ljava/lang/Object;", emptyList(), null, null, emptyList(), emptyList())

        // DEX 3: Sub-package class
        val sub = ImmutableClassDef("Lcom/demo/pkg/sub/Worker;", AccessFlags.PUBLIC.value, "Lcom/demo/pkg/BaseBox;", emptyList(), "Worker.kt", null, emptyList(), emptyList())

        val dex1 = buildDex(listOf(boxV1, rootA))
        val dex2 = buildDex(listOf(boxV2, baseBox, rootB))
        val dex3 = buildDex(listOf(sub))

        val apk = File(dir, "multi.apk")
        ZipOutputStream(apk.outputStream()).use { z ->
            z.putNextEntry(ZipEntry("classes.dex")); z.write(dex1); z.closeEntry()
            z.putNextEntry(ZipEntry("classes2.dex")); z.write(dex2); z.closeEntry()
            z.putNextEntry(ZipEntry("classes3.dex")); z.write(dex3); z.closeEntry()
        }
        return apk
    }

    @Test
    fun `parallel multi-dex parsing preserves first-definition-wins, secondary indices and field read-write separation`() {
        val apk = buildMultiDexApk()
        val index = DexIndex.load(apk, cache = false)

        // 1. First-definition-wins across parallel DEX shards
        val box = index.classes["com.demo.pkg.Box"]
        assertNotNull(box)
        assertEquals("com.demo.pkg.BaseBox", box!!.superName)
        assertEquals("Box.kt", box.sourceFile)
        assertEquals(2, box.methods.size)

        // 2. Field read vs write separation
        val getter = box.methods.single { it.name == "getVal" }
        val setter = box.methods.single { it.name == "setVal" }
        assertEquals(setOf("com.demo.pkg.Box#value"), getter.fieldReads)
        assertTrue(getter.fieldWrites.isEmpty())
        assertEquals(setOf("com.demo.pkg.Box#value"), setter.fieldWrites)
        assertTrue(setter.fieldReads.isEmpty())

        // 3. Secondary indices: package Trie, exact package (incl. default package ""), super, interface, sourceFile
        assertEquals(setOf("a", "b"), index.classesInExactPackage("").map { it.name }.toSet())
        assertEquals(setOf("com.demo.pkg.Box", "com.demo.pkg.BaseBox"), index.classesInExactPackage("com.demo.pkg").map { it.name }.toSet())
        assertEquals(setOf("com.demo.pkg.Box", "com.demo.pkg.BaseBox", "com.demo.pkg.sub.Worker"), index.classesInPackage("com.demo.pkg").map { it.name }.toSet())
        assertEquals(setOf("com.demo.pkg.Box", "com.demo.pkg.sub.Worker"), index.directSubclassesOf("com.demo.pkg.BaseBox").map { it.name }.toSet())
        assertEquals(listOf("com.demo.pkg.Box"), index.directImplementersOf("java.lang.Runnable").map { it.name })
        assertEquals(listOf("com.demo.pkg.Box"), index.classesWithSourceFile("Box.kt").map { it.name })
        assertEquals(2, index.methodsUsingStringPrefix("box_").size)
        assertEquals(1, index.methodsUsingStringContains("_write_").size)

        // 4. End-to-end SymbolResolver using readsFields/writesFields on real DEX bytecode
        val boxCls = io.github.wzgrx.dexadapt.ClassSymbol("d.box", ClassQuery(sourceFile = "Box.kt"))
        val valField = FieldSymbol("d.val", FieldQuery(owner = TypeRef.Of(boxCls), type = type("int")))
        val readMethod = MethodSymbol("d.read", MethodQuery(owner = TypeRef.Of(boxCls), readsFields = listOf(valField)))
        val writeMethod = MethodSymbol("d.write", MethodQuery(owner = TypeRef.Of(boxCls), writesFields = listOf(valField)))
        val table = SymbolResolver(index, 1).table(listOf(boxCls, valField, readMethod, writeMethod))
        assertTrue(table.missing.toString(), table.missing.isEmpty())
        assertEquals("getVal", (table.entries["d.read"] as Resolved.Method).name)
        assertEquals("setVal", (table.entries["d.write"] as Resolved.Method).name)
    }

    @Test
    fun `streaming IndexCache v3 survives repeated Windows overwrites and preserves full fidelity`() {
        val apk = buildMultiDexApk()
        val cold = DexIndex.load(apk, cache = true)
        val key = IndexCache.keyForDigest(cold.dexSha256)

        // Repeated write to the same key verifies Windows-safe Files.move(..., REPLACE_EXISTING)
        IndexCache.write(key, cold)
        IndexCache.write(key, cold)

        val warm = IndexCache.read(key, cold.dexSha256)
        assertNotNull(warm)
        assertEquals(cold.dexSha256, warm!!.dexSha256)
        assertEquals(cold.classes.keys, warm.classes.keys)
        val warmBox = warm.classes.getValue("com.demo.pkg.Box")
        assertEquals(setOf("com.demo.pkg.Box#value"), warmBox.methods.single { it.name == "getVal" }.fieldReads)
        assertTrue(warmBox.methods.single { it.name == "getVal" }.fieldWrites.isEmpty())
        assertEquals(setOf("com.demo.pkg.Box#value"), warmBox.methods.single { it.name == "setVal" }.fieldWrites)

        // Corrupt a single payload byte -> single-pass DigestInputStream rejects and deletes file
        val file = File(File(dir, "cache"), "$key.dxi")
        val bytes = file.readBytes()
        bytes[bytes.size / 2] = (bytes[bytes.size / 2].toInt() xor 0x5a).toByte()
        file.writeBytes(bytes)
        assertNull(IndexCache.read(key, cold.dexSha256))
    }
}
