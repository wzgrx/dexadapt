package io.github.wzgrx.dexadapt.dexkit

import com.android.tools.smali.dexlib2.AccessFlags
import com.android.tools.smali.dexlib2.AnnotationVisibility
import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.Opcodes
import com.android.tools.smali.dexlib2.builder.MutableMethodImplementation
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction10x
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction21c
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction21s
import com.android.tools.smali.dexlib2.immutable.ImmutableAnnotation
import com.android.tools.smali.dexlib2.immutable.ImmutableAnnotationElement
import com.android.tools.smali.dexlib2.immutable.ImmutableClassDef
import com.android.tools.smali.dexlib2.immutable.ImmutableField
import com.android.tools.smali.dexlib2.immutable.ImmutableMethod
import com.android.tools.smali.dexlib2.immutable.ImmutableMethodImplementation
import com.android.tools.smali.dexlib2.immutable.ImmutableMethodParameter
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableStringReference
import com.android.tools.smali.dexlib2.immutable.value.ImmutableStringEncodedValue
import com.android.tools.smali.dexlib2.writer.io.MemoryDataStore
import com.android.tools.smali.dexlib2.writer.pool.DexPool
import io.github.wzgrx.dexadapt.Catalog
import io.github.wzgrx.dexadapt.ClassQuery
import io.github.wzgrx.dexadapt.ClassSymbol
import io.github.wzgrx.dexadapt.FieldQuery
import io.github.wzgrx.dexadapt.FieldSymbol
import io.github.wzgrx.dexadapt.MethodQuery
import io.github.wzgrx.dexadapt.MethodShape
import io.github.wzgrx.dexadapt.MethodSymbol
import io.github.wzgrx.dexadapt.Resolved
import io.github.wzgrx.dexadapt.TypeRef
import io.github.wzgrx.dexadapt.dexlib.DexIndex
import io.github.wzgrx.dexadapt.resolve.DexDigest
import io.github.wzgrx.dexadapt.resolve.SymbolResolver
import org.junit.Assert.assertEquals
import org.junit.Assume.assumeTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.luckypray.dexkit.DexKitBridge
import java.io.File
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/**
 * DA-01 三方独立真值校验（`GroundTruth == Dexlib [== DexKit]`）：
 * 无论本机是否构建桌面原生库，均对自建开放 APK 强制执行 `GroundTruth == Dexlib`；
 * 当本机具备 `libdexkit` / `dexkit.dll` 时同步自动执行 `GroundTruth == Dexlib == DexKit` 严格三方一致性校验！
 */
class OpenApkThreeWayParityTest {
    @get:Rule
    val temp = TemporaryFolder()

    private fun buildSelfContainedOpenApk(): Triple<File, Catalog, Map<String, Resolved>> {
        val ownerDesc = "Lcom/open/parity/ParityHost;"
        val anno = ImmutableAnnotation(
            AnnotationVisibility.RUNTIME,
            "Lcom/open/parity/Tag;",
            listOf(ImmutableAnnotationElement("value", ImmutableStringEncodedValue("parity-v1"))),
        )
        val mImpl = MutableMethodImplementation(3).apply {
            addInstruction(BuilderInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("open.parity.anchor")))
            addInstruction(BuilderInstruction21s(Opcode.CONST_16, 1, 9001))
            addInstruction(BuilderInstruction10x(Opcode.RETURN_VOID))
        }
        val clsDef = ImmutableClassDef(
            ownerDesc,
            AccessFlags.PUBLIC.value,
            "Ljava/lang/Object;",
            emptyList(),
            "ParityHost.kt",
            listOf(anno),
            listOf(
                ImmutableField(
                    ownerDesc,
                    "token",
                    "Ljava/lang/String;",
                    AccessFlags.PUBLIC.value,
                    null,
                    emptyList(),
                    null,
                ),
            ),
            listOf(
                ImmutableMethod(
                    ownerDesc,
                    "dispatch",
                    listOf(ImmutableMethodParameter("Ljava/lang/String;", emptySet(), "cmd")),
                    "V",
                    AccessFlags.PUBLIC.value,
                    emptySet(),
                    null,
                    ImmutableMethodImplementation.of(mImpl),
                ),
            ),
        )
        val pool = DexPool(Opcodes.getDefault())
        pool.internClass(clsDef)
        val store = MemoryDataStore()
        pool.writeTo(store)
        val dexBytes = store.data.copyOf(store.size)

        val apk = File(temp.root, "open-parity.apk")
        ZipOutputStream(apk.outputStream()).use { z ->
            z.putNextEntry(ZipEntry("classes.dex"))
            z.write(dexBytes)
            z.closeEntry()
        }

        val clsSym = ClassSymbol("parity.host", ClassQuery(annotations = listOf("parity-v1"), sourceFile = "ParityHost.kt"))
        val methodSym = MethodSymbol(
            "parity.dispatch",
            MethodQuery(
                owner = TypeRef.Of(clsSym),
                shape = MethodShape(
                    strings = listOf("open.parity.anchor"),
                    numbers = listOf(9001L),
                    params = listOf(TypeRef.Exact("java.lang.String")),
                    returns = TypeRef.Exact("void"),
                ),
            ),
        )
        val fieldSym = FieldSymbol(
            "parity.token",
            FieldQuery(owner = TypeRef.Of(clsSym), type = TypeRef.Exact("java.lang.String")),
        )
        val truth = linkedMapOf<String, Resolved>(
            "parity.host" to Resolved.Class("com.open.parity.ParityHost"),
            "parity.dispatch" to Resolved.Method("com.open.parity.ParityHost", "dispatch", listOf("java.lang.String"), "void"),
            "parity.token" to Resolved.Field("com.open.parity.ParityHost", "token", "java.lang.String"),
        )
        return Triple(apk, Catalog(listOf(clsSym, methodSym, fieldSym)), truth)
    }

    @Test
    fun `开放 APK 独立真值校验：始终验证 GroundTruth == Dexlib`() {
        val (apk, catalog, groundTruth) = buildSelfContainedOpenApk()
        val dexlibIndex = DexIndex.load(apk, cache = false)
        val dexlibTable = SymbolResolver(dexlibIndex, 1L).table(catalog).copy(packageName = "com.open.parity")
        assertEquals(emptyMap<String, String>(), dexlibTable.missing)
        assertEquals("GroundTruth 必须与 Dexlib 严格一致", groundTruth, dexlibTable.entries)
    }

    @Test
    fun `开放 APK 三方一致校验：具备桌面原生库时验证 GroundTruth == Dexlib == DexKit`() {
        assumeTrue("桌面原生库未构建（${DesktopDexKit.library}），跳过 DexKit 三方一致校验", DesktopDexKit.available)
        val (apk, catalog, groundTruth) = buildSelfContainedOpenApk()
        val dexlibIndex = DexIndex.load(apk, cache = false)
        val dexlibTable = SymbolResolver(dexlibIndex, 1L).table(catalog).copy(packageName = "com.open.parity")
        DesktopDexKit.load()
        val digest = DexDigest.of(apk)
        DexKitBridge.create(apk.path).use { bridge ->
            val kitSource = DexKitSource(bridge, digest)
            val kitTable = SymbolResolver(kitSource, 1L).table(catalog).copy(packageName = "com.open.parity")
            assertEquals(emptyMap<String, String>(), kitTable.missing)
            assertEquals("GroundTruth 必须与 DexKit 严格一致", groundTruth, kitTable.entries)
            assertEquals("Dexlib 与 DexKit 必须严格一致", dexlibTable.entries, kitTable.entries)
            assertEquals("双引擎 DEX 摘要必须一致", dexlibTable.dexSha256, kitTable.dexSha256)
        }
    }
}
