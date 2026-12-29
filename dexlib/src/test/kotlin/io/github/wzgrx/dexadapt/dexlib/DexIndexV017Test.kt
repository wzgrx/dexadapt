package io.github.wzgrx.dexadapt.dexlib

import com.android.tools.smali.dexlib2.AccessFlags
import com.android.tools.smali.dexlib2.AnnotationVisibility
import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.Opcodes
import com.android.tools.smali.dexlib2.builder.MutableMethodImplementation
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction10x
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction11n
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction21c
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction21s
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction22c
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction35c
import com.android.tools.smali.dexlib2.immutable.ImmutableAnnotation
import com.android.tools.smali.dexlib2.immutable.ImmutableAnnotationElement
import com.android.tools.smali.dexlib2.immutable.ImmutableClassDef
import com.android.tools.smali.dexlib2.immutable.ImmutableField
import com.android.tools.smali.dexlib2.immutable.ImmutableMethod
import com.android.tools.smali.dexlib2.immutable.ImmutableMethodImplementation
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableFieldReference
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableMethodReference
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableStringReference
import com.android.tools.smali.dexlib2.immutable.value.ImmutableArrayEncodedValue
import com.android.tools.smali.dexlib2.immutable.value.ImmutableBooleanEncodedValue
import com.android.tools.smali.dexlib2.immutable.value.ImmutableEnumEncodedValue
import com.android.tools.smali.dexlib2.immutable.value.ImmutableIntEncodedValue
import com.android.tools.smali.dexlib2.immutable.value.ImmutableStringEncodedValue
import com.android.tools.smali.dexlib2.immutable.value.ImmutableTypeEncodedValue
import com.android.tools.smali.dexlib2.writer.io.MemoryDataStore
import com.android.tools.smali.dexlib2.writer.pool.DexPool
import io.github.wzgrx.dexadapt.ClassQuery
import io.github.wzgrx.dexadapt.ClassSymbol
import io.github.wzgrx.dexadapt.FieldAccess
import io.github.wzgrx.dexadapt.FieldQuery
import io.github.wzgrx.dexadapt.FieldSymbol
import io.github.wzgrx.dexadapt.InstructionStep
import io.github.wzgrx.dexadapt.MethodQuery
import io.github.wzgrx.dexadapt.MethodShape
import io.github.wzgrx.dexadapt.MethodSymbol
import io.github.wzgrx.dexadapt.Resolved
import io.github.wzgrx.dexadapt.TypeRef
import io.github.wzgrx.dexadapt.resolve.SymbolResolver
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.io.File
import java.security.MessageDigest

/**
 * DexAdapt v0.17.0 `:dexlib` 深度索引与 IndexCache v4 综合单测。
 */
class DexIndexV017Test {
    private lateinit var dir: File
    private var oldCacheDir: String? = null

    @Before
    fun setup() {
        dir = kotlin.io.path.createTempDirectory("dexindex-v017-").toFile()
        oldCacheDir = System.getProperty("dexadapt.cache.dir")
        System.setProperty("dexadapt.cache.dir", File(dir, "cache").path)
    }

    @After
    fun cleanup() {
        if (oldCacheDir == null) System.clearProperty("dexadapt.cache.dir")
        else System.setProperty("dexadapt.cache.dir", oldCacheDir)
        val _ = dir.deleteRecursively()
    }

    private fun buildDex(classes: List<ImmutableClassDef>): ByteArray {
        val pool = DexPool(Opcodes.getDefault())
        classes.forEach(pool::internClass)
        val store = MemoryDataStore()
        pool.writeTo(store)
        return store.data.copyOf(store.size)
    }

    @Test
    fun `提取非字符串注解、字段注解与常量值、方法指令锚点流、有序前缀、反向索引、内存 DEX 与 Cache v4`() {
        val fieldRef = ImmutableFieldReference("Lcom/demo/CoroRepo;", "tagField", "Ljava/lang/String;")
        val calleeRef = ImmutableMethodReference("Lcom/demo/Api;", "send", emptyList(), "V")

        val debugMetaAnno = ImmutableAnnotation(
            AnnotationVisibility.RUNTIME,
            "Lkotlin/coroutines/jvm/internal/DebugMetadata;",
            listOf(
                ImmutableAnnotationElement("f", ImmutableStringEncodedValue("FeedRepo.kt")),
                ImmutableAnnotationElement("l", ImmutableArrayEncodedValue(listOf(ImmutableIntEncodedValue(42), ImmutableIntEncodedValue(58)))),
                ImmutableAnnotationElement("k", ImmutableIntEncodedValue(1)),
                ImmutableAnnotationElement("async", ImmutableBooleanEncodedValue.TRUE_VALUE),
                ImmutableAnnotationElement("target", ImmutableTypeEncodedValue("Ljava/lang/String;")),
                ImmutableAnnotationElement("mode", ImmutableEnumEncodedValue(ImmutableFieldReference("Lcom/demo/Mode;", "FAST", "Lcom/demo/Mode;"))),
            ),
        )
        val fieldAnno = ImmutableAnnotation(
            AnnotationVisibility.RUNTIME,
            "Lcom/google/gson/annotations/SerializedName;",
            listOf(ImmutableAnnotationElement("value", ImmutableStringEncodedValue("feed_tag"))),
        )

        // 方法 1：const-string "alpha_1" -> const/16 777 -> invoke-static Api#send -> sget-object tagField -> return-void
        val m1Impl = MutableMethodImplementation(2).apply {
            addInstruction(BuilderInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("alpha_1")))
            addInstruction(BuilderInstruction21s(Opcode.CONST_16, 1, 777))
            addInstruction(BuilderInstruction35c(Opcode.INVOKE_STATIC, 0, 0, 0, 0, 0, 0, calleeRef))
            addInstruction(BuilderInstruction21c(Opcode.SGET_OBJECT, 0, fieldRef))
            addInstruction(BuilderInstruction10x(Opcode.RETURN_VOID))
        }
        // 方法 2：相同字符串/数字/调用但颠倒了顺序（先调 Api#send，中间隔了多条指令，再加载字符串），验证 InstructionStep 精准区分
        val m2Impl = MutableMethodImplementation(2).apply {
            addInstruction(BuilderInstruction35c(Opcode.INVOKE_STATIC, 0, 0, 0, 0, 0, 0, calleeRef))
            addInstruction(BuilderInstruction11n(Opcode.CONST_4, 1, 1))
            addInstruction(BuilderInstruction21s(Opcode.CONST_16, 1, 777))
            addInstruction(BuilderInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("alpha_2")))
            addInstruction(BuilderInstruction10x(Opcode.RETURN_VOID))
        }

        val repoClass = ImmutableClassDef(
            "Lcom/demo/CoroRepo;",
            AccessFlags.PUBLIC.value,
            "Ljava/lang/Object;",
            emptyList(),
            "FeedRepo.kt",
            setOf(debugMetaAnno),
            listOf(
                ImmutableField(
                    "Lcom/demo/CoroRepo;",
                    "tagField",
                    "Ljava/lang/String;",
                    AccessFlags.PUBLIC.value or AccessFlags.STATIC.value or AccessFlags.FINAL.value,
                    ImmutableStringEncodedValue("CONST_TAG_42"),
                    setOf(fieldAnno),
                    null,
                ),
            ),
            listOf(
                ImmutableMethod("Lcom/demo/CoroRepo;", "invokeSuspend", emptyList(), "V", AccessFlags.PUBLIC.value, null, null, ImmutableMethodImplementation.of(m1Impl)),
                ImmutableMethod("Lcom/demo/CoroRepo;", "reordered", emptyList(), "V", AccessFlags.PUBLIC.value, null, null, ImmutableMethodImplementation.of(m2Impl)),
            ),
        )
        // 第二份 DEX 包含重复定义（验证 first-definition-wins）与新类
        val dupRepo = ImmutableClassDef("Lcom/demo/CoroRepo;", AccessFlags.PUBLIC.value, "Ljava/lang/Object;", emptyList(), "Wrong.kt", null, emptyList(), emptyList())
        val extraClass = ImmutableClassDef("Lcom/demo/Extra;", AccessFlags.PUBLIC.value, "Ljava/lang/Object;", emptyList(), null, null, emptyList(), emptyList())

        val dex1 = buildDex(listOf(repoClass))
        val dex2 = buildDex(listOf(dupRepo, extraClass))

        val index = DexIndex.ofDexBytes(listOf(dex1, dex2))
        assertEquals(64, index.dexSha256.length)
        assertEquals(setOf("com.demo.CoroRepo", "com.demo.Extra"), index.classes.keys)

        // 1. 验证非字符串注解完整提取
        val repo = index.classes.getValue("com.demo.CoroRepo")
        assertEquals("FeedRepo.kt", repo.sourceFile)
        val annoText = repo.annotations.single()
        assertTrue(annoText, "f=FeedRepo.kt" in annoText)
        assertTrue(annoText, "l=42,58" in annoText)
        assertTrue(annoText, "k=1" in annoText)
        assertTrue(annoText, "async=true" in annoText)
        assertTrue(annoText, "target=java.lang.String" in annoText)
        assertTrue(annoText, "mode=com.demo.Mode#FAST" in annoText)

        // 2. 验证字段注解与 constantValue
        val tagField = repo.fields.single()
        assertEquals("CONST_TAG_42", tagField.constantValue)
        assertTrue(tagField.annotations.any { "feed_tag" in it })

        // 3. 验证有序前缀二分查询与反向索引
        assertEquals(2, index.methodsUsingStringPrefix("alpha_").size)
        assertEquals(1, index.methodsUsingStringPrefix("alpha_1").size)
        assertTrue(index.methodsUsingStringPrefix("beta_").isEmpty())
        assertEquals(2, index.callersOf("com.demo.Api#send()void").size)
        assertEquals(listOf("invokeSuspend"), index.methodsTouchingField("com.demo.CoroRepo#tagField").map { it.name })

        // 4. 端到端通过 SymbolResolver 验证注解、字段常量值与 InstructionStep 精准匹配
        val clsSym = ClassSymbol("c.repo", ClassQuery(annotations = listOf("l=42,58", "mode=com.demo.Mode#FAST")))
        val fldSym = FieldSymbol("c.tag", FieldQuery(owner = TypeRef.Of(clsSym), annotations = listOf("feed_tag"), constantValue = "CONST_TAG_42"))
        val mtdSym = MethodSymbol(
            "c.coro",
            MethodQuery(
                owner = TypeRef.Of(clsSym),
                shape = MethodShape(
                    instructionSteps = listOf(
                        InstructionStep(opcode = "const-string", stringContains = "alpha_"),
                        InstructionStep(number = 777L, maxGap = 0),
                        InstructionStep(callExact = "com.demo.Api#send", maxGap = 0),
                        InstructionStep(fieldSymbol = fldSym, fieldAccess = FieldAccess.READ, maxGap = 0),
                    ),
                ),
            ),
        )
        val table = SymbolResolver(index, 1).table(listOf(clsSym, fldSym, mtdSym))
        assertTrue(table.missing.toString(), table.missing.isEmpty())
        assertEquals("invokeSuspend", (table.entries["c.coro"] as Resolved.Method).name)

        // 5. IndexCache v5 序列化往返完整保留字段注解/常量值与方法指令锚点流
        val key = IndexCache.keyForDigest(index.dexSha256)
        assertTrue(key.startsWith("v5-"))
        IndexCache.write(key, index)
        val warm = checkNotNull(IndexCache.read(key, index.dexSha256))
        val warmField = warm.classes.getValue("com.demo.CoroRepo").fields.single()
        assertEquals("CONST_TAG_42", warmField.constantValue)
        assertEquals(tagField.annotations, warmField.annotations)
        val warmTable = SymbolResolver(warm, 1).table(listOf(clsSym, fldSym, mtdSym))
        assertTrue(warmTable.missing.toString(), warmTable.missing.isEmpty())
        assertEquals("invokeSuspend", (warmTable.entries["c.coro"] as Resolved.Method).name)

        // 6. 旧 v3 缓存格式载荷在标准 v5 键路径下被拒绝并安全清理，非法键名直接拒绝且不删文件
        val v3Payload = ByteArrayOutputStream().apply {
            DataOutputStream(this).use { out ->
                out.writeInt(0x44584149)
                out.writeInt(3) // 旧 v3 版本号
                out.writeUTF("old_digest")
            }
        }.toByteArray()
        val oldKey = IndexCache.keyForDigest("old_digest")
        val oldFile = File(File(dir, "cache"), "$oldKey.dxi")
        oldFile.writeBytes(v3Payload + MessageDigest.getInstance("SHA-256").digest(v3Payload))
        assertNull(IndexCache.read(oldKey, "old_digest"))
        assertFalse(oldFile.exists())
        assertNull(IndexCache.read("legacy-v3"))
    }
}
