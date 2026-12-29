package io.github.wzgrx.dexadapt.dexlib

import com.android.tools.smali.dexlib2.AccessFlags
import com.android.tools.smali.dexlib2.AnnotationVisibility
import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.Opcodes
import com.android.tools.smali.dexlib2.builder.MutableMethodImplementation
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction10x
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction21c
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction21s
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
import com.android.tools.smali.dexlib2.immutable.value.ImmutableStringEncodedValue
import com.android.tools.smali.dexlib2.writer.io.MemoryDataStore
import com.android.tools.smali.dexlib2.writer.pool.DexPool
import io.github.wzgrx.dexadapt.resolve.DexDigest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.io.File
import java.security.MessageDigest
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/**
 * `:dexlib` 审查修复与 DA-2.5 `IndexCache` v5 两段式按需元数据读取单测：
 * - P1-12：超预算单条缓存放弃发布并完好保留已有缓存；
 * - P2-3：`DexIndex.of` 统一采用 `first-definition-wins` 语义；
 * - DA-2.5：v5 两段式布局下 `readMetadataOnly`/`loadMetadataOnly` 跳过 Section 2、完整 `read` 拒绝篡改 Section 2、旧 v4 文件自动淘汰。
 */
class DexIndexV018HardenTest {
    private lateinit var dir: File
    private lateinit var cacheDir: File
    private val propKeys = listOf("dexadapt.cache.dir", "dexadapt.cache.maxEntries", "dexadapt.cache.maxBytes")
    private lateinit var oldProps: Map<String, String?>

    @Before
    fun setup() {
        dir = kotlin.io.path.createTempDirectory("dexlib-v018-").toFile()
        cacheDir = File(dir, "cache")
        oldProps = propKeys.associateWith(System::getProperty)
        System.setProperty("dexadapt.cache.dir", cacheDir.path)
        System.clearProperty("dexadapt.cache.maxEntries")
        System.clearProperty("dexadapt.cache.maxBytes")
    }

    @After
    fun tearDown() {
        oldProps.forEach { (k, v) ->
            if (v == null) System.clearProperty(k) else System.setProperty(k, v)
        }
        val _ = dir.deleteRecursively()
    }

    private fun buildSampleApk(): File {
        val fieldRef = ImmutableFieldReference("Lcom/demo/MetaSample;", "label", "Ljava/lang/String;")
        val calleeRef = ImmutableMethodReference("Lcom/demo/Target;", "ping", emptyList(), "V")
        val impl = MutableMethodImplementation(2).apply {
            addInstruction(BuilderInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("meta_visible_string")))
            addInstruction(BuilderInstruction21s(Opcode.CONST_16, 1, 1337))
            addInstruction(BuilderInstruction35c(Opcode.INVOKE_STATIC, 0, 0, 0, 0, 0, 0, calleeRef))
            addInstruction(BuilderInstruction21c(Opcode.SGET_OBJECT, 0, fieldRef))
            addInstruction(BuilderInstruction10x(Opcode.RETURN_VOID))
        }
        val anno = ImmutableAnnotation(
            AnnotationVisibility.RUNTIME,
            "Lcom/demo/Tag;",
            listOf(ImmutableAnnotationElement("value", ImmutableStringEncodedValue("tag_v5"))),
        )
        val cls = ImmutableClassDef(
            "Lcom/demo/MetaSample;",
            AccessFlags.PUBLIC.value,
            "Ljava/lang/Object;",
            listOf("Ljava/lang/Runnable;"),
            "MetaSample.kt",
            setOf(anno),
            listOf(
                ImmutableField(
                    "Lcom/demo/MetaSample;",
                    "label",
                    "Ljava/lang/String;",
                    AccessFlags.PUBLIC.value or AccessFlags.STATIC.value or AccessFlags.FINAL.value,
                    ImmutableStringEncodedValue("LABEL_CONST"),
                    setOf(anno),
                    null,
                ),
            ),
            listOf(
                ImmutableMethod(
                    "Lcom/demo/MetaSample;",
                    "run",
                    emptyList(),
                    "V",
                    AccessFlags.PUBLIC.value,
                    setOf(anno),
                    null,
                    ImmutableMethodImplementation.of(impl),
                ),
            ),
        )
        val pool = DexPool(Opcodes.getDefault())
        pool.internClass(cls)
        val store = MemoryDataStore()
        pool.writeTo(store)
        val dexBytes = store.data.copyOf(store.size)
        return File(dir, "sample.apk").also { apk ->
            ZipOutputStream(apk.outputStream()).use { z ->
                z.putNextEntry(ZipEntry("classes.dex"))
                z.write(dexBytes)
                z.closeEntry()
            }
        }
    }

    @Test
    fun `P2-3 DexIndex_of 对同名类保持 first-definition-wins 与其他构建入口一致`() {
        val first = ClassInfo("com.demo.Dup", "com.demo.FirstSuper", listOf("java.lang.Runnable"), 1, sourceFile = "First.kt")
        val second = ClassInfo("com.demo.Dup", "com.demo.SecondSuper", emptyList(), 2, sourceFile = "Second.kt")
        val index = DexIndex.of(listOf(first, second))
        val kept = index.classes.getValue("com.demo.Dup")
        assertEquals("com.demo.FirstSuper", kept.superName)
        assertEquals("First.kt", kept.sourceFile)
        assertEquals(listOf("java.lang.Runnable"), kept.interfaces)
    }

    @Test
    fun `P1-12 单条超出 maxBytes 的缓存条目不发布且保留已有有效缓存`() {
        val smallA = DexIndex.assemble(listOf(ClassInfo("com.demo.A", null, emptyList(), 1)), "sha_a")
        val smallB = DexIndex.assemble(listOf(ClassInfo("com.demo.B", null, emptyList(), 1)), "sha_b")
        val keyA = IndexCache.keyForDigest(smallA.dexSha256)
        val keyB = IndexCache.keyForDigest(smallB.dexSha256)
        IndexCache.write(keyA, smallA)
        IndexCache.write(keyB, smallB)
        val fileA = File(cacheDir, "$keyA.dxi")
        val fileB = File(cacheDir, "$keyB.dxi")
        assertTrue(fileA.isFile && fileB.isFile)

        // 构造一个体积大于预算的大索引，预算略大于已有两条之和但小于大索引自身
        val big = ClassInfo("com.demo.Big", null, emptyList(), 1, sourceFile = "X".repeat(131072))
        val body = object : AbstractList<String>() {
            override val size = 1
            override fun get(index: Int): String = throw AssertionError("第一段已超预算，不应开始序列化第二段")
        }
        big.methods += MethodInfo(big.name, "run", emptyList(), "void", 1, emptySet(), emptySet(), emptySet(), orderedStrings = body)
        val oversized = DexIndex.assemble(listOf(big), "sha_big")
        val bigKey = IndexCache.keyForDigest(oversized.dexSha256)
        val budget = (fileA.length() + fileB.length() + 256L).toString()
        System.setProperty("dexadapt.cache.maxBytes", budget)

        IndexCache.write(bigKey, oversized)

        // 超预算条目不得发布、不留 .tmp、且原有 small-a / small-b 完整保留可读
        assertFalse(File(cacheDir, "$bigKey.dxi").exists())
        assertTrue(fileA.isFile && fileB.isFile)
        assertEquals(0, cacheDir.listFiles().orEmpty().count { it.name.endsWith(".tmp") })
        assertNotNull(IndexCache.read(keyA, "sha_a"))
        assertNotNull(IndexCache.read(keyB, "sha_b"))
    }

    @Test
    fun `DA-2_5 v5 两段式缓存支持只读 Section1、完整读取校验 Section2 并淘汰旧 v4 文件`() {
        val apk = buildSampleApk()
        val digest = DexDigest.of(apk)
        val key = IndexCache.keyForDigest(digest)
        assertTrue(key.startsWith("v5-"))

        // 预先放置历史 v4 文件，验证写入新 v5 时自动淘汰
        val _ = cacheDir.mkdirs()
        val staleV4Named = File(cacheDir, "v4-$digest.dxi").apply { writeBytes(ByteArray(128)) }

        // 1. 冷调用 loadMetadataOnlyWithIdentity：解析并落盘完整 v5 缓存
        val cold = DexIndex.loadMetadataOnlyWithIdentity(apk, digest)
        assertFalse(staleV4Named.exists())
        val cacheFile = File(cacheDir, "$key.dxi")
        assertTrue(cacheFile.isFile)

        // 2. 完整读取命中 v5，包含完整方法体（calls/fieldReads/opcodes/numbers/instructions）
        val warmFull = DexIndex.loadWithIdentity(apk, digest)
        assertFalse(warmFull.isMetadataOnly)
        val fullMethod = warmFull.classes.getValue("com.demo.MetaSample").methods.single()
        assertEquals(setOf("meta_visible_string"), fullMethod.strings)
        assertEquals(setOf("com.demo.Target#ping()void"), fullMethod.calls)
        assertEquals(setOf("com.demo.MetaSample#label"), fullMethod.fieldReads)
        assertTrue(fullMethod.opcodes.isNotEmpty())
        assertTrue(1337L in fullMethod.numbers)
        assertTrue(fullMethod.instructions.isNotEmpty())

        // 3. 热调用 loadMetadataOnly：仅读 Section 1，返回 isMetadataOnly = true 且元数据与字符串齐全
        val warmMeta = DexIndex.loadMetadataOnly(apk, cache = true)
        assertTrue(warmMeta.isMetadataOnly)
        assertEquals(cold.dexSha256, warmMeta.dexSha256)
        val metaCls = warmMeta.classes.getValue("com.demo.MetaSample")
        assertEquals("MetaSample.kt", metaCls.sourceFile)
        assertEquals("LABEL_CONST", metaCls.fields.single().constantValue)
        assertTrue(metaCls.annotations.any { "tag_v5" in it })
        val metaMethod = metaCls.methods.single()
        assertEquals(setOf("meta_visible_string"), metaMethod.strings)
        assertEquals(1, warmMeta.methodsUsingString("meta_visible_string").size)
        assertTrue(metaMethod.calls.isEmpty())
        assertTrue(metaMethod.fieldRefs.isEmpty())
        assertTrue(metaMethod.opcodes.isEmpty())
        assertTrue(metaMethod.numbers.isEmpty())
        assertTrue(metaMethod.orderedStrings.isEmpty())

        // 4. 人为破坏 Section 2 字节（末尾校验和与 Section 2 尾部载荷）：
        //    - readMetadataOnly / loadMetadataOnly 绝不读 Section 2，校验 Section 1 后依然成功且保留缓存文件；
        //    - 完整 read 校验 Section 2 时立即拒绝篡改并删除损坏文件！
        val tampered = cacheFile.readBytes()
        tampered[tampered.size - 1] = (tampered[tampered.size - 1].toInt() xor 0xFF).toByte()
        tampered[tampered.size - 33] = (tampered[tampered.size - 33].toInt() xor 0x55).toByte()
        cacheFile.writeBytes(tampered)

        val metaDespiteBrokenSec2 = IndexCache.readMetadataOnly(key, digest)
        assertNotNull("破坏 Section 2 不应影响仅读 Section 1 的元数据加载", metaDespiteBrokenSec2)
        assertTrue(checkNotNull(metaDespiteBrokenSec2).isMetadataOnly)
        assertEquals(setOf("meta_visible_string"), metaDespiteBrokenSec2.classes.getValue("com.demo.MetaSample").methods.single().strings)
        assertTrue(cacheFile.exists())

        val loadMetaDespiteBrokenSec2 = DexIndex.loadMetadataOnly(apk, cache = true)
        assertTrue(loadMetaDespiteBrokenSec2.isMetadataOnly)

        assertNull("完整读取必须拒绝被篡改的 Section 2", IndexCache.read(key, digest))
        assertFalse("完整读取检出损坏后应清理损坏文件", cacheFile.exists())

        // 5. 破坏 Section 1 字节时，readMetadataOnly 也必须拒绝并清理
        IndexCache.write(key, warmFull)
        val badSec1 = cacheFile.readBytes()
        badSec1[10] = (badSec1[10].toInt() xor 0x01).toByte()
        cacheFile.writeBytes(badSec1)
        assertNull(IndexCache.readMetadataOnly(key, digest))
        assertFalse(cacheFile.exists())

        // 6. 非当前格式的键直接拒绝，读取时保留原文件
        val v4Payload = ByteArrayOutputStream().apply {
            DataOutputStream(this).use { out ->
                out.writeInt(0x44584149)
                out.writeInt(4) // 旧 v4 版本号
                out.writeUTF("old_v4_digest")
            }
        }.toByteArray()
        val legacyV4 = File(cacheDir, "legacy-v4.dxi")
        legacyV4.writeBytes(v4Payload + MessageDigest.getInstance("SHA-256").digest(v4Payload) + ByteArray(64))
        assertNull(IndexCache.read("legacy-v4"))
        assertTrue(legacyV4.exists())

        // 7. loadMetadataOnly(cache = false) 直接轻量解析且不落盘
        val noCacheMeta = DexIndex.loadMetadataOnly(apk, cache = false)
        assertTrue(noCacheMeta.isMetadataOnly)
        assertEquals(setOf("meta_visible_string"), noCacheMeta.classes.getValue("com.demo.MetaSample").methods.single().strings)
        assertTrue(noCacheMeta.classes.getValue("com.demo.MetaSample").methods.single().calls.isEmpty())
        assertFalse(cacheFile.exists())
    }

    @Test
    fun `P1-06 IndexCache 遇 OutOfMemoryError 原样向上传播、绝不删除有效缓存且不触发更重完整解析`() {
        val apk = buildSampleApk()
        val digest = DexDigest.of(apk)
        val key = IndexCache.keyForDigest(digest)
        val _ = DexIndex.loadWithIdentity(apk, digest)
        val cacheFile = File(cacheDir, "$key.dxi")
        assertTrue(cacheFile.isFile)

        // 使用不存在的 APK 路径配合已落盘的有效缓存：若 OOME 被误吞返回 null，后续 parse() 会抛 IOException 而非 OutOfMemoryError
        val missingApk = File(dir, "must_not_be_parsed.apk")
        IndexCache.readHookForTest = { throw OutOfMemoryError("simulated oom during cache read") }
        try {
            val _ = assertThrows(OutOfMemoryError::class.java) {
                val _ = IndexCache.read(key, digest)
            }
            assertTrue("OOME 绝不可删除原本有效的缓存文件", cacheFile.isFile)

            val _ = assertThrows(OutOfMemoryError::class.java) {
                val _ = DexIndex.loadWithIdentity(missingApk, digest)
            }
            assertTrue("loadWithIdentity 遇 OOME 不得删缓存也不得回落到更重 parse", cacheFile.isFile)

            val _ = assertThrows(OutOfMemoryError::class.java) {
                val _ = DexIndex.loadMetadataOnlyWithIdentity(missingApk, digest)
            }
            assertTrue("loadMetadataOnlyWithIdentity 遇 OOME 不得删缓存也不得回落到更重 parse", cacheFile.isFile)
        } finally {
            IndexCache.readHookForTest = null
        }

        // 解除故障后原缓存仍完好可读
        assertNotNull(IndexCache.read(key, digest))
    }
}
