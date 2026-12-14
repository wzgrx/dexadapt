package io.github.wzgrx.dexadapt.dexlib

import com.android.tools.smali.dexlib2.AccessFlags
import com.android.tools.smali.dexlib2.AnnotationVisibility
import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.Opcodes
import com.android.tools.smali.dexlib2.builder.MutableMethodImplementation
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction10x
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction11n
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction11x
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction21c
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction21s
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction22c
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction31i
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction35c
import com.android.tools.smali.dexlib2.immutable.ImmutableAnnotation
import com.android.tools.smali.dexlib2.immutable.ImmutableAnnotationElement
import com.android.tools.smali.dexlib2.immutable.ImmutableClassDef
import com.android.tools.smali.dexlib2.immutable.ImmutableField
import com.android.tools.smali.dexlib2.immutable.ImmutableMethod
import com.android.tools.smali.dexlib2.immutable.ImmutableMethodImplementation
import com.android.tools.smali.dexlib2.immutable.ImmutableMethodParameter
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableFieldReference
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableMethodReference
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableStringReference
import com.android.tools.smali.dexlib2.immutable.value.ImmutableArrayEncodedValue
import com.android.tools.smali.dexlib2.immutable.value.ImmutableIntEncodedValue
import com.android.tools.smali.dexlib2.immutable.value.ImmutableStringEncodedValue
import com.android.tools.smali.dexlib2.writer.io.MemoryDataStore
import com.android.tools.smali.dexlib2.writer.pool.DexPool
import io.github.wzgrx.dexadapt.Catalog
import io.github.wzgrx.dexadapt.ChannelScope
import io.github.wzgrx.dexadapt.ClassQuery
import io.github.wzgrx.dexadapt.ClassSymbol
import io.github.wzgrx.dexadapt.FieldQuery
import io.github.wzgrx.dexadapt.FieldSymbol
import io.github.wzgrx.dexadapt.MethodQuery
import io.github.wzgrx.dexadapt.MethodShape
import io.github.wzgrx.dexadapt.MethodSymbol
import io.github.wzgrx.dexadapt.MethodVariant
import io.github.wzgrx.dexadapt.Resolved
import io.github.wzgrx.dexadapt.TypeRef
import io.github.wzgrx.dexadapt.channelScope
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/**
 * DA-01 具备“独立源码级真值”的开放 APK 测试夹具生成器（零外部专有样本依赖，100% 确定性可重复）。
 *
 * 生成 4 类代表性真实 APK 与对应的独立真值清单 [GroundTruth]：
 * 1. 基础 Java/Kotlin 混编应用（重载方法、桥接方法、构造器、泛型字段、字符串/数字/注解）；
 * 2. 多 DEX + 多版本应用（v1 → v2：类改名、方法跨 DEX 迁移、新增参数）；
 * 3. 多渠道同 `versionCode` + Split APK 应用（`base.apk` + `split_feature.apk` + `resources.arsc`）；
 * 4. R8 风格合成模式（`$r8$classId` 合并类、协程 `DebugMetadata`）+ 畸形/截断异常输入集合。
 */
internal object OpenApkFixtures {

    /** 独立真值清单：记录夹具构建前即已确定的预期符号解析目标、缺席项与资源映射。 */
    data class GroundTruth(
        val name: String,
        val packageName: String,
        val versionCode: Long,
        val channel: String,
        val apkFiles: List<File>,
        val catalog: Catalog,
        val expectedResolved: Map<String, Resolved>,
        val expectedAbsent: Set<String> = emptySet(),
        val resourceIds: Map<Pair<String, String>, Int> = emptyMap(),
    )

    data class MultiVersionFixture(
        val v1: GroundTruth,
        val v2: GroundTruth,
    )

    data class MultiChannelSplitFixture(
        val cnDir: File,
        val playDir: File,
        val cn: GroundTruth,
        val play: GroundTruth,
    )

    data class MalformedInputs(
        val truncatedDex: File,
        val badMagicDex: File,
        val oversizedHeaderDex: File,
        val corruptZipApk: File,
    )

    private fun makeField(
        owner: String,
        name: String,
        type: String,
        flags: Int,
        annotations: List<ImmutableAnnotation> = emptyList(),
    ): ImmutableField = ImmutableField(owner, name, type, flags, null, annotations, null)

    private fun makeMethod(
        owner: String,
        name: String,
        params: List<ImmutableMethodParameter>,
        returnType: String,
        flags: Int,
        impl: MutableMethodImplementation,
    ): ImmutableMethod = ImmutableMethod(
        owner,
        name,
        params,
        returnType,
        flags,
        emptySet(),
        null,
        ImmutableMethodImplementation.of(impl),
    )

    fun compileDex(classes: List<ImmutableClassDef>): ByteArray {
        val pool = DexPool(Opcodes.getDefault())
        classes.forEach(pool::internClass)
        val store = MemoryDataStore()
        pool.writeTo(store)
        return store.data.copyOf(store.size)
    }

    fun writeApk(
        target: File,
        packageName: String,
        versionCode: Int,
        versionName: String,
        dexFiles: Map<String, ByteArray>,
        arscBytes: ByteArray? = null,
    ): File {
        target.parentFile?.mkdirs()
        ZipOutputStream(target.outputStream()).use { z ->
            z.putNextEntry(ZipEntry("AndroidManifest.xml"))
            z.write(buildManifestXml(packageName, versionCode, versionName))
            z.closeEntry()
            if (arscBytes != null) {
                z.putNextEntry(ZipEntry("resources.arsc"))
                z.write(arscBytes)
                z.closeEntry()
            }
            for ((entryName, bytes) in dexFiles) {
                z.putNextEntry(ZipEntry(entryName))
                z.write(bytes)
                z.closeEntry()
            }
        }
        return target
    }

    /** 夹具 1：基础 Java/Kotlin 混编应用（重载方法、桥接方法、构造器、泛型字段、字符串/数字/注解）。 */
    fun buildBasicJavaKotlinHybrid(rootDir: File): GroundTruth {
        val ownerDesc = "Lcom/open/hybrid/FeedRenderer;"
        val helperDesc = "Lcom/open/hybrid/StringCodec;"
        val payloadFieldRef = ImmutableFieldReference(ownerDesc, "items", "Ljava/util/List;")
        val encodeRef = ImmutableMethodReference(helperDesc, "encode", listOf("Ljava/lang/String;"), "Ljava/lang/String;")
        val typedRenderRef = ImmutableMethodReference(ownerDesc, "renderTyped", listOf("Ljava/lang/String;"), "Ljava/lang/String;")

        val routeAnno = ImmutableAnnotation(
            AnnotationVisibility.RUNTIME,
            "Lcom/open/hybrid/Route;",
            listOf(ImmutableAnnotationElement("value", ImmutableStringEncodedValue("/v1/hybrid/feed"))),
        )
        val genericSigAnno = ImmutableAnnotation(
            AnnotationVisibility.SYSTEM,
            "Ldalvik/annotation/Signature;",
            listOf(
                ImmutableAnnotationElement(
                    "value",
                    ImmutableArrayEncodedValue(listOf(ImmutableStringEncodedValue("Ljava/util/List<Ljava/lang/String;>;"))),
                ),
            ),
        )
        val gsonAnno = ImmutableAnnotation(
            AnnotationVisibility.RUNTIME,
            "Lcom/google/gson/annotations/SerializedName;",
            listOf(ImmutableAnnotationElement("value", ImmutableStringEncodedValue("feed_items"))),
        )

        val ctorImpl = MutableMethodImplementation(4).apply {
            addInstruction(BuilderInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("hybrid.ctor.init")))
            addInstruction(BuilderInstruction21s(Opcode.CONST_16, 1, 2026))
            addInstruction(BuilderInstruction10x(Opcode.RETURN_VOID))
        }
        val overload1Impl = MutableMethodImplementation(3).apply {
            addInstruction(BuilderInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("hybrid.render.single")))
            addInstruction(BuilderInstruction21s(Opcode.CONST_16, 1, 4101))
            addInstruction(BuilderInstruction35c(Opcode.INVOKE_STATIC, 1, 0, 0, 0, 0, 0, encodeRef))
            addInstruction(BuilderInstruction10x(Opcode.RETURN_VOID))
        }
        val overload2Impl = MutableMethodImplementation(4).apply {
            addInstruction(BuilderInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("hybrid.render.paged")))
            addInstruction(BuilderInstruction21s(Opcode.CONST_16, 1, 4102))
            addInstruction(BuilderInstruction22c(Opcode.IGET_OBJECT, 0, 2, payloadFieldRef))
            addInstruction(BuilderInstruction10x(Opcode.RETURN_VOID))
        }
        val typedImpl = MutableMethodImplementation(3).apply {
            addInstruction(BuilderInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("hybrid.bridge.target")))
            addInstruction(BuilderInstruction11x(Opcode.RETURN_OBJECT, 0))
        }
        val bridgeImpl = MutableMethodImplementation(3).apply {
            addInstruction(BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 1, 2, 0, 0, 0, typedRenderRef))
            addInstruction(BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0))
            addInstruction(BuilderInstruction11x(Opcode.RETURN_OBJECT, 0))
        }

        val rendererClass = ImmutableClassDef(
            ownerDesc,
            AccessFlags.PUBLIC.value,
            "Ljava/lang/Object;",
            listOf("Lcom/open/hybrid/RendererContract;"),
            "FeedRenderer.kt",
            listOf(routeAnno),
            listOf(makeField(ownerDesc, "items", "Ljava/util/List;", AccessFlags.PUBLIC.value, listOf(genericSigAnno, gsonAnno))),
            listOf(
                makeMethod(
                    ownerDesc,
                    "<init>",
                    listOf(
                        ImmutableMethodParameter("Ljava/lang/String;", emptySet(), "tag"),
                        ImmutableMethodParameter("J", emptySet(), "createdAt"),
                    ),
                    "V",
                    AccessFlags.PUBLIC.value or AccessFlags.CONSTRUCTOR.value,
                    ctorImpl,
                ),
                makeMethod(
                    ownerDesc,
                    "render",
                    listOf(ImmutableMethodParameter("Ljava/lang/String;", emptySet(), "title")),
                    "V",
                    AccessFlags.PUBLIC.value,
                    overload1Impl,
                ),
                makeMethod(
                    ownerDesc,
                    "render",
                    listOf(
                        ImmutableMethodParameter("Ljava/lang/String;", emptySet(), "title"),
                        ImmutableMethodParameter("I", emptySet(), "page"),
                    ),
                    "V",
                    AccessFlags.PUBLIC.value,
                    overload2Impl,
                ),
                makeMethod(
                    ownerDesc,
                    "renderTyped",
                    listOf(ImmutableMethodParameter("Ljava/lang/String;", emptySet(), "input")),
                    "Ljava/lang/String;",
                    AccessFlags.PUBLIC.value,
                    typedImpl,
                ),
                makeMethod(
                    ownerDesc,
                    "renderTyped",
                    listOf(ImmutableMethodParameter("Ljava/lang/Object;", emptySet(), "input")),
                    "Ljava/lang/Object;",
                    AccessFlags.PUBLIC.value or AccessFlags.BRIDGE.value or AccessFlags.SYNTHETIC.value,
                    bridgeImpl,
                ),
            ),
        )
        val helperClass = ImmutableClassDef(
            helperDesc,
            AccessFlags.PUBLIC.value,
            "Ljava/lang/Object;",
            emptyList(),
            "StringCodec.java",
            emptyList(),
            emptyList(),
            listOf(
                makeMethod(
                    helperDesc,
                    "encode",
                    listOf(ImmutableMethodParameter("Ljava/lang/String;", emptySet(), "raw")),
                    "Ljava/lang/String;",
                    AccessFlags.PUBLIC.value or AccessFlags.STATIC.value,
                    MutableMethodImplementation(2).apply {
                        addInstruction(BuilderInstruction11x(Opcode.RETURN_OBJECT, 1))
                    },
                ),
            ),
        )

        val apk = writeApk(
            target = File(rootDir, "open-hybrid.apk"),
            packageName = "com.open.hybrid",
            versionCode = 101,
            versionName = "1.0.1",
            dexFiles = mapOf("classes.dex" to compileDex(listOf(rendererClass, helperClass))),
        )

        val clsSym = ClassSymbol(
            id = "hybrid.renderer",
            query = ClassQuery(
                annotations = listOf("/v1/hybrid/feed"),
                sourceFile = "FeedRenderer.kt",
                interfaces = listOf(TypeRef.Exact("com.open.hybrid.RendererContract")),
            ),
        )
        val ctorSym = MethodSymbol(
            id = "hybrid.ctor",
            query = MethodQuery(
                owner = TypeRef.Of(clsSym),
                shape = MethodShape(
                    name = "<init>",
                    params = listOf(TypeRef.Exact("java.lang.String"), TypeRef.Exact("long")),
                    returns = TypeRef.Exact("void"),
                    strings = listOf("hybrid.ctor.init"),
                    numbers = listOf(2026L),
                ),
            ),
        )
        val overload1Sym = MethodSymbol(
            id = "hybrid.renderSingle",
            query = MethodQuery(
                owner = TypeRef.Of(clsSym),
                shape = MethodShape(
                    name = "render",
                    params = listOf(TypeRef.Exact("java.lang.String")),
                    returns = TypeRef.Exact("void"),
                    strings = listOf("hybrid.render.single"),
                    numbers = listOf(4101L),
                ),
            ),
        )
        val overload2Sym = MethodSymbol(
            id = "hybrid.renderPaged",
            query = MethodQuery(
                owner = TypeRef.Of(clsSym),
                shape = MethodShape(
                    name = "render",
                    params = listOf(TypeRef.Exact("java.lang.String"), TypeRef.Exact("int")),
                    returns = TypeRef.Exact("void"),
                    strings = listOf("hybrid.render.paged"),
                    numbers = listOf(4102L),
                ),
            ),
        )
        val typedSym = MethodSymbol(
            id = "hybrid.renderTyped",
            query = MethodQuery(
                owner = TypeRef.Of(clsSym),
                shape = MethodShape(
                    name = "renderTyped",
                    params = listOf(TypeRef.Exact("java.lang.String")),
                    returns = TypeRef.Exact("java.lang.String"),
                    strings = listOf("hybrid.bridge.target"),
                    includeSynthetic = false,
                ),
            ),
        )
        val bridgeSym = MethodSymbol(
            id = "hybrid.renderBridge",
            query = MethodQuery(
                owner = TypeRef.Of(clsSym),
                shape = MethodShape(
                    name = "renderTyped",
                    params = listOf(TypeRef.Exact("java.lang.Object")),
                    returns = TypeRef.Exact("java.lang.Object"),
                    includeSynthetic = true,
                ),
            ),
        )
        val fieldSym = FieldSymbol(
            id = "hybrid.itemsField",
            query = FieldQuery(
                owner = TypeRef.Of(clsSym),
                type = TypeRef.Exact("java.util.List"),
                annotations = listOf("feed_items"),
            ),
        )

        val catalog = Catalog(listOf(clsSym, ctorSym, overload1Sym, overload2Sym, typedSym, bridgeSym, fieldSym))
        val truth = linkedMapOf<String, Resolved>(
            "hybrid.renderer" to Resolved.Class("com.open.hybrid.FeedRenderer"),
            "hybrid.ctor" to Resolved.Method("com.open.hybrid.FeedRenderer", "<init>", listOf("java.lang.String", "long"), "void"),
            "hybrid.renderSingle" to Resolved.Method("com.open.hybrid.FeedRenderer", "render", listOf("java.lang.String"), "void"),
            "hybrid.renderPaged" to Resolved.Method("com.open.hybrid.FeedRenderer", "render", listOf("java.lang.String", "int"), "void"),
            "hybrid.renderTyped" to Resolved.Method("com.open.hybrid.FeedRenderer", "renderTyped", listOf("java.lang.String"), "java.lang.String"),
            "hybrid.renderBridge" to Resolved.Method("com.open.hybrid.FeedRenderer", "renderTyped", listOf("java.lang.Object"), "java.lang.Object"),
            "hybrid.itemsField" to Resolved.Field("com.open.hybrid.FeedRenderer", "items", "java.util.List"),
        )
        return GroundTruth(
            name = "basic-java-kotlin-hybrid",
            packageName = "com.open.hybrid",
            versionCode = 101L,
            channel = "default",
            apkFiles = listOf(apk),
            catalog = catalog,
            expectedResolved = truth,
        )
    }

    /** 夹具 2：多 DEX + 多版本应用（v1 → v2：类混淆改名、方法迁移至 classes2.dex、新增参数）。 */
    fun buildMultiDexMultiVersion(rootDir: File): MultiVersionFixture {
        fun makeController(desc: String, bindParams: List<ImmutableMethodParameter>, bindName: String): ImmutableClassDef =
            ImmutableClassDef(
                desc,
                AccessFlags.PUBLIC.value,
                "Ljava/lang/Object;",
                emptyList(),
                null,
                emptyList(),
                emptyList(),
                listOf(
                    makeMethod(
                        desc,
                        bindName,
                        bindParams,
                        "V",
                        AccessFlags.PUBLIC.value,
                        MutableMethodImplementation(4).apply {
                            addInstruction(BuilderInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("multidex.controller.bind")))
                            addInstruction(BuilderInstruction21s(Opcode.CONST_16, 1, 7001))
                            addInstruction(BuilderInstruction10x(Opcode.RETURN_VOID))
                        },
                    ),
                ),
            )

        fun makeSecondary(desc: String, methodName: String): ImmutableClassDef =
            ImmutableClassDef(
                desc,
                AccessFlags.PUBLIC.value,
                "Ljava/lang/Object;",
                emptyList(),
                null,
                emptyList(),
                emptyList(),
                listOf(
                    makeMethod(
                        desc,
                        methodName,
                        listOf(ImmutableMethodParameter("Ljava/lang/String;", emptySet(), "key")),
                        "Z",
                        AccessFlags.PUBLIC.value,
                        MutableMethodImplementation(3).apply {
                            addInstruction(BuilderInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("multidex.worker.flush")))
                            addInstruction(BuilderInstruction11n(Opcode.CONST_4, 0, 1))
                            addInstruction(BuilderInstruction11x(Opcode.RETURN, 0))
                        },
                    ),
                ),
            )

        val v1Dex1 = compileDex(
            listOf(
                makeController(
                    "Lcom/open/mv/FeedController;",
                    listOf(ImmutableMethodParameter("Ljava/lang/String;", emptySet(), "id")),
                    "bind",
                ),
                makeSecondary("Lcom/open/mv/SyncWorker;", "flush"),
            ),
        )
        val v1Dex2 = compileDex(
            listOf(
                ImmutableClassDef(
                    "Lcom/open/mv/AuxStub;",
                    AccessFlags.PUBLIC.value,
                    "Ljava/lang/Object;",
                    emptyList(),
                    null,
                    emptyList(),
                    emptyList(),
                    emptyList(),
                ),
            ),
        )
        val v1Apk = writeApk(
            target = File(rootDir, "open-multidex-v1.apk"),
            packageName = "com.open.mv",
            versionCode = 100,
            versionName = "1.0.0",
            dexFiles = mapOf("classes.dex" to v1Dex1, "classes2.dex" to v1Dex2),
        )

        // v2：类混淆改名为 com.open.mv.o0.a，bind 新增 int 参数，SyncWorker 迁移至 classes2.dex 并改名
        val v2Dex1 = compileDex(
            listOf(
                makeController(
                    "Lcom/open/mv/o0/a;",
                    listOf(
                        ImmutableMethodParameter("Ljava/lang/String;", emptySet(), "id"),
                        ImmutableMethodParameter("I", emptySet(), "flags"),
                    ),
                    "b",
                ),
            ),
        )
        val v2Dex2 = compileDex(
            listOf(
                makeSecondary("Lcom/open/mv/o1/w;", "f"),
            ),
        )
        val v2Apk = writeApk(
            target = File(rootDir, "open-multidex-v2.apk"),
            packageName = "com.open.mv",
            versionCode = 200,
            versionName = "2.0.0",
            dexFiles = mapOf("classes.dex" to v2Dex1, "classes2.dex" to v2Dex2),
        )

        val ctrlCls = ClassSymbol(
            id = "mv.controller",
            query = ClassQuery(strings = listOf("multidex.controller.bind")),
        )
        val bindMethod = MethodSymbol(
            id = "mv.bind",
            query = MethodQuery(
                owner = TypeRef.Of(ctrlCls),
                variants = listOf(
                    MethodVariant(
                        shape = MethodShape(
                            strings = listOf("multidex.controller.bind"),
                            numbers = listOf(7001L),
                            params = listOf(TypeRef.Exact("java.lang.String")),
                            returns = TypeRef.Exact("void"),
                        ),
                    ),
                    MethodVariant(
                        shape = MethodShape(
                            strings = listOf("multidex.controller.bind"),
                            numbers = listOf(7001L),
                            params = listOf(TypeRef.Exact("java.lang.String"), TypeRef.Exact("int")),
                            returns = TypeRef.Exact("void"),
                        ),
                    ),
                ),
            ),
        )
        val workerMethod = MethodSymbol(
            id = "mv.flush",
            query = MethodQuery(
                shape = MethodShape(
                    strings = listOf("multidex.worker.flush"),
                    params = listOf(TypeRef.Exact("java.lang.String")),
                    returns = TypeRef.Exact("boolean"),
                ),
            ),
        )
        val catalog = Catalog(listOf(ctrlCls, bindMethod, workerMethod))

        val v1Truth = GroundTruth(
            name = "multidex-v1",
            packageName = "com.open.mv",
            versionCode = 100L,
            channel = "default",
            apkFiles = listOf(v1Apk),
            catalog = catalog,
            expectedResolved = linkedMapOf(
                "mv.controller" to Resolved.Class("com.open.mv.FeedController"),
                "mv.bind" to Resolved.Method("com.open.mv.FeedController", "bind", listOf("java.lang.String"), "void"),
                "mv.flush" to Resolved.Method("com.open.mv.SyncWorker", "flush", listOf("java.lang.String"), "boolean"),
            ),
        )
        val v2Truth = GroundTruth(
            name = "multidex-v2",
            packageName = "com.open.mv",
            versionCode = 200L,
            channel = "default",
            apkFiles = listOf(v2Apk),
            catalog = catalog,
            expectedResolved = linkedMapOf(
                "mv.controller" to Resolved.Class("com.open.mv.o0.a"),
                "mv.bind" to Resolved.Method("com.open.mv.o0.a", "b", listOf("java.lang.String", "int"), "void"),
                "mv.flush" to Resolved.Method("com.open.mv.o1.w", "f", listOf("java.lang.String"), "boolean"),
            ),
        )
        return MultiVersionFixture(v1 = v1Truth, v2 = v2Truth)
    }

    /** 夹具 3：多渠道同 `versionCode` + Split APK 应用（`base.apk` + `split_feature.apk` + 真实合并 `resources.arsc`）。 */
    fun buildMultiChannelAndSplitApk(rootDir: File): MultiChannelSplitFixture {
        val cardResId = 0x7f010001
        val splitConflictCardResId = 0x7f010002
        val splitBannerResId = 0x7f020001
        val baseArsc = buildSimpleArsc(
            packageName = "com.open.split",
            types = listOf("id"),
            keys = listOf("feed_card_container"),
            entriesByTypeId = mapOf(1 to listOf(1 to 0)),
        )
        // split_feature.apk 同时声明冲突的 id/feed_card_container（验证 base 优先）与独立资源 string/split_feature_banner（验证拆分合并）
        val splitArsc = buildSimpleArsc(
            packageName = "com.open.split",
            types = listOf("id", "string"),
            keys = listOf("feed_card_container", "split_feature_banner"),
            entriesByTypeId = mapOf(
                1 to listOf((splitConflictCardResId and 0xffff) to 0),
                2 to listOf((splitBannerResId and 0xffff) to 1),
            ),
        )

        fun makeBaseClass(channelTag: String, includeCnPromo: Boolean): List<ImmutableClassDef> {
            val baseMethods = mutableListOf(
                makeMethod(
                    "Lcom/open/split/AppShell;",
                    "init",
                    emptyList(),
                    "V",
                    AccessFlags.PUBLIC.value,
                    MutableMethodImplementation(2).apply {
                        addInstruction(BuilderInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("split.base.init")))
                        addInstruction(BuilderInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("channel=$channelTag")))
                        addInstruction(BuilderInstruction10x(Opcode.RETURN_VOID))
                    },
                ),
            )
            if (includeCnPromo) {
                baseMethods += makeMethod(
                    "Lcom/open/split/AppShell;",
                    "showCnPromo",
                    emptyList(),
                    "V",
                    AccessFlags.PUBLIC.value,
                    MutableMethodImplementation(2).apply {
                        addInstruction(BuilderInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("split.cn.promo.banner")))
                        addInstruction(BuilderInstruction10x(Opcode.RETURN_VOID))
                    },
                )
            }
            return listOf(
                ImmutableClassDef(
                    "Lcom/open/split/AppShell;",
                    AccessFlags.PUBLIC.value,
                    "Ljava/lang/Object;",
                    emptyList(),
                    "AppShell.kt",
                    emptyList(),
                    emptyList(),
                    baseMethods,
                ),
            )
        }

        val splitFeatureClass = ImmutableClassDef(
            "Lcom/open/split/feature/CardBinder;",
            AccessFlags.PUBLIC.value,
            "Ljava/lang/Object;",
            emptyList(),
            "CardBinder.kt",
            emptyList(),
            emptyList(),
            listOf(
                makeMethod(
                    "Lcom/open/split/feature/CardBinder;",
                    "bindCard",
                    listOf(ImmutableMethodParameter("I", emptySet(), "viewId")),
                    "V",
                    AccessFlags.PUBLIC.value,
                    MutableMethodImplementation(4).apply {
                        addInstruction(BuilderInstruction31i(Opcode.CONST, 0, cardResId))
                        addInstruction(BuilderInstruction31i(Opcode.CONST, 2, splitBannerResId))
                        addInstruction(BuilderInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("split.feature.card")))
                        addInstruction(BuilderInstruction10x(Opcode.RETURN_VOID))
                    },
                ),
            ),
        )
        val splitDex = compileDex(listOf(splitFeatureClass))

        val cnDir = File(rootDir, "split-cn-300").apply { mkdirs() }
        val cnBase = writeApk(
            target = File(cnDir, "base.apk"),
            packageName = "com.open.split",
            versionCode = 300,
            versionName = "3.0.0",
            dexFiles = mapOf("classes.dex" to compileDex(makeBaseClass("cn", includeCnPromo = true))),
            arscBytes = baseArsc,
        )
        val cnSplit = writeApk(
            target = File(cnDir, "split_feature.apk"),
            packageName = "com.open.split",
            versionCode = 300,
            versionName = "3.0.0",
            dexFiles = mapOf("classes.dex" to splitDex),
            arscBytes = splitArsc,
        )

        val playDir = File(rootDir, "split-play-300").apply { mkdirs() }
        val playBase = writeApk(
            target = File(playDir, "base.apk"),
            packageName = "com.open.split",
            versionCode = 300,
            versionName = "3.0.0",
            dexFiles = mapOf("classes.dex" to compileDex(makeBaseClass("play", includeCnPromo = false))),
            arscBytes = baseArsc,
        )
        val playSplit = writeApk(
            target = File(playDir, "split_feature.apk"),
            packageName = "com.open.split",
            versionCode = 300,
            versionName = "3.0.0",
            dexFiles = mapOf("classes.dex" to splitDex),
            arscBytes = splitArsc,
        )

        val baseInit = MethodSymbol(
            id = "split.baseInit",
            query = MethodQuery(shape = MethodShape(strings = listOf("split.base.init"), returns = TypeRef.Exact("void"))),
        )
        val cardBind = MethodSymbol(
            id = "split.cardBind",
            query = MethodQuery(
                shape = MethodShape(
                    strings = listOf("split.feature.card"),
                    usesResources = listOf("id/feed_card_container", "string/split_feature_banner"),
                ),
            ),
        )
        val cnPromo = MethodSymbol(
            id = "split.cnPromo",
            query = MethodQuery(shape = MethodShape(strings = listOf("split.cn.promo.banner"), returns = TypeRef.Exact("void"))),
        ).channelScope(ChannelScope(absentInChannels = setOf("play")))
        val catalog = Catalog(listOf(baseInit, cardBind, cnPromo))
        val resMap = mapOf(
            ("id" to "feed_card_container") to cardResId,
            ("string" to "split_feature_banner") to splitBannerResId,
        )

        return MultiChannelSplitFixture(
            cnDir = cnDir,
            playDir = playDir,
            cn = GroundTruth(
                name = "split-cn-300",
                packageName = "com.open.split",
                versionCode = 300L,
                channel = "cn",
                apkFiles = listOf(cnBase, cnSplit),
                catalog = catalog,
                expectedResolved = linkedMapOf(
                    "split.baseInit" to Resolved.Method("com.open.split.AppShell", "init", emptyList(), "void"),
                    "split.cardBind" to Resolved.Method("com.open.split.feature.CardBinder", "bindCard", listOf("int"), "void"),
                    "split.cnPromo" to Resolved.Method("com.open.split.AppShell", "showCnPromo", emptyList(), "void"),
                ),
                resourceIds = resMap,
            ),
            play = GroundTruth(
                name = "split-play-300",
                packageName = "com.open.split",
                versionCode = 300L,
                channel = "play",
                apkFiles = listOf(playBase, playSplit),
                catalog = catalog,
                expectedResolved = linkedMapOf(
                    "split.baseInit" to Resolved.Method("com.open.split.AppShell", "init", emptyList(), "void"),
                    "split.cardBind" to Resolved.Method("com.open.split.feature.CardBinder", "bindCard", listOf("int"), "void"),
                ),
                expectedAbsent = setOf("split.cnPromo"),
                resourceIds = resMap,
            ),
        )
    }

    /** 夹具 4A：R8 风格合成模式（`$r8$classId` 合并类 + Kotlin 协程 `DebugMetadata`）。 */
    fun buildR8AndCoroutinesFixture(rootDir: File): GroundTruth {
        val r8Desc = "Lcom/open/r8/FeedAction\$\$ExternalSyntheticLambda0;"
        val r8ClassIdField = makeField(
            r8Desc,
            "\$r8\$classId",
            "I",
            AccessFlags.PUBLIC.value or AccessFlags.FINAL.value or AccessFlags.SYNTHETIC.value,
        )
        val r8Run = makeMethod(
            r8Desc,
            "run",
            emptyList(),
            "V",
            AccessFlags.PUBLIC.value,
            MutableMethodImplementation(2).apply {
                addInstruction(BuilderInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("r8.merged.dispatch")))
                addInstruction(BuilderInstruction10x(Opcode.RETURN_VOID))
            },
        )
        val r8Class = ImmutableClassDef(
            r8Desc,
            AccessFlags.PUBLIC.value or AccessFlags.FINAL.value or AccessFlags.SYNTHETIC.value,
            "Ljava/lang/Object;",
            listOf("Ljava/lang/Runnable;"),
            null,
            emptyList(),
            listOf(r8ClassIdField),
            listOf(r8Run),
        )

        val coroDesc = "Lcom/open/r8/FeedLoader\$loadNext\$1;"
        val debugMetaAnno = ImmutableAnnotation(
            AnnotationVisibility.RUNTIME,
            "Lkotlin/coroutines/jvm/internal/DebugMetadata;",
            listOf(
                ImmutableAnnotationElement("f", ImmutableStringEncodedValue("FeedLoader.kt")),
                ImmutableAnnotationElement("m", ImmutableStringEncodedValue("invokeSuspend")),
                ImmutableAnnotationElement("l", ImmutableArrayEncodedValue(listOf(ImmutableIntEncodedValue(108), ImmutableIntEncodedValue(124)))),
            ),
        )
        val coroMethod = makeMethod(
            coroDesc,
            "invokeSuspend",
            listOf(ImmutableMethodParameter("Ljava/lang/Object;", emptySet(), "result")),
            "Ljava/lang/Object;",
            AccessFlags.PUBLIC.value or AccessFlags.FINAL.value,
            MutableMethodImplementation(3).apply {
                addInstruction(BuilderInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("coro.feed.loadNext")))
                addInstruction(BuilderInstruction11x(Opcode.RETURN_OBJECT, 0))
            },
        )
        val coroClass = ImmutableClassDef(
            coroDesc,
            AccessFlags.FINAL.value,
            "Lkotlin/coroutines/jvm/internal/SuspendLambda;",
            emptyList(),
            "FeedLoader.kt",
            listOf(debugMetaAnno),
            emptyList(),
            listOf(coroMethod),
        )

        val apk = writeApk(
            target = File(rootDir, "open-r8-coro.apk"),
            packageName = "com.open.r8",
            versionCode = 400,
            versionName = "4.0.0",
            dexFiles = mapOf("classes.dex" to compileDex(listOf(r8Class, coroClass))),
        )

        val r8Sym = ClassSymbol(
            id = "r8.merged",
            query = ClassQuery(strings = listOf("r8.merged.dispatch")),
        )
        val coroClsSym = ClassSymbol(
            id = "r8.coroClass",
            query = ClassQuery(annotations = listOf("FeedLoader.kt"), strings = listOf("coro.feed.loadNext")),
        )
        val coroMethodSym = MethodSymbol(
            id = "r8.coroInvoke",
            query = MethodQuery(
                owner = TypeRef.Of(coroClsSym),
                shape = MethodShape(
                    name = "invokeSuspend",
                    strings = listOf("coro.feed.loadNext"),
                ),
            ),
        )
        return GroundTruth(
            name = "r8-synthetic-and-coroutines",
            packageName = "com.open.r8",
            versionCode = 400L,
            channel = "default",
            apkFiles = listOf(apk),
            catalog = Catalog(listOf(r8Sym, coroClsSym, coroMethodSym)),
            expectedResolved = linkedMapOf(
                "r8.merged" to Resolved.Class("com.open.r8.FeedAction\$\$ExternalSyntheticLambda0"),
                "r8.coroClass" to Resolved.Class("com.open.r8.FeedLoader\$loadNext\$1"),
                "r8.coroInvoke" to Resolved.Method("com.open.r8.FeedLoader\$loadNext\$1", "invokeSuspend", listOf("java.lang.Object"), "java.lang.Object"),
            ),
        )
    }

    /** 夹具 4B：畸形与截断输入集合（用于验证稳定错误分类，不得崩溃 OOM 或静默放行）。 */
    fun buildMalformedInputs(rootDir: File): MalformedInputs {
        val dir = File(rootDir, "malformed").apply { mkdirs() }
        val truncatedDex = File(dir, "truncated.dex").apply {
            writeBytes("dex\n035\u0000".toByteArray(Charsets.US_ASCII) + ByteArray(24))
        }
        val badMagicDex = File(dir, "bad-magic.dex").apply {
            writeBytes("BAD\n999\u0000".toByteArray(Charsets.US_ASCII) + ByteArray(128))
        }
        val oversizedHeaderDex = File(dir, "oversized-header.dex").apply {
            val buf = ByteArray(112)
            System.arraycopy("dex\n035\u0000".toByteArray(Charsets.US_ASCII), 0, buf, 0, 8)
            ByteBuffer.wrap(buf).order(ByteOrder.LITTLE_ENDIAN).apply {
                putInt(32, 0x3FFFFFFF)
                putInt(36, 112)
                putInt(40, 0x12345678)
            }
            writeBytes(buf)
        }
        val corruptZipApk = File(dir, "corrupt.apk").apply {
            writeBytes(byteArrayOf(0x50, 0x4B, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00, 0xFF.toByte()))
        }
        return MalformedInputs(
            truncatedDex = truncatedDex,
            badMagicDex = badMagicDex,
            oversizedHeaderDex = oversizedHeaderDex,
            corruptZipApk = corruptZipApk,
        )
    }

    /** 构造最小合法 Android 二进制 `AndroidManifest.xml`（AXML）。 */
    fun buildManifestXml(pkg: String, versionCode: Int, versionName: String): ByteArray {
        val strings = listOf("manifest", "package", pkg, "versionCode", "versionName", versionName)
        val pool = buildStringPoolChunk(strings)
        val startElem = ByteArray(16 + 20 + 60)
        ByteBuffer.wrap(startElem).order(ByteOrder.LITTLE_ENDIAN).apply {
            putShort(0, 0x0102); putShort(2, 16); putInt(4, startElem.size)
            putInt(8, 1); putInt(12, -1); putInt(16, -1); putInt(20, 0)
            putShort(24, 20); putShort(26, 20); putShort(28, 3)
            fun attr(i: Int, n: Int, r: Int, t: Int, d: Int) {
                val p = 36 + i * 20
                putInt(p, -1); putInt(p + 4, n); putInt(p + 8, r); putShort(p + 12, 8); put(p + 15, t.toByte()); putInt(p + 16, d)
            }
            attr(0, 1, 2, 0x03, 2)
            attr(1, 3, -1, 0x10, versionCode)
            attr(2, 4, 5, 0x03, 5)
        }
        val endElem = ByteArray(24)
        ByteBuffer.wrap(endElem).order(ByteOrder.LITTLE_ENDIAN).apply {
            putShort(0, 0x0103); putShort(2, 16); putInt(4, 24); putInt(8, 2); putInt(12, -1); putInt(16, -1); putInt(20, 0)
        }
        val out = ByteArray(8 + pool.size + startElem.size + endElem.size)
        ByteBuffer.wrap(out).order(ByteOrder.LITTLE_ENDIAN).apply {
            putShort(0, 0x0003); putShort(2, 8); putInt(4, out.size)
        }
        System.arraycopy(pool, 0, out, 8, pool.size)
        System.arraycopy(startElem, 0, out, 8 + pool.size, startElem.size)
        System.arraycopy(endElem, 0, out, 8 + pool.size + startElem.size, endElem.size)
        return out
    }

    /** 构造最小合法 `resources.arsc`（包 ID = 0x7f）。 */
    fun buildSimpleArsc(
        packageName: String,
        types: List<String>,
        keys: List<String>,
        entriesByTypeId: Map<Int, List<Pair<Int, Int>>>,
    ): ByteArray {
        val typePool = buildStringPoolChunk(types)
        val keyPool = buildStringPoolChunk(keys)
        val typeChunks = ByteArrayOutputStream()
        for ((typeId, items) in entriesByTypeId) {
            val maxEntryId = (items.maxOfOrNull { it.first } ?: 0) + 1
            val specSize = 16 + maxEntryId * 4
            val spec = ByteArray(specSize)
            ByteBuffer.wrap(spec).order(ByteOrder.LITTLE_ENDIAN).apply {
                putShort(0, 0x0202); putShort(2, 16); putInt(4, specSize)
                put(8, typeId.toByte()); putInt(12, maxEntryId)
            }
            typeChunks.write(spec)

            val typeHdrSize = 64
            val entryBytes = ByteArrayOutputStream()
            val offsetMap = HashMap<Int, Int>()
            for ((eid, keyIdx) in items) {
                offsetMap[eid] = entryBytes.size()
                val eBuf = ByteArray(16)
                ByteBuffer.wrap(eBuf).order(ByteOrder.LITTLE_ENDIAN).apply {
                    putShort(0, 8); putShort(2, 0); putInt(4, keyIdx)
                    putShort(8, 8); put(11, 0x10); putInt(12, 0)
                }
                entryBytes.write(eBuf)
            }
            val entriesStart = typeHdrSize + maxEntryId * 4
            val totalTypeSize = entriesStart + entryBytes.size()
            val tChunk = ByteArray(totalTypeSize)
            ByteBuffer.wrap(tChunk).order(ByteOrder.LITTLE_ENDIAN).apply {
                putShort(0, 0x0201); putShort(2, typeHdrSize.toShort()); putInt(4, totalTypeSize)
                put(8, typeId.toByte()); put(9, 0); putInt(12, maxEntryId); putInt(16, entriesStart)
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
            putShort(0, 0x0200); putShort(2, pkgHdrSize.toShort()); putInt(4, pkgSize)
            putInt(8, 0x7f)
            for (i in packageName.indices) putChar(12 + i * 2, packageName[i])
            putInt(268, typeStringsOff); putInt(272, types.size)
            putInt(276, keyStringsOff); putInt(280, keys.size)
            putInt(284, 0)
        }
        System.arraycopy(typePool, 0, pkgChunk, typeStringsOff, typePool.size)
        System.arraycopy(keyPool, 0, pkgChunk, keyStringsOff, keyPool.size)
        System.arraycopy(bodyBytes, 0, pkgChunk, keyStringsOff + keyPool.size, bodyBytes.size)

        val globalPool = buildStringPoolChunk(listOf("global"))
        val pkgOffset = 12 + globalPool.size
        val total = pkgOffset + pkgChunk.size
        val out = ByteArray(total)
        ByteBuffer.wrap(out).order(ByteOrder.LITTLE_ENDIAN).apply {
            putShort(0, 0x0002); putShort(2, 12); putInt(4, total); putInt(8, 1)
        }
        System.arraycopy(globalPool, 0, out, 12, globalPool.size)
        System.arraycopy(pkgChunk, 0, out, pkgOffset, pkgChunk.size)
        return out
    }

    private fun buildStringPoolChunk(strings: List<String>): ByteArray {
        val data = ByteArrayOutputStream()
        val offsets = IntArray(strings.size)
        for (i in strings.indices) {
            offsets[i] = data.size()
            val s = strings[i]
            val utf8 = s.toByteArray(Charsets.UTF_8)
            data.write(s.length)
            data.write(utf8.size)
            data.write(utf8)
            data.write(0)
        }
        while (data.size() % 4 != 0) data.write(0)
        val stringsStart = 28 + strings.size * 4
        val total = stringsStart + data.size()
        val out = ByteArray(total)
        ByteBuffer.wrap(out).order(ByteOrder.LITTLE_ENDIAN).apply {
            putShort(0, 0x0001); putShort(2, 28); putInt(4, total)
            putInt(8, strings.size); putInt(16, 1 shl 8); putInt(20, stringsStart)
            offsets.forEachIndexed { idx, off -> putInt(28 + idx * 4, off) }
        }
        System.arraycopy(data.toByteArray(), 0, out, stringsStart, data.size())
        return out
    }
}
