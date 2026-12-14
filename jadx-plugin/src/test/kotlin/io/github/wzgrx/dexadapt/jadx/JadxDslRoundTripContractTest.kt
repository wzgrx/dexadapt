package io.github.wzgrx.dexadapt.jadx

import io.github.wzgrx.dexadapt.AliasSymbol
import io.github.wzgrx.dexadapt.Catalog
import io.github.wzgrx.dexadapt.ClassQuery
import io.github.wzgrx.dexadapt.ClassSymbol
import io.github.wzgrx.dexadapt.FieldAccess
import io.github.wzgrx.dexadapt.FieldQuery
import io.github.wzgrx.dexadapt.FieldSymbol
import io.github.wzgrx.dexadapt.InstructionStep
import io.github.wzgrx.dexadapt.MethodQuery
import io.github.wzgrx.dexadapt.MethodShape
import io.github.wzgrx.dexadapt.MethodSymbol
import io.github.wzgrx.dexadapt.MethodVariant
import io.github.wzgrx.dexadapt.Resolved
import io.github.wzgrx.dexadapt.Symbol
import io.github.wzgrx.dexadapt.SymbolGroup
import io.github.wzgrx.dexadapt.TypeRef
import io.github.wzgrx.dexadapt.dexlib.ClassInfo
import io.github.wzgrx.dexadapt.dexlib.DexIndex
import io.github.wzgrx.dexadapt.dexlib.FieldInfo
import io.github.wzgrx.dexadapt.dexlib.MethodInfo
import io.github.wzgrx.dexadapt.resolve.SymbolResolver
import io.github.wzgrx.dexadapt.spec.Spec
import io.github.wzgrx.dexadapt.synth.Suggester
import io.github.wzgrx.dexadapt.type
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * DA-10 JADX 插件双格式导出（YAML / Kotlin DSL）往返语义等价契约测试：
 * - 验证基于真实 [DexIndex] 与 [Suggester] 为类、方法、字段生成的查询，经由 JADX 导出的 YAML 回读
 *   [Spec.fromYaml] / [Spec.decode] 后与原查询及 Kotlin DSL 语义 100% 等价并命中同一目标；
 * - 验证覆盖全量 v1–v4 原语（`AliasSymbol`、`MethodVariant`、`InstructionStep`、复合 `TypeRef`、转义字面量）
 *   的符号集合在 YAML 回读、Spec JSON 往返与 Kotlin DSL 渲染中无信息丢失。
 */
class JadxDslRoundTripContractTest {
    @Test
    fun `Suggester 生成的类、方法、字段查询经 JADX YAML 回读与 Kotlin DSL 渲染语义等价`() {
        val index = buildSyntheticIndex()
        val suggester = Suggester(index)
        val targets = listOf(
            "jadx.feedCard" to Resolved.Class("com.demo.obf.a"),
            "jadx.bindItem" to Resolved.Method("com.demo.obf.a", "b", listOf("java.lang.String", "int"), "boolean"),
            "jadx.titleField" to Resolved.Field("com.demo.obf.a", "c", "java.lang.String"),
        )

        for ((id, target) in targets) {
            val suggestion = suggester.suggest(target, id)
            val mainQuery = requireNotNull(suggestion.query) { "未能为 $target 生成唯一查询：${suggestion.why}" }
            val allSymbols = suggestion.extra + mainQuery

            // 1. 通过 JADX 插件双格式渲染（含注释头与可选 Split-APK 提示）
            val generated = DexAdaptJadxPlugin.GeneratedQuery(
                ok = true,
                why = suggestion.why,
                yaml = "${DexAdaptJadxPlugin.renderComment(suggestion.why, "# ")}\n" + DexAdaptJadxPlugin.renderYaml(allSymbols),
                kotlinDsl = "${DexAdaptJadxPlugin.renderComment(suggestion.why, "// ")}\n" + DexAdaptJadxPlugin.renderKotlinDsl(allSymbols),
                splitHint = "提示：多包合并验证",
            )
            val yamlWithHeaders = generated.render(DexAdaptJadxPlugin.ExportFormat.YAML)
            val dslWithHeaders = generated.render(DexAdaptJadxPlugin.ExportFormat.KOTLIN_DSL)

            // 2. YAML 经 Spec.fromYaml -> encode -> Spec.decode 往返后，目录指纹与目标解析完全一致
            val fromYaml = Spec.fromYaml(yamlWithHeaders)
            val roundTripped = Spec.decode(fromYaml.encode())
            val originalCatalog = Catalog(allSymbols)
            assertEquals("YAML 往返后目录规范指纹必须一致（$id）", originalCatalog.fingerprint(), fromYaml.catalog.fingerprint())
            assertEquals("Spec.decode 往返后目录规范指纹必须一致（$id）", originalCatalog.fingerprint(), roundTripped.catalog.fingerprint())

            val origTable = SymbolResolver(index, 1L).table(originalCatalog)
            val yamlTable = SymbolResolver(index, 1L).table(roundTripped.catalog)
            assertEquals("原始解析必须命中目标 $target", target, origTable.entries[id])
            assertEquals("YAML 回读解析结果必须与原始目录完全一致", origTable.entries, yamlTable.entries)

            // 3. Kotlin DSL 渲染必须包含组定义与全部符号声明，且无未注释泄漏
            assertTrue("Kotlin DSL 必须包含 SymbolGroup 声明", dslWithHeaders.contains("object JadxGeneratedSymbols : SymbolGroup(\"jadx\")"))
            for (sym in allSymbols) {
                val shortName = sym.id.substringAfter('.', sym.id)
                val kindCall = when (sym) {
                    is ClassSymbol -> "cls(\"$shortName\""
                    is MethodSymbol -> "method(\"$shortName\""
                    is FieldSymbol -> "field(\"$shortName\""
                    is AliasSymbol -> "alias(\"$shortName\""
                }
                assertTrue("Kotlin DSL 缺失符号声明 $kindCall：\n$dslWithHeaders", dslWithHeaders.contains(kindCall))
            }
            assertTrue(dslWithHeaders.lines().first().startsWith("// 提示：多包合并验证"))
        }
    }

    @Test
    fun `全原语 SymbolGroup 与 JADX YAML 和 Kotlin DSL 导出往返零丢失`() {
        val group = object : SymbolGroup("contract") {
            val base = cls(
                "base",
                ClassQuery(
                    strings = listOf("quote\"anchor", "dollar\$anchor", "slash\\anchor"),
                    stringEndsWith = listOf("_suffix"),
                    excludeStringContains = listOf("debug_only"),
                    minMethods = 1,
                    maxFields = 16,
                    sourceFile = "BaseCard.kt",
                    mergedClassHint = true,
                ),
            )
            val child = cls(
                "child",
                ClassQuery(
                    superclass = TypeRef.Of(base),
                    hasAncestor = TypeRef.HierarchyOf(base),
                    samePackageAs = TypeRef.OuterOf(base),
                ),
            )
            val tag = field(
                "tag",
                FieldQuery(
                    owner = TypeRef.Of(child),
                    type = type("java.lang.String"),
                    annotations = listOf("com.demo.Keep"),
                    constantValue = "v1",
                    searchHierarchy = true,
                ),
            )
            val action = method(
                "action",
                MethodQuery(
                    owner = TypeRef.Of(child),
                    shape = MethodShape(
                        params = listOf(
                            TypeRef.OneOf(listOf(type("java.lang.String"), TypeRef.FieldTypeOf(tag))),
                            TypeRef.SubtypeOf(TypeRef.Of(base)),
                            TypeRef.Any,
                        ),
                        returns = type("void"),
                        numbers = listOf(Long.MIN_VALUE, 1001L),
                        minOpcodes = 3,
                        maxOpcodes = 64,
                        includeSynthetic = false,
                        usesResources = listOf("id/feed_btn"),
                        instructionSteps = listOf(
                            InstructionStep(
                                opcode = "const-string",
                                string = "step_marker",
                                fieldSymbol = tag,
                                fieldAccess = FieldAccess.READ,
                                maxGap = 4,
                            ),
                        ),
                    ),
                    readsFields = listOf(tag),
                    variants = listOf(
                        MethodVariant(
                            shape = MethodShape(paramCount = 2, returns = type("boolean")),
                            builds = setOf("CN_900"),
                        ),
                    ),
                ),
            )
            val aliasAction = alias("actionAlias", action)
        }

        val symbols: List<Symbol> = group.symbols
        val yaml = DexAdaptJadxPlugin.renderYaml(symbols)
        val decodedFromYaml = Spec.fromYaml(yaml)
        val decodedFromJson = Spec.decode(decodedFromYaml.encode())
        val originalCatalog = Catalog(group)

        assertEquals(originalCatalog.fingerprint(), decodedFromYaml.catalog.fingerprint())
        assertEquals(originalCatalog.fingerprint(), decodedFromJson.catalog.fingerprint())
        assertEquals(symbols.map { it.id }, decodedFromJson.catalog.symbols.map { it.id })
        assertNotNull(decodedFromJson.catalog.symbols.firstOrNull { it is AliasSymbol && it.id == "contract.actionAlias" })

        val dsl = DexAdaptJadxPlugin.renderKotlinDsl(symbols, groupObjectName = "ContractSymbols")
        assertTrue(dsl.contains("object ContractSymbols : SymbolGroup(\"contract\")"))
        assertTrue(dsl.contains("quote\\\"anchor"))
        assertTrue(dsl.contains("dollar\\\$anchor"))
        assertTrue(dsl.contains("slash\\\\anchor"))
        assertTrue(dsl.contains("TypeRef.HierarchyOf(base)"))
        assertTrue(dsl.contains("TypeRef.OuterOf(base)"))
        assertTrue(dsl.contains("TypeRef.OneOf(listOf(type(\"java.lang.String\"), TypeRef.FieldTypeOf(tag)))"))
        assertTrue(dsl.contains("TypeRef.SubtypeOf(TypeRef.Of(base))"))
        assertTrue(dsl.contains("numbers = listOf(Long.MIN_VALUE, 1001L)"))
        assertTrue(dsl.contains("InstructionStep(opcode = \"const-string\", string = \"step_marker\", fieldSymbol = tag, fieldAccess = FieldAccess.READ, maxGap = 4)"))
        assertTrue(dsl.contains("MethodVariant(shape = MethodShape(paramCount = 2, returns = type(\"boolean\")), builds = setOf(\"CN_900\"))"))
        assertTrue(dsl.contains("val actionAlias = alias(\"actionAlias\", action)"))
    }

    private fun buildSyntheticIndex(): DexIndex {
        val targetCls = ClassInfo(
            name = "com.demo.obf.a",
            superName = "java.lang.Object",
            interfaces = listOf("java.io.Serializable"),
            flags = 0x1,
            sourceFile = "FeedCardHolder.kt",
        ).apply {
            fields += FieldInfo(
                owner = "com.demo.obf.a",
                name = "c",
                type = "java.lang.String",
                flags = 0x2,
            )
            fields += FieldInfo(
                owner = "com.demo.obf.a",
                name = "d",
                type = "int",
                flags = 0x2,
            )
            methods += MethodInfo(
                owner = "com.demo.obf.a",
                name = "b",
                params = listOf("java.lang.String", "int"),
                returns = "boolean",
                flags = 0x1,
                strings = setOf("feed_card_bind_unique_v1", "render_card_layout"),
                calls = setOf("android.widget.TextView#setText(java.lang.CharSequence)void"),
                fieldRefs = setOf("com.demo.obf.a#c"),
                fieldReads = setOf("com.demo.obf.a#c"),
                fieldWrites = emptySet(),
            )
        }
        val decoyCls = ClassInfo(
            name = "com.demo.obf.z",
            superName = "java.lang.Object",
            interfaces = emptyList(),
            flags = 0x1,
            sourceFile = "OtherHolder.kt",
        ).apply {
            fields += FieldInfo("com.demo.obf.z", "x", "java.lang.String", 0x2)
            methods += MethodInfo(
                owner = "com.demo.obf.z",
                name = "y",
                params = listOf("java.lang.String"),
                returns = "void",
                flags = 0x1,
                strings = setOf("unrelated_decoy_string"),
                calls = emptySet(),
                fieldRefs = setOf("com.demo.obf.z#x"),
            )
        }
        return DexIndex.of(listOf(targetCls, decoyCls))
    }
}
