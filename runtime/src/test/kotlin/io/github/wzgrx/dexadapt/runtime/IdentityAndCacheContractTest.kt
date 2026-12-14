package io.github.wzgrx.dexadapt.runtime

import io.github.wzgrx.dexadapt.Catalog
import io.github.wzgrx.dexadapt.ClassQuery
import io.github.wzgrx.dexadapt.ClassSymbol
import io.github.wzgrx.dexadapt.DexAdaptEngine
import io.github.wzgrx.dexadapt.MethodQuery
import io.github.wzgrx.dexadapt.MethodShape
import io.github.wzgrx.dexadapt.MethodSymbol
import io.github.wzgrx.dexadapt.Resolved
import io.github.wzgrx.dexadapt.SymbolTable
import io.github.wzgrx.dexadapt.TypeRef
import io.github.wzgrx.dexadapt.isStagedPartial
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/**
 * DA-02 四维身份（应用代码身份 / 引擎与规则身份 / 交付内容身份 / 格式与来源可信度）、缓存与交付一致性契约测试套件。
 *
 * 系统断言全部 8 项契约矩阵：
 * 1. 同版本号改 DEX 字节拒复用；
 * 2. 同 APK 改规则正确失效；
 * 3. 引擎升级按 `engineFingerprint` 策略处理；
 * 4. 仅耗时/时间/诊断元数据变化保持 `canonicalDelivery` 与 `equivalentDelivery` 等价；
 * 5. 版本降级回退可安全复用严格匹配的旧版本表，不串用新版本表；
 * 6. 缺少必要身份字段（包名/DEX 摘要/目录指纹）保守拒收；
 * 7. 分阶段半成品表与完整结果严格隔离（含可选缺失符号的完整表仍可缓存，分阶段半成品不可冷启复用）；
 * 8. 同 `versionCode` 多渠道互不串表！
 */
class IdentityAndCacheContractTest {
    @get:Rule
    val temp = TemporaryFolder()

    private fun sampleCatalog(extraString: String = "v1"): Catalog {
        val c = ClassSymbol("feed.cls", ClassQuery(strings = listOf("feed.anchor.$extraString")))
        val m = MethodSymbol("feed.bind", MethodQuery(owner = TypeRef.Of(c), shape = MethodShape(strings = listOf("feed.bind.$extraString"))))
        return Catalog(listOf(c, m))
    }

    private fun makeTable(
        pkg: String = "com.example.host",
        versionCode: Long = 1000L,
        dexSha256: String = "a".repeat(64),
        catalog: String = "cat-fp-1",
        staged: Boolean? = false,
        partial: Boolean = false,
        missing: Map<String, String> = emptyMap(),
        generatedAt: Long = 1700000000L,
        seconds: Long = 12L,
        recoveryToken: String = "tok-1",
        generator: String = "dexkit",
    ): SymbolTable = SymbolTable(
        versionCode = versionCode,
        dexSha256 = dexSha256,
        packageName = pkg,
        catalog = catalog,
        entries = mapOf(
            "feed.cls" to Resolved.Class("com.example.host.Feed"),
            "feed.bind" to Resolved.Method("com.example.host.Feed", "bind", listOf("java.lang.String"), "void"),
        ),
        missing = missing,
        partial = partial,
        staged = staged,
        generator = generator,
        generatedAt = generatedAt,
        seconds = seconds,
        recoveryToken = recoveryToken,
    )

    @Test
    fun `契约 1：同版本号改 DEX 字节必须拒绝复用旧缓存`() {
        val store = DirectoryAdaptationStore(temp.newFolder("c1"))
        val catFp = sampleCatalog().engineFingerprint()
        val idA = HostCodeIdentity("com.example.host", 1000L, "1".repeat(64))
        val idB = HostCodeIdentity("com.example.host", 1000L, "2".repeat(64))

        val tableA = makeTable(versionCode = 1000L, dexSha256 = idA.dexSha256, catalog = catFp)
        store.save(idA, tableA)

        // idA 命中
        assertNotNull(store.local(idA, catFp))
        // 同 versionCode 但 DEX 字节变化 -> 严格拒收
        assertNull("同版本号换 DEX 字节后缓存不得命中", store.local(idB, catFp))
        val choice = AdaptPolicy.chooseVerified(idB, local = tableA, bundled = null, catalog = catFp)
        assertEquals(AdaptPolicy.Source.NONE, choice.source)
        assertTrue(choice.needsAdaptation)
    }

    @Test
    fun `契约 2：同 APK 改查询规则导致目录指纹变化，旧表正确失效`() {
        val store = DirectoryAdaptationStore(temp.newFolder("c2"))
        val id = HostCodeIdentity("com.example.host", 1000L, "a".repeat(64))
        val catV1 = sampleCatalog("v1").engineFingerprint()
        val catV2 = sampleCatalog("v2").engineFingerprint()
        assertNotEquals("规则变更必须产出不同 engineFingerprint", catV1, catV2)

        val oldTable = makeTable(dexSha256 = id.dexSha256, catalog = catV1)
        store.save(id, oldTable)

        assertNotNull(store.local(id, catV1))
        assertNull("规则变更后旧缓存必须失效", store.local(id, catV2))
        val choice = AdaptPolicy.chooseVerified(id, local = oldTable, bundled = null, catalog = catV2)
        assertEquals(AdaptPolicy.Source.NONE, choice.source)
        assertTrue(choice.needsAdaptation)
    }

    @Test
    fun `契约 3：引擎版本或外部配置升级按 engineFingerprint 策略触发重扫`() {
        val cat = sampleCatalog()
        val fpA = cat.engineFingerprint(dexkitVersion = "2.3.0")
        val fpB = cat.engineFingerprint(dexkitVersion = "2.3.1")
        val fpC = cat.runtimeFingerprint(engine = "${DexAdaptEngine.engineStamp("2.3.1")}\npolicy=v2")
        assertNotEquals("DexKit 引擎升级必须变化 engineFingerprint", fpA, fpB)
        assertNotEquals("附加策略标识变更必须变化 engineFingerprint", fpB, fpC)
        assertTrue(DexAdaptEngine.engineStamp("2.3.1").contains("dexkit=2.3.1"))

        val id = HostCodeIdentity("com.example.host", 1000L, "a".repeat(64))
        val oldEngineTable = makeTable(dexSha256 = id.dexSha256, catalog = fpA)
        val choice = AdaptPolicy.chooseVerified(id, local = oldEngineTable, bundled = null, catalog = fpB)
        assertEquals("旧引擎指纹生成的本机表不得被新引擎静默复用", AdaptPolicy.Source.NONE, choice.source)
        assertTrue(choice.needsAdaptation)
    }

    @Test
    fun `契约 4：仅耗时、时间戳与交付元数据变化保持 canonicalDelivery 与 equivalentDelivery 等价`() {
        val id = HostCodeIdentity("com.example.host", 1000L, "a".repeat(64))
        val catFp = sampleCatalog().engineFingerprint()
        val t1 = makeTable(
            dexSha256 = id.dexSha256,
            catalog = catFp,
            generatedAt = 1000L,
            seconds = 3L,
            recoveryToken = "session-1:1",
            generator = "dexkit",
        )
        val t2 = makeTable(
            dexSha256 = id.dexSha256,
            catalog = catFp,
            generatedAt = 999999L,
            seconds = 45L,
            recoveryToken = "session-2:9",
            generator = "dexlib",
        )
        assertEquals(AdaptPolicy.canonicalDelivery(t1), AdaptPolicy.canonicalDelivery(t2))
        assertTrue(AdaptPolicy.equivalentDelivery(t1, t2))
        // 内置表追平等价本机表时安全切换至 BUNDLED 退出观察模式
        val choice = AdaptPolicy.chooseVerified(id, local = t1, bundled = t2, catalog = catFp)
        assertEquals(AdaptPolicy.Source.BUNDLED, choice.source)
        assertFalse("切换为等价内置表后应退出观察模式", choice.observe)
    }

    @Test
    fun `契约 5：宿主版本降级回退可安全复用严格匹配的旧版完整表，绝不串用新版表`() {
        val store = DirectoryAdaptationStore(temp.newFolder("c5"))
        val catFp = sampleCatalog().engineFingerprint()
        val idV1 = HostCodeIdentity("com.example.host", 100L, "1".repeat(64))
        val idV2 = HostCodeIdentity("com.example.host", 200L, "2".repeat(64))

        val tableV1 = makeTable(versionCode = 100L, dexSha256 = idV1.dexSha256, catalog = catFp)
        val tableV2 = makeTable(versionCode = 200L, dexSha256 = idV2.dexSha256, catalog = catFp)
        store.save(idV1, tableV1)
        store.save(idV2, tableV2)

        // 回退到 v1：v2 表对 v1 拒绝，v1 自身完整匹配表可安全复用
        assertEquals(AdaptPolicy.Source.NONE, AdaptPolicy.chooseVerified(idV1, local = tableV2, bundled = null, catalog = catFp).source)
        val restoredV1 = store.local(idV1, catFp)
        assertNotNull("降级回退后历史严格匹配表应可安全恢复", restoredV1)
        assertEquals(100L, restoredV1?.versionCode)
        assertEquals(AdaptPolicy.Source.LOCAL, AdaptPolicy.chooseVerified(idV1, local = restoredV1, bundled = null, catalog = catFp).source)
    }

    @Test
    fun `契约 6：缺少必要身份字段（无身份、空 DEX 摘要、空目录指纹、包名不符）保守拒收`() {
        val catFp = sampleCatalog().engineFingerprint()
        val id = HostCodeIdentity("com.example.host", 1000L, "a".repeat(64))

        // 缺少当前宿主身份
        val validTable = makeTable(dexSha256 = id.dexSha256, catalog = catFp)
        assertEquals(AdaptPolicy.Source.NONE, AdaptPolicy.chooseVerified(null, local = validTable, bundled = validTable, catalog = catFp).source)

        // 旧缓存缺少 DEX 摘要
        val noDex = makeTable(dexSha256 = "", catalog = catFp)
        assertFalse(id.matches(noDex))
        assertEquals(AdaptPolicy.Source.NONE, AdaptPolicy.chooseVerified(id, local = noDex, bundled = null, catalog = catFp).source)

        // 旧缓存缺少 catalog 指纹
        val noCatalog = makeTable(dexSha256 = id.dexSha256, catalog = "")
        assertEquals(AdaptPolicy.Source.NONE, AdaptPolicy.chooseVerified(id, local = noCatalog, bundled = null, catalog = catFp).source)

        // 包名不匹配
        val otherPkg = makeTable(pkg = "com.other.host", dexSha256 = id.dexSha256, catalog = catFp)
        assertFalse(id.matches(otherPkg))
        assertEquals(AdaptPolicy.Source.NONE, AdaptPolicy.chooseVerified(id, local = otherPkg, bundled = null, catalog = catFp).source)
    }

    @Test
    fun `契约 7：分阶段半成品表与含可选缺失的完整表严格隔离`() {
        val store = DirectoryAdaptationStore(temp.newFolder("c7"))
        val catFp = sampleCatalog().engineFingerprint()
        val id = HostCodeIdentity("com.example.host", 1000L, "a".repeat(64))

        // 分阶段半成品（staged = true）：不可缓存、不可冷启恢复
        val stagedHalf = makeTable(dexSha256 = id.dexSha256, catalog = catFp, staged = true, partial = true)
        assertTrue(stagedHalf.isStagedPartial)
        assertFalse(AdaptPolicy.isCacheableComplete(stagedHalf))
        assertEquals(AdaptPolicy.Source.NONE, AdaptPolicy.chooseVerified(id, local = stagedHalf, bundled = null, catalog = catFp).source)

        // 全量扫描完成但含可选符号缺失（staged = false, missing 非空）：允许缓存与复用
        val completeWithOptionalMiss = makeTable(
            dexSha256 = id.dexSha256,
            catalog = catFp,
            staged = false,
            partial = true,
            missing = mapOf("optional.banner" to "no match"),
        )
        assertFalse(completeWithOptionalMiss.isStagedPartial)
        assertTrue(AdaptPolicy.isCacheableComplete(completeWithOptionalMiss))
        store.save(id, completeWithOptionalMiss)
        val loaded = store.local(id, catFp)
        assertNotNull("全量完结但含可选缺失的表应可持久化与恢复", loaded)
        assertEquals(AdaptPolicy.Source.LOCAL, AdaptPolicy.chooseVerified(id, local = loaded, bundled = null, catalog = catFp).source)
    }

    @Test
    fun `契约 8：同 versionCode 多渠道（CN 与 Play）严格按 DEX 身份隔离互不串表`() {
        val store = DirectoryAdaptationStore(temp.newFolder("c8"))
        val catFp = sampleCatalog().engineFingerprint()
        val cnId = HostCodeIdentity("com.example.host", 3000L, "c".repeat(64))
        val playId = HostCodeIdentity("com.example.host", 3000L, "d".repeat(64))

        val cnTable = makeTable(versionCode = 3000L, dexSha256 = cnId.dexSha256, catalog = catFp).copy(
            entries = mapOf("feed.cls" to Resolved.Class("com.example.host.CnFeed")),
        )
        val playTable = makeTable(versionCode = 3000L, dexSha256 = playId.dexSha256, catalog = catFp).copy(
            entries = mapOf("feed.cls" to Resolved.Class("com.example.host.PlayFeed")),
        )
        store.save(cnId, cnTable)
        store.save(playId, playTable)

        val gotCn = store.local(cnId, catFp)
        val gotPlay = store.local(playId, catFp)
        assertEquals(Resolved.Class("com.example.host.CnFeed"), gotCn?.entries?.get("feed.cls"))
        assertEquals(Resolved.Class("com.example.host.PlayFeed"), gotPlay?.entries?.get("feed.cls"))
        assertEquals(AdaptPolicy.Source.NONE, AdaptPolicy.chooseVerified(playId, local = cnTable, bundled = null, catalog = catFp).source)
    }
}
