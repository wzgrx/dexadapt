package io.github.wzgrx.dexadapt.android

import android.os.IBinder
import io.github.wzgrx.dexadapt.Catalog
import io.github.wzgrx.dexadapt.ClassQuery
import io.github.wzgrx.dexadapt.ClassSymbol
import io.github.wzgrx.dexadapt.MethodQuery
import io.github.wzgrx.dexadapt.MethodShape
import io.github.wzgrx.dexadapt.MethodSymbol
import io.github.wzgrx.dexadapt.Resolved
import io.github.wzgrx.dexadapt.SymbolTable
import io.github.wzgrx.dexadapt.TypeRef
import io.github.wzgrx.dexadapt.internal
import io.github.wzgrx.dexadapt.resolve.AccessFlag
import io.github.wzgrx.dexadapt.resolve.CandidateLookup
import io.github.wzgrx.dexadapt.resolve.ClassView
import io.github.wzgrx.dexadapt.resolve.FieldView
import io.github.wzgrx.dexadapt.resolve.MethodView
import io.github.wzgrx.dexadapt.resolve.SymbolResolver
import io.github.wzgrx.dexadapt.resolve.SymbolSource
import io.github.wzgrx.dexadapt.resolve.packageOf
import io.github.wzgrx.dexadapt.runtime.AdaptationStore
import io.github.wzgrx.dexadapt.runtime.HostCodeIdentity
import io.github.wzgrx.dexadapt.runtime.InstalledDexIdentityCache
import io.github.wzgrx.dexadapt.runtime.StageNotice
import io.github.wzgrx.dexadapt.runtime.UpgradeCoordinator
import io.github.wzgrx.dexadapt.runtime.WarmSeedProvider
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.lang.reflect.Proxy
import java.nio.file.Files
import java.util.concurrent.CancellationException
import java.util.concurrent.Executor
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class IncrementalAdaptationEndToEndTest {
    private data class MView(
        override val owner: String,
        override val name: String,
        override val params: List<String> = emptyList(),
        override val returns: String = "void",
        override val flags: Int = AccessFlag.PUBLIC,
        override val strings: Set<String> = emptySet(),
        override val calls: Set<String> = emptySet(),
        override val fieldRefs: Set<String> = emptySet(),
    ) : MethodView

    private data class CView(
        override val name: String,
        override val superName: String? = "java.lang.Object",
        override val interfaces: List<String> = emptyList(),
        override val flags: Int = AccessFlag.PUBLIC,
        override val fields: List<FieldView> = emptyList(),
        override val methods: List<MethodView> = emptyList(),
    ) : ClassView

    private class FakeLookupSource(
        private val classes: List<ClassView>,
        override val dexSha256: String,
    ) : SymbolSource, CandidateLookup {
        private val byName = classes.associateBy { it.name }
        override fun classByName(name: String): ClassView? = byName[name]
        override fun methodsUsingString(s: String): List<MethodView> = classes.flatMap { it.methods }.filter { s in it.strings }
        override fun classesUsingString(s: String): List<ClassView> = classes.filter { c -> c.methods.any { s in it.strings } }
        override fun classesInPackage(packagePrefix: String): Sequence<ClassView> = classes.asSequence()
        override fun classesInExactPackage(pkg: String): Sequence<ClassView> = classes.asSequence().filter { packageOf(it.name) == pkg }
        override fun candidateClasses(q: ClassQuery, typeName: (TypeRef) -> String): Sequence<ClassView> = classes.asSequence()
        override fun contains(candidate: Resolved): Boolean? = when (candidate) {
            is Resolved.Class -> byName.containsKey(candidate.name)
            is Resolved.Method -> byName[candidate.owner]?.methods?.any {
                it.name == candidate.name && it.params == candidate.params && it.returns == candidate.returns
            } == true
            is Resolved.Field -> byName[candidate.owner]?.fields?.any {
                it.name == candidate.name && it.type == candidate.type
            } == true
        }
    }

    private fun makeMinimalCodeApk(dir: File, name: String, dexPayload: String): File {
        val apk = File(dir, name)
        ZipOutputStream(apk.outputStream()).use { z ->
            z.putNextEntry(ZipEntry("classes.dex"))
            z.write(dexPayload.toByteArray(Charsets.UTF_8))
            z.closeEntry()
        }
        val _ = apk.setLastModified(System.currentTimeMillis() - 10_000L)
        return apk
    }

    @Test
    fun upgrade12260To12280_singleSessionStagedWarmStartMatchesColdScan() {
        val dir = Files.createTempDirectory("da20-11-e2e").toFile()
        try {
            val apk12280 = makeMinimalCodeApk(dir, "host-12280.apk", "dex-12280-bytes")
            val sha12280 = io.github.wzgrx.dexadapt.resolve.DexDigest.of(apk12280)
            val id12280 = HostCodeIdentity("com.host.app", 12280L, sha12280)

            val cMain = ClassSymbol("c.main", ClassQuery(name = "com.host.Main"))
            val mHot = MethodSymbol("m.hot", MethodQuery(owner = TypeRef.Of(cMain), shape = MethodShape(strings = listOf("hot"))))
            val mRest = MethodSymbol("m.rest", MethodQuery(owner = TypeRef.Of(cMain), shape = MethodShape(strings = listOf("rest"))))
            val catalog = Catalog(listOf(cMain, mHot, mRest))
            val fp = catalog.fingerprint()

            val v12260Classes = listOf(
                CView(
                    "com.host.Main",
                    methods = listOf(
                        MView("com.host.Main", "hotFn", strings = setOf("hot")),
                        MView("com.host.Main", "restOld", strings = setOf("rest")),
                    ),
                ),
            )
            val v12280Classes = listOf(
                CView(
                    "com.host.Main",
                    methods = listOf(
                        MView("com.host.Main", "hotFn", strings = setOf("hot")),
                        MView("com.host.Main", "restNew", strings = setOf("rest")),
                    ),
                ),
            )
            val seed12260 = SymbolResolver(FakeLookupSource(v12260Classes, "1".repeat(64)), 12260L)
                .table(catalog)
                .copy(packageName = "com.host.app", catalog = fp, partial = false, staged = false)
            val expectedCold12280 = SymbolResolver(FakeLookupSource(v12280Classes, sha12280), 12280L).table(catalog)

            val savedTables = ArrayList<SymbolTable>()
            val store = object : AdaptationStore {
                override fun local(identity: HostCodeIdentity, catalog: String): SymbolTable? = null
                override fun bundled(identity: HostCodeIdentity): SymbolTable? = null
                override fun save(identity: HostCodeIdentity, table: SymbolTable) {
                    assertFalse("阶段表绝不得进入完整表持久化缓存", table.partial || table.staged == true)
                    savedTables += table
                }
            }
            val publishedStages = ArrayList<Boolean>()
            fun fakeBinder(): IBinder = Proxy.newProxyInstance(
                IBinder::class.java.classLoader,
                arrayOf(IBinder::class.java),
            ) { _, method, _ ->
                when (method.name) {
                    "isBinderAlive", "pingBinder", "unlinkToDeath" -> true
                    "hashCode" -> 1
                    "equals" -> false
                    "toString" -> "FakeIBinder"
                    else -> null
                }
            } as IBinder
            val stagePub = StageChannel.Publisher(
                executor = Executor { it.run() },
                maxTargetsPerPackage = 4,
                endpointFactory = ::fakeBinder,
                sendNotice = { _, payload ->
                    StageNotice.parse(payload)?.let { publishedStages += it.partial }
                    true
                },
            )
            stagePub.subscribe("com.host.app", fakeBinder())
            val inst = InstalledDexIdentityCache.Installation(12280L, 1_000L, listOf(apk12280))
            val idCache = InstalledDexIdentityCache(snapshot = { inst })
            val coordinator = AndroidHostAdapterCoordinator(
                identityCache = idCache,
                localStore = store,
                stagePublisher = stagePub,
            )

            val runnerInvocations = AtomicInteger(0)
            val spec = AndroidHostAdapterCoordinator.TargetSpec(
                targetId = "demo",
                packageName = "com.host.app",
                catalog = catalog,
                catalogFingerprint = fp,
                moduleVersion = "0.20.0",
                prioritySymbols = setOf("m.hot"),
            )
            val outcome = coordinator.adaptIncrementally(
                spec = spec,
                installation = inst,
                mode = AndroidHostAdapterCoordinator.Mode.CHECK,
                reason = "upgrade_12260_to_12280",
                seedProvider = WarmSeedProvider { pkg, ver, cat ->
                    if (pkg == "com.host.app" && ver == 12280L && cat == fp) seed12260 else null
                },
                scanRunner = CatalogScanRunner { _, identity, cat, priorityIds, seed, onStage, onProgress ->
                    runnerInvocations.incrementAndGet()
                    assertNotNull("应向单会话 runner 传入 12260 历史候选表", seed)
                    val src = FakeLookupSource(v12280Classes, identity.dexSha256)
                    SymbolResolver(src, identity.versionCode).tableIncrementally(
                        catalog = cat,
                        seed = seed,
                        priorityIds = priorityIds,
                        onStage = onStage,
                        onProgress = onProgress,
                    )
                },
            )

            assertEquals(UpgradeCoordinator.Outcome.SCANNED, outcome.status)
            assertEquals("单会话增量扫描仅调用 runner 1 次", 1, runnerInvocations.get())
            assertEquals("完整表仅持久化 1 次", 1, savedTables.size)
            assertEquals("应先发优先批 (partial=true) 再发完整批 (partial=false)", listOf(true, false), publishedStages)
            assertEquals(expectedCold12280.entries, outcome.table?.entries)
            assertEquals(id12280.dexSha256, outcome.table?.dexSha256)
            assertEquals("最后使用者退出后必须释放包锁槽位", 0, coordinator.activePackageLockCountForTest())
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun wrongPackageOrDexBeforeStamp_rejected() {
        val dir = Files.createTempDirectory("da20-08-coord").toFile()
        try {
            val apk = makeMinimalCodeApk(dir, "host.apk", "dex-payload-1")
            val inst = InstalledDexIdentityCache.Installation(100L, 1_000L, listOf(apk))
            val catalog = Catalog(listOf(ClassSymbol("c.1", ClassQuery(name = "a.A"))))
            val fp = catalog.fingerprint()
            val saved = AtomicInteger(0)
            val coordinator = AndroidHostAdapterCoordinator(
                identityCache = InstalledDexIdentityCache(snapshot = { inst }),
                localStore = object : AdaptationStore {
                    override fun local(identity: HostCodeIdentity, catalog: String): SymbolTable? = null
                    override fun bundled(identity: HostCodeIdentity): SymbolTable? = null
                    override fun save(identity: HostCodeIdentity, table: SymbolTable) {
                        saved.incrementAndGet()
                    }
                },
            )
            val spec = AndroidHostAdapterCoordinator.TargetSpec("t", "com.expected.pkg", catalog, fp, "0.20.0")
            val outcome = coordinator.adaptIncrementally(
                spec = spec,
                installation = inst,
                mode = AndroidHostAdapterCoordinator.Mode.FORCE,
                reason = "bad_pkg",
                seedProvider = null,
                scanRunner = CatalogScanRunner { _, id, _, _, _, _, _ ->
                    // 故意返回错误包名：必须在盖章前被拒绝，绝不得被 copy() 覆写后落盘
                    SymbolTable(
                        versionCode = id.versionCode,
                        dexSha256 = id.dexSha256,
                        entries = mapOf("c.1" to Resolved.Class("a.A")),
                        packageName = "com.wrong.pkg",
                    )
                },
            )
            assertEquals(UpgradeCoordinator.Outcome.FAILED, outcome.status)
            assertEquals(0, saved.get())
            assertEquals(0, coordinator.activePackageLockCountForTest())
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun runnerReturnsStagedPartialOrIncompleteCatalogCoverage_rejectedWithZeroCacheWrite() {
        val dir = Files.createTempDirectory("da20-11-b2p101").toFile()
        try {
            val apk = makeMinimalCodeApk(dir, "host.apk", "dex-b2p101")
            val inst = InstalledDexIdentityCache.Installation(300L, 1_000L, listOf(apk))
            val cA = ClassSymbol("c.a", ClassQuery(name = "a.A"))
            val cB = ClassSymbol("c.b", ClassQuery(name = "a.B"))
            val cInternal = ClassSymbol("c.internal", ClassQuery(name = "a.Internal")).internal()
            val catalog = Catalog(listOf(cA, cB, cInternal))
            val fp = catalog.fingerprint()
            val saved = AtomicInteger(0)
            val coordinator = AndroidHostAdapterCoordinator(
                identityCache = InstalledDexIdentityCache(snapshot = { inst }),
                localStore = object : AdaptationStore {
                    override fun local(identity: HostCodeIdentity, catalog: String): SymbolTable? = null
                    override fun bundled(identity: HostCodeIdentity): SymbolTable? = null
                    override fun save(identity: HostCodeIdentity, table: SymbolTable) {
                        saved.incrementAndGet()
                    }
                },
            )
            val spec = AndroidHostAdapterCoordinator.TargetSpec("t", "com.host.b2p101", catalog, fp, "0.20.0", prioritySymbols = setOf("c.a"))

            // 1. runner 直接返回 partial=true, staged=true 的阶段表作为最终结果：必须拒绝且零完整缓存写入
            val stagedReturn = coordinator.adaptIncrementally(
                spec = spec,
                installation = inst,
                mode = AndroidHostAdapterCoordinator.Mode.FORCE,
                reason = "staged_as_full",
                seedProvider = null,
                scanRunner = CatalogScanRunner { _, id, _, _, _, _, _ ->
                    SymbolTable(
                        versionCode = id.versionCode,
                        dexSha256 = id.dexSha256,
                        entries = mapOf("c.a" to Resolved.Class("a.A"), "c.b" to Resolved.Class("a.B")),
                        partial = true,
                        staged = true,
                    )
                },
            )
            assertEquals(UpgradeCoordinator.Outcome.FAILED, stagedReturn.status)
            assertEquals("runner 返回阶段表作为最终结果绝不可写入完整缓存", 0, saved.get())

            // 2. runner 返回标记完整但遗漏非优先公开符号 c.b 的表：必须拒绝且零完整缓存写入
            val missingCoverage = coordinator.adaptIncrementally(
                spec = spec,
                installation = inst,
                mode = AndroidHostAdapterCoordinator.Mode.FORCE,
                reason = "incomplete_coverage",
                seedProvider = null,
                scanRunner = CatalogScanRunner { _, id, _, _, _, _, _ ->
                    SymbolTable(
                        versionCode = id.versionCode,
                        dexSha256 = id.dexSha256,
                        entries = mapOf("c.a" to Resolved.Class("a.A")),
                        partial = false,
                        staged = false,
                    )
                },
            )
            assertEquals(UpgradeCoordinator.Outcome.FAILED, missingCoverage.status)
            assertEquals("遗漏目录公开符号的表绝不可污染完整缓存", 0, saved.get())

            // 3. 覆盖全部公开符号（c.a resolved, c.b absent）且排除内部符号 c.internal：应正常提交
            val validFull = coordinator.adaptIncrementally(
                spec = spec,
                installation = inst,
                mode = AndroidHostAdapterCoordinator.Mode.FORCE,
                reason = "valid_full",
                seedProvider = null,
                scanRunner = CatalogScanRunner { _, id, _, _, _, _, _ ->
                    SymbolTable(
                        versionCode = id.versionCode,
                        dexSha256 = id.dexSha256,
                        entries = mapOf("c.a" to Resolved.Class("a.A")),
                        absent = listOf("c.b"),
                        partial = false,
                        staged = false,
                    )
                },
            )
            assertEquals(UpgradeCoordinator.Outcome.SCANNED, validFull.status)
            assertEquals(1, saved.get())
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun stageRemoteSuccessThenPublishCancelledOrInterrupted_cleansUpRemoteStagedTable() {
        val dir = Files.createTempDirectory("da20-11-b2p102").toFile()
        try {
            val apk = makeMinimalCodeApk(dir, "host.apk", "dex-b2p102")
            val inst = InstalledDexIdentityCache.Installation(400L, 1_000L, listOf(apk))
            val cA = ClassSymbol("c.a", ClassQuery(name = "a.A"))
            val cB = ClassSymbol("c.b", ClassQuery(name = "a.B"))
            val catalog = Catalog(listOf(cA, cB))
            val fp = catalog.fingerprint()
            val spec = AndroidHostAdapterCoordinator.TargetSpec("t", "com.host.b2p102", catalog, fp, "0.20.0", prioritySymbols = setOf("c.a"))

            fun fakeBinder(): IBinder = Proxy.newProxyInstance(
                IBinder::class.java.classLoader,
                arrayOf(IBinder::class.java),
            ) { _, method, _ ->
                when (method.name) {
                    "isBinderAlive", "pingBinder", "unlinkToDeath" -> true
                    "hashCode" -> 1
                    "equals" -> false
                    "toString" -> "FakeIBinder"
                    else -> null
                }
            } as IBinder

            for (useInterrupt in listOf(false, true)) {
                val remoteFiles = LinkedHashMap<String, String>()
                val remote = RemoteFileTableChannel(
                    object : RemoteFileTableChannel.Backend {
                        override fun listFiles(): List<String> = remoteFiles.keys.toList()
                        override fun readText(name: String): String? = remoteFiles[name]
                        override fun writeText(name: String, text: String): Boolean {
                            remoteFiles[name] = text
                            return true
                        }
                        override fun delete(name: String): Boolean = remoteFiles.remove(name) != null
                    },
                )
                val pub = StageChannel.Publisher(
                    executor = Executor { it.run() },
                    maxTargetsPerPackage = 4,
                    endpointFactory = ::fakeBinder,
                    sendNotice = { _, _ ->
                        if (useInterrupt) {
                            throw InterruptedException("stage-publish-interrupted")
                        } else {
                            throw CancellationException("stage-publish-cancelled")
                        }
                    },
                )
                pub.subscribe(spec.packageName, fakeBinder())
                val coordinator = AndroidHostAdapterCoordinator(
                    identityCache = InstalledDexIdentityCache(snapshot = { inst }),
                    localStore = object : AdaptationStore {
                        override fun local(identity: HostCodeIdentity, catalog: String): SymbolTable? = null
                        override fun bundled(identity: HostCodeIdentity): SymbolTable? = null
                        override fun save(identity: HostCodeIdentity, table: SymbolTable) {}
                    },
                    remoteChannel = remote,
                    stagePublisher = pub,
                )
                try {
                    val _ = coordinator.adaptIncrementally(
                        spec = spec,
                        installation = inst,
                        mode = AndroidHostAdapterCoordinator.Mode.FORCE,
                        reason = "stage_cancel",
                        seedProvider = null,
                        scanRunner = CatalogScanRunner { _, id, _, _, _, onStage, _ ->
                            onStage(
                                SymbolTable(
                                    versionCode = id.versionCode,
                                    dexSha256 = id.dexSha256,
                                    entries = mapOf("c.a" to Resolved.Class("a.A")),
                                    partial = true,
                                    staged = true,
                                ),
                            )
                            SymbolTable(
                                versionCode = id.versionCode,
                                dexSha256 = id.dexSha256,
                                entries = mapOf("c.a" to Resolved.Class("a.A"), "c.b" to Resolved.Class("a.B")),
                            )
                        },
                    )
                    throw AssertionError("阶段广播取消/中断必须传播")
                } catch (_: CancellationException) {
                    assertFalse(useInterrupt)
                } catch (_: InterruptedException) {
                    assertTrue(useInterrupt)
                    assertTrue("中断收尾后必须恢复线程中断位", Thread.interrupted())
                }
                assertTrue("远端阶段表已写入后广播取消/中断，取消收尾必须清理远端残留阶段表", remoteFiles.isEmpty())
            }
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun fullCommitRemoteSyncOrStagePublishCancelled_cleansOrPreservesAccordingToCommitState() {
        val dir = Files.createTempDirectory("da20-11-b2p103").toFile()
        try {
            val apk = makeMinimalCodeApk(dir, "host.apk", "dex-b2p103")
            val inst = InstalledDexIdentityCache.Installation(500L, 1_000L, listOf(apk))
            val cA = ClassSymbol("c.a", ClassQuery(name = "a.A"))
            val cB = ClassSymbol("c.b", ClassQuery(name = "a.B"))
            val catalog = Catalog(listOf(cA, cB))
            val fp = catalog.fingerprint()
            val spec = AndroidHostAdapterCoordinator.TargetSpec("t", "com.host.b2p103", catalog, fp, "0.20.0", prioritySymbols = setOf("c.a"))

            fun fakeBinder(): IBinder = Proxy.newProxyInstance(
                IBinder::class.java.classLoader,
                arrayOf(IBinder::class.java),
            ) { _, method, _ ->
                when (method.name) {
                    "isBinderAlive", "pingBinder", "unlinkToDeath" -> true
                    "hashCode" -> 1
                    "equals" -> false
                    "toString" -> "FakeIBinder"
                    else -> null
                }
            } as IBinder

            // 1. 本地完整表已保存，随后完整远端同步被取消：必须清理远端残留阶段表并清除滞留 partial=true 通知
            run {
                val remoteFiles = LinkedHashMap<String, String>()
                val writeCalls = AtomicInteger(0)
                val remote = RemoteFileTableChannel(
                    object : RemoteFileTableChannel.Backend {
                        override fun listFiles(): List<String> = remoteFiles.keys.toList()
                        override fun readText(name: String): String? = remoteFiles[name]
                        override fun writeText(name: String, text: String): Boolean {
                            if (writeCalls.incrementAndGet() == 2) {
                                throw CancellationException("full-remote-sync-cancelled")
                            }
                            remoteFiles[name] = text
                            return true
                        }
                        override fun delete(name: String): Boolean = remoteFiles.remove(name) != null
                    },
                )
                val notices = ArrayList<StageNotice>()
                val pub = StageChannel.Publisher(
                    executor = Executor { it.run() },
                    maxTargetsPerPackage = 4,
                    endpointFactory = ::fakeBinder,
                    sendNotice = { _, payload ->
                        StageNotice.parse(payload)?.let(notices::add)
                        true
                    },
                )
                pub.subscribe(spec.packageName, fakeBinder())
                val localSaved = AtomicBoolean(false)
                val coordinator = AndroidHostAdapterCoordinator(
                    identityCache = InstalledDexIdentityCache(snapshot = { inst }),
                    localStore = object : AdaptationStore {
                        override fun local(identity: HostCodeIdentity, catalog: String): SymbolTable? = null
                        override fun bundled(identity: HostCodeIdentity): SymbolTable? = null
                        override fun save(identity: HostCodeIdentity, table: SymbolTable) {
                            localSaved.set(true)
                        }
                    },
                    remoteChannel = remote,
                    stagePublisher = pub,
                )
                try {
                    val _ = coordinator.adaptIncrementally(
                        spec = spec,
                        installation = inst,
                        mode = AndroidHostAdapterCoordinator.Mode.FORCE,
                        reason = "full_remote_cancel",
                        seedProvider = null,
                        scanRunner = CatalogScanRunner { _, id, _, _, _, onStage, _ ->
                            onStage(
                                SymbolTable(
                                    versionCode = id.versionCode,
                                    dexSha256 = id.dexSha256,
                                    entries = mapOf("c.a" to Resolved.Class("a.A")),
                                    partial = true,
                                    staged = true,
                                ),
                            )
                            SymbolTable(
                                versionCode = id.versionCode,
                                dexSha256 = id.dexSha256,
                                entries = mapOf("c.a" to Resolved.Class("a.A"), "c.b" to Resolved.Class("a.B")),
                            )
                        },
                    )
                    throw AssertionError("完整远端同步取消必须向上传播")
                } catch (_: CancellationException) {
                }
                assertTrue(localSaved.get())
                assertTrue("完整远端同步取消时必须清理远端残留阶段表", remoteFiles.isEmpty())
                notices.clear()
                pub.subscribe(spec.packageName, fakeBinder())
                assertTrue("完整远端同步取消后不得滞留 partial=true 阶段通知", notices.isEmpty())
            }

            // 2. 本地与远端完整表均已提交，仅最终阶段广播被取消：绝不误删已覆盖的远端完整表，同时清除滞留 partial=true 通知
            run {
                val remoteFiles = LinkedHashMap<String, String>()
                val remote = RemoteFileTableChannel(
                    object : RemoteFileTableChannel.Backend {
                        override fun listFiles(): List<String> = remoteFiles.keys.toList()
                        override fun readText(name: String): String? = remoteFiles[name]
                        override fun writeText(name: String, text: String): Boolean {
                            remoteFiles[name] = text
                            return true
                        }
                        override fun delete(name: String): Boolean = remoteFiles.remove(name) != null
                    },
                )
                val noticeCalls = AtomicInteger(0)
                val notices = ArrayList<StageNotice>()
                val pub = StageChannel.Publisher(
                    executor = Executor { it.run() },
                    maxTargetsPerPackage = 4,
                    endpointFactory = ::fakeBinder,
                    sendNotice = { _, payload ->
                        if (noticeCalls.incrementAndGet() == 2) {
                            throw CancellationException("final-stage-publish-cancelled")
                        }
                        StageNotice.parse(payload)?.let(notices::add)
                        true
                    },
                )
                pub.subscribe(spec.packageName, fakeBinder())
                val idCache = InstalledDexIdentityCache(snapshot = { inst })
                val identity = checkNotNull(idCache.current(spec.packageName))
                val coordinator = AndroidHostAdapterCoordinator(
                    identityCache = idCache,
                    localStore = object : AdaptationStore {
                        override fun local(identity: HostCodeIdentity, catalog: String): SymbolTable? = null
                        override fun bundled(identity: HostCodeIdentity): SymbolTable? = null
                        override fun save(identity: HostCodeIdentity, table: SymbolTable) {}
                    },
                    remoteChannel = remote,
                    stagePublisher = pub,
                )
                try {
                    val _ = coordinator.adaptIncrementally(
                        spec = spec,
                        installation = inst,
                        mode = AndroidHostAdapterCoordinator.Mode.FORCE,
                        reason = "final_publish_cancel",
                        seedProvider = null,
                        scanRunner = CatalogScanRunner { _, id, _, _, _, onStage, _ ->
                            onStage(
                                SymbolTable(
                                    versionCode = id.versionCode,
                                    dexSha256 = id.dexSha256,
                                    entries = mapOf("c.a" to Resolved.Class("a.A")),
                                    partial = true,
                                    staged = true,
                                ),
                            )
                            SymbolTable(
                                versionCode = id.versionCode,
                                dexSha256 = id.dexSha256,
                                entries = mapOf("c.a" to Resolved.Class("a.A"), "c.b" to Resolved.Class("a.B")),
                            )
                        },
                    )
                    throw AssertionError("最终阶段广播取消必须向上传播")
                } catch (_: CancellationException) {
                }
                val persistedRemote = remote.readVerifiedTable(identity, fp, allowStagedPartial = false)
                assertNotNull("远端完整表已成功提交后，广播取消绝不得误删完整表", persistedRemote)
                assertEquals(Resolved.Class("a.B"), persistedRemote?.entries?.get("c.b"))
                notices.clear()
                pub.subscribe(spec.packageName, fakeBinder())
                assertTrue("取消后不得保留过期的 partial=true 阶段缓存", notices.isEmpty())
            }
        } finally {
            dir.deleteRecursively()
        }
    }
}
