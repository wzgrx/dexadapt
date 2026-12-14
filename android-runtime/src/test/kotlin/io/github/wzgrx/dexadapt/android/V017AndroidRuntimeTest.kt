package io.github.wzgrx.dexadapt.android

import io.github.wzgrx.dexadapt.Catalog
import io.github.wzgrx.dexadapt.ClassQuery
import io.github.wzgrx.dexadapt.ClassSymbol
import io.github.wzgrx.dexadapt.Contract
import io.github.wzgrx.dexadapt.Hex
import io.github.wzgrx.dexadapt.Resolved
import io.github.wzgrx.dexadapt.SymbolTable
import io.github.wzgrx.dexadapt.ValueRule
import io.github.wzgrx.dexadapt.audit.AuditPolicy
import io.github.wzgrx.dexadapt.audit.AuditVerdict
import io.github.wzgrx.dexadapt.resolve.DexDigest
import io.github.wzgrx.dexadapt.runtime.ContractMonitor
import io.github.wzgrx.dexadapt.runtime.HostCodeIdentity
import io.github.wzgrx.dexadapt.runtime.RecoveryOutbox
import io.github.wzgrx.dexadapt.runtime.RecoveryReceipt
import io.github.wzgrx.dexadapt.runtime.StageNotice
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.security.MessageDigest
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class V017AndroidRuntimeTest {
    @get:Rule
    val temp = TemporaryFolder()

    @Before
    fun resetDigestChannel() {
        DigestChannel.clearAttemptsForTest()
        DigestChannel.setExecutor(null)
    }

    @Test
    fun `StageChannel multi-process TargetRegistry isolates endpoints, deduplicates, caps at 16, and uses neutral thread names`() {
        val deathHooks = HashMap<Any, () -> Unit>()
        val detached = ArrayList<Any>()
        val registry = StageChannel.TargetRegistry<Any>(
            maxPerPackage = 16,
            onAttach = { ep, onDeath -> deathHooks[ep] = onDeath },
            onDetach = { ep -> detached += ep },
        )

        val mainProc = Any()
        val webProc = Any()
        val playerProc = Any()
        registry.subscribe("com.host", mainProc)
        registry.subscribe("com.host", mainProc) // 同 binder 去重
        registry.subscribe("com.host", webProc)
        registry.subscribe("com.host", playerProc)
        assertEquals(3, registry.count("com.host"))

        // 单个子进程死亡或发送异常仅摘除自己，绝不连坐主进程
        deathHooks.getValue(webProc).invoke()
        assertEquals(listOf(mainProc, playerProc), registry.endpointsOf("com.host"))
        assertEquals(listOf(webProc), detached)

        // 单包上限 16：继续注入超过上限时自动淘汰最旧端点
        repeat(20) { registry.subscribe("com.host", Any()) }
        assertEquals(16, registry.count("com.host"))

        // 线程名必须 <= 15 字节且不含敏感特征词
        val stageThread = StageChannel.defaultThreadName()
        val digestThread = DigestChannel.defaultThreadName()
        val dexThread = DynamicDexAdapter.defaultThreadName()
        val clientThread = HostRuntimeAdapterClient.defaultThreadName()
        for (name in listOf(stageThread, digestThread, dexThread, clientThread)) {
            assertTrue("thread name too long: $name", name.toByteArray(Charsets.UTF_8).size <= 15)
            val lower = name.lowercase()
            assertFalse("non-neutral name: $name", "adapt" in lower || "xposed" in lower || "hook" in lower)
        }
    }

    @Test
    fun `DigestChannel coalesces concurrent requests via single-flight and bounds attempted map`() {
        val ticket = "identity-ticket-v1-${"2".repeat(64)}.json"
        val rpcCount = AtomicInteger(0)
        val started = CountDownLatch(1)
        val release = CountDownLatch(1)
        val statuses = java.util.Collections.synchronizedList(ArrayList<String>())
        val pool = Executors.newFixedThreadPool(8)
        try {
            val futures = (1..6).map {
                pool.submit<String?> {
                    DigestChannel.executeSingleFlight(
                        name = ticket,
                        nowMs = 10_000L,
                        timeoutMs = 5_000L,
                        observe = { statuses += it },
                    ) {
                        rpcCount.incrementAndGet()
                        started.countDown()
                        check(release.await(5, TimeUnit.SECONDS))
                        """{"ok":true}"""
                    }
                }
            }
            assertTrue(started.await(5, TimeUnit.SECONDS))
            Thread.sleep(60)
            release.countDown()
            val results = futures.map { it.get(5, TimeUnit.SECONDS) }
            assertEquals(1, rpcCount.get())
            assertTrue(results.all { it == """{"ok":true}""" })
            assertTrue("coalesced" in statuses)
            assertFalse("queue_full" in statuses)
        } finally {
            release.countDown()
            pool.shutdownNow()
        }

        // attempted 有界淘汰校验
        for (i in 0 until 400) {
            val name = "identity-ticket-v1-%064x.json".format(i)
            val _ = DigestChannel.tryAcquireAttemptSlot(name, 100_000L + i * 100L)
        }
        assertTrue(DigestChannel.attemptedSizeForTest() <= DigestChannel.MAX_ATTEMPTED_ENTRIES)
    }

    @Test
    fun `SafeNativeLibraryLoader extracts verified so with UID and 0400 checks and reuses cache`() {
        val soPayload = ByteArray(1024) { (it * 31).toByte() }
        val expectedSha = Hex.of(MessageDigest.getInstance("SHA-256").digest(soPayload))
        val moduleApk = temp.newFile("module.apk")
        ZipOutputStream(moduleApk.outputStream()).use { z ->
            z.putNextEntry(ZipEntry("lib/arm64-v8a/libdemo.so"))
            z.write(soPayload)
            z.closeEntry()
        }

        val loadedPaths = ArrayList<String>()
        val chmodCalls = ArrayList<String>()
        var owned = true
        val fakeOs = object : SafeNativeLibraryLoader.OsOps {
            override fun myUid(): Int = 10123
            override fun verifyOwnedNonSymlink(path: File, expectedUid: Int): Boolean = owned && expectedUid == 10123
            override fun setReadOnly0400(path: File) {
                chmodCalls += path.name
            }
        }
        val loader = SafeNativeLibraryLoader(
            codeCacheDir = temp.newFolder("code_cache"),
            osOps = fakeOs,
            systemLoadLibrary = { throw UnsatisfiedLinkError("not in default path") },
            systemLoadPath = { loadedPaths += it },
            supportedAbis = { listOf("arm64-v8a") },
        )

        val first = loader.load("demo", apkFiles = listOf(moduleApk), expectedSha256 = expectedSha)
        assertFalse(first.usedSystemLoadLibrary)
        assertFalse(first.extractedFromCache)
        assertEquals("arm64-v8a", first.abi)
        assertEquals(expectedSha, first.sha256)
        assertNotNull(first.loadedPath)
        assertTrue(chmodCalls.isNotEmpty())

        // 第二次命中已核验缓存，不再重复解压
        val second = loader.load("demo", apkFiles = listOf(moduleApk), expectedSha256 = expectedSha)
        assertTrue(second.extractedFromCache)
        assertEquals(first.loadedPath, second.loadedPath)
        assertEquals(2, loadedPaths.size)

        // 篡改期望 SHA-256 或 UID 校验失败必须阻断
        assertThrows(SecurityException::class.java) {
            val _ = loader.load("demo", apkFiles = listOf(moduleApk), expectedSha256 = "0".repeat(64))
        }
        owned = false
        assertThrows(SecurityException::class.java) {
            val _ = loader.load("demo", apkFiles = listOf(moduleApk), expectedSha256 = expectedSha)
        }
    }

    @Test
    fun `DynamicDexAdapter polls in two phases, resolves delayed targets, and cancels cleanly`() {
        val scheduler = Executors.newSingleThreadScheduledExecutor()
        val adapter = DynamicDexAdapter(
            scheduler = scheduler,
            policy = DynamicDexAdapter.RetryPolicy(fastRounds = 2, fastDelayMs = 15L, slowRounds = 3, slowDelayMs = 25L),
            ownsScheduler = true,
        )
        try {
            val probeCalls = AtomicInteger(0)
            val readyLatch = CountDownLatch(1)
            var resolvedValue: String? = null
            val handle = adapter.watch(
                tag = "delayed-cls",
                probe = { if (probeCalls.incrementAndGet() >= 4) "loaded.Target" else null },
                onReady = { v -> resolvedValue = v; readyLatch.countDown() },
            )
            assertTrue(readyLatch.await(3, TimeUnit.SECONDS))
            assertEquals("loaded.Target", resolvedValue)
            assertEquals(4, probeCalls.get())
            handle.close()

            // 超时回调验证
            val timeoutLatch = CountDownLatch(1)
            val h2 = adapter.watch(
                tag = "never-found",
                overridePolicy = DynamicDexAdapter.RetryPolicy(fastRounds = 1, fastDelayMs = 5L, slowRounds = 1, slowDelayMs = 5L),
                probe = { null },
                onReady = {},
                onTimeout = { timeoutLatch.countDown() },
            )
            assertTrue(timeoutLatch.await(3, TimeUnit.SECONDS))
            h2.close()
        } finally {
            adapter.close()
        }
    }

    @Test
    fun `FileContractStore persists and prunes ContractMonitor verdicts atomically`() {
        val dir = temp.newFolder("contracts")
        val store = FileContractStore(dir, maxEntries = 2)
        val contract = Contract(minCalls = 1, returns = ValueRule.NotNull)
        val monitor = ContractMonitor(mapOf("m.a" to contract), "table-1", { null }, store = store)
        assertEquals(ContractMonitor.Verdict.PASSED, monitor.record("m.a", null, emptyList(), "ok", false))

        val reloaded = ContractMonitor(mapOf("m.a" to contract), "table-1", { null }, store = store)
        assertEquals(ContractMonitor.Verdict.PASSED, reloaded.verdict("m.a"))

        // 触发淘汰上限 maxEntries = 2
        store.save("k-1", mapOf("a" to "passed"))
        Thread.sleep(15)
        store.save("k-2", mapOf("a" to "passed"))
        Thread.sleep(15)
        store.save("k-3", mapOf("a" to "passed"))
        val files = dir.listFiles { f -> f.isFile && f.name.endsWith(".json") }.orEmpty()
        assertEquals(2, files.size)
    }

    @Test
    fun `RemoteFileTableChannel syncs, skips equivalent writes, cleans stale scope, and verifies identity`() {
        val mem = ConcurrentHashMap<String, String>()
        val writes = AtomicInteger(0)
        val backend = object : RemoteFileTableChannel.Backend {
            override fun listFiles(): List<String> = mem.keys.toList()
            override fun readText(name: String): String? = mem[name]
            override fun writeText(name: String, text: String): Boolean {
                writes.incrementAndGet()
                mem[name] = text
                return true
            }
            override fun delete(name: String): Boolean = mem.remove(name) != null
        }
        val channel = RemoteFileTableChannel(backend)
        val id = HostCodeIdentity("com.target.app", 200, "a".repeat(64))
        val table = SymbolTable(
            versionCode = 200,
            dexSha256 = id.dexSha256,
            entries = mapOf("s1" to Resolved.Class("a.B")),
            catalog = "cat-v17",
            packageName = id.packageName,
            staged = false,
        )

        // 预先放置同包同渠道旧版表与另一包的表
        val oldSameScope = RemoteFileTableChannel.fileNameFor("com.target.app", 199, "cn")
        val otherPkg = RemoteFileTableChannel.fileNameFor("com.other.app", 199, "cn")
        mem[oldSameScope] = "{}"
        mem[otherPkg] = "{}"

        val first = channel.syncTable(id, table, channel = "cn")
        assertTrue(first.written)
        assertFalse(first.skippedEquivalent)
        assertEquals(listOf(oldSameScope), first.deletedStale)
        assertTrue(mem.containsKey(otherPkg))

        // 等价内容再次同步跳过冗余写入
        val second = channel.syncTable(id, table.copy(generatedAt = 9999L), channel = "cn")
        assertFalse(second.written)
        assertTrue(second.skippedEquivalent)
        assertEquals(1, writes.get())

        // 核验读取成功，错误目录或未完成分阶段部分表被拒绝
        assertEquals(table.entries, channel.readVerifiedTable(id, "cat-v17", "cn")?.entries)
        assertNull(channel.readVerifiedTable(id, "other-cat", "cn"))

        val partialTable = table.copy(partial = true, staged = true, recoveryToken = "tok-p")
        val _ = channel.syncTable(id, partialTable, channel = "play")
        assertNull(channel.readVerifiedTable(id, "cat-v17", "play", allowStagedPartial = false))
        assertNotNull(channel.readVerifiedTable(id, "cat-v17", "play", allowStagedPartial = true))

        // 回归：默认空渠道清理旧表绝不得误删同包具名渠道（如 play / cn）的活跃表
        val oldDefault = RemoteFileTableChannel.fileNameFor("com.target.app", 198, "")
        val playFile = RemoteFileTableChannel.fileNameFor("com.target.app", 200, "play")
        val cnFile = RemoteFileTableChannel.fileNameFor("com.target.app", 200, "cn")
        mem[oldDefault] = "{}"
        val defaultSync = channel.syncTable(id, table, channel = "")
        assertEquals(listOf(oldDefault), defaultSync.deletedStale)
        assertTrue("default cleanup must preserve play channel", mem.containsKey(playFile))
        assertTrue("default cleanup must preserve cn channel", mem.containsKey(cnFile))
    }

    @Test
    fun `DigestChannel timeout does not poison coalesced waiter and StageChannel rejects dead attach cleanly`() {
        val ticket = "identity-ticket-v1-${"9".repeat(64)}.json"
        val started = CountDownLatch(1)
        val release = CountDownLatch(1)
        val pool = Executors.newFixedThreadPool(4)
        try {
            // 调用方 1 短超时（60ms）先放弃，调用方 2 合并等待更长超时（3000ms）仍应拿到有效结果而非 CancellationException
            val f1 = pool.submit<String?> {
                DigestChannel.executeSingleFlight(name = ticket, nowMs = 50_000L, timeoutMs = 60L) {
                    started.countDown()
                    check(release.await(3, TimeUnit.SECONDS))
                    """{"ticket":"ok"}"""
                }
            }
            assertTrue(started.await(3, TimeUnit.SECONDS))
            val f2 = pool.submit<String?> {
                DigestChannel.executeSingleFlight(name = ticket, nowMs = 50_010L, timeoutMs = 3_000L) {
                    error("coalesced waiter should not invoke fetch")
                }
            }
            assertNull(f1.get(3, TimeUnit.SECONDS))
            release.countDown()
            assertEquals("""{"ticket":"ok"}""", f2.get(3, TimeUnit.SECONDS))
        } finally {
            release.countDown()
            pool.shutdownNow()
        }

        // 自定义 Executor 抛出非 RejectedExecutionException 时，inFlight 必须干净清理不卡死后续调用
        val ticket2 = "identity-ticket-v1-${"8".repeat(64)}.json"
        DigestChannel.setExecutor { throw IllegalStateException("broken executor") }
        assertNull(DigestChannel.executeSingleFlight(name = ticket2, nowMs = 60_000L, timeoutMs = 500L) { "never" })
        DigestChannel.setExecutor(null)
        assertEquals("""{"ok":1}""", DigestChannel.executeSingleFlight(name = ticket2, nowMs = 70_000L, timeoutMs = 2_000L) { """{"ok":1}""" })

        // StageChannel.TargetRegistry：onAttach 抛出异常（模拟 DeadObjectException）时安全拒绝并回调 onDetach
        val detached = ArrayList<Any>()
        val registry = StageChannel.TargetRegistry<Any>(
            onAttach = { _, _ -> throw RuntimeException("dead binder") },
            onDetach = { detached += it },
        )
        val dead = Any()
        registry.subscribe("com.dead", dead)
        assertEquals(0, registry.count("com.dead"))
        assertEquals(listOf(dead), detached)
    }

    @Test
    fun `HostRuntimeAdapterClient buffers early StageNotice during subscribe without dropping`() {
        val scheduler = Executors.newSingleThreadScheduledExecutor()
        val id = HostCodeIdentity("com.early", 77, "d".repeat(64))
        val received = CountDownLatch(1)
        val notices = java.util.Collections.synchronizedList(ArrayList<StageNotice>())
        val transport = object : HostRuntimeAdapterClient.Transport {
            override fun subscribe(
                onNotice: (StageNotice) -> Unit,
                onDisconnected: () -> Unit,
            ): HostRuntimeAdapterClient.Subscription {
                // 模拟 Binder 在 subscribe 返回前同步推送首条 StageNotice
                onNotice(StageNotice("ep-sync", 1, id.packageName, id.versionCode, id.dexSha256, "cat-early", false, 1L))
                return HostRuntimeAdapterClient.Subscription("ep-sync")
            }

            override fun sendReceipt(message: RecoveryOutbox.Message): RecoveryOutbox.Reply = RecoveryOutbox.Reply.ACCEPTED
        }
        val client = HostRuntimeAdapterClient(
            identity = id,
            catalog = "cat-early",
            transport = transport,
            onStageReady = {
                notices += it
                received.countDown()
            },
            scheduler = scheduler,
            ownsScheduler = true,
        )
        try {
            client.start()
            assertTrue("early notice during subscribe must not be dropped", received.await(3, TimeUnit.SECONDS))
            assertEquals(1, notices.size)
        } finally {
            client.close()
        }
    }

    @Test
    fun `IsolatedScanPolicy and PreFlightScanner guard UID, process, cluster, and codeSnapshot`() {
        assertTrue(IsolatedScanPolicy.evaluate(10086, 10086, "io.mod:adapter", "io.mod").allowed)
        assertFalse(IsolatedScanPolicy.evaluate(10087, 10086, "io.mod:adapter", "io.mod").allowed)
        assertFalse(IsolatedScanPolicy.evaluate(10086, 10086, "io.mod", "io.mod").allowed)
        assertFalse(IsolatedScanPolicy.evaluate(10086, 10086, "com.host.app", "io.mod").allowed)
        assertThrows(SecurityException::class.java) {
            IsolatedScanPolicy.requireAdmitted(10086, 10086, "com.host.app", "io.mod")
        }

        val baseApk = temp.newFile("base.apk")
        ZipOutputStream(baseApk.outputStream()).use { z ->
            z.putNextEntry(ZipEntry("classes.dex"))
            z.write("dex-payload-1".toByteArray())
            z.closeEntry()
        }
        val splitApk = temp.newFile("split_feat.apk")
        ZipOutputStream(splitApk.outputStream()).use { z ->
            z.putNextEntry(ZipEntry("classes.dex"))
            z.write("dex-payload-2".toByteArray())
            z.closeEntry()
        }

        // 混入不同包名时拒绝整簇
        assertThrows(SecurityException::class.java) {
            val _ = PreFlightScanner.orderedCluster(listOf(baseApk, splitApk)) { f ->
                PreFlightScanner.ArchiveIdentity(f, if (f == baseApk) "com.a" else "com.b", 10L)
            }
        }

        val ordered = PreFlightScanner.orderedCluster(listOf(splitApk, baseApk))
        assertEquals(listOf(baseApk, splitApk), ordered)
        val snap = PreFlightScanner.codeSnapshot(ordered)
        assertEquals(DexDigest.of(ordered), snap.dexSha256)
        assertEquals(2, snap.dexEntries.size)

        // 超 DEX 字节上限时拒绝
        assertThrows(SecurityException::class.java) {
            val _ = PreFlightScanner.codeSnapshot(ordered, maxDexBytes = 10L)
        }

        val sym = ClassSymbol("core.entry", ClassQuery(name = "com.demo.Entry"))
        val catalog = Catalog(listOf(sym))
        val safeReport = PreFlightScanner.preFlight(
            apks = ordered,
            catalog = catalog,
            label = "Demo 1.0",
            buildId = "CN_10",
            channel = "cn",
            packageName = "com.demo",
            versionName = "1.0",
            policy = AuditPolicy(criticalPrefixes = listOf("core.")),
        ) { s ->
            SymbolTable(10, s.dexSha256, mapOf("core.entry" to Resolved.Class("com.demo.Entry")), packageName = "com.demo")
        }
        assertEquals(AuditVerdict.SAFE_UPGRADE, safeReport.verdict)

        val holdReport = PreFlightScanner.preFlight(
            apks = ordered,
            catalog = catalog,
            label = "Demo 1.0",
            buildId = "CN_10",
            channel = "cn",
            packageName = "com.demo",
            versionName = "1.0",
            policy = AuditPolicy(criticalPrefixes = listOf("core.")),
        ) { s ->
            SymbolTable(10, s.dexSha256, emptyMap(), missing = mapOf("core.entry" to "no match"), packageName = "com.demo")
        }
        assertEquals(AuditVerdict.HOLD_UPGRADE, holdReport.verdict)
    }

    @Test
    fun `HostRuntimeAdapterClient handles reconnect backoff and RecoveryOutbox token renewal`() {
        val scheduler = Executors.newSingleThreadScheduledExecutor()
        val id = HostCodeIdentity("com.host", 50, "c".repeat(64))
        val receivedNotices = ArrayList<StageNotice>()
        val deliveredMessages = java.util.Collections.synchronizedList(ArrayList<RecoveryOutbox.Message>())
        val connectedLatch = CountDownLatch(2) // 首次连接 + 断线重连
        val doneLatch = CountDownLatch(1)
        var disconnectHook: (() -> Unit)? = null
        var noticeHook: ((StageNotice) -> Unit)? = null
        val subCount = AtomicInteger(0)

        val transport = object : HostRuntimeAdapterClient.Transport {
            override fun subscribe(
                onNotice: (StageNotice) -> Unit,
                onDisconnected: () -> Unit,
            ): HostRuntimeAdapterClient.Subscription {
                val n = subCount.incrementAndGet()
                noticeHook = onNotice
                disconnectHook = onDisconnected
                connectedLatch.countDown()
                return HostRuntimeAdapterClient.Subscription("epoch-$n")
            }

            override fun sendReceipt(message: RecoveryOutbox.Message): RecoveryOutbox.Reply {
                deliveredMessages += message
                if (message.token == "tok-old") return RecoveryOutbox.Reply.RENEW
                if (message.state == RecoveryReceipt.State.FIRST_EFFECT) doneLatch.countDown()
                return RecoveryOutbox.Reply.ACCEPTED
            }

            override fun renewToken(previousToken: String): String = "tok-new"
        }

        val client = HostRuntimeAdapterClient(
            identity = id,
            catalog = "cat-1",
            transport = transport,
            onStageReady = { receivedNotices += it },
            scheduler = scheduler,
            ownsScheduler = true,
        )
        try {
            assertEquals(250L, client.backoffDelayMs(0))
            assertEquals(500L, client.backoffDelayMs(1))
            assertEquals(8000L, client.backoffDelayMs(10))

            client.start()
            val startDeadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(2)
            while (!client.isConnected() && System.nanoTime() < startDeadline) {
                Thread.sleep(5)
            }
            assertTrue(client.isConnected())

            // 模拟断线后自动指数退避重连
            disconnectHook?.invoke()
            assertTrue(connectedLatch.await(3, TimeUnit.SECONDS))
            val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(2)
            while (!client.isConnected() && System.nanoTime() < deadline) {
                Thread.sleep(5)
            }
            assertTrue(client.isConnected())

            // 投递合法 StageNotice（匹配新 epoch-2）与非法旧 epoch
            noticeHook?.invoke(StageNotice("epoch-1", 1, id.packageName, id.versionCode, id.dexSha256, "cat-1", false, 1L))
            noticeHook?.invoke(StageNotice("epoch-2", 1, id.packageName, id.versionCode, id.dexSha256, "cat-1", false, 2L))
            assertEquals(1, receivedNotices.size)

            // 绑定旧令牌 + 首效触发 RENEW 自动换发新令牌并完成回执送达
            client.recordHostBound("tok-old", observedNanos = 100L)
            client.recordFirstEffect("tok-old", observedNanos = 200L)
            assertTrue(doneLatch.await(3, TimeUnit.SECONDS))
            assertTrue(deliveredMessages.any { it.token == "tok-new" && it.state == RecoveryReceipt.State.HOST_BOUND })
            assertTrue(deliveredMessages.any { it.token == "tok-new" && it.state == RecoveryReceipt.State.FIRST_EFFECT })
        } finally {
            client.close()
        }
    }
}
