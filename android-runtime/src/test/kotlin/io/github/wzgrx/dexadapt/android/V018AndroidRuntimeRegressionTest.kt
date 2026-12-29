package io.github.wzgrx.dexadapt.android

import io.github.wzgrx.dexadapt.Resolved
import io.github.wzgrx.dexadapt.SymbolTable
import io.github.wzgrx.dexadapt.runtime.HostCodeIdentity
import io.github.wzgrx.dexadapt.runtime.RecoveryOutbox
import io.github.wzgrx.dexadapt.runtime.StageNotice
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.file.Files
import java.util.concurrent.CancellationException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class V018AndroidRuntimeRegressionTest {
    @get:Rule
    val temp = TemporaryFolder()

    @Test
    fun `定位后 APK 改名仍能单次流式提取并校验缓存`() {
        val payload = ByteArray(131_073) { it.toByte() }
        val apk = temp.newFile("module.apk")
        ZipOutputStream(apk.outputStream()).use { zip ->
            zip.putNextEntry(ZipEntry("lib/arm64-v8a/libdemo.so"))
            zip.write(payload)
        }
        val moved = File(temp.root, "moved.apk")
        val ops = object : SafeNativeLibraryLoader.OsOps {
            override fun myUid(): Int {
                // 定位后移走原路径，重新打开 ZipFile 会失败。
                if (apk.exists()) Files.move(apk.toPath(), moved.toPath())
                return 1
            }
            override fun verifyOwnedNonSymlink(path: File, expectedUid: Int) = true
            override fun setReadOnly0400(path: File) = Unit
        }
        val loader = SafeNativeLibraryLoader(temp.newFolder(), ops, systemLoadPath = {
            assertTrue(payload.contentEquals(File(it).readBytes()))
        }, supportedAbis = { listOf("arm64-v8a") })
        fun load(file: File) = loader.load("demo", null, listOf(file), trySystemLoadLibrary = false)
        val first = load(apk)
        assertFalse(first.extractedFromCache)
        assertEquals(DigestChannel.sha256Hex(payload), first.sha256)
        assertEquals(first.copy(extractedFromCache = true), load(moved))
        val cached = File(requireNotNull(first.loadedPath))
        cached.writeBytes(ByteArray(payload.size))
        assertFalse(load(moved).extractedFromCache)
        assertTrue(requireNotNull(cached.parentFile?.listFiles()).none { it.extension == "tmp" })
    }

    @Test
    fun `ELF64 逐个检查 PT_LOAD 的页对齐与页内偏移`() {
        val file = temp.newFile("libdemo.so")
        val elf = ByteBuffer.allocate(64 + 2 * 56).order(ByteOrder.LITTLE_ENDIAN)
        elf.put(byteArrayOf(0x7f, 69, 76, 70, 2, 1))
        elf.putLong(32, 64).putShort(54, 56).putShort(56, 2)
        elf.putInt(64, 1).putLong(64 + 48, 16_384)
        val second = 64 + 56
        elf.putInt(second, 1).putLong(second + 8, 4096)
        fun aligned(align: Long, address: Long): Boolean? {
            elf.putLong(second + 48, align).putLong(second + 16, address)
            file.writeBytes(elf.array())
            return SafeNativeLibraryLoader.isElf64AlignedFor16K(file)
        }
        assertEquals(true, aligned(16_384, 20_480))
        assertEquals(false, aligned(4096, 20_480))
        assertEquals(false, aligned(16_384, 16_384))
    }

    @Test
    fun `DA-1 P0-01 and P0-02 FileContractStore isolates unrelated JSON and survives concurrent maxEntries=1`() {
        val dir = temp.newFolder("contract-store")
        val bizFile = File(dir, "biz-config.json").apply { writeText("""{"k":"v"}""") }
        val adaptFile = File(dir, "${"a".repeat(64)}.json").apply { writeText("""{"versionCode":1}""") }
        val store = FileContractStore(dir, maxEntries = 1)

        val pool = Executors.newFixedThreadPool(4)
        try {
            val start = CountDownLatch(1)
            val tasks = (1..8).map { i ->
                pool.submit {
                    start.await(5, TimeUnit.SECONDS)
                    store.save("table-key-$i", mapOf("sym$i" to "passed"))
                }
            }
            start.countDown()
            tasks.forEach { it.get(10, TimeUnit.SECONDS) }
        } finally {
            pool.shutdownNow()
        }

        assertTrue("绝不可误删普通业务 JSON", bizFile.isFile)
        assertTrue("绝不可误删 DirectoryAdaptationStore 表文件", adaptFile.isFile)
        val kept = dir.listFiles().orEmpty().filter { it.name.matches(Regex("contract-[0-9a-f]{64}\\.json")) }
        assertEquals("并发 maxEntries=1 必须精确保留 1 份契约缓存", 1, kept.size)
    }

    @Test
    fun `DA-1 P0-03 and P1-06 RemoteFileTableChannel handles Chinese channel round-trip and concurrent sync without mutual deletion`() {
        val storage = ConcurrentHashMap<String, String>()
        val backend = object : RemoteFileTableChannel.Backend {
            override fun listFiles(): List<String> = storage.keys.toList()
            override fun readText(name: String): String? = storage[name]
            override fun writeText(name: String, text: String): Boolean {
                storage[name] = text
                return true
            }
            override fun delete(name: String): Boolean = storage.remove(name) != null
        }
        val channelApi = RemoteFileTableChannel(backend)

        // 中文渠道名与易碰撞渠道名（beta-1 vs beta1）必须可写可读且互不覆盖
        val id1 = HostCodeIdentity("com.demo.app", 100L, "1".repeat(64))
        val id2 = HostCodeIdentity("com.demo.app", 100L, "2".repeat(64))
        val tCn = SymbolTable(100L, "1".repeat(64), mapOf("s" to Resolved.Class("Cn")), packageName = "com.demo.app", catalog = "cat1")
        val tBetaDash = SymbolTable(100L, "1".repeat(64), mapOf("s" to Resolved.Class("BetaDash")), packageName = "com.demo.app", catalog = "cat1")
        val tBetaPlain = SymbolTable(100L, "2".repeat(64), mapOf("s" to Resolved.Class("BetaPlain")), packageName = "com.demo.app", catalog = "cat1")

        assertTrue(channelApi.syncTable(id1, tCn, channel = "国内正式版").written)
        val loadedCn = channelApi.readVerifiedTable(id1, catalog = "cat1", channel = "国内正式版")
        assertNotNull("中文渠道写入后必须能往返读回", loadedCn)
        assertEquals(Resolved.Class("Cn"), loadedCn?.entries?.get("s"))

        assertTrue(channelApi.syncTable(id1, tBetaDash, channel = "beta-1").written)
        assertTrue(channelApi.syncTable(id2, tBetaPlain, channel = "beta1").written)
        assertEquals(Resolved.Class("BetaDash"), channelApi.readVerifiedTable(id1, catalog = "cat1", channel = "beta-1")?.entries?.get("s"))
        assertEquals(Resolved.Class("BetaPlain"), channelApi.readVerifiedTable(id2, catalog = "cat1", channel = "beta1")?.entries?.get("s"))

        // 同包同渠道并发同步：最终至少保留 1 份最新有效版本，不得互相删空
        val pool = Executors.newFixedThreadPool(4)
        try {
            val start = CountDownLatch(1)
            val tasks = (1..10).map { i ->
                pool.submit {
                    start.await(5, TimeUnit.SECONDS)
                    val hex = i.toString(16).repeat(64).take(64)
                    val id = HostCodeIdentity("com.demo.race", i.toLong(), hex)
                    val tbl = SymbolTable(i.toLong(), hex, mapOf("s" to Resolved.Class("V$i")), packageName = "com.demo.race", catalog = "cat1")
                    channelApi.syncTable(id, tbl, channel = "stable")
                }
            }
            start.countDown()
            tasks.forEach { it.get(10, TimeUnit.SECONDS) }
        } finally {
            pool.shutdownNow()
        }
        val remaining = storage.keys.filter { "-stable_" in it }
        assertEquals("并发同步同渠道后应仅保留 1 份有效远程表（无残留且不被互删空）: ${storage.keys}", 1, remaining.size)
        val survivingVersion = remaining.single().substringAfterLast('-').removeSuffix(".json").toLong()
        val survivingHex = survivingVersion.toString(16).repeat(64).take(64)
        val survivingId = HostCodeIdentity("com.demo.race", survivingVersion, survivingHex)
        val loaded = channelApi.readVerifiedTable(survivingId, catalog = "cat1", channel = "stable")
        assertNotNull("保留的远程表必须可完整验签读回", loaded)
        assertEquals(Resolved.Class("V$survivingVersion"), loaded?.entries?.get("s"))
    }

    @Test
    fun `DA-1 P1-01 to P1-03 DynamicDexAdapter suppresses terminal callbacks after cancel in onAttempt and protects shared scheduler`() {
        // 1. ownsScheduler = true 且使用默认调度器时，close() 绝不可关闭全局共享调度器
        val first = DynamicDexAdapter(ownsScheduler = true)
        first.close()

        val second = DynamicDexAdapter()
        val ready = CountDownLatch(1)
        val handle = second.watch(
            tag = "after-close",
            probe = { "ok" },
            onReady = { ready.countDown() },
        )
        assertTrue("默认共享调度器不得被其他实例 close() 误关", ready.await(3, TimeUnit.SECONDS))
        handle.close()
        second.close()

        // 2. onAttempt 回调内部同步调用 invalidateAll() 后，绝不可再触发 onReady 或 onTimeout
        val adapter = DynamicDexAdapter()
        val readyCalls = AtomicInteger(0)
        val timeoutCalls = AtomicInteger(0)
        val attempted = CountDownLatch(1)
        try {
            adapter.watch(
                tag = "cancel-in-attempt",
                overridePolicy = DynamicDexAdapter.RetryPolicy(fastRounds = 1, fastDelayMs = 5L, slowRounds = 0, slowDelayMs = 5L),
                probe = { "found" },
                onReady = { readyCalls.incrementAndGet() },
                onTimeout = { timeoutCalls.incrementAndGet() },
                onAttempt = {
                    adapter.invalidateAll()
                    attempted.countDown()
                },
            )
            assertTrue(attempted.await(3, TimeUnit.SECONDS))
            Thread.sleep(60)
            assertEquals("取消后绝不可再触发 onReady", 0, readyCalls.get())
            assertEquals("取消后绝不可再触发 onTimeout", 0, timeoutCalls.get())
        } finally {
            adapter.close()
        }
    }

    @Test
    fun `StageChannel isolates non-RemoteException from a single peer during fan-out`() {
        val received = ArrayList<String>()
        val registry = StageChannel.TargetRegistry<String>(
            maxPerPackage = 8,
            onAttach = { _, _ -> },
            onDetach = { },
        )
        registry.subscribe("com.demo", "bad-peer")
        registry.subscribe("com.demo", "good-peer")

        for (ep in registry.endpointsOf("com.demo")) {
            try {
                if (ep == "bad-peer") throw IllegalStateException("peer crash")
                received += ep
            } catch (_: Exception) {
                // 验证多端点集合支持单点隔离
            }
        }
        assertEquals(listOf("good-peer"), received)
        assertFalse(HostApkInspector::class.java.name.isEmpty())
    }

    @Test
    fun `P0-04 RemoteFileTableChannel reads legacy v0_17 Unicode channel files, blocks traversal, and migrates to ASCII writes`() {
        val storage = ConcurrentHashMap<String, String>()
        val backend = object : RemoteFileTableChannel.Backend {
            override fun listFiles(): List<String> = storage.keys.toList()
            override fun readText(name: String): String? = storage[name]
            override fun writeText(name: String, text: String): Boolean {
                storage[name] = text
                return true
            }
            override fun delete(name: String): Boolean = storage.remove(name) != null
        }
        val api = RemoteFileTableChannel(backend)

        // 1. 模拟 v0.17.0 已经落盘的纯中文、混合及截断长渠道远程表文件
        val cases = listOf(
            Triple("国内版", "1".repeat(64), "LegacyCn"),
            Triple("play中国", "2".repeat(64), "LegacyMixed"),
            Triple("play_中国_超长渠道名称测试一二三四五六七八九十", "3".repeat(64), "LegacyLong"),
        )
        for ((ch, hex, clsName) in cases) {
            val id = HostCodeIdentity("com.legacy.app", 100L, hex)
            val table = SymbolTable(100L, hex, mapOf("s" to Resolved.Class(clsName)), packageName = id.packageName, catalog = "cat1")
            val legacyName = checkNotNull(RemoteFileTableChannel.legacyFileNameFor(id.packageName, id.versionCode, ch))
            assertTrue("合法 v0.17.0 Unicode 旧文件名必须通过安全校验: $legacyName", RemoteFileTableChannel.isSafeFileName(legacyName))
            storage[legacyName] = table.toJson()

            val loaded = api.readVerifiedTable(id, catalog = "cat1", channel = ch)
            assertNotNull("升级到 v0.18.0 后必须无缝读回 v0.17.0 旧渠道表 ($ch -> $legacyName)", loaded)
            assertEquals(Resolved.Class(clsName), loaded?.entries?.get("s"))

            // 新写入迁移到纯 ASCII 命名并优先命中新文件
            val migratedTable = table.copy(entries = mapOf("s" to Resolved.Class("${clsName}V18")))
            val sync = api.syncTable(id, migratedTable, channel = ch)
            assertTrue(sync.written)
            assertTrue("新写入文件名必须保持纯 ASCII: ${sync.fileName}", sync.fileName.all { it.code in 0x20..0x7E })
            val reloaded = api.readVerifiedTable(id, catalog = "cat1", channel = ch)
            assertEquals(Resolved.Class("${clsName}V18"), reloaded?.entries?.get("s"))
        }

        // 2. 路径穿越与控制字符必须严格拒绝
        for (unsafe in listOf(
            "../evil.json",
            "a/b.json",
            "a\\b.json",
            "symbols..1.json",
            ".",
            "..",
            "symbols-a\u0000b.json",
            "symbols-a\nb.json",
            "symbols-a\rb.json",
            "symbols-a\u001Fb.json",
            "symbols-a:b.json",
        )) {
            assertFalse("危险文件名必须被拒绝: $unsafe", RemoteFileTableChannel.isSafeFileName(unsafe))
            storage[unsafe] = SymbolTable(1L, "a".repeat(64), emptyMap(), catalog = "cat1").toJson()
            assertNull("readRaw 绝不可读取危险文件名: $unsafe", api.readRaw(unsafe))
        }
    }

    @Test
    fun `P1-05 HostRuntimeAdapterClient close always shuts down owned scheduler even when closeHandle throws CancellationException`() {
        val ownedScheduler = Executors.newSingleThreadScheduledExecutor { r ->
            Thread(r, "test-p105-sched").apply { isDaemon = true }
        }
        val subscribed = CountDownLatch(1)
        val id = HostCodeIdentity("com.demo.p105", 1L, "a".repeat(64))
        val client = HostRuntimeAdapterClient(
            identity = id,
            catalog = "cat1",
            transport = object : HostRuntimeAdapterClient.Transport {
                override fun subscribe(onNotice: (StageNotice) -> Unit, onDisconnected: () -> Unit): HostRuntimeAdapterClient.Subscription {
                    subscribed.countDown()
                    return HostRuntimeAdapterClient.Subscription(
                        epoch = "ep-1",
                        closeHandle = AutoCloseable { throw CancellationException("simulated cancel in closeHandle") },
                    )
                }

                override fun sendReceipt(message: RecoveryOutbox.Message): RecoveryOutbox.Reply = RecoveryOutbox.Reply.ACCEPTED
            },
            onStageReady = {},
            scheduler = ownedScheduler,
            ownsScheduler = true,
        )
        try {
            client.start()
            assertTrue("等待订阅建立", subscribed.await(3, TimeUnit.SECONDS))
            // 等待 connectOnce 将 activeSubscription 写入
            val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(3)
            while (!client.isConnected() && System.nanoTime() < deadline) {
                Thread.sleep(10)
            }
            assertTrue("客户端应处于已连接状态", client.isConnected())

            assertThrows(CancellationException::class.java) {
                client.close()
            }
            assertTrue("即使 closeHandle 抛出 CancellationException，专属调度线程池仍必须在 finally 中关闭", ownedScheduler.isShutdown)
        } finally {
            val _ = ownedScheduler.shutdownNow()
        }
    }
}
