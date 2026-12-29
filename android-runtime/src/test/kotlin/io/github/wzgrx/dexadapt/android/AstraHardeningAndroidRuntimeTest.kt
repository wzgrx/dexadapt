package io.github.wzgrx.dexadapt.android

import android.os.IBinder
import io.github.wzgrx.dexadapt.Catalog
import io.github.wzgrx.dexadapt.ClassQuery
import io.github.wzgrx.dexadapt.ClassSymbol
import io.github.wzgrx.dexadapt.Resolved
import io.github.wzgrx.dexadapt.SymbolTable
import io.github.wzgrx.dexadapt.internal
import io.github.wzgrx.dexadapt.isStagedPartial
import io.github.wzgrx.dexadapt.runtime.DirectoryAdaptationStore
import io.github.wzgrx.dexadapt.runtime.HostCodeIdentity
import io.github.wzgrx.dexadapt.runtime.InstalledDexIdentityCache
import io.github.wzgrx.dexadapt.runtime.RecoveryOutbox
import io.github.wzgrx.dexadapt.runtime.StageNotice
import io.github.wzgrx.dexadapt.runtime.UpgradeCoordinator
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.lang.reflect.Proxy
import java.util.concurrent.CancellationException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executor
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/**
 * Astra 审查修复与 DA-2.2 / DA-2.3 回归单测（`:android-runtime`）：
 * 覆盖 P0-S2（同进程互斥锁防 OverlappingFileLockException）、P1-13（按进程位数选 ABI）、
 * P0-S5（旧连接迟到 onDisconnected 不杀新订阅）、P1-14（空 epoch 释放 closeHandle）、
 * P1-15（DigestChannel 保留 CancellationException）、P1-S2 + P2-5（StageChannel 多包同 Binder 隔离 + 拒绝不假死 + 按脏包精准派发）、
 * DA-2.2（AndroidHostAdapterCoordinator）与 DA-2.3（HostApkInspector / HostVersion）。
 */
class AstraHardeningAndroidRuntimeTest {
    @get:Rule
    val temp = TemporaryFolder()

    @Test
    fun `空令牌保留阶段表且显式删除与同渠道版本同步串行`() {
        val id = HostCodeIdentity("com.demo.host", 2, "a".repeat(64))
        val table = SymbolTable(2, id.dexSha256, emptyMap(), packageName = id.packageName, catalog = "cat",
            staged = true, recoveryToken = "current")
        val old = RemoteFileTableChannel.fileNameFor(id.packageName, 1, "国内版")
        val files = java.util.concurrent.ConcurrentHashMap<String, String>()
        val writing = CountDownLatch(1)
        val release = CountDownLatch(1)
        val deleting = CountDownLatch(1)
        val remote = RemoteFileTableChannel(object : RemoteFileTableChannel.Backend {
            override fun listFiles() = files.keys.toList()
            override fun readText(name: String) = files[name]
            override fun delete(name: String) = files.remove(name) != null
            override fun writeText(name: String, text: String): Boolean {
                writing.countDown()
                check(release.await(5, TimeUnit.SECONDS))
                files[name] = text
                return true
            }
        })
        files[old] = "{}"
        val pool = Executors.newFixedThreadPool(2)
        try {
            val sync = pool.submit<RemoteFileTableChannel.SyncResult> { remote.syncTable(id, table, "国内版") }
            assertTrue(writing.await(3, TimeUnit.SECONDS))
            val delete = pool.submit<List<String>> {
                deleting.countDown()
                remote.deleteFiles(listOf(old))
            }
            assertTrue(deleting.await(3, TimeUnit.SECONDS))
            assertThrows(java.util.concurrent.TimeoutException::class.java) { delete.get(100, TimeUnit.MILLISECONDS) }
            release.countDown()
            assertEquals(listOf(old), sync.get(3, TimeUnit.SECONDS).deletedStale)
            assertTrue(delete.get(3, TimeUnit.SECONDS).isEmpty())
            for (token in listOf(null, "", "  ")) assertFalse(remote.deleteStagedIfMatches(id, "国内版", token))
            assertTrue(remote.deleteStagedIfMatches(id, "国内版", "current"))
        } finally {
            release.countDown()
            pool.shutdownNow()
        }
    }

    private fun createApkWithLibsAndDex(name: String): File {
        val f = temp.newFile(name)
        ZipOutputStream(f.outputStream()).use { z ->
            z.putNextEntry(ZipEntry("classes.dex"))
            z.write("dex-bytes-$name".toByteArray())
            z.closeEntry()
            z.putNextEntry(ZipEntry("lib/arm64-v8a/libdemo.so"))
            z.write("elf64-demo".toByteArray())
            z.closeEntry()
            z.putNextEntry(ZipEntry("lib/armeabi-v7a/libdemo.so"))
            z.write("elf32-demo".toByteArray())
            z.closeEntry()
        }
        return f
    }

    @Test
    fun `P0-S2 与 P1-13 SafeNativeLibraryLoader 高并发同进程零 OverlappingFileLockException 且精准区分 32 与 64 位 ABI`() {
        val apk = createApkWithLibsAndDex("concurrent.apk")
        val cacheDir = temp.newFolder("code_cache")
        val loadedPaths = java.util.Collections.synchronizedList(ArrayList<String>())
        val loader = SafeNativeLibraryLoader(
            codeCacheDir = cacheDir,
            osOps = object : SafeNativeLibraryLoader.OsOps {
                override fun myUid(): Int = 1000
                override fun verifyOwnedNonSymlink(path: File, expectedUid: Int): Boolean = true
                override fun setReadOnly0400(path: File) {}
            },
            systemLoadLibrary = { throw UnsatisfiedLinkError("skip direct") },
            systemLoadPath = { loadedPaths += it },
            supportedAbis = { listOf("arm64-v8a") },
        )

        // 8 线程并发提取同一个 .so，严禁抛出 OverlappingFileLockException
        val threads = 8
        val startGate = CountDownLatch(1)
        val doneGate = CountDownLatch(threads)
        val errors = java.util.Collections.synchronizedList(ArrayList<Throwable>())
        repeat(threads) {
            Thread {
                try {
                    startGate.await()
                    val res = loader.load("demo", classLoader = null, apkFiles = listOf(apk), trySystemLoadLibrary = false)
                    assertEquals("arm64-v8a", res.abi)
                } catch (t: Throwable) {
                    errors += t
                } finally {
                    doneGate.countDown()
                }
            }.start()
        }
        startGate.countDown()
        assertTrue(doneGate.await(5, TimeUnit.SECONDS))
        assertTrue("并发加载不应抛出任何异常（含 OverlappingFileLockException）: $errors", errors.isEmpty())
        assertEquals(threads, loadedPaths.size)

        // P1-13：API 23+ 32 位宿主进程必须选 32 位 ABI，绝不误选设备 64 位首选 ABI
        val abis32 = SafeNativeLibraryLoader.selectAbisForBitness(
            sdkInt = 34,
            is64Bit = false,
            abis64 = arrayOf("arm64-v8a"),
            abis32 = arrayOf("armeabi-v7a", "x86"),
            abisAll = arrayOf("arm64-v8a", "armeabi-v7a"),
        )
        assertEquals(listOf("armeabi-v7a", "x86"), abis32)

        val abis64 = SafeNativeLibraryLoader.selectAbisForBitness(
            sdkInt = 34,
            is64Bit = true,
            abis64 = arrayOf("arm64-v8a"),
            abis32 = arrayOf("armeabi-v7a"),
            abisAll = arrayOf("arm64-v8a", "armeabi-v7a"),
        )
        assertEquals(listOf("arm64-v8a"), abis64)

        val abisLegacy = SafeNativeLibraryLoader.selectAbisForBitness(
            sdkInt = 21,
            is64Bit = false,
            abis64 = arrayOf("arm64-v8a"),
            abis32 = arrayOf("armeabi-v7a"),
            abisAll = arrayOf("armeabi-v7a", "x86"),
        )
        assertEquals(listOf("armeabi-v7a", "x86"), abisLegacy)
    }

    @Test
    fun `P0-S5 与 P1-14 HostRuntimeAdapterClient 旧订阅迟到断连不误杀新订阅 且空 epoch 释放 closeHandle`() {
        val identity = HostCodeIdentity("com.demo.host", 10L, "a".repeat(64))
        val scheduler = Executors.newSingleThreadScheduledExecutor()
        val blankClosed = AtomicBoolean(false)
        val sub1Closed = AtomicBoolean(false)
        val sub2Closed = AtomicBoolean(false)
        val sub1OnDisconnect = AtomicReference<(() -> Unit)?>(null)
        val callCount = AtomicInteger(0)
        val connectedSub2 = CountDownLatch(1)

        val transport = object : HostRuntimeAdapterClient.Transport {
            override fun subscribe(
                onNotice: (StageNotice) -> Unit,
                onDisconnected: () -> Unit,
            ): HostRuntimeAdapterClient.Subscription? {
                return when (callCount.incrementAndGet()) {
                    // 第 1 次：返回空 epoch 订阅，验证其 closeHandle 必须被关闭（P1-14）
                    1 -> HostRuntimeAdapterClient.Subscription(
                        epoch = "   ",
                        closeHandle = AutoCloseable { blankClosed.set(true) },
                    )
                    // 第 2 次：建立 sub1
                    2 -> {
                        sub1OnDisconnect.set(onDisconnected)
                        HostRuntimeAdapterClient.Subscription(
                            epoch = "epoch-1",
                            closeHandle = AutoCloseable { sub1Closed.set(true) },
                        )
                    }
                    // 第 3 次：建立 sub2
                    else -> {
                        connectedSub2.countDown()
                        HostRuntimeAdapterClient.Subscription(
                            epoch = "epoch-2",
                            closeHandle = AutoCloseable { sub2Closed.set(true) },
                        )
                    }
                }
            }

            override fun sendReceipt(message: RecoveryOutbox.Message): RecoveryOutbox.Reply = RecoveryOutbox.Reply.ACCEPTED
        }

        val client = HostRuntimeAdapterClient(
            identity = identity,
            catalog = "cat-1",
            transport = transport,
            onStageReady = {},
            scheduler = scheduler,
            ownsScheduler = true,
        )
        try {
            client.start()
            // 等待第 1 次空 epoch 关闭并自动退避重连建立 sub1
            val deadline = System.currentTimeMillis() + 3_000L
            while (sub1OnDisconnect.get() == null && System.currentTimeMillis() < deadline) {
                Thread.sleep(20L)
            }
            assertTrue("空 epoch 订阅的 closeHandle 必须被释放", blankClosed.get())
            assertNotNull(sub1OnDisconnect.get())

            // 触发 sub1 正常断开，重连建立 sub2
            sub1OnDisconnect.get()?.invoke()
            assertTrue(connectedSub2.await(3, TimeUnit.SECONDS))
            Thread.sleep(80L)
            assertTrue(client.isConnected())
            assertTrue(sub1Closed.get())
            assertFalse(sub2Closed.get())

            // P0-S5 关键验收：旧订阅 sub1 的断连回调迟到再次触发，绝不可误杀新活跃订阅 sub2！
            val callsBefore = callCount.get()
            sub1OnDisconnect.get()?.invoke()
            Thread.sleep(100L)
            assertTrue("迟到的旧断连回调绝不可断开健康新订阅 sub2", client.isConnected())
            assertFalse(sub2Closed.get())
            assertEquals("迟到的旧断连不得触发多余重连", callsBefore, callCount.get())
        } finally {
            client.close()
        }
    }

    @Test
    fun `P1-15 DigestChannel awaitFuture 保留并向上传播 CancellationException`() {
        DigestChannel.clearAttemptsForTest()
        val prev = DigestChannel.activeExecutor()
        try {
            DigestChannel.setExecutor(Executor { it.run() })
            val thrown = assertThrows(CancellationException::class.java) {
                val _ = DigestChannel.executeSingleFlight(
                    name = "identity-ticket-v1-${"1".repeat(64)}.json",
                    nowMs = 1_000L,
                    timeoutMs = 1_000L,
                ) {
                    throw CancellationException("caller cancelled")
                }
            }
            assertEquals("caller cancelled", thrown.message)
        } finally {
            DigestChannel.setExecutor(null)
            DigestChannel.clearAttemptsForTest()
            val _ = prev
        }
    }

    @Test
    fun `P1-S2 与 P2-5 StageChannel 多包共享 Binder 独立清理、executor 拒绝不卡死 queued 且仅派发脏包`() {
        // 1. 构造模拟 IBinder 记录 linkToDeath / unlinkToDeath 次数
        val linkedRecipients = ArrayList<IBinder.DeathRecipient>()
        val unlinkedRecipients = ArrayList<IBinder.DeathRecipient>()
        val sharedBinder = Proxy.newProxyInstance(
            IBinder::class.java.classLoader,
            arrayOf(IBinder::class.java),
        ) { _, method, args ->
            when (method.name) {
                "linkToDeath" -> {
                    linkedRecipients += args?.get(0) as IBinder.DeathRecipient
                    null
                }
                "unlinkToDeath" -> {
                    unlinkedRecipients += args?.get(0) as IBinder.DeathRecipient
                    true
                }
                "transact" -> true
                else -> null
            }
        } as IBinder

        // 2. 先验证 executor 拒绝后 queued 不卡死，后续恢复可执行（P1-S2）
        val shouldReject = AtomicBoolean(true)
        val executedTasks = AtomicInteger(0)
        val flakyExec = Executor { task ->
            if (shouldReject.get()) throw RejectedExecutionException("busy")
            executedTasks.incrementAndGet()
            task.run()
        }
        val dispatched = ArrayList<String>()
        val pub = StageChannel.Publisher(
            executor = flakyExec,
            maxTargetsPerPackage = StageChannel.DEFAULT_MAX_TARGETS_PER_PACKAGE,
            endpointFactory = { sharedBinder },
            sendNotice = { _, payload ->
                dispatched += payload
                true
            },
        )
        assertThrows(RejectedExecutionException::class.java) {
            val _ = pub.subscribe("pkg.a", sharedBinder)
        }
        // 同一 Binder 再订阅第二个包 pkg.b（且此时 executor 恢复）
        shouldReject.set(false)
        val _ = pub.subscribe("pkg.b", sharedBinder)
        assertEquals(1, pub.subscriberCount("pkg.a"))
        assertEquals(1, pub.subscriberCount("pkg.b"))
        assertEquals("同一 Binder 订阅两个包必须各自持有独立 DeathRecipient", 2, linkedRecipients.size)
        assertTrue("executor 恢复后 queued 未卡死且可继续调度", executedTasks.get() >= 1)

        // 3. 触发 pkg.a 的死亡回调：仅移除 pkg.a 并 unlink pkg.a 的 DeathRecipient，pkg.b 完整存活！
        linkedRecipients[0].binderDied()
        assertEquals(0, pub.subscriberCount("pkg.a"))
        assertEquals(1, pub.subscriberCount("pkg.b"))
        assertEquals(1, unlinkedRecipients.size)
        assertTrue(unlinkedRecipients[0] === linkedRecipients[0])
        pub.publish("pkg.b", 1L, "c".repeat(64), "cat", false, 50L)
        assertEquals("pkg.a 死亡清理后 pkg.b 仍可正常接收推送", 1, dispatched.size)

        // 4. 验证两包共存时只派发更新的脏包（P2-5）：更新 pkg.y 不重复向 pkg.x 发送通知
        val sentPackages = ArrayList<String>()
        val pub2 = StageChannel.Publisher(
            executor = Executor { it.run() },
            maxTargetsPerPackage = StageChannel.DEFAULT_MAX_TARGETS_PER_PACKAGE,
            endpointFactory = { sharedBinder },
            sendNotice = { _, payload ->
                val parsed = io.github.wzgrx.dexadapt.runtime.StageNotice.parse(payload)
                if (parsed != null) sentPackages += parsed.packageName
                true
            },
        )
        val _ = pub2.subscribe("pkg.x", sharedBinder)
        val _ = pub2.subscribe("pkg.y", sharedBinder)
        pub2.publish("pkg.x", 1L, "a".repeat(64), "cat", false, 100L)
        assertEquals(listOf("pkg.x"), sentPackages)
        sentPackages.clear()
        pub2.publish("pkg.y", 1L, "b".repeat(64), "cat", false, 200L)
        assertEquals("仅更新 pkg.y 时绝不重复派发 pkg.x", listOf("pkg.y"), sentPackages)
    }

    @Test
    fun `DA-2-2 与 DA-2-3 AndroidHostAdapterCoordinator 全量与等价内置交付及 HostVersion 零反射回退`() {
        val apk = createApkWithLibsAndDex("host.apk")
        val symA = ClassSymbol("s.a", ClassQuery(strings = listOf("a")))
        val symB = ClassSymbol("s.b", ClassQuery(strings = listOf("b")))
        val catalog = Catalog(listOf(symA, symB))
        val fp = catalog.fingerprint()
        val inst = HostVersion.installation(versionCode = 200L, files = listOf(apk), lastUpdateTime = 999L)
        assertEquals(1, inst.files.size)

        val idCache = InstalledDexIdentityCache(snapshot = { inst })
        val storeDir = temp.newFolder("store")
        val store = DirectoryAdaptationStore(storeDir)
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
        val progressEvents = ArrayList<AndroidHostAdapterCoordinator.ProgressEvent>()
        val coordinator = AndroidHostAdapterCoordinator(
            identityCache = idCache,
            localStore = store,
            remoteChannel = remote,
            onProgress = { progressEvents += it },
        )

        val spec = AndroidHostAdapterCoordinator.TargetSpec(
            targetId = "demo",
            packageName = "com.demo.host",
            catalog = catalog,
            catalogFingerprint = fp,
            moduleVersion = "1.0.0",
            prioritySymbols = setOf("s.a"),
        )

        val scanCalls = AtomicInteger(0)
        val out1 = coordinator.adapt(spec, inst, mode = AndroidHostAdapterCoordinator.Mode.CHECK, reason = "boot") { _, identity, syms, onDone ->
            scanCalls.incrementAndGet()
            syms.forEachIndexed { idx, _ -> onDone(idx + 1, syms.size) }
            SymbolTable(
                versionCode = identity.versionCode,
                dexSha256 = identity.dexSha256,
                entries = mapOf("s.a" to Resolved.Class("p.A")),
                missing = mapOf("s.b" to "optional missing"),
            )
        }
        assertEquals(UpgradeCoordinator.Outcome.SCANNED, out1.status)
        assertTrue(out1.publishedRemote)
        assertNotNull(out1.table)
        // 即使存在可选 missing，全量扫完的表必须 staged=false, partial=false
        assertFalse(out1.table?.isStagedPartial == true)
        assertEquals(false, out1.table?.staged)
        assertEquals(2, scanCalls.get()) // 1 次优先批 + 1 次全量
        assertTrue(progressEvents.isNotEmpty())

        // 第二次 CHECK 直接命中本机持久化缓存，0 扫描
        val out2 = coordinator.adapt(spec, inst, mode = AndroidHostAdapterCoordinator.Mode.CHECK) { _, _, _, _ ->
            error("命中缓存后不应重扫")
        }
        assertEquals(UpgradeCoordinator.Outcome.REUSED, out2.status)

        // resyncRemote 在远程清空后自动补同步
        remoteFiles.clear()
        val id = checkNotNull(idCache.current("com.demo.host"))
        assertThrows(IllegalArgumentException::class.java) {
            coordinator.resyncRemote(spec, id.copy(packageName = "com.demo.other"))
        }
        assertTrue(remoteFiles.isEmpty())
        assertTrue(coordinator.resyncRemote(spec, id))
        assertEquals(1, remoteFiles.size)

        // DA-2.3 HostVersion 在无 Android Context 时优雅回退不崩溃
        val fallbackIdentity = HostVersion.apkIdentity("com.demo.host", context = null, fallbackSourceDir = apk.absolutePath)
        assertNotNull(fallbackIdentity)
        assertTrue(fallbackIdentity?.startsWith(apk.absolutePath) == true)
    }

    @Test
    fun `P1-05 AndroidHostAdapterCoordinator 远端失败不发阶段完成、空表进失败路径、优先批失败与取消干净收尾`() {
        val apk = createApkWithLibsAndDex("host_p105.apk")
        val symA = ClassSymbol("s.a", ClassQuery(strings = listOf("a")))
        val symB = ClassSymbol("s.b", ClassQuery(strings = listOf("b")))
        val catalog = Catalog(listOf(symA, symB))
        val fp = catalog.fingerprint()
        val inst = HostVersion.installation(versionCode = 300L, files = listOf(apk), lastUpdateTime = 1234L)
        val idCache = InstalledDexIdentityCache(snapshot = { inst })

        fun createFakeBinder(): IBinder = Proxy.newProxyInstance(
            IBinder::class.java.classLoader,
            arrayOf(IBinder::class.java),
        ) { _, method, _ ->
            when (method.name) {
                "unlinkToDeath", "transact" -> true
                else -> null
            }
        } as IBinder

        val spec = AndroidHostAdapterCoordinator.TargetSpec(
            targetId = "p105",
            packageName = "com.demo.p105",
            catalog = catalog,
            catalogFingerprint = fp,
            moduleVersion = "1.0.0",
            prioritySymbols = setOf("s.a"),
        )

        // 1. 远端写入失败时绝不发布 StageChannel 完成事件
        run {
            val store = DirectoryAdaptationStore(temp.newFolder("store_remote_fail"))
            val remote = RemoteFileTableChannel(
                object : RemoteFileTableChannel.Backend {
                    override fun listFiles(): List<String> = emptyList()
                    override fun readText(name: String): String? = null
                    override fun writeText(name: String, text: String): Boolean = false
                    override fun delete(name: String): Boolean = false
                },
            )
            val notices = ArrayList<StageNotice>()
            val pub = StageChannel.Publisher(
                executor = Executor { it.run() },
                maxTargetsPerPackage = 4,
                endpointFactory = ::createFakeBinder,
                sendNotice = { _, payload ->
                    StageNotice.parse(payload)?.let(notices::add)
                    true
                },
            )
            val _ = pub.subscribe(spec.packageName, createFakeBinder())
            val coordinator = AndroidHostAdapterCoordinator(idCache, store, remoteChannel = remote, stagePublisher = pub)

            val out = coordinator.adapt(spec, inst, mode = AndroidHostAdapterCoordinator.Mode.CHECK) { _, id, _, _ ->
                SymbolTable(
                    versionCode = id.versionCode,
                    dexSha256 = id.dexSha256,
                    entries = mapOf("s.a" to Resolved.Class("p.A")),
                    missing = mapOf("s.b" to "optional missing"),
                )
            }
            assertEquals(UpgradeCoordinator.Outcome.SCANNED, out.status)
            assertFalse(out.publishedRemote)
            assertTrue("远端交付失败时绝不可发布任何阶段完成通知: $notices", notices.isEmpty())

            // 二次 CHECK 命中本机缓存，但远端仍失败，同样绝不可发 partial = false
            val reused = coordinator.adapt(spec, inst, mode = AndroidHostAdapterCoordinator.Mode.CHECK) { _, _, _, _ ->
                error("命中本机缓存不应重扫")
            }
            assertEquals(UpgradeCoordinator.Outcome.REUSED, reused.status)
            assertFalse(reused.publishedRemote)
            assertTrue("复用路径远端失败时同样不得发阶段完成通知: $notices", notices.isEmpty())
        }

        // 2. 优先批已交付，全量扫描返回空表：必须进入 FAILED、不写本机缓存、清理远端半成品、清除滞留 partial 通知
        run {
            val store = DirectoryAdaptationStore(temp.newFolder("store_empty"))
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
            val notices = ArrayList<StageNotice>()
            val pub = StageChannel.Publisher(
                executor = Executor { it.run() },
                maxTargetsPerPackage = 4,
                endpointFactory = ::createFakeBinder,
                sendNotice = { _, payload ->
                    StageNotice.parse(payload)?.let(notices::add)
                    true
                },
            )
            val _ = pub.subscribe(spec.packageName, createFakeBinder())
            val progress = ArrayList<AndroidHostAdapterCoordinator.ProgressEvent>()
            val coordinator = AndroidHostAdapterCoordinator(idCache, store, remote, pub, onProgress = progress::add)

            val out = coordinator.adapt(spec, inst, mode = AndroidHostAdapterCoordinator.Mode.CHECK) { _, id, syms, _ ->
                if (syms.size == 1) {
                    SymbolTable(id.versionCode, id.dexSha256, entries = mapOf("s.a" to Resolved.Class("p.A")))
                } else {
                    SymbolTable(id.versionCode, id.dexSha256, entries = emptyMap())
                }
            }
            assertEquals(UpgradeCoordinator.Outcome.FAILED, out.status)
            assertEquals("empty_resolved_table", out.error)
            assertFalse(out.publishedRemote)
            assertTrue("空表绝不可落盘到本机缓存", store.local(checkNotNull(idCache.current(spec.packageName)), fp) == null)
            assertTrue("空表失败后必须清理优先批遗留远端半成品文件", remoteFiles.isEmpty())
            assertEquals("仅优先批产生过一次 partial=true，绝不可补发 partial=false", listOf(true), notices.map { it.partial })
            assertTrue(progress.any { it.stage == "staged_failed" })
            // 新进程后续订阅时，绝不可再收到悬空的 partial=true 通知
            notices.clear()
            val _ = pub.subscribe(spec.packageName, createFakeBinder())
            assertTrue("清理滞留阶段后新订阅不得收到悬空 partial 通知: $notices", notices.isEmpty())
        }

        // 3. 优先批已交付，全量扫描被取消（CancellationException）：
        //    当存在既有已验证完整缓存（FORCE 重扫）时，必须恢复远端完整表并发布 partial=false 收尾再重抛取消
        run {
            val store = DirectoryAdaptationStore(temp.newFolder("store_cancel_restore"))
            val identity = checkNotNull(idCache.current(spec.packageName))
            val existingComplete = SymbolTable(
                packageName = spec.packageName,
                versionCode = identity.versionCode,
                dexSha256 = identity.dexSha256,
                catalog = fp,
                entries = mapOf("s.a" to Resolved.Class("p.OldA"), "s.b" to Resolved.Class("p.OldB")),
                partial = false,
                staged = false,
                recoveryToken = "tok-old",
            )
            store.save(identity, existingComplete)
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
            val notices = ArrayList<StageNotice>()
            val pub = StageChannel.Publisher(
                executor = Executor { it.run() },
                maxTargetsPerPackage = 4,
                endpointFactory = ::createFakeBinder,
                sendNotice = { _, payload ->
                    StageNotice.parse(payload)?.let(notices::add)
                    true
                },
            )
            val _ = pub.subscribe(spec.packageName, createFakeBinder())
            val progress = ArrayList<AndroidHostAdapterCoordinator.ProgressEvent>()
            val coordinator = AndroidHostAdapterCoordinator(idCache, store, remote, pub, onProgress = progress::add)

            val _ = assertThrows(CancellationException::class.java) {
                val _ = coordinator.adapt(spec, inst, mode = AndroidHostAdapterCoordinator.Mode.FORCE) { _, id, syms, _ ->
                    if (syms.size == 1) {
                        SymbolTable(id.versionCode, id.dexSha256, entries = mapOf("s.a" to Resolved.Class("p.NewA")))
                    } else {
                        throw CancellationException("user cancelled full scan")
                    }
                }
            }
            val restored = remote.readVerifiedTable(identity, fp, allowStagedPartial = false)
            assertNotNull("取消收尾必须将远端恢复为已验证完整回退表而非残留半成品", restored)
            assertEquals(Resolved.Class("p.OldB"), restored?.entries?.get("s.b"))
            assertEquals("取消恢复完整表后应发布 partial=false 退出优先批态", listOf(true, false), notices.map { it.partial })
            assertTrue(progress.any { it.stage == "staged_cancelled" })
        }
    }

    @Test
    fun stagedAbort_fallbackRestoreFails_removesStagedRemote() {
        val apk = createApkWithLibsAndDex("host_r05_restore_fail.apk")
        val symA = ClassSymbol("s.a", ClassQuery(strings = listOf("a")))
        val symB = ClassSymbol("s.b", ClassQuery(strings = listOf("b")))
        val catalog = Catalog(listOf(symA, symB))
        val fp = catalog.fingerprint()
        val inst = HostVersion.installation(versionCode = 301L, files = listOf(apk), lastUpdateTime = 1235L)
        val idCache = InstalledDexIdentityCache(snapshot = { inst })
        val store = DirectoryAdaptationStore(temp.newFolder("store_r05_restore_fail"))
        val identity = checkNotNull(idCache.current("com.demo.r05a"))

        // 预先落盘已验证完整回退表 F
        val fallbackComplete = SymbolTable(
            packageName = "com.demo.r05a",
            versionCode = identity.versionCode,
            dexSha256 = identity.dexSha256,
            catalog = fp,
            entries = mapOf("s.a" to Resolved.Class("p.OldA"), "s.b" to Resolved.Class("p.OldB")),
            partial = false,
            staged = false,
            recoveryToken = "tok-fallback",
        )
        store.save(identity, fallbackComplete)

        val remoteFiles = LinkedHashMap<String, String>()
        val writeCount = AtomicInteger(0)
        val remote = RemoteFileTableChannel(
            object : RemoteFileTableChannel.Backend {
                override fun listFiles(): List<String> = remoteFiles.keys.toList()
                override fun readText(name: String): String? = remoteFiles[name]
                override fun writeText(name: String, text: String): Boolean {
                    // 第 1 次写入（优先批 partial）成功，第 2 次写入（回退恢复完整表）失败
                    if (writeCount.incrementAndGet() == 1) {
                        remoteFiles[name] = text
                        return true
                    }
                    return false
                }
                override fun delete(name: String): Boolean = remoteFiles.remove(name) != null
            },
        )
        val spec = AndroidHostAdapterCoordinator.TargetSpec(
            targetId = "r05a",
            packageName = "com.demo.r05a",
            catalog = catalog,
            catalogFingerprint = fp,
            moduleVersion = "1.0.0",
            prioritySymbols = setOf("s.a"),
        )
        val coordinator = AndroidHostAdapterCoordinator(idCache, store, remoteChannel = remote)

        // FORCE 重扫：优先批写入远端成功，全量返回目录覆盖不完整触发 finalizeStagedAbort，且回退表恢复远端失败
        val out = coordinator.adapt(spec, inst, mode = AndroidHostAdapterCoordinator.Mode.FORCE) { _, id, syms, _ ->
            if (syms.size == 1) {
                SymbolTable(id.versionCode, id.dexSha256, entries = mapOf("s.a" to Resolved.Class("p.StagedA")))
            } else {
                // 遗漏 s.b，触发 requireCatalogCoverage 失败
                SymbolTable(id.versionCode, id.dexSha256, entries = mapOf("s.a" to Resolved.Class("p.FullA")))
            }
        }
        assertEquals(UpgradeCoordinator.Outcome.FAILED, out.status)
        assertTrue("存在回退表但远端恢复失败时，必须删除本轮遗留的远端阶段半成品表", remoteFiles.isEmpty())
    }

    @Test
    fun stagedAbort_fallbackNoticeFails_clearsLatestPartial() {
        val apk = createApkWithLibsAndDex("host_r05_notice_fail.apk")
        val symA = ClassSymbol("s.a", ClassQuery(strings = listOf("a")))
        val symB = ClassSymbol("s.b", ClassQuery(strings = listOf("b")))
        val catalog = Catalog(listOf(symA, symB))
        val fp = catalog.fingerprint()
        val inst = HostVersion.installation(versionCode = 302L, files = listOf(apk), lastUpdateTime = 1236L)
        val idCache = InstalledDexIdentityCache(snapshot = { inst })
        val store = DirectoryAdaptationStore(temp.newFolder("store_r05_notice_fail"))
        val identity = checkNotNull(idCache.current("com.demo.r05b"))

        val fallbackComplete = SymbolTable(
            packageName = "com.demo.r05b",
            versionCode = identity.versionCode,
            dexSha256 = identity.dexSha256,
            catalog = fp,
            entries = mapOf("s.a" to Resolved.Class("p.OldA"), "s.b" to Resolved.Class("p.OldB")),
            partial = false,
            staged = false,
            recoveryToken = "tok-fallback",
        )
        store.save(identity, fallbackComplete)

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
        fun createFakeBinder(): IBinder = Proxy.newProxyInstance(
            IBinder::class.java.classLoader,
            arrayOf(IBinder::class.java),
        ) { _, method, _ ->
            when (method.name) {
                "unlinkToDeath", "transact" -> true
                else -> null
            }
        } as IBinder

        val rejectPublish = AtomicBoolean(false)
        val notices = ArrayList<StageNotice>()
        val pub = StageChannel.Publisher(
            executor = Executor { task ->
                if (rejectPublish.get()) throw RejectedExecutionException("stage-bus-down")
                task.run()
            },
            maxTargetsPerPackage = 4,
            endpointFactory = ::createFakeBinder,
            sendNotice = { _, payload ->
                StageNotice.parse(payload)?.let(notices::add)
                true
            },
        )
        val _ = pub.subscribe("com.demo.r05b", createFakeBinder())
        val spec = AndroidHostAdapterCoordinator.TargetSpec(
            targetId = "r05b",
            packageName = "com.demo.r05b",
            catalog = catalog,
            catalogFingerprint = fp,
            moduleVersion = "1.0.0",
            prioritySymbols = setOf("s.a"),
        )
        val coordinator = AndroidHostAdapterCoordinator(idCache, store, remote, pub)

        val out = coordinator.adapt(spec, inst, mode = AndroidHostAdapterCoordinator.Mode.FORCE) { _, id, syms, _ ->
            if (syms.size == 1) {
                SymbolTable(id.versionCode, id.dexSha256, entries = mapOf("s.a" to Resolved.Class("p.StagedA")))
            } else {
                // 优先批发布成功后让阶段总线失效，全量失败时回退通知 partial=false 将失败
                rejectPublish.set(true)
                throw IllegalStateException("full-scan-boom")
            }
        }
        assertEquals(UpgradeCoordinator.Outcome.FAILED, out.status)
        assertEquals(listOf(true), notices.map { it.partial })

        // 恢复总线后新订阅者绝不可再收到残留的 partial=true 提示
        notices.clear()
        rejectPublish.set(false)
        val _ = pub.subscribe("com.demo.r05b", createFakeBinder())
        assertTrue("publishStageQuietly 失败后必须清理残留 partial 通知状态: $notices", notices.isEmpty())
    }

    @Test
    fun stagedAbort_concurrentCompleteCommit_preservesNewComplete() {
        val apk = createApkWithLibsAndDex("host_r05_concurrent.apk")
        val symA = ClassSymbol("s.a", ClassQuery(strings = listOf("a")))
        val symB = ClassSymbol("s.b", ClassQuery(strings = listOf("b")))
        val catalog = Catalog(listOf(symA, symB))
        val fp = catalog.fingerprint()
        val inst = HostVersion.installation(versionCode = 303L, files = listOf(apk), lastUpdateTime = 1237L)
        val idCache = InstalledDexIdentityCache(snapshot = { inst })
        val store = DirectoryAdaptationStore(temp.newFolder("store_r05_concurrent"))
        val identity = checkNotNull(idCache.current("com.demo.r05c"))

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
        val spec = AndroidHostAdapterCoordinator.TargetSpec(
            targetId = "r05c",
            packageName = "com.demo.r05c",
            catalog = catalog,
            catalogFingerprint = fp,
            moduleVersion = "1.0.0",
            prioritySymbols = setOf("s.a"),
        )
        val coordinator = AndroidHostAdapterCoordinator(idCache, store, remoteChannel = remote)

        val out = coordinator.adapt(spec, inst, mode = AndroidHostAdapterCoordinator.Mode.CHECK) { _, id, syms, _ ->
            if (syms.size == 1) {
                SymbolTable(id.versionCode, id.dexSha256, entries = mapOf("s.a" to Resolved.Class("p.StagedA")))
            } else {
                // 模拟另一个提交者在本轮清理之前已经将同身份的新完整表写入远端
                val concurrentComplete = SymbolTable(
                    packageName = "com.demo.r05c",
                    versionCode = id.versionCode,
                    dexSha256 = id.dexSha256,
                    catalog = fp,
                    entries = mapOf("s.a" to Resolved.Class("p.PeerA"), "s.b" to Resolved.Class("p.PeerB")),
                    partial = false,
                    staged = false,
                    recoveryToken = "tok-peer-complete",
                )
                val syncRes = remote.syncTable(id, concurrentComplete)
                assertTrue(syncRes.written)
                throw IllegalStateException("local-full-scan-failed")
            }
        }
        assertEquals(UpgradeCoordinator.Outcome.FAILED, out.status)
        val preserved = remote.readVerifiedTable(identity, fp, allowStagedPartial = false)
        assertNotNull("阶段中止条件清理绝不可误删并发提交者刚写入的完整远端表", preserved)
        assertEquals("tok-peer-complete", preserved?.recoveryToken)
        assertEquals(Resolved.Class("p.PeerB"), preserved?.entries?.get("s.b"))
    }

    @Test
    fun internalSymbolInMultiEntries_rejectedByCatalogCoverage() {
        val apk = createApkWithLibsAndDex("host_internal_multi.apk")
        val internalSym = ClassSymbol("s.internal", ClassQuery(strings = listOf("i"))).internal()
        val publicSym = ClassSymbol("s.pub", ClassQuery(strings = listOf("p")))
        val catalog = Catalog(listOf(internalSym, publicSym))
        val fp = catalog.fingerprint()
        val inst = HostVersion.installation(versionCode = 304L, files = listOf(apk), lastUpdateTime = 1238L)
        val idCache = InstalledDexIdentityCache(snapshot = { inst })
        val store = DirectoryAdaptationStore(temp.newFolder("store_internal_multi"))
        val coordinator = AndroidHostAdapterCoordinator(idCache, store)
        val spec = AndroidHostAdapterCoordinator.TargetSpec(
            targetId = "internal-multi",
            packageName = "com.demo.internal",
            catalog = catalog,
            catalogFingerprint = fp,
            moduleVersion = "1.0.0",
        )

        val out = coordinator.adapt(spec, inst, mode = AndroidHostAdapterCoordinator.Mode.CHECK) { _, id, _, _ ->
            SymbolTable(
                versionCode = id.versionCode,
                dexSha256 = id.dexSha256,
                entries = mapOf("s.pub" to Resolved.Class("p.Pub")),
                multiEntries = mapOf("s.internal" to listOf(Resolved.Class("p.Secret"))),
            )
        }
        assertEquals("内部单目标符号误入 multiEntries 必须被目录覆盖校验拦截", UpgradeCoordinator.Outcome.FAILED, out.status)
        assertTrue(out.error?.contains("s.internal") == true)
    }
}
