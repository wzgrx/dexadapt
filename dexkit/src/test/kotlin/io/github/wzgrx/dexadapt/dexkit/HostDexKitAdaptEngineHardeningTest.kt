package io.github.wzgrx.dexadapt.dexkit

import io.github.wzgrx.dexadapt.Catalog
import io.github.wzgrx.dexadapt.ClassQuery
import io.github.wzgrx.dexadapt.ClassSymbol
import io.github.wzgrx.dexadapt.Resolved
import io.github.wzgrx.dexadapt.SymbolTable
import io.github.wzgrx.dexadapt.TypeRef
import io.github.wzgrx.dexadapt.io.BoundedFileReads
import io.github.wzgrx.dexadapt.resolve.AccessFlag
import io.github.wzgrx.dexadapt.resolve.CandidateLookup
import io.github.wzgrx.dexadapt.resolve.ClassView
import io.github.wzgrx.dexadapt.resolve.FieldView
import io.github.wzgrx.dexadapt.resolve.MethodView
import io.github.wzgrx.dexadapt.resolve.SymbolSource
import io.github.wzgrx.dexadapt.resolve.packageOf
import io.github.wzgrx.dexadapt.runtime.HostCodeIdentity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.util.Collections
import java.util.concurrent.AbstractExecutorService
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

class HostDexKitAdaptEngineHardeningTest {
    private val sha1 = "a".repeat(64)
    private val sha2 = "b".repeat(64)
    private val catalog = Catalog(listOf(ClassSymbol("s1", ClassQuery(name = "com.demo.A"))))

    private fun fakeSource(sha: String): SymbolSource {
        val cls = object : ClassView {
            override val name = "com.demo.A"
            override val superName = "java.lang.Object"
            override val interfaces = emptyList<String>()
            override val flags = AccessFlag.PUBLIC
            override val fields = emptyList<FieldView>()
            override val methods = emptyList<MethodView>()
        }
        return object : SymbolSource {
            override val dexSha256: String = sha
            override fun classByName(name: String): ClassView? = if (name == cls.name) cls else null
            override fun methodsUsingString(s: String): List<MethodView> = emptyList()
            override fun classesInPackage(packagePrefix: String): Sequence<ClassView> = sequenceOf(cls)
            override fun classesInExactPackage(pkg: String): Sequence<ClassView> =
                if (packageOf(cls.name) == pkg) sequenceOf(cls) else emptySequence()
            override fun candidateClasses(q: ClassQuery, typeName: (TypeRef) -> String): Sequence<ClassView> = sequenceOf(cls)
        }
    }

    private fun makeRequest(
        targetId: String,
        cacheDir: File,
        sha: String = sha1,
        version: Long = 100L,
        clockMs: () -> Long = { 10_000L },
        executor: java.util.concurrent.ExecutorService? = null,
        ensureNative: () -> Boolean = { true },
        openClassLoader: (ClassLoader, DexKitConfig) -> Pair<SymbolSource, AutoCloseable> = { _, _ -> fakeSource(sha) to AutoCloseable {} },
    ) = HostDexKitAdaptEngine.Request(
        targetId = targetId,
        packageName = "com.demo.host",
        versionCode = version,
        moduleVersion = "0.20.0",
        catalog = catalog,
        catalogFingerprint = catalog.fingerprint(),
        hostCode = HostCodeIdentity("com.demo.host", version, sha),
        hostApkPaths = emptyList(),
        hostClassLoader = javaClass.classLoader,
        cacheDir = cacheDir,
        ensureNativeLoaded = ensureNative,
        clockMs = clockMs,
        executor = executor,
        openClassLoaderScan = openClassLoader,
    )

    @Test
    fun memoryFallback_requiresContentProofForSeedAndPersistence() {
        val dir = Files.createTempDirectory("da-identity").toFile()
        val loader = object : ClassLoader(null) {}
        val weak = DynamicDexIdentity.classLoaderIdentity(loader)
        assertEquals(DynamicDexIdentity.TrustLevel.WEAK_METADATA, weak.trustLevel)
        assertNull(DynamicDexIdentity.ofClassLoaderFilesOrNull(loader))
        val seed = SymbolTable(99L, sha2, entries = mapOf("s1" to Resolved.Class("com.demo.A")))
        try {
            for ((digest, expected) in listOf(weak.digest to weak.digest, sha2 to sha1, sha1 to sha1)) {
                var lookups = 0
                val source = object : SymbolSource by fakeSource(digest), CandidateLookup {
                    override fun contains(candidate: Resolved): Boolean {
                        lookups++
                        return true
                    }
                }
                val req = makeRequest("proof", dir, sha = expected, openClassLoader = { _, _ ->
                    source to AutoCloseable {}
                }).copy(hostClassLoader = loader)
                val trusted = digest == sha1
                val full = HostDexKitAdaptEngine.scanIncrementally(req, seed, emptySet(), {}, { _, _ -> })
                assertEquals(seed.entries, full.entries)
                assertEquals(trusted, lookups > 0)

                val result = CompletableFuture<HostDexKitAdaptEngine.Result>()
                HostDexKitAdaptEngine.scheduleFallback(req, { true }, { result.complete(it) }, { result.completeExceptionally(AssertionError(it)) })
                assertEquals(trusted, result.get(5, TimeUnit.SECONDS).persisted)
                assertEquals(trusted, File(dir, "host_dk_proof.json").exists())
            }
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun queueCapacity_isBounded() {
        val dir = Files.createTempDirectory("da20-13-cap").toFile()
        val dispatcher = HostScanDispatcher(maxQueueCapacity = 2)
        val started = CountDownLatch(1)
        val release = CountDownLatch(1)
        val rejected = Collections.synchronizedList(ArrayList<String>())
        try {
            val h0 = HostDexKitAdaptEngine.scheduleFallbackWithDispatcher(
                dispatcher = dispatcher,
                request = makeRequest("t0", dir, ensureNative = {
                    started.countDown()
                    release.await(5, TimeUnit.SECONDS)
                    true
                }),
                isActive = { true },
                onSuccess = {},
            )
            assertTrue(h0 != null)
            assertTrue(started.await(5, TimeUnit.SECONDS))
            // 排队填满 2 个槽位
            assertTrue(HostDexKitAdaptEngine.scheduleFallbackWithDispatcher(dispatcher, makeRequest("t1", dir), { true }, {}) != null)
            assertTrue(HostDexKitAdaptEngine.scheduleFallbackWithDispatcher(dispatcher, makeRequest("t2", dir), { true }, {}) != null)
            // 第 3 个排队请求必须立即被队列预算拒绝
            val h3 = HostDexKitAdaptEngine.scheduleFallbackWithDispatcher(
                dispatcher = dispatcher,
                request = makeRequest("t3", dir),
                isActive = { true },
                onSuccess = {},
                onFailure = { rejected += it },
            )
            assertNull(h3)
            assertEquals(listOf("executor_rejected:queue_full"), rejected)
        } finally {
            release.countDown()
            dir.deleteRecursively()
        }
    }

    @Test
    fun sameIdentityRequests_coalesced() {
        val dir = Files.createTempDirectory("da20-13-coal").toFile()
        val dispatcher = HostScanDispatcher(maxQueueCapacity = 4)
        val scanCount = AtomicInteger(0)
        val started = CountDownLatch(1)
        val release = CountDownLatch(1)
        val bothDone = CountDownLatch(2)
        try {
            val req = makeRequest("t-same", dir, ensureNative = {
                scanCount.incrementAndGet()
                started.countDown()
                release.await(5, TimeUnit.SECONDS)
                true
            })
            val h1 = HostDexKitAdaptEngine.scheduleFallbackWithDispatcher(dispatcher, req, { true }, { bothDone.countDown() })
            assertTrue(h1 != null)
            assertTrue(started.await(5, TimeUnit.SECONDS))
            val h2 = HostDexKitAdaptEngine.scheduleFallbackWithDispatcher(dispatcher, req, { true }, { bothDone.countDown() })
            assertTrue(h2 != null)
            release.countDown()
            assertTrue(bothDone.await(5, TimeUnit.SECONDS))
            assertEquals("相同身份与目录请求必须合并为单次扫描", 1, scanCount.get())
        } finally {
            release.countDown()
            dir.deleteRecursively()
        }
    }

    @Test
    fun supersededQueuedRequest_removedAndCancelledReleasesReferences() {
        val dir = Files.createTempDirectory("da20-13-sup").toFile()
        val dispatcher = HostScanDispatcher(maxQueueCapacity = 4)
        val started = CountDownLatch(1)
        val release = CountDownLatch(1)
        val executedVersions = Collections.synchronizedList(ArrayList<Long>())
        val allDone = CountDownLatch(1)
        try {
            // 占用 worker
            HostDexKitAdaptEngine.scheduleFallbackWithDispatcher(
                dispatcher = dispatcher,
                request = makeRequest("blocker", dir, ensureNative = {
                    started.countDown()
                    release.await(5, TimeUnit.SECONDS)
                    true
                }),
                isActive = { true },
                onSuccess = {},
            )
            assertTrue(started.await(5, TimeUnit.SECONDS))

            // 同键监听器满额后立即拒绝，另一加载器的请求应独立排队。
            val failures = mutableListOf<String>()
            val queued = makeRequest("loaders", dir)
            fun submit(req: HostDexKitAdaptEngine.Request) =
                HostDexKitAdaptEngine.scheduleFallbackWithDispatcher(dispatcher, req, { true }, {}, { failures += it })
            repeat(HostScanDispatcher.MAX_LISTENERS_PER_KEY) { assertTrue(submit(queued) != null) }
            assertNull(submit(queued))
            assertEquals(listOf("executor_rejected:listener_limit"), failures)
            val replacement = submit(queued.copy(hostClassLoader = object : ClassLoader(null) {}))
            assertEquals(List(HostScanDispatcher.MAX_LISTENERS_PER_KEY) { "superseded" }, failures.drop(1))
            checkNotNull(replacement).close()

            // 排队旧版本 100
            HostDexKitAdaptEngine.scheduleFallbackWithDispatcher(
                dispatcher = dispatcher,
                request = makeRequest("app", dir, sha = sha1, version = 100L, ensureNative = {
                    executedVersions += 100L
                    true
                }),
                isActive = { true },
                onSuccess = {},
                onFailure = { failures += it },
            )
            // 同 targetId 新版本 101 到达：必须移除队列中的旧版本 100
            HostDexKitAdaptEngine.scheduleFallbackWithDispatcher(
                dispatcher = dispatcher,
                request = makeRequest("app", dir, sha = sha2, version = 101L, ensureNative = {
                    executedVersions += 101L
                    true
                }),
                isActive = { true },
                onSuccess = { allDone.countDown() },
            )
            assertEquals(HostScanDispatcher.MAX_LISTENERS_PER_KEY + 2, failures.size)
            assertEquals("superseded", failures.last())
            // 排队一个随后立即取消的任务，验证立刻从队列移除
            val cancelledHandle = HostDexKitAdaptEngine.scheduleFallbackWithDispatcher(
                dispatcher = dispatcher,
                request = makeRequest("cancel-me", dir, ensureNative = {
                    executedVersions += 999L
                    true
                }),
                isActive = { true },
                onSuccess = {},
            )
            assertEquals(2, dispatcher.queuedCountForTest())
            cancelledHandle?.close()
            assertEquals("取消等待中请求必须立即移出队列", 1, dispatcher.queuedCountForTest())

            release.countDown()
            assertTrue(allDone.await(5, TimeUnit.SECONDS))
            assertEquals("仅新版本 101 允许执行，过期版本 100 与已取消任务均不得运行", listOf(101L), executedVersions)
        } finally {
            release.countDown()
            dir.deleteRecursively()
        }
    }

    @Test
    fun callerExecutor_notShutdown() {
        val dir = Files.createTempDirectory("da20-13-exec").toFile()
        val callerPool = Executors.newSingleThreadExecutor()
        val done = CountDownLatch(1)
        try {
            val req = makeRequest("t-caller", dir, executor = callerPool)
            val h = HostDexKitAdaptEngine.scheduleFallback(req, { true }, { done.countDown() })
            assertTrue(h != null)
            assertTrue(done.await(5, TimeUnit.SECONDS))
            assertFalse("调用方传入的 executor 绝不可被引擎关闭", callerPool.isShutdown)
        } finally {
            callerPool.shutdownNow()
            dir.deleteRecursively()
        }
    }

    @Test
    fun boundedFileReads_enforcesHardSizeLimit() {
        val dir = Files.createTempDirectory("da20-13-read").toFile()
        try {
            val f = File(dir, "big.txt").apply { writeBytes(ByteArray(128) { 'a'.code.toByte() }) }
            assertEquals(128, BoundedFileReads.readBytes(f, 128L).size)
            try {
                val _ = BoundedFileReads.readBytes(f, 127L)
                fail("超过字节上限必须抛出 FileSizeLimitExceededException")
            } catch (_: BoundedFileReads.FileSizeLimitExceededException) {
            }
            // 超大冷却文件必须被拒绝
            val backoff = File(dir, "host_dk_oversized.backoff").apply { writeBytes(ByteArray(4096) { '1'.code.toByte() }) }
            assertTrue(backoff.isFile)
            assertFalse(
                HostDexKitAdaptEngine.isInFailureCooldown(
                    cacheDir = dir,
                    targetId = "oversized",
                    hostCode = HostCodeIdentity("com.demo.host", 100L, sha1),
                    catalogFingerprint = catalog.fingerprint(),
                ),
            )
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun clockRollback_doesNotCreatePermanentCooldown() {
        val dir = Files.createTempDirectory("da20-13-clock").toFile()
        try {
            val id = HostCodeIdentity("com.demo.host", 100L, sha1)
            val fp = catalog.fingerprint()
            val backoff = File(dir, "host_dk_clk.backoff")
            backoff.writeText("100000\n100\n$sha1\n$fp\nerr\n", Charsets.UTF_8)
            assertTrue(HostDexKitAdaptEngine.isInFailureCooldown(dir, "clk", id, fp, cooldownMs = 60_000L, nowMs = 110_000L))
            // 系统时钟回拨到 failedAt 之前：绝不形成永久冷却
            assertFalse(HostDexKitAdaptEngine.isInFailureCooldown(dir, "clk", id, fp, cooldownMs = 60_000L, nowMs = 50_000L))
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun interrupt_doesNotWriteFailureCooldown() {
        val dir = Files.createTempDirectory("da20-13-int").toFile()
        val callerPool = Executors.newSingleThreadExecutor()
        val finished = CountDownLatch(1)
        try {
            val req = makeRequest(
                targetId = "int-target",
                cacheDir = dir,
                executor = callerPool,
                ensureNative = {
                    try {
                        throw InterruptedException("stop-now")
                    } finally {
                        finished.countDown()
                    }
                },
            )
            HostDexKitAdaptEngine.scheduleFallback(req, { true }, {})
            assertTrue(finished.await(5, TimeUnit.SECONDS))
            // 等待工作线程退出收尾
            callerPool.submit {}.get(5, TimeUnit.SECONDS)
            assertFalse(
                "中断绝不可写入失败退避冷却",
                HostDexKitAdaptEngine.isInFailureCooldown(dir, "int-target", req.hostCode, req.catalogFingerprint, nowMs = 10_000L),
            )
        } finally {
            callerPool.shutdownNow()
            dir.deleteRecursively()
        }
    }

    @Test
    fun coalescedSubmitDuringTerminalDelivery_notLost() {
        val dir = Files.createTempDirectory("da20-13-term-win").toFile()
        val dispatcher = HostScanDispatcher(maxQueueCapacity = 4)
        val secondDelivered = CountDownLatch(1)
        val firstDelivered = CountDownLatch(1)
        val scanCalls = AtomicInteger(0)
        try {
            val req = makeRequest("t-win", dir, ensureNative = {
                scanCalls.incrementAndGet()
                true
            })
            val h1 = HostDexKitAdaptEngine.scheduleFallbackWithDispatcher(
                dispatcher = dispatcher,
                request = req,
                isActive = { true },
                onSuccess = {
                    firstDelivered.countDown()
                    // 在首监听者终态回调内同步提交相同 key 的新请求：绝不可并入已终态任务遭清除丢失
                    val h2 = HostDexKitAdaptEngine.scheduleFallbackWithDispatcher(
                        dispatcher = dispatcher,
                        request = req,
                        isActive = { true },
                        onSuccess = { secondDelivered.countDown() },
                    )
                    assertTrue(h2 != null)
                },
            )
            assertTrue(h1 != null)
            assertTrue("首个请求应成功交付", firstDelivered.await(5, TimeUnit.SECONDS))
            assertTrue("终态交付窗口内提交的同 key 请求不得永久丢失", secondDelivered.await(5, TimeUnit.SECONDS))
            assertEquals(0, dispatcher.queuedCountForTest())
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun executorRejection_failsAllCoalescedAndQueuedListeners() {
        val dir = Files.createTempDirectory("da20-13-rej-all").toFile()
        val enteredExecute = CountDownLatch(1)
        val allowReject = CountDownLatch(1)
        val rejectingExecutor = object : AbstractExecutorService() {
            override fun shutdown() {}
            override fun shutdownNow(): MutableList<Runnable> = mutableListOf()
            override fun isShutdown(): Boolean = false
            override fun isTerminated(): Boolean = false
            override fun awaitTermination(timeout: Long, unit: TimeUnit): Boolean = true
            override fun execute(command: Runnable) {
                enteredExecute.countDown()
                val _ = allowReject.await(5, TimeUnit.SECONDS)
                throw RejectedExecutionException("worker-down")
            }
        }
        val dispatcher = HostScanDispatcher(maxQueueCapacity = 4, workerFactory = { rejectingExecutor })
        val failuresA = Collections.synchronizedList(ArrayList<String>())
        val failuresB = Collections.synchronizedList(ArrayList<String>())
        val failuresC = Collections.synchronizedList(ArrayList<String>())
        val aFinished = CountDownLatch(1)
        try {
            val reqA = makeRequest("t-a", dir)
            val reqC = makeRequest("t-c", dir)
            val tA = Thread {
                val hA = HostDexKitAdaptEngine.scheduleFallbackWithDispatcher(
                    dispatcher = dispatcher,
                    request = reqA,
                    isActive = { true },
                    onSuccess = {},
                    onFailure = { failuresA += it },
                )
                assertNull(hA)
                aFinished.countDown()
            }
            tA.start()
            assertTrue(enteredExecute.await(5, TimeUnit.SECONDS))
            // 在 A 调用 execute() 阻塞期间：B 合并至 A，C 排入队列
            val hB = HostDexKitAdaptEngine.scheduleFallbackWithDispatcher(
                dispatcher = dispatcher,
                request = reqA,
                isActive = { true },
                onSuccess = {},
                onFailure = { failuresB += it },
            )
            val hC = HostDexKitAdaptEngine.scheduleFallbackWithDispatcher(
                dispatcher = dispatcher,
                request = reqC,
                isActive = { true },
                onSuccess = {},
                onFailure = { failuresC += it },
            )
            assertTrue(hB != null && hC != null)
            allowReject.countDown()
            assertTrue(aFinished.await(5, TimeUnit.SECONDS))
            tA.join(5_000L)
            assertEquals(listOf("executor_rejected:RejectedExecutionException"), failuresA)
            assertEquals("合并至被拒任务的监听者必须收到确定性失败回调", listOf("executor_rejected:RejectedExecutionException"), failuresB)
            assertEquals("同批排队任务必须收到确定性失败回调，绝不永久滞留", listOf("executor_rejected:RejectedExecutionException"), failuresC)
            assertEquals(0, dispatcher.queuedCountForTest())
        } finally {
            allowReject.countDown()
            dir.deleteRecursively()
        }
    }

    @Test
    fun workerInterrupted_reschedulesRemainingQueuedTasks() {
        val dir = Files.createTempDirectory("da20-13-int-resched").toFile()
        val dispatcher = HostScanDispatcher(maxQueueCapacity = 4)
        val task1Started = CountDownLatch(1)
        val allowInterrupt = CountDownLatch(1)
        val task2Succeeded = CountDownLatch(1)
        try {
            val req1 = makeRequest("t-int-1", dir, ensureNative = {
                task1Started.countDown()
                val _ = allowInterrupt.await(5, TimeUnit.SECONDS)
                throw InterruptedException("task1-interrupted")
            })
            val req2 = makeRequest("t-int-2", dir)
            assertTrue(HostDexKitAdaptEngine.scheduleFallbackWithDispatcher(dispatcher, req1, { true }, {}) != null)
            assertTrue(task1Started.await(5, TimeUnit.SECONDS))
            assertTrue(
                HostDexKitAdaptEngine.scheduleFallbackWithDispatcher(
                    dispatcher = dispatcher,
                    request = req2,
                    isActive = { true },
                    onSuccess = { task2Succeeded.countDown() },
                ) != null,
            )
            allowInterrupt.countDown()
            assertTrue("前序任务中断退出后，队列中剩余任务必须被自动接续排空", task2Succeeded.await(5, TimeUnit.SECONDS))
            assertEquals(0, dispatcher.queuedCountForTest())
        } finally {
            allowInterrupt.countDown()
            dir.deleteRecursively()
        }
    }

    @Test
    fun queueFullFailureCallback_invokedOutsideDispatcherLock() {
        val dir = Files.createTempDirectory("da20-13-lockfree-cb").toFile()
        val dispatcher = HostScanDispatcher(maxQueueCapacity = 1)
        val started = CountDownLatch(1)
        val release = CountDownLatch(1)
        val callbackError = AtomicReference<Throwable?>()
        val callbackRan = AtomicBoolean(false)
        try {
            assertTrue(
                HostDexKitAdaptEngine.scheduleFallbackWithDispatcher(
                    dispatcher = dispatcher,
                    request = makeRequest("t0", dir, ensureNative = {
                        started.countDown()
                        val _ = release.await(5, TimeUnit.SECONDS)
                        true
                    }),
                    isActive = { true },
                    onSuccess = {},
                ) != null,
            )
            assertTrue(started.await(5, TimeUnit.SECONDS))
            val queuedHandle = HostDexKitAdaptEngine.scheduleFallbackWithDispatcher(
                dispatcher = dispatcher,
                request = makeRequest("t1", dir),
                isActive = { true },
                onSuccess = {},
            )
            assertTrue(queuedHandle != null)
            val rejected = HostDexKitAdaptEngine.scheduleFallbackWithDispatcher(
                dispatcher = dispatcher,
                request = makeRequest("t2", dir),
                isActive = { true },
                onSuccess = {},
                onFailure = { reason ->
                    callbackRan.set(true)
                    assertEquals("executor_rejected:queue_full", reason)
                    // 若 onFailure 在持有调度锁期间被调用，子线程获取同一锁将死锁
                    val done = CountDownLatch(1)
                    val helper = Thread {
                        try {
                            assertEquals(1, dispatcher.queuedCountForTest())
                            queuedHandle?.close()
                            assertEquals(0, dispatcher.queuedCountForTest())
                        } catch (t: Throwable) {
                            callbackError.set(t)
                        } finally {
                            done.countDown()
                        }
                    }
                    helper.start()
                    assertTrue("队列满载 onFailure 必须在调度锁外执行，绝不得死锁", done.await(3, TimeUnit.SECONDS))
                },
            )
            assertNull(rejected)
            assertTrue(callbackRan.get())
            callbackError.get()?.let { throw it }
        } finally {
            release.countDown()
            dir.deleteRecursively()
        }
    }

    @Test
    fun boundedFileReads_maxLongBudget_doesNotLoopInfinitely() {
        val dir = Files.createTempDirectory("da20-13-maxlong").toFile()
        try {
            val empty = File(dir, "empty.bin").apply { writeBytes(ByteArray(0)) }
            val small = File(dir, "small.bin").apply { writeBytes("dexadapt-v020".toByteArray(Charsets.UTF_8)) }
            assertEquals(0, BoundedFileReads.readBytes(empty, Long.MAX_VALUE).size)
            assertEquals("dexadapt-v020", BoundedFileReads.readUtf8(small, Long.MAX_VALUE))
            assertEquals(0, BoundedFileReads.readBytes(empty, 0L).size)
            try {
                val _ = BoundedFileReads.readBytes(small, 0L)
                fail("非空文件在 maxBytes=0 时必须抛出 FileSizeLimitExceededException")
            } catch (_: BoundedFileReads.FileSizeLimitExceededException) {
            }
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun mergedActiveListenerDuringInactiveSnapshot_isDelivered() {
        val dir = Files.createTempDirectory("da20-13-r01-merge").toFile()
        val dispatcher = HostScanDispatcher(maxQueueCapacity = 4)
        val listenerAChecking = CountDownLatch(1)
        val allowListenerAReturnFalse = CountDownLatch(1)
        val listenerBDelivered = CountDownLatch(1)
        val listenerAResults = AtomicInteger(0)
        val listenerBResults = AtomicInteger(0)
        try {
            val req = makeRequest("t-r01-merge", dir)
            val h1 = HostDexKitAdaptEngine.scheduleFallbackWithDispatcher(
                dispatcher = dispatcher,
                request = req,
                isActive = {
                    // 首次在提交线程返回 true；随后在工作线程 hasAnyActiveListener() 锁外检查期间阻塞等待 B 合并后再返回 false
                    if (Thread.currentThread().name == HostDexKitAdaptEngine.DEFAULT_THREAD_NAME) {
                        listenerAChecking.countDown()
                        val _ = allowListenerAReturnFalse.await(5, TimeUnit.SECONDS)
                        false
                    } else {
                        true
                    }
                },
                onSuccess = { listenerAResults.incrementAndGet() },
            )
            assertTrue(h1 != null)
            assertTrue("工作线程应进入 listener A 的 isActive() 快照检查", listenerAChecking.await(5, TimeUnit.SECONDS))

            // 在 A 失活快照判定窗口内合并入活跃监听者 B
            val h2 = HostDexKitAdaptEngine.scheduleFallbackWithDispatcher(
                dispatcher = dispatcher,
                request = req,
                isActive = { true },
                onSuccess = {
                    listenerBResults.incrementAndGet()
                    listenerBDelivered.countDown()
                },
            )
            assertTrue(h2 != null)
            allowListenerAReturnFalse.countDown()

            assertTrue("失活快照窗口期间合并入同任务的活跃监听者 B 必须收到交付，绝不可被静默丢弃", listenerBDelivered.await(5, TimeUnit.SECONDS))
            assertEquals(1, listenerBResults.get())
            assertEquals(0, listenerAResults.get())
        } finally {
            allowListenerAReturnFalse.countDown()
            dir.deleteRecursively()
        }
    }

    @Test
    fun runnerThrowsBeforeTerminal_activeListenersReceiveFailure() {
        val dir = Files.createTempDirectory("da20-13-r01-throw").toFile()
        val dispatcher = HostScanDispatcher(maxQueueCapacity = 4)
        val started = CountDownLatch(1)
        val releaseThrow = CountDownLatch(1)
        val failures = Collections.synchronizedList(ArrayList<String>())
        val bothFailed = CountDownLatch(2)
        try {
            val req = makeRequest("t-r01-throw", dir)
            val h1 = dispatcher.submit(
                request = req,
                isActive = { true },
                onSuccess = {},
                onFailure = {
                    failures += it
                    bothFailed.countDown()
                },
            ) { _, _ ->
                started.countDown()
                val _ = releaseThrow.await(5, TimeUnit.SECONDS)
                throw IllegalStateException("unexpected-runner-boom")
            }
            assertTrue(h1 != null)
            assertTrue(started.await(5, TimeUnit.SECONDS))
            val h2 = dispatcher.submit(
                request = req,
                isActive = { true },
                onSuccess = {},
                onFailure = {
                    failures += it
                    bothFailed.countDown()
                },
            ) { _, _ ->
                error("should coalesce into running task")
            }
            assertTrue(h2 != null)
            releaseThrow.countDown()

            assertTrue("runner 抛普通异常前尚未终态时，所有活跃监听者必须收到失败回调", bothFailed.await(5, TimeUnit.SECONDS))
            assertEquals(
                listOf("scan_runner_exception:IllegalStateException", "scan_runner_exception:IllegalStateException"),
                failures,
            )
        } finally {
            releaseThrow.countDown()
            dir.deleteRecursively()
        }
    }
}
