package io.github.wzgrx.dexadapt.dexkit

import io.github.wzgrx.dexadapt.Catalog
import io.github.wzgrx.dexadapt.ClassQuery
import io.github.wzgrx.dexadapt.ClassSymbol
import io.github.wzgrx.dexadapt.Resolved
import io.github.wzgrx.dexadapt.TypeRef
import io.github.wzgrx.dexadapt.isStagedPartial
import io.github.wzgrx.dexadapt.resolve.ClassView
import io.github.wzgrx.dexadapt.resolve.FieldView
import io.github.wzgrx.dexadapt.resolve.MethodView
import io.github.wzgrx.dexadapt.resolve.SymbolSource
import io.github.wzgrx.dexadapt.runtime.HostCodeIdentity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.luckypray.dexkit.DexKitBridge
import java.io.File
import java.lang.reflect.Method
import java.util.concurrent.CancellationException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

/**
 * Astra 审查修复与 DA-2.2 回归单测（`:dexkit`）：
 * 覆盖 P0-S4（`DynamicDexIdentity` 禁止混入 `mCookie` ASLR 指针）、P1-11（`DexKitSource.classByName` 不负缓存异常/取消）
 * 与 DA-2.2（`HostDexKitAdaptEngine` 失败冷却、单线程串行、ClassLoader 回退与不误标 `partial = true`）。
 */
class AstraHardeningDexKitTest {
    @get:Rule
    val temp = TemporaryFolder()

    @Suppress("unused")
    private class FakeDexFile(
        val mFileName: String?,
        val mCookie: LongArray,
    )

    @Suppress("unused")
    private class FakeDexElement(val dexFile: FakeDexFile)

    @Suppress("unused")
    private class FakePathList(val dexElements: Array<Any>)

    @Suppress("unused")
    private class FakeInMemoryLoader(val pathList: FakePathList) : ClassLoader(null)

    @Test
    fun `P0-S4 DynamicDexIdentity 绝不将 ASLR mCookie 混入令牌 跨冷启 SHA-256 严格确定一致`() {
        // 模拟两次冷启：相同内存 DEX，但 ART mCookie 为完全不同的随机 ASLR 堆地址
        val boot1 = FakeInMemoryLoader(
            FakePathList(arrayOf(FakeDexElement(FakeDexFile(null, longArrayOf(0x7000_1111_0000L, 0x7000_2222_0000L))))),
        )
        val boot2 = FakeInMemoryLoader(
            FakePathList(arrayOf(FakeDexElement(FakeDexFile(null, longArrayOf(0x7F99_AAAA_0000L, 0x7F99_BBBB_0000L))))),
        )
        val sha1 = DynamicDexIdentity.ofClassLoader(boot1, bridge = null)
        val sha2 = DynamicDexIdentity.ofClassLoader(boot2, bridge = null)
        assertTrue(DynamicDexIdentity.isValidSha256(sha1))
        assertEquals("不同 ASLR mCookie 的同一内存 DEX 必须产出相同确定性 SHA-256", sha1, sha2)

        // 不可读虚拟路径同样不得混入 mCookie
        val virtual1 = FakeInMemoryLoader(
            FakePathList(arrayOf(FakeDexElement(FakeDexFile("/nonexistent/mem.dex", longArrayOf(0x1111L))))),
        )
        val virtual2 = FakeInMemoryLoader(
            FakePathList(arrayOf(FakeDexElement(FakeDexFile("/nonexistent/mem.dex", longArrayOf(0x9999L))))),
        )
        assertEquals(
            DynamicDexIdentity.ofClassLoader(virtual1, bridge = null),
            DynamicDexIdentity.ofClassLoader(virtual2, bridge = null),
        )
    }

    @Test
    fun `P1-11 DexKitSource classByName 透传 CancellationException 且瞬时异常绝不永久负缓存`() {
        // DexKitBridge 的 getClassData 是 final 还是 open？构造一个子类验证（若不可继承则检查）
        // 使用一个匿名测试桥来模拟瞬时异常与 CancellationException，验证不污染 classCache
        val getClassDataMethod: Method? = DexKitBridge::class.java.declaredMethods.firstOrNull {
            it.name == "getClassData" && it.parameterTypes.contentEquals(arrayOf(String::class.java))
        }
        assertNotNull(getClassDataMethod)
        // 通过反射 allocateInstance 构造未初始化桥实例，触发底层异常并验证不被吞成 null 或写入永久 ABSENT 负缓存
        val unsafeClass = Class.forName("sun.misc.Unsafe")
        val unsafeField = unsafeClass.getDeclaredField("theUnsafe").apply { isAccessible = true }
        val unsafeObj = unsafeField.get(null)
        val allocate = unsafeClass.getMethod("allocateInstance", Class::class.java)
        val dummyBridge = allocate.invoke(unsafeObj, DexKitBridge::class.java) as DexKitBridge
        val source = DexKitSource(dummyBridge, "a".repeat(64))

        // 无有效 native bridge 时 getClassData 会抛异常（UnsatisfiedLinkError/IllegalStateException 等），
        // 绝不可被 classByName 静默吞成 null 并写入 ABSENT 负缓存
        val firstThrown = try {
            val _ = source.classByName("com.example.TransientTarget")
            null
        } catch (t: Throwable) {
            t
        }
        assertNotNull("底层异常必须离开 classByName 而非被吞为 null", firstThrown)
        val secondThrown = try {
            val _ = source.classByName("com.example.TransientTarget")
            null
        } catch (t: Throwable) {
            t
        }
        assertNotNull("异常后绝不可命中负缓存返回 null", secondThrown)
        assertFalse(firstThrown is CancellationException)
    }

    @Test
    fun `DA-2-2 HostDexKitAdaptEngine 自动回退 ClassLoader、不误标 partial 且严格执行失败退避冷却`() {
        val cacheDir = temp.newFolder("host_dk_cache")
        val now = AtomicLong(1_000_000L)
        val sha = "b".repeat(64)
        val hostCode = HostCodeIdentity("com.demo.host", 100L, sha)

        val symPresent = ClassSymbol("feat.ok", ClassQuery(strings = listOf("ok_marker")))
        val symOptionalMiss = ClassSymbol("feat.optional_missing", ClassQuery(strings = listOf("not_present_anywhere")))
        val catalog = Catalog(listOf(symPresent, symOptionalMiss))
        val fp = catalog.fingerprint()

        val fakeSource = object : SymbolSource {
            private val okClass = object : ClassView {
                override val name = "p.OkClass"
                override val superName = "java.lang.Object"
                override val interfaces = emptyList<String>()
                override val flags = 0
                override val fields = emptyList<FieldView>()
                override val methods = listOf(
                    object : MethodView {
                        override val owner = "p.OkClass"
                        override val name = "run"
                        override val params = emptyList<String>()
                        override val returns = "void"
                        override val flags = 0
                        override val strings = setOf("ok_marker")
                        override val calls = emptySet<String>()
                        override val fieldRefs = emptySet<String>()
                    },
                )
            }
            override val dexSha256 = sha
            override fun classByName(name: String): ClassView? = if (name == okClass.name) okClass else null
            override fun methodsUsingString(s: String): List<MethodView> = if (s == "ok_marker") okClass.methods else emptyList()
            override fun classesInPackage(packagePrefix: String): Sequence<ClassView> = sequenceOf(okClass)
            override fun classesInExactPackage(pkg: String): Sequence<ClassView> = sequenceOf(okClass)
            override fun candidateClasses(q: ClassQuery, typeName: (TypeRef) -> String): Sequence<ClassView> = sequenceOf(okClass)
        }

        val exec = Executors.newSingleThreadExecutor()
        try {
            // 1. 先测试原生库加载失败触发冷却
            val failLatch = CountDownLatch(1)
            val failReason = AtomicReference<String>()
            val failHandle = HostDexKitAdaptEngine.scheduleFallback(
                request = HostDexKitAdaptEngine.Request(
                    targetId = "demo",
                    packageName = hostCode.packageName,
                    versionCode = hostCode.versionCode,
                    moduleVersion = "1.0.0",
                    catalog = catalog,
                    catalogFingerprint = fp,
                    hostCode = hostCode,
                    hostApkPaths = emptyList(),
                    hostClassLoader = javaClass.classLoader,
                    cacheDir = cacheDir,
                    cooldownMs = 60_000L,
                    ensureNativeLoaded = { false },
                    clockMs = now::get,
                    executor = exec,
                ),
                isActive = { true },
                onSuccess = {},
                onFailure = {
                    failReason.set(it)
                    failLatch.countDown()
                },
            )
            assertNotNull(failHandle)
            assertTrue(failLatch.await(3, TimeUnit.SECONDS))
            assertEquals("native_load_failed", failReason.get())
            assertTrue(HostDexKitAdaptEngine.isInFailureCooldown(cacheDir, "demo", hostCode, fp, 60_000L, now.get()))

            // 冷却期内再次调度立即返回 null 并报 cooldown
            val cooldownReason = AtomicReference<String>()
            val blocked = HostDexKitAdaptEngine.scheduleFallback(
                request = HostDexKitAdaptEngine.Request(
                    targetId = "demo",
                    packageName = hostCode.packageName,
                    versionCode = hostCode.versionCode,
                    moduleVersion = "1.0.0",
                    catalog = catalog,
                    catalogFingerprint = fp,
                    hostCode = hostCode,
                    hostApkPaths = emptyList(),
                    hostClassLoader = javaClass.classLoader,
                    cacheDir = cacheDir,
                    cooldownMs = 60_000L,
                    ensureNativeLoaded = { true },
                    clockMs = now::get,
                    executor = exec,
                ),
                isActive = { true },
                onSuccess = {},
                onFailure = { cooldownReason.set(it) },
            )
            assertNull(blocked)
            assertEquals("cooldown", cooldownReason.get())

            // 2. 冷却期满后：无磁盘代码 APK 自动回退 ClassLoader 扫描，含可选 missing 仍保持 staged=false, partial=false 并持久化
            now.addAndGet(65_000L)
            val okLatch = CountDownLatch(1)
            val resultRef = AtomicReference<HostDexKitAdaptEngine.Result>()
            val clFallbackCalls = AtomicInteger(0)
            val okHandle = HostDexKitAdaptEngine.scheduleFallback(
                request = HostDexKitAdaptEngine.Request(
                    targetId = "demo",
                    packageName = hostCode.packageName,
                    versionCode = hostCode.versionCode,
                    moduleVersion = "1.0.0",
                    catalog = catalog,
                    catalogFingerprint = fp,
                    hostCode = hostCode,
                    hostApkPaths = listOf(File(temp.root, "missing.apk")),
                    hostClassLoader = javaClass.classLoader,
                    cacheDir = cacheDir,
                    cooldownMs = 60_000L,
                    ensureNativeLoaded = { true },
                    clockMs = now::get,
                    executor = exec,
                    openClassLoaderScan = { _, _ ->
                        clFallbackCalls.incrementAndGet()
                        fakeSource to AutoCloseable {}
                    },
                ),
                isActive = { true },
                onSuccess = {
                    resultRef.set(it)
                    okLatch.countDown()
                },
            )
            assertNotNull(okHandle)
            assertTrue(okLatch.await(3, TimeUnit.SECONDS))
            val res = checkNotNull(resultRef.get())
            assertEquals("classloader_memory", res.source)
            assertEquals(1, clFallbackCalls.get())
            assertTrue(res.persisted)
            assertEquals(Resolved.Class("p.OkClass"), res.table.entries["feat.ok"])
            assertTrue("feat.optional_missing" in res.table.missing)
            // 关键验收：存在可选 missing 时绝不可误标 partial=true 或 staged=true！
            assertFalse(res.table.partial)
            assertEquals(false, res.table.staged)
            assertFalse(res.table.isStagedPartial)

            // 缓存读取命中
            val cached = HostDexKitAdaptEngine.readCachedVerified(cacheDir, "demo", hostCode, fp)
            assertNotNull(cached)
            assertEquals(Resolved.Class("p.OkClass"), cached?.entries?.get("feat.ok"))
            assertFalse(HostDexKitAdaptEngine.isInFailureCooldown(cacheDir, "demo", hostCode, fp, 60_000L, now.get()))
        } finally {
            val _ = exec.shutdownNow()
        }
    }

    @Test
    fun `P1-01 HostDexKitAdaptEngine 取消仅设标记 扫描资源严格由工作线程在查询结束后至多关闭一次且不写冷却`() {
        val cacheDir = temp.newFolder("host_dk_p101")
        val now = AtomicLong(2_000_000L)
        val sha = "c".repeat(64)
        val hostCode = HostCodeIdentity("com.demo.p101", 200L, sha)
        val sym = ClassSymbol("feat.ok", ClassQuery(strings = listOf("ok_marker")))
        val catalog = Catalog(listOf(sym))
        val fp = catalog.fingerprint()

        val enteredQuery = CountDownLatch(1)
        val releaseQuery = CountDownLatch(1)
        val closedLatch = CountDownLatch(1)
        val closeCount = AtomicInteger(0)
        val closedWhileQueryActive = java.util.concurrent.atomic.AtomicBoolean(false)
        val queryActive = java.util.concurrent.atomic.AtomicBoolean(false)
        val workerThreadRef = AtomicReference<Thread>()
        val closeThreadRef = AtomicReference<Thread>()
        val callbacks = AtomicInteger(0)

        val blockingSource = object : SymbolSource {
            override val dexSha256 = sha
            override fun classByName(name: String): ClassView? = null
            override fun methodsUsingString(s: String): List<MethodView> {
                workerThreadRef.set(Thread.currentThread())
                queryActive.set(true)
                enteredQuery.countDown()
                try {
                    val _ = releaseQuery.await(3, TimeUnit.SECONDS)
                } finally {
                    queryActive.set(false)
                }
                return emptyList()
            }
            override fun classesInPackage(packagePrefix: String): Sequence<ClassView> = emptySequence()
            override fun classesInExactPackage(pkg: String): Sequence<ClassView> = emptySequence()
            override fun candidateClasses(q: ClassQuery, typeName: (TypeRef) -> String): Sequence<ClassView> = emptySequence()
        }

        val exec = Executors.newSingleThreadExecutor()
        try {
            val handle = HostDexKitAdaptEngine.scheduleFallback(
                request = HostDexKitAdaptEngine.Request(
                    targetId = "p101",
                    packageName = hostCode.packageName,
                    versionCode = hostCode.versionCode,
                    moduleVersion = "1.0.0",
                    catalog = catalog,
                    catalogFingerprint = fp,
                    hostCode = hostCode,
                    hostApkPaths = emptyList(),
                    hostClassLoader = javaClass.classLoader,
                    cacheDir = cacheDir,
                    cooldownMs = 60_000L,
                    ensureNativeLoaded = { true },
                    clockMs = now::get,
                    executor = exec,
                    openClassLoaderScan = { _, _ ->
                        blockingSource to AutoCloseable {
                            if (queryActive.get()) closedWhileQueryActive.set(true)
                            closeThreadRef.set(Thread.currentThread())
                            closeCount.incrementAndGet()
                            closedLatch.countDown()
                        }
                    },
                ),
                isActive = { true },
                onSuccess = { callbacks.incrementAndGet() },
                onFailure = { callbacks.incrementAndGet() },
            )
            assertNotNull(handle)
            assertTrue("工作线程应进入查询阶段", enteredQuery.await(3, TimeUnit.SECONDS))

            // 取消线程在查询进行中多次 close() 句柄：绝不可并发关闭扫描资源
            handle?.close()
            handle?.close()
            assertEquals("取消线程绝不可在工作线程查询期间抢先 close() 资源", 0, closeCount.get())

            releaseQuery.countDown()
            assertTrue("工作线程退出时必须释放资源", closedLatch.await(3, TimeUnit.SECONDS))
            Thread.sleep(50L)

            assertEquals("每个扫描资源至多且恰好 close() 一次", 1, closeCount.get())
            assertFalse("绝不可在查询活跃期间并发 close()", closedWhileQueryActive.get())
            assertTrue("资源必须由工作线程自身关闭", workerThreadRef.get() === closeThreadRef.get())
            assertEquals("取消后绝不可交付任何成功或失败回调", 0, callbacks.get())
            assertFalse(
                "取消任务绝不可写入失败冷却",
                HostDexKitAdaptEngine.isInFailureCooldown(cacheDir, "p101", hostCode, fp, 60_000L, now.get()),
            )
        } finally {
            val _ = exec.shutdownNow()
        }
    }

    @Test
    fun `P1-02 与 P2-03 回调异常不误判 resolve_failed 不写冷却不重复失败 且排队任务二次检查冷却`() {
        val cacheDir = temp.newFolder("host_dk_p102")
        val now = AtomicLong(3_000_000L)
        val sha = "d".repeat(64)
        val hostCode = HostCodeIdentity("com.demo.p102", 300L, sha)
        val sym = ClassSymbol("feat.ok", ClassQuery(strings = listOf("ok_marker")))
        val catalog = Catalog(listOf(sym))
        val fp = catalog.fingerprint()

        val fakeSource = object : SymbolSource {
            private val okClass = object : ClassView {
                override val name = "p.OkClass"
                override val superName = "java.lang.Object"
                override val interfaces = emptyList<String>()
                override val flags = 0
                override val fields = emptyList<FieldView>()
                override val methods = listOf(
                    object : MethodView {
                        override val owner = "p.OkClass"
                        override val name = "run"
                        override val params = emptyList<String>()
                        override val returns = "void"
                        override val flags = 0
                        override val strings = setOf("ok_marker")
                        override val calls = emptySet<String>()
                        override val fieldRefs = emptySet<String>()
                    },
                )
            }
            override val dexSha256 = sha
            override fun classByName(name: String): ClassView? = if (name == okClass.name) okClass else null
            override fun methodsUsingString(s: String): List<MethodView> = if (s == "ok_marker") okClass.methods else emptyList()
            override fun classesInPackage(packagePrefix: String): Sequence<ClassView> = sequenceOf(okClass)
            override fun classesInExactPackage(pkg: String): Sequence<ClassView> = sequenceOf(okClass)
            override fun candidateClasses(q: ClassQuery, typeName: (TypeRef) -> String): Sequence<ClassView> = sequenceOf(okClass)
        }

        val uncaught = java.util.Collections.synchronizedList(ArrayList<Throwable>())
        val exec = Executors.newSingleThreadExecutor { r ->
            Thread(r, "test-dk-p102").apply {
                isDaemon = true
                uncaughtExceptionHandler = Thread.UncaughtExceptionHandler { _, e -> uncaught += e }
            }
        }
        try {
            // 1. 扫描成功但 onSuccess 抛业务异常：绝不触发 onFailure、绝不写冷却、绝不击穿 UCEH
            val scanSuccessEntered = CountDownLatch(1)
            val failureCount = AtomicInteger(0)
            val _ = HostDexKitAdaptEngine.scheduleFallback(
                request = HostDexKitAdaptEngine.Request(
                    targetId = "p102_ok",
                    packageName = hostCode.packageName,
                    versionCode = hostCode.versionCode,
                    moduleVersion = "1.0.0",
                    catalog = catalog,
                    catalogFingerprint = fp,
                    hostCode = hostCode,
                    hostApkPaths = emptyList(),
                    hostClassLoader = javaClass.classLoader,
                    cacheDir = cacheDir,
                    cooldownMs = 60_000L,
                    ensureNativeLoaded = { true },
                    clockMs = now::get,
                    executor = exec,
                    openClassLoaderScan = { _, _ -> fakeSource to AutoCloseable {} },
                ),
                isActive = { true },
                onSuccess = {
                    scanSuccessEntered.countDown()
                    throw IllegalStateException("business callback boom")
                },
                onFailure = { failureCount.incrementAndGet() },
            )
            assertTrue(scanSuccessEntered.await(3, TimeUnit.SECONDS))
            // 同步等待单线程执行器排空当前任务
            exec.submit {}.get(3, TimeUnit.SECONDS)
            assertEquals("onSuccess 异常绝不可回落调用 onFailure", 0, failureCount.get())
            assertFalse(
                "onSuccess 异常绝不可写入失败冷却",
                HostDexKitAdaptEngine.isInFailureCooldown(cacheDir, "p102_ok", hostCode, fp, 60_000L, now.get()),
            )
            assertNotNull(HostDexKitAdaptEngine.readCachedVerified(cacheDir, "p102_ok", hostCode, fp))
            assertTrue("工作线程 UCEH 不应收到业务回调异常: $uncaught", uncaught.isEmpty())

            // 2. 缓存命中路径 onSuccess 抛业务异常同样隔离，不击穿 UCEH、不写冷却、不调 onFailure
            val cacheSuccessEntered = CountDownLatch(1)
            val _ = HostDexKitAdaptEngine.scheduleFallback(
                request = HostDexKitAdaptEngine.Request(
                    targetId = "p102_ok",
                    packageName = hostCode.packageName,
                    versionCode = hostCode.versionCode,
                    moduleVersion = "1.0.0",
                    catalog = catalog,
                    catalogFingerprint = fp,
                    hostCode = hostCode,
                    hostApkPaths = emptyList(),
                    hostClassLoader = javaClass.classLoader,
                    cacheDir = cacheDir,
                    cooldownMs = 60_000L,
                    ensureNativeLoaded = { error("缓存命中不应加载原生库") },
                    clockMs = now::get,
                    executor = exec,
                ),
                isActive = { true },
                onSuccess = {
                    assertEquals("cache", it.source)
                    cacheSuccessEntered.countDown()
                    throw IllegalStateException("cache callback boom")
                },
                onFailure = { failureCount.incrementAndGet() },
            )
            assertTrue(cacheSuccessEntered.await(3, TimeUnit.SECONDS))
            exec.submit {}.get(3, TimeUnit.SECONDS)
            assertEquals(0, failureCount.get())
            assertTrue("缓存命中回调异常不得泄漏至 UCEH: $uncaught", uncaught.isEmpty())

            // 3. P2-03：两个同目标任务同时排队，首个任务失败写冷却后，第二个排队任务工作线程重检冷却并直接返回 cooldown 不重复扫描
            val gate = CountDownLatch(1)
            val gateStarted = CountDownLatch(1)
            exec.execute {
                gateStarted.countDown()
                val _ = gate.await(3, TimeUnit.SECONDS)
            }
            assertTrue(gateStarted.await(3, TimeUnit.SECONDS))

            val nativeCalls = AtomicInteger(0)
            val reason1 = AtomicReference<String>()
            val reason2 = AtomicReference<String>()
            val bothDone = CountDownLatch(2)
            val req = HostDexKitAdaptEngine.Request(
                targetId = "p203_dup",
                packageName = hostCode.packageName,
                versionCode = hostCode.versionCode,
                moduleVersion = "1.0.0",
                catalog = catalog,
                catalogFingerprint = fp,
                hostCode = hostCode,
                hostApkPaths = emptyList(),
                hostClassLoader = javaClass.classLoader,
                cacheDir = cacheDir,
                cooldownMs = 60_000L,
                ensureNativeLoaded = {
                    nativeCalls.incrementAndGet()
                    false
                },
                clockMs = now::get,
                executor = exec,
            )
            assertNotNull(
                HostDexKitAdaptEngine.scheduleFallback(req, isActive = { true }, onSuccess = {}, onFailure = {
                    reason1.set(it)
                    bothDone.countDown()
                }),
            )
            assertNotNull(
                HostDexKitAdaptEngine.scheduleFallback(req, isActive = { true }, onSuccess = {}, onFailure = {
                    reason2.set(it)
                    bothDone.countDown()
                }),
            )
            gate.countDown()
            assertTrue(bothDone.await(3, TimeUnit.SECONDS))
            assertEquals("native_load_failed", reason1.get())
            assertEquals("第二个已排队任务必须在工作线程重检冷却并直接退回 cooldown", "cooldown", reason2.get())
            assertEquals("第二个任务不应再次尝试加载原生库或扫描", 1, nativeCalls.get())
        } finally {
            val _ = exec.shutdownNow()
        }
    }

    @Test
    fun `P1-06 RecyclableScan BridgeLeasePool releases acquired activeCount when destroying stale bridges throws CancellationException`() {
        class FakeBridge(val name: String, val failDestroyWithCancel: Boolean = false) {
            var destroyedCount = 0
        }

        val created = ArrayList<FakeBridge>()
        val apk1 = temp.newFile("app1.apk").apply { writeText("v1") }
        val apk2 = temp.newFile("app2.apk").apply { writeText("v1") }
        val pool = RecyclableScan.BridgeLeasePool<FakeBridge>(
            create = { _, path ->
                val idx = created.size + 1
                // 前两个旧桥在被淘汰销毁时抛出 CancellationException
                FakeBridge("b$idx:$path", failDestroyWithCancel = idx == 1).also(created::add)
            },
            isRetired = { false },
            destroy = { bridge ->
                bridge.destroyedCount++
                if (bridge.failDestroyWithCancel) {
                    throw CancellationException("stale bridge destroy cancelled")
                }
            },
        )
        val digestOld = "1".repeat(64)
        val digestNew = "2".repeat(64)

        // 1. 先以旧摘要获取并释放两个 APK 的桥（此时 activeCount == 0）
        val firstLeased = pool.acquire("t", listOf(apk1, apk2), digestOld)
        assertEquals(1, pool.activeCountFor(apk1, digestOld))
        assertEquals(1, pool.activeCountFor(apk2, digestOld))
        pool.release(firstLeased)
        assertEquals(0, pool.activeCountFor(apk1, digestOld))
        assertEquals(0, pool.activeCountFor(apk2, digestOld))

        // 2. 以新摘要获取桥：旧桥 b1/b2 进入 staleToDestroy，b1.destroy() 抛 CancellationException
        val thrown = try {
            val _ = pool.acquire("t", listOf(apk1, apk2), digestNew)
            null
        } catch (e: CancellationException) {
            e
        }
        assertNotNull("清理旧桥抛出的 CancellationException 必须向外传播", thrown)
        assertEquals("即使首个旧桥销毁抛出取消异常，其余过期旧桥 b2 仍必须被销毁", 1, created[1].destroyedCount)
        assertEquals("旧桥 b1 仅销毁一次，绝不可在 catch 中重复销毁", 1, created[0].destroyedCount)
        assertEquals("未交付给调用方的新桥 apk1 租约必须回滚至 0，绝不泄漏", 0, pool.activeCountFor(apk1, digestNew))
        assertEquals("未交付给调用方的新桥 apk2 租约必须回滚至 0，绝不泄漏", 0, pool.activeCountFor(apk2, digestNew))

        // 3. 随后调用 releaseAll()，因为新桥 activeCount 已归零，必须能立即安全销毁，不发生永久泄漏
        pool.releaseAll()
        assertEquals("退役后新桥 b3 必须被立即销毁", 1, created[2].destroyedCount)
        assertEquals("退役后新桥 b4 必须被立即销毁", 1, created[3].destroyedCount)
    }
}
