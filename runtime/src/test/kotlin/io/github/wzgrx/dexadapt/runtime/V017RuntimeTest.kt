package io.github.wzgrx.dexadapt.runtime

import io.github.wzgrx.dexadapt.AliasSymbol
import io.github.wzgrx.dexadapt.ClassQuery
import io.github.wzgrx.dexadapt.ClassSymbol
import io.github.wzgrx.dexadapt.FieldQuery
import io.github.wzgrx.dexadapt.FieldSymbol
import io.github.wzgrx.dexadapt.MethodQuery
import io.github.wzgrx.dexadapt.MethodShape
import io.github.wzgrx.dexadapt.MethodSymbol
import io.github.wzgrx.dexadapt.Resolved
import io.github.wzgrx.dexadapt.SymbolTable
import io.github.wzgrx.dexadapt.TypeRef
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

class V017RuntimeTest {
    @get:Rule
    val temp = TemporaryFolder()

    class DemoHost {
        private var value: Int = 7
        fun add(x: Int): Int = value + x
    }

    class OverlayHost {
        fun add(x: Int): Int = x * 10
    }

    @Test
    fun `HookCircuitBreaker handles consecutive, sliding-window, half-open cooldown, telemetry and table reset`() {
        var now = 1_000L
        val events = ArrayList<HookCircuitBreaker.BreakerEvent>()
        val breaker = HookCircuitBreaker(
            policy = HookCircuitBreaker.BreakerPolicy(
                maxConsecutiveFailures = 2,
                maxFailuresInWindow = 3,
                windowMs = 10_000L,
                cooldownMs = 5_000L,
                halfOpenSuccessesToClose = 1,
            ),
            telemetry = HookCircuitBreaker.BreakerTelemetry { events += it },
            clockMs = { now },
        )

        val tableV1 = SymbolTable(1, "a".repeat(64), emptyMap(), catalog = "cat1", packageName = "com.demo")
        val tableV2 = SymbolTable(2, "b".repeat(64), emptyMap(), catalog = "cat1", packageName = "com.demo")
        assertFalse(breaker.onTableChanged(tableV1))

        // 连续 2 次失败触发熔断 CLOSED -> OPEN
        assertEquals(HookCircuitBreaker.BreakerState.CLOSED, breaker.recordFailure("f.sym", IllegalStateException("e1"), table = tableV1))
        assertEquals(HookCircuitBreaker.BreakerState.OPEN, breaker.recordFailure("f.sym", IllegalStateException("e2"), table = tableV1))
        assertEquals(now, breaker.snapshots().getValue("f.sym").openedAtMs)
        assertEquals(now, events.last().timestampMs)
        assertTrue(breaker.isTripped("f.sym"))
        assertFalse(breaker.allowExecution("f.sym"))

        // 冷却到期后进入 HALF_OPEN，只放行单探针
        now += 5_000L
        assertEquals(HookCircuitBreaker.BreakerState.HALF_OPEN, breaker.state("f.sym"))
        assertTrue(breaker.allowExecution("f.sym", table = tableV1))
        assertFalse(breaker.allowExecution("f.sym", table = tableV1))

        // 探针成功后恢复 CLOSED
        breaker.recordSuccess("f.sym", table = tableV1)
        assertEquals(HookCircuitBreaker.BreakerState.CLOSED, breaker.state("f.sym"))

        // 非连续但在滑动窗口内累计 3 次失败触发熔断
        val _ = breaker.recordFailure("f.win", RuntimeException("w1"), table = tableV1)
        breaker.recordSuccess("f.win", table = tableV1)
        val _ = breaker.recordFailure("f.win", RuntimeException("w2"), table = tableV1)
        breaker.recordSuccess("f.win", table = tableV1)
        assertEquals(HookCircuitBreaker.BreakerState.OPEN, breaker.recordFailure("f.win", RuntimeException("w3"), table = tableV1))
        assertTrue("f.win" in breaker.trippedKeys())

        // 升级换表自动复位全部熔断状态
        assertTrue(breaker.onTableChanged(tableV2))
        assertFalse(breaker.isTripped("f.win"))
        assertTrue(events.any { it.newState == HookCircuitBreaker.BreakerState.OPEN && it.tableDexSha256 == tableV1.dexSha256 })
        assertTrue(events.any { it.newState == HookCircuitBreaker.BreakerState.HALF_OPEN })
        assertTrue(events.any { it.previousState == HookCircuitBreaker.BreakerState.HALF_OPEN && it.newState == HookCircuitBreaker.BreakerState.CLOSED })
    }

    @Test
    fun `半开探针执行成功后遥测抛错不会再执行 fallback`() {
        var now = 0L
        val breaker = HookCircuitBreaker(
            policy = HookCircuitBreaker.BreakerPolicy(maxConsecutiveFailures = 1, cooldownMs = 1),
            telemetry = { if (it.newState == HookCircuitBreaker.BreakerState.CLOSED) throw AssertionError() },
            clockMs = { now },
        )
        val _ = breaker.recordFailure("k", RuntimeException())
        now++
        var actions = 0
        var fallbacks = 0
        val _ = assertThrows(AssertionError::class.java) {
            breaker.guard("k", fallback = { fallbacks++ }) { actions++ }
        }
        assertEquals(1, actions)
        assertEquals(0, fallbacks)
    }

    @Test
    fun `SymbolHooks integrates HookCircuitBreaker for bundled symbols and supports zero-reflection main thread checker`() {
        val clsSym = ClassSymbol("demo.cls", ClassQuery(name = DemoHost::class.java.name))
        val addSym = MethodSymbol("demo.add", MethodQuery(owner = TypeRef.Of(clsSym), shape = MethodShape(name = "add")))
        val aliasSym = AliasSymbol("demo.addAlias", addSym)
        val table = SymbolTable(
            versionCode = 1,
            dexSha256 = "c".repeat(64),
            entries = mapOf(
                "demo.cls" to Resolved.Class(DemoHost::class.java.name),
                "demo.add" to Resolved.Method(DemoHost::class.java.name, "add", listOf("int"), "int"),
            ),
        )
        val linker = SymbolLinker(table, javaClass.classLoader)
        val breaker = HookCircuitBreaker(HookCircuitBreaker.BreakerPolicy(maxConsecutiveFailures = 2))
        val hooks = SymbolHooks(linker, contracts = { null }, circuitBreaker = breaker)

        var hookedGate: SymbolHooks.Gate? = null
        val exec = hooks.hook(aliasSym, featureId = "feat.math") { m, g -> hookedGate = g; m }
        assertNotNull(exec)
        val gate = hookedGate!!
        assertTrue(gate.open)

        // 连续两次回调异常触发熔断，后续直接走 fallback 放行宿主原逻辑
        var actionRuns = 0
        repeat(3) {
            val out = gate.guard(fallback = { 42 }) {
                actionRuns++
                throw IllegalStateException("hook boom")
            }
            assertEquals(42, out)
        }
        assertEquals(2, actionRuns)
        assertFalse(gate.open)
        assertTrue(gate.tripped)
        assertTrue(gate.problem!!.contains("circuit breaker"))

        // 注入零反射主线程判定器
        try {
            SymbolHooks.setMainThreadChecker { true }
            assertTrue(SymbolHooks.onMainThread())
            SymbolHooks.setMainThreadChecker { false }
            assertFalse(SymbolHooks.onMainThread())
        } finally {
            SymbolHooks.setMainThreadChecker(null)
        }
    }

    @Test
    fun `SymbolLinker supports multi-ClassLoader priority chain, overlay hot layering, AliasSymbol, dollar-id and MissRecorder`() {
        val clsSym = ClassSymbol("d.cls", ClassQuery(name = DemoHost::class.java.name))
        val addSym = MethodSymbol("d.add", MethodQuery(owner = TypeRef.Of(clsSym)))
        val valSym = FieldSymbol("d.val", FieldQuery(TypeRef.Of(clsSym)))
        val missSym = MethodSymbol("d.miss", MethodQuery(owner = TypeRef.Of(clsSym)))
        val clsAlias = AliasSymbol("d.clsAlias", clsSym)
        val addAlias = AliasSymbol("d.addAlias", addSym)
        val valAlias = AliasSymbol("d.valAlias", valSym)

        val baseTable = SymbolTable(
            versionCode = 1,
            dexSha256 = "d".repeat(64),
            entries = mapOf(
                "d.cls" to Resolved.Class(DemoHost::class.java.name),
                "d.add" to Resolved.Method(DemoHost::class.java.name, "add", listOf("int"), "int"),
                "d.val" to Resolved.Field(DemoHost::class.java.name, "value", "int"),
            ),
            missing = mapOf("d.miss" to "no match"),
            packageName = "com.demo",
        )
        val linker = SymbolLinker(baseTable, javaClass.classLoader)

        // AliasSymbol 与 *OrNull 重载 + $id 解析
        assertEquals(DemoHost::class.java, linker.clazz(clsAlias))
        assertEquals(DemoHost::class.java, linker.clazzOrNull(clsAlias))
        assertEquals("add", linker.method(addAlias).name)
        assertEquals("add", linker.methodOrNull(addAlias)?.name)
        assertEquals("value", linker.field(valAlias).name)
        assertEquals("value", linker.fieldOrNull(valAlias)?.name)
        assertEquals(DemoHost::class.java, linker.resolveTypeName("\$d.cls"))
        assertEquals(Array<DemoHost>::class.java, linker.resolveTypeName("\$d.cls[]"))
        assertEquals(String::class.java, linker.resolveTypeName("java.lang.String"))

        // 内置线程局部 MissRecorder（支持嵌套）
        val capture = linker.recordMisses {
            assertNull(linker.methodOrNull(missSym))
            val inner = linker.recordMisses {
                assertNull(linker.clazzOrNull(ClassSymbol("d.notInTable", ClassQuery())))
            }
            assertEquals(setOf("d.notInTable"), inner.missedIds)
            "ok"
        }
        assertEquals("ok", capture.value)
        assertEquals(setOf("d.miss", "d.notInTable"), capture.missedIds)
        assertNull(linker.currentMissRecorder())

        // 多 ClassLoader 优先级链：高优先级补丁 loader 优先于主 loader，低优先级插件 loader 兜底
        val dynamicName = OverlayHost::class.java.name
        val overlayClassBytes = javaClass.classLoader
            .getResourceAsStream(dynamicName.replace('.', '/') + ".class")!!
            .use { it.readBytes() }
        val primaryBlockingLoader = object : ClassLoader(javaClass.classLoader) {
            override fun loadClass(name: String, resolve: Boolean): Class<*> {
                if (name == dynamicName) throw ClassNotFoundException(name)
                return super.loadClass(name, resolve)
            }
        }
        fun isolatedLoader(): ClassLoader = object : ClassLoader(javaClass.classLoader) {
            private var defined: Class<*>? = null
            override fun loadClass(name: String, resolve: Boolean): Class<*> {
                if (name == dynamicName) {
                    val c = defined ?: defineClass(name, overlayClassBytes, 0, overlayClassBytes.size).also { defined = it }
                    if (resolve) resolveClass(c)
                    return c
                }
                return super.loadClass(name, resolve)
            }
        }
        val patchLoader = isolatedLoader()
        val pluginLoader = isolatedLoader()
        val chainLinker = SymbolLinker(baseTable, primaryBlockingLoader)
        val dynSym = ClassSymbol("d.dyn", ClassQuery(name = dynamicName))
        val overlayWithDyn = baseTable.copy(entries = mapOf("d.dyn" to Resolved.Class(dynamicName)))
        val _ = chainLinker.mergeOverlay(overlayWithDyn, tag = "plugin-v1")
        assertNull(chainLinker.clazzOrNull(dynSym))

        val pluginHandle = chainLinker.attachClassLoader(pluginLoader, tag = "plugin", priority = -10)
        assertTrue(chainLinker.clazz(dynSym).classLoader === pluginLoader)
        val patchHandle = chainLinker.attachClassLoader(patchLoader, tag = "tinker-patch", priority = 10)
        assertEquals(listOf("tinker-patch", "plugin"), chainLinker.attachedClassLoaderTags())
        assertTrue(chainLinker.clazz(dynSym).classLoader === patchLoader)
        patchHandle.close()
        assertTrue(chainLinker.clazz(dynSym).classLoader === pluginLoader)
        pluginHandle.close()
        assertNull(chainLinker.clazzOrNull(dynSym))

        // Overlay 结合 BindingTransaction 增量重绑
        var reboundCount = 0
        val node = object : BindingTransaction.Node {
            override val id = "feat.add"
            override var installed = true
            override val startupOnly = false
            override val dependsOn = emptySet<String>()
            override val symbols = setOf("d.add")
            override fun uninstall() { installed = false }
            override fun install(): Boolean { reboundCount++; installed = true; return true }
            override fun requireRestart() {}
        }
        val patchOverlay = baseTable.copy(
            entries = mapOf("d.add" to Resolved.Method(OverlayHost::class.java.name, "add", listOf("int"), "int")),
        )
        val tx = linker.mergeOverlayWithTransaction(patchOverlay, tag = "hotfix-1", nodes = listOf(node))
        assertTrue(tx.applied)
        assertEquals(setOf("feat.add"), tx.rebound)
        assertEquals(1, reboundCount)
        assertEquals(OverlayHost::class.java, linker.method(addSym).declaringClass)
        assertTrue("hotfix-1" in linker.activeOverlays())

        val _ = linker.removeOverlay("hotfix-1")
        assertEquals(DemoHost::class.java, linker.method(addSym).declaringClass)
    }

    @Test
    fun `InstalledDexIdentityCache supports package-scoped tickets and event-driven awaitTicket`() {
        val apk = temp.newFile("app.apk").apply {
            writeText("payload")
            val _ = setLastModified(System.currentTimeMillis() - 10_000L)
        }
        val installed = InstalledDexIdentityCache.Installation(100L, 1234L, listOf(apk))
        val began = CountDownLatch(1)
        val release = CountDownLatch(1)
        val publishedPkgs = ArrayList<String>()

        val cache = InstalledDexIdentityCache(
            snapshot = { installed },
            directory = temp.newFolder("id-cache"),
            digest = {
                began.countDown()
                check(release.await(5, TimeUnit.SECONDS))
                "e".repeat(64)
            },
        ).withPackageTickets(
            publish = { pkg, _, _ -> synchronized(publishedPkgs) { publishedPkgs += pkg } },
        )

        val waiterEntered = CountDownLatch(1)
        val waiterThreadRef = java.util.concurrent.atomic.AtomicReference<Thread?>()
        val pool = Executors.newFixedThreadPool(2)
        try {
            val producer = pool.submit<VerifiedDigestTicket?> { cache.getOrComputeTicket("com.host.alpha") }
            assertTrue(began.await(5, TimeUnit.SECONDS))
            // 回归：在途计算期间调用短超时 awaitTicket 必须按时返回 null，绝不能被 synchronized(slot) 阻塞
            val shortStart = System.nanoTime()
            assertNull(cache.awaitTicket("com.host.alpha", timeoutMs = 40L))
            val shortElapsedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - shortStart)
            assertTrue("short awaitTicket should honor timeoutMs without blocking on slot lock (was ${shortElapsedMs}ms)", shortElapsedMs < 1_000L)

            val waiter = pool.submit<VerifiedDigestTicket?> {
                waiterThreadRef.set(Thread.currentThread())
                waiterEntered.countDown()
                cache.awaitTicket("com.host.alpha", timeoutMs = 5_000L)
            }
            assertTrue(waiterEntered.await(5, TimeUnit.SECONDS))
            // 确定性等待 waiter 进入 CompletableFuture.get 阻塞态后再放行 producer，杜绝 Windows 无 ctime 缓存下的调度竞态
            val waitDeadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(2)
            while (System.nanoTime() < waitDeadline) {
                val state = waiterThreadRef.get()?.state
                if (state == Thread.State.TIMED_WAITING || state == Thread.State.WAITING) break
                Thread.sleep(2)
            }
            release.countDown()
            val t1 = producer.get(5, TimeUnit.SECONDS)
            val t2 = waiter.get(5, TimeUnit.SECONDS)
            assertNotNull(t1)
            assertEquals(t1, t2)
            assertEquals("com.host.alpha", t1?.packageName)
            assertEquals("e".repeat(64), t1?.dexSha256)
            if (apk.toPath().fileSystem.supportedFileAttributeViews().contains("unix")) {
                assertTrue(publishedPkgs.contains("com.host.alpha"))
            }
        } finally {
            release.countDown()
            pool.shutdownNow()
        }
    }

    @Test
    fun `DirectoryAdaptationStore evicts LRU entries and accepts full tables with optional missing via isStagedPartial`() {
        val dir = temp.newFolder("store-lru")
        val store = DirectoryAdaptationStore(dir, maxEntries = 2, maxBytes = 1024L * 1024L)
        val id1 = HostCodeIdentity("com.a", 1, "1".repeat(64))
        val id2 = HostCodeIdentity("com.a", 2, "2".repeat(64))
        val id3 = HostCodeIdentity("com.a", 3, "3".repeat(64))

        fun fullWithOptionalMissing(id: HostCodeIdentity) = SymbolTable(
            versionCode = id.versionCode,
            dexSha256 = id.dexSha256,
            entries = mapOf("core.a" to Resolved.Class("a.A")),
            missing = mapOf("optional.x" to "no match"),
            catalog = "cat-v17",
            packageName = id.packageName,
            partial = true, // 即使旧标志误置 true，只要显式 staged=false 仍属于完整表！
            staged = false,
        )

        store.save(id1, fullWithOptionalMissing(id1))
        Thread.sleep(20)
        store.save(id2, fullWithOptionalMissing(id2))
        Thread.sleep(20)
        store.save(id3, fullWithOptionalMissing(id3))

        val savedFiles = dir.listFiles { f -> f.isFile && f.name.endsWith(".json") }.orEmpty()
        assertEquals(2, savedFiles.size)
        assertNull(store.local(id1, "cat-v17"))
        assertNotNull(store.local(id2, "cat-v17"))
        assertNotNull(store.local(id3, "cat-v17"))
    }

    @Test
    fun `AdaptPolicy uses isStagedPartial and exits observation mode when bundled catches up with local`() {
        val id = HostCodeIdentity("com.demo", 10, "f".repeat(64))
        val local = SymbolTable(
            versionCode = 10,
            dexSha256 = id.dexSha256,
            entries = mapOf("s1" to Resolved.Class("x.A")),
            missing = mapOf("opt" to "no match"),
            catalog = "cat-1",
            generator = "dexkit",
            generatedAt = 999L,
            apk = "/data/app/base.apk:1:2",
            packageName = "com.demo",
            partial = true,
            staged = false,
        )
        val bundled = SymbolTable(
            versionCode = 10,
            dexSha256 = id.dexSha256,
            entries = mapOf("s1" to Resolved.Class("x.A")),
            missing = mapOf("opt" to "no match"),
            catalog = "",
            packageName = "com.demo",
            staged = false,
        )
        assertTrue(AdaptPolicy.isCacheableComplete(local))
        assertTrue(AdaptPolicy.equivalentDelivery(local, bundled))

        // 仅 local 存在时选中 LOCAL（需要观察）
        val localOnly = AdaptPolicy.chooseVerified(id, local, null, "cat-1")
        assertEquals(AdaptPolicy.Source.LOCAL, localOnly.source)
        assertTrue(localOnly.observe)

        // 内置表追平且内容等价时自动切换为 BUNDLED 并安全退出观察模式
        val caughtUp = AdaptPolicy.chooseVerified(id, local, bundled, "cat-1")
        assertEquals(AdaptPolicy.Source.BUNDLED, caughtUp.source)
        assertFalse(caughtUp.observe)

        // CI 共享表本身已校验（observe == false），保持 LOCAL 优先级不被内置表覆盖
        val shared = local.copy(generator = SharedTables.GENERATOR)
        val sharedChoice = AdaptPolicy.chooseVerified(id, shared, bundled, "cat-1")
        assertEquals(AdaptPolicy.Source.LOCAL, sharedChoice.source)
        assertEquals(shared, sharedChoice.table)
        assertFalse(sharedChoice.observe)

        // decide 也不再把 staged=false 且含可选 missing 的表误判为“没做完”
        val decision = AdaptPolicy.decide("Demo", null, local, "cat-1", "/data/app/base.apk:1:2") { id.dexSha256 }
        assertEquals(AdaptPolicy.Decision.Skip(false), decision)
    }

    @Test
    fun `DynamicDexObserver records bounded read-only dynamic DEX events and notifies listeners`() {
        var now = 100L
        val observer = DynamicDexObserver(maxRecentEvents = 2, clockMs = { now++ })
        val received = ArrayList<DynamicDexObserver.DynamicDexEvent>()
        val sub = observer.addListener { received += it }

        val _ = observer.recordLoad(DynamicDexObserver.DynamicDexKind.FILE_DEX, "/data/plugin1.dex", "dalvik.system.DexClassLoader", "plugin")
        val _ = observer.recordLoad(DynamicDexObserver.DynamicDexKind.MEMORY_DEX, "mem://1", "dalvik.system.InMemoryDexClassLoader")
        val _ = observer.recordLoad(DynamicDexObserver.DynamicDexKind.HOTFIX_PATCH, "tinker_patch.apk", "com.tencent.tinker.loader.TinkerClassLoader", "tinker")
        sub.close()
        val _ = observer.observeClassLoader(javaClass.classLoader, tag = "plugin-extra")

        assertTrue(observer.hasDynamicDex)
        assertTrue(observer.hasHotfixPatch)
        assertEquals(3, received.size)
        val snap = observer.snapshot()
        assertEquals(4, snap.totalCount)
        assertEquals(2, snap.recentEvents.size)
        assertEquals(DynamicDexObserver.DynamicDexKind.HOTFIX_PATCH, snap.recentEvents[0].kind)
        assertEquals(DynamicDexObserver.DynamicDexKind.PLUGIN_SPLIT, snap.recentEvents[1].kind)
    }
}
