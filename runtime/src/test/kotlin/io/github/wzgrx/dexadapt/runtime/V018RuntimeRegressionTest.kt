package io.github.wzgrx.dexadapt.runtime

import io.github.wzgrx.dexadapt.AliasSymbol
import io.github.wzgrx.dexadapt.ClassQuery
import io.github.wzgrx.dexadapt.ClassSymbol
import io.github.wzgrx.dexadapt.Contract
import io.github.wzgrx.dexadapt.Resolved
import io.github.wzgrx.dexadapt.SymbolTable
import io.github.wzgrx.dexadapt.TableSignature
import io.github.wzgrx.dexadapt.ValueRule
import io.github.wzgrx.dexadapt.resolve.Confidence
import io.github.wzgrx.dexadapt.resolve.ResolutionFunnel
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
import java.util.concurrent.CancellationException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executor
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

class V018RuntimeRegressionTest {
    @get:Rule
    val temp = TemporaryFolder()

    @Test
    fun `P0-01 and DA-1 P0-06 RecoveryOutbox works with negative nanoTime and ignores late effect for superseded token`() {
        val now = AtomicLong(-500_000_000L) // 负单调时钟（Android 刚启动后常见）
        val outbox = RecoveryOutbox(clock = now::get)

        outbox.bind("token-A")
        val first = outbox.next()
        assertNotNull("负 nanoTime 下首次 next() 绝不可死锁返回 null", first)
        assertEquals("token-A", first?.token)
        assertEquals(RecoveryReceipt.State.HOST_BOUND, first?.state)
        assertNull("在途期间不应重复发出", outbox.next())

        // 切到新交付 B，随后迟到到达 A 的 effect 事件，绝不可覆盖 B
        outbox.bind("token-B")
        outbox.effect("token-A", observed = now.get() - 50L)
        val second = outbox.next()
        assertEquals("迟到 effect(A) 绝不可覆盖当前活跃交付 B", "token-B", second?.token)
        assertEquals(RecoveryReceipt.State.HOST_BOUND, second?.state)
        assertTrue("B 尚未收到自己的 effect", outbox.needsEffect("token-B"))

        // 负时钟下临时失败退避（首轮 250ms）使用差值比较：100ms 未到不发送，累加到 300ms 达到退避期后唤醒
        val delayMs = outbox.complete(second!!, RecoveryOutbox.Reply.TEMPORARY)
        assertEquals(250L, delayMs)
        now.addAndGet(100_000_000L)
        assertNull(outbox.next())
        now.addAndGet(200_000_000L)
        val retry = outbox.next()
        assertNotNull("差值达到退避期后必须唤醒重试", retry)
        assertEquals("token-B", retry?.token)

        // RecoveryTrace 负单调时钟保留原始偏移而非全部钳制为 0
        val trace = RecoveryTrace(clock = { -1_000L }, started = -1_000L)
        val s1 = trace.observe(RecoveryTrace.Step.HOST_BOUND, -1_200L)
        assertEquals("跨进程早于交付的补报应保留负相对偏移", -200L, s1.sinceRequestNanos)
    }

    @Test
    fun `P1-10 recoveryTableFingerprint ignores volatile elapsedMicros and publish rejects invalid catalog without mutating state`() {
        val id = HostCodeIdentity("com.demo", 10L, "a".repeat(64))
        val base = SymbolTable(
            versionCode = 10L,
            dexSha256 = "a".repeat(64),
            entries = mapOf("s1" to Resolved.Class("com.demo.A")),
            diagnostics = mapOf("s1" to ResolutionFunnel("s1", "resolved", Confidence.ANCHORED, elapsedMicros = 100L)),
        )
        val differentTiming = base.copy(
            diagnostics = mapOf("s1" to ResolutionFunnel("s1", "resolved", Confidence.ANCHORED, elapsedMicros = 9999L)),
        )
        assertEquals(recoveryTableFingerprint(base), recoveryTableFingerprint(differentTiming))

        // publish() 传入非法空 catalog 时 receipt.publish 抛异常，不得覆盖先前有效的 session 状态
        val session = RecoverySession()
        val first = session.publish(id, "valid-cat", partial = false)
        assertThrows(IllegalArgumentException::class.java) {
            session.publish(id, "   ", partial = false)
        }
        assertEquals(first, session.delivery())
    }

    @Test
    fun `DA-1 P0-01 and P0-02 DirectoryAdaptationStore isolates non-store JSON and handles concurrent maxEntries=1 safely`() {
        val dir = temp.newFolder("adapt-store")
        val unrelated = File(dir, "user-settings.json").apply { writeText("""{"theme":"dark"}""") }
        val contractFile = File(dir, "contract-${"f".repeat(64)}.json").apply { writeText("""{"verdicts":{}}""") }
        val store = DirectoryAdaptationStore(dir, maxEntries = 1)

        val t1 = SymbolTable(1, "1".repeat(64), mapOf("a" to Resolved.Class("A")), packageName = "com.demo", catalog = "cat1")
        val t2 = SymbolTable(2, "2".repeat(64), mapOf("a" to Resolved.Class("B")), packageName = "com.demo", catalog = "cat1")
        store.save(HostCodeIdentity("com.demo", 1, "1".repeat(64)), t1)
        store.save(HostCodeIdentity("com.demo", 2, "2".repeat(64)), t2)

        assertTrue("绝不可误删同目录业务 JSON", unrelated.isFile)
        assertTrue("绝不可误删 FileContractStore 契约文件", contractFile.isFile)

        // 并发写入 8 份表且 maxEntries=1：精确保留 1 份有效缓存，绝不两败俱伤全部丢失
        val pool = Executors.newFixedThreadPool(4)
        try {
            val start = CountDownLatch(1)
            val tasks = (1..8).map { i ->
                pool.submit {
                    start.await(5, TimeUnit.SECONDS)
                    val hex = i.toString(16).repeat(64).take(64)
                    store.save(
                        HostCodeIdentity("com.demo", i.toLong(), hex),
                        SymbolTable(i.toLong(), hex, mapOf("a" to Resolved.Class("C$i")), packageName = "com.demo", catalog = "cat1"),
                    )
                }
            }
            start.countDown()
            tasks.forEach { it.get(10, TimeUnit.SECONDS) }
        } finally {
            pool.shutdownNow()
        }
        val remainingStoreFiles = dir.listFiles().orEmpty().filter { it.name.matches(Regex("[0-9a-f]{64}\\.json")) }
        assertEquals("并发 maxEntries=1 淘汰后必须精确保留 1 份有效表缓存", 1, remainingStoreFiles.size)
        assertTrue(unrelated.isFile)
        assertTrue(contractFile.isFile)
    }

    @Test
    fun `DA-1 P0-04 BindingTransaction stays paused and reports ROLLBACK_FAILED when replace(old) fails during rollback`() {
        val oldTable = SymbolTable(1, "1".repeat(64), mapOf("s1" to Resolved.Class("Old")))
        val newTable = SymbolTable(1, "2".repeat(64), mapOf("s1" to Resolved.Class("New")))
        var current: SymbolTable? = oldTable
        var paused = false
        var installCount = 0

        val node = object : BindingTransaction.Node {
            override val id = "feat.1"
            override val installed = true
            override val startupOnly = false
            override val dependsOn = emptySet<String>()
            override val symbols = setOf("s1")
            override fun uninstall() {}
            override fun install(): Boolean {
                installCount++
                throw IllegalStateException("new install boom")
            }
            override fun requireRestart() {}
        }
        val res = BindingTransaction.apply(
            old = oldTable,
            next = newTable,
            nodes = listOf(node),
            replace = { target ->
                if (target === oldTable) throw IllegalStateException("cannot restore old")
                current = target
            },
            pause = { paused = it },
        )
        assertFalse(res.applied)
        assertTrue("回滚恢复旧表失败时必须标记 rollbackFailed", res.rollbackFailed)
        assertEquals(BindingTransaction.Status.ROLLBACK_FAILED, res.status)
        assertTrue("回滚失败时必须保持暂停态，绝不可无条件 pause(false)", paused)
        assertEquals("replace(old) 失败后绝不可继续调用 node.install() 制造混合态", 1, installCount)
        assertEquals(newTable, current)

        // changed() 必须涵盖 multiEntries 与 notApplicable
        val multiChanged = oldTable.copy(multiEntries = mapOf("m1" to listOf(Resolved.Class("M"))))
        val naChanged = oldTable.copy(notApplicable = setOf("na1"))
        assertTrue("m1" in BindingTransaction.changed(oldTable, multiChanged))
        assertTrue("na1" in BindingTransaction.changed(oldTable, naChanged))
    }

    @Test
    fun `DA-1 P0-05 ContractMonitor serializes concurrent persistence and propagates CancellationException without caching`() {
        val saved = java.util.Collections.synchronizedList(ArrayList<Map<String, String>>())
        val slowStore = object : ContractMonitor.Store {
            override fun load(tableKey: String) = emptyMap<String, String>()
            override fun save(tableKey: String, verdicts: Map<String, String>) {
                // 模拟首次保存较慢，若缺少 persistLock 会将旧快照晚写覆盖新快照
                if (verdicts.size == 1) Thread.sleep(60)
                saved += verdicts.toMap()
            }
        }
        val monitor = ContractMonitor(
            contracts = mapOf(
                "s1" to Contract(minCalls = 1, returns = ValueRule.NotNull),
                "s2" to Contract(minCalls = 1, returns = ValueRule.NotNull),
            ),
            tableKey = "k1",
            store = slowStore,
            classOf = { null },
        )
        val pool = Executors.newFixedThreadPool(2)
        try {
            val start = CountDownLatch(1)
            val f1 = pool.submit { start.await(); monitor.record("s1", null, emptyList(), "ok", false) }
            val f2 = pool.submit { start.await(); monitor.record("s2", null, emptyList(), "ok", false) }
            start.countDown()
            f1.get(5, TimeUnit.SECONDS)
            f2.get(5, TimeUnit.SECONDS)
        } finally {
            pool.shutdownNow()
        }
        assertEquals(
            "最终持久化的契约快照必须同时包含 s1 与 s2",
            setOf("s1", "s2"),
            saved.last().keys,
        )

        // classOf 抛出 CancellationException 绝不可被缓存为失败或触发 VIOLATED
        var throwCancel = true
        val ceMonitor = ContractMonitor(
            contracts = mapOf("s1" to Contract(minCalls = 1, receiver = ValueRule.InstanceOf("java.lang.String"))),
            tableKey = "k2",
            classOf = {
                if (throwCancel) throw CancellationException("cancelled")
                String::class.java
            },
        )
        assertThrows(CancellationException::class.java) {
            ceMonitor.record("s1", "hello", emptyList(), Unit, false)
        }
        assertEquals(ContractMonitor.Verdict.OBSERVING, ceMonitor.verdict("s1"))
        throwCancel = false
        ceMonitor.record("s1", "hello", emptyList(), Unit, false)
        assertEquals(ContractMonitor.Verdict.PASSED, ceMonitor.verdict("s1"))
    }

    @Test
    fun `UpgradeCoordinator recovers scheduled flag after LinkageError and MANUAL_SCAN skips cached table`() {
        val id = HostCodeIdentity("com.demo", 10L, "a".repeat(64))
        val cachedTable = SymbolTable(10L, "a".repeat(64), mapOf("s" to Resolved.Class("Cached")), packageName = "com.demo", catalog = "cat1")
        val freshTable = SymbolTable(10L, "a".repeat(64), mapOf("s" to Resolved.Class("Fresh")), packageName = "com.demo", catalog = "cat1")
        val scanCalls = AtomicInteger(0)
        val installed = java.util.Collections.synchronizedList(ArrayList<SymbolTable>())
        val coord = UpgradeCoordinator(
            executor = Executor { task ->
                try {
                    task.run()
                } catch (_: LinkageError) {
                    // 模拟后台执行器拦截 LinkageError
                }
            },
            currentIdentity = { id },
            tables = object : AdaptationStore {
                override fun local(identity: HostCodeIdentity, catalog: String) = cachedTable
                override fun bundled(identity: HostCodeIdentity) = cachedTable
                override fun save(identity: HostCodeIdentity, table: SymbolTable) {}
            },
            scan = { _, _, _ ->
                if (scanCalls.incrementAndGet() == 1) throw LinkageError("simulated native error")
                freshTable
            },
            install = { pub ->
                installed += pub.table
                setOf("f1")
            },
        )
        val req = UpgradeCoordinator.Request(
            identity = id,
            catalog = "cat1",
            enabled = setOf(UpgradeCoordinator.Feature("f1", setOf("s"))),
            trigger = UpgradeCoordinator.Trigger.MANUAL_SCAN,
        )
        // 第 1 次 MANUAL_SCAN 绕过缓存直扫并遭遇 LinkageError；scheduled 必须被复位使第 2 次成功调度！
        assertTrue(coord.submit(req))
        assertTrue(coord.submit(req))
        assertEquals(2, scanCalls.get())
        assertEquals(listOf(freshTable), installed)
    }

    @Test
    fun `SymbolLinker exposes snapshot table, penetrates absent alias, and SharedTables rejects staged partial`() {
        val sym = ClassSymbol("c.target", ClassQuery(name = "java.lang.String"))
        val alias = AliasSymbol("c.alias", sym)
        val t1 = SymbolTable(1, "1".repeat(64), emptyMap(), absent = listOf("c.target"))
        val t2 = SymbolTable(2, "2".repeat(64), mapOf("c.target" to Resolved.Class("java.lang.String")))
        val linker = SymbolLinker(t1, javaClass.classLoader)
        assertTrue("absent(alias) 必须穿透检查规范目标", linker.absent(alias))
        linker.withSnapshot {
            linker.replace(t2)
            assertEquals("快照内 linker.table 必须与当前锁定快照一致", 1L, linker.table?.versionCode)
        }
        assertEquals(2L, linker.table?.versionCode)

        // SharedTables 拒绝分阶段半成品符号表
        val pair = TableSignature.generate()
        val staged = SymbolTable(
            versionCode = 2L,
            dexSha256 = "2".repeat(64),
            entries = mapOf("c.target" to Resolved.Class("java.lang.String")),
            generator = SharedTables.GENERATOR,
            catalog = "fp",
            staged = true,
        )
        val body = staged.toJson().toByteArray(Charsets.UTF_8)
        val sig = TableSignature.sign(body, pair.privateKey)
        val result = SharedTables.check(body, sig, 2L, "2".repeat(64), "fp", pair.publicKey)
        assertTrue("分阶段半成品共享表必须被 SharedTables.check 拒绝: $result", result is SharedTables.Result.Rejected)
    }

    @Test
    fun `P0-01 BindingTransaction reports ROLLBACK_FAILED and stays paused when uninstall fails during rollback`() {
        val oldTable = SymbolTable(1, "1".repeat(64), mapOf("s1" to Resolved.Class("Old1"), "s2" to Resolved.Class("Old2")))
        val newTable = SymbolTable(1, "2".repeat(64), mapOf("s1" to Resolved.Class("New1"), "s2" to Resolved.Class("New2")))
        var current: SymbolTable? = oldTable
        var paused = false
        var aInstallCount = 0
        var aUninstallCount = 0

        val nodeA = object : BindingTransaction.Node {
            override val id = "feat.a"
            override val installed = true
            override val startupOnly = false
            override val dependsOn = emptySet<String>()
            override val symbols = setOf("s1")
            override fun uninstall() {
                aUninstallCount++
                // 第 1 次卸载旧绑定成功；第 2 次回滚卸载新绑定时抛普通异常
                if (aUninstallCount == 2) throw IllegalStateException("uninstall new A failed")
            }
            override fun install(): Boolean {
                aInstallCount++
                return true
            }
            override fun requireRestart() {}
        }
        val nodeB = object : BindingTransaction.Node {
            override val id = "feat.b"
            override val installed = true
            override val startupOnly = false
            override val dependsOn = setOf("feat.a")
            override val symbols = setOf("s2")
            override fun uninstall() {}
            override fun install(): Boolean = false
            override fun requireRestart() {}
        }

        val res = BindingTransaction.apply(
            old = oldTable,
            next = newTable,
            nodes = listOf(nodeA, nodeB),
            replace = { current = it },
            pause = { paused = it },
        )
        assertFalse(res.applied)
        assertTrue("新节点回滚卸载失败时必须标记 rollbackFailed", res.rollbackFailed)
        assertEquals("新节点卸载失败时状态必须为 ROLLBACK_FAILED 而非 ROLLED_BACK", BindingTransaction.Status.ROLLBACK_FAILED, res.status)
        assertTrue("回滚卸载失败时必须保持暂停态", paused)
        assertTrue("失败原因列表应包含 uninstall: 前缀记录: ${res.failed}", res.failed.any { it.startsWith("uninstall:feat.a:") })
        assertEquals("旧表仍会尽力恢复，但不再在卸载失败后重装旧节点造成混合态", oldTable, current)
        assertEquals("不应在 uninstall 失败后继续调用旧节点 install()", 1, aInstallCount)
    }

    @Test
    fun `P0-02 BindingTransaction rolls back on LinkageError and never unpauses half-baked bindings`() {
        val oldTable = SymbolTable(1, "1".repeat(64), mapOf("s1" to Resolved.Class("Old1"), "s2" to Resolved.Class("Old2")))
        val newTable = SymbolTable(1, "2".repeat(64), mapOf("s1" to Resolved.Class("New1"), "s2" to Resolved.Class("New2")))

        // 1. node.install() 抛 LinkageError 且回滚干净：必须完整回滚到旧表并恢复旧节点，保留原异常传播
        run {
            var current: SymbolTable? = oldTable
            var paused = false
            var aInstalled = true
            var bInstalled = true
            val nodeA = object : BindingTransaction.Node {
                override val id = "feat.a"
                override val installed = true
                override val startupOnly = false
                override val dependsOn = emptySet<String>()
                override val symbols = setOf("s1")
                override fun uninstall() { aInstalled = false }
                override fun install(): Boolean { aInstalled = true; return true }
                override fun requireRestart() {}
            }
            val nodeB = object : BindingTransaction.Node {
                override val id = "feat.b"
                override val installed = true
                override val startupOnly = false
                override val dependsOn = setOf("feat.a")
                override val symbols = setOf("s2")
                override fun uninstall() { bInstalled = false }
                override fun install(): Boolean {
                    if (current === newTable) throw NoSuchMethodError("missing new method")
                    bInstalled = true
                    return true
                }
                override fun requireRestart() {}
            }
            assertThrows(NoSuchMethodError::class.java) {
                BindingTransaction.apply(oldTable, newTable, listOf(nodeA, nodeB), { current = it }, { paused = it })
            }
            assertEquals("LinkageError 后必须将符号表回滚至旧表", oldTable, current)
            assertTrue("旧节点 A 必须干净重装", aInstalled)
            assertTrue("旧节点 B 必须干净重装", bInstalled)
            assertFalse("确认彻底干净回滚后才允许解除暂停", paused)
        }

        // 2. node.install() 抛 LinkageError 且回滚期间 replace(old) 也失败：绝不可在 finally 调用 pause(false) 放行半成品绑定
        run {
            var current: SymbolTable? = oldTable
            var paused = false
            val pauseCalls = ArrayList<Boolean>()
            val nodeA = object : BindingTransaction.Node {
                override val id = "feat.a"
                override val installed = true
                override val startupOnly = false
                override val dependsOn = emptySet<String>()
                override val symbols = setOf("s1")
                override fun uninstall() {}
                override fun install(): Boolean = true
                override fun requireRestart() {}
            }
            val nodeB = object : BindingTransaction.Node {
                override val id = "feat.b"
                override val installed = true
                override val startupOnly = false
                override val dependsOn = setOf("feat.a")
                override val symbols = setOf("s2")
                override fun uninstall() {}
                override fun install(): Boolean { throw NoSuchMethodError("linkage boom") }
                override fun requireRestart() {}
            }
            assertThrows(NoSuchMethodError::class.java) {
                BindingTransaction.apply(
                    old = oldTable,
                    next = newTable,
                    nodes = listOf(nodeA, nodeB),
                    replace = { target ->
                        if (target === oldTable) throw IllegalStateException("old restore failed")
                        current = target
                    },
                    pause = { p -> paused = p; pauseCalls += p },
                )
            }
            assertTrue("回滚失败时必须保持暂停态", paused)
            assertEquals("半成品绑定路径绝不可调用 pause(false)", listOf(true), pauseCalls)
            assertEquals(newTable, current)
        }

        // 3. 普通异常进入回滚后，恢复旧节点抛 LinkageError：必须传播异常且绝不调用 pause(false)
        run {
            var current: SymbolTable? = oldTable
            val pauseCalls = ArrayList<Boolean>()
            var installCalls = 0
            val nodeA = object : BindingTransaction.Node {
                override val id = "feat.a"
                override val installed = true
                override val startupOnly = false
                override val dependsOn = emptySet<String>()
                override val symbols = setOf("s1")
                override fun uninstall() {}
                override fun install(): Boolean {
                    installCalls++
                    if (installCalls == 1) throw IllegalStateException("new install failed")
                    throw NoClassDefFoundError("old restore linkage error")
                }
                override fun requireRestart() {}
            }
            assertThrows(NoClassDefFoundError::class.java) {
                BindingTransaction.apply(oldTable, newTable, listOf(nodeA), { current = it }, { pauseCalls += it })
            }
            assertEquals("恢复旧节点抛 LinkageError 时绝不可解除暂停", listOf(true), pauseCalls)
            assertEquals(oldTable, current)
        }
    }

    @Test
    fun `P1-01 UpgradeCoordinator serializes host generation against commit without blocking other hosts`() {
        val idA1 = HostCodeIdentity("com.host.a", 1L, "1".repeat(64))
        val idA2 = HostCodeIdentity("com.host.a", 2L, "2".repeat(64))
        val idB1 = HostCodeIdentity("com.host.b", 1L, "3".repeat(64))
        val currentIds = java.util.concurrent.ConcurrentHashMap<String, HostCodeIdentity>().apply {
            this[idA1.packageName] = idA1
            this[idB1.packageName] = idB1
        }
        fun tableFor(id: HostCodeIdentity) = SymbolTable(
            versionCode = id.versionCode,
            dexSha256 = id.dexSha256,
            entries = mapOf("s" to Resolved.Class("C${id.versionCode}")),
            packageName = id.packageName,
            catalog = "cat1",
        )
        val saved = java.util.Collections.synchronizedList(ArrayList<HostCodeIdentity>())
        val installed = java.util.Collections.synchronizedList(ArrayList<HostCodeIdentity>())
        val reports = java.util.Collections.synchronizedList(ArrayList<UpgradeCoordinator.Report>())
        val store = object : AdaptationStore {
            override fun local(identity: HostCodeIdentity, catalog: String): SymbolTable? = null
            override fun bundled(identity: HostCodeIdentity): SymbolTable? = null
            override fun save(identity: HostCodeIdentity, table: SymbolTable) {
                saved += identity
            }
        }

        // 1. 外部 install() 同步触发同宿主换代时，旧代任务绝不得落盘且最终只保存最新代次表；
        //    同时其他宿主 pkgB 在 install() 阻塞期间仍可非阻塞入队（证明外部回调脱离全局队列锁）。
        val enteredInstallA1 = CountDownLatch(1)
        val allowFinishInstallA1 = CountDownLatch(1)
        val allDone = CountDownLatch(3)
        val worker = Executors.newSingleThreadExecutor()
        val callerPool = Executors.newFixedThreadPool(2)
        try {
            lateinit var coord: UpgradeCoordinator
            coord = UpgradeCoordinator(
                executor = worker,
                currentIdentity = { pkg -> currentIds[pkg] },
                tables = store,
                scan = { req, _, _ -> tableFor(req.identity) },
                install = { pub ->
                    installed += pub.request.identity
                    if (pub.request.identity == idA1) {
                        enteredInstallA1.countDown()
                        assertTrue("等待并发事件验证", allowFinishInstallA1.await(5, TimeUnit.SECONDS))
                        // 在 install 期间同步投递同宿主新版本事件，模拟同步换代
                        currentIds[idA1.packageName] = idA2
                        val _ = coord.submit(
                            UpgradeCoordinator.Request(
                                identity = idA2,
                                catalog = "cat1",
                                enabled = setOf(UpgradeCoordinator.Feature("f1", setOf("s"))),
                                trigger = UpgradeCoordinator.Trigger.HOST_PACKAGE_CHANGED,
                            ),
                        )
                    }
                    pub.ready
                },
                observe = { r ->
                    reports += r
                    allDone.countDown()
                },
            )
            val feat = setOf(UpgradeCoordinator.Feature("f1", setOf("s")))
            assertTrue(coord.submit(UpgradeCoordinator.Request(idA1, "cat1", feat, UpgradeCoordinator.Trigger.HOST_FIRST_OPEN)))
            assertTrue("应进入 hostA v1 的 install 回调", enteredInstallA1.await(5, TimeUnit.SECONDS))

            // 此时 hostA 持有按宿主划分的提交锁；另一宿主 hostB 的 submit() 绝不可被阻塞
            val submitBFuture = callerPool.submit<Boolean> {
                coord.submit(UpgradeCoordinator.Request(idB1, "cat1", feat, UpgradeCoordinator.Trigger.HOST_FIRST_OPEN))
            }
            assertTrue("其他宿主 submit 必须脱离 hostA 提交锁即时入队", submitBFuture.get(2, TimeUnit.SECONDS))

            allowFinishInstallA1.countDown()
            assertTrue("三轮任务（A1 被取代、B1、A2）均应完成", allDone.await(5, TimeUnit.SECONDS))

            assertFalse("被取代的旧代次 A1 绝不可落盘", idA1 in saved)
            assertTrue("最新代次 A2 必须落盘", idA2 in saved)
            assertTrue("独立宿主 B1 必须落盘", idB1 in saved)
            assertEquals(
                UpgradeCoordinator.Outcome.SUPERSEDED,
                reports.first { it.request.identity == idA1 }.outcome,
            )
            assertEquals(
                UpgradeCoordinator.Outcome.SCANNED,
                reports.first { it.request.identity == idA2 }.outcome,
            )
        } finally {
            val _ = worker.shutdownNow()
            val _ = callerPool.shutdownNow()
        }
    }
}
