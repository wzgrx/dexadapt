package io.github.wzgrx.dexadapt.hooks

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

class BootGuardAndQuarantineConsistencyTest {
    @Test
    fun armWriteFailure_doesNotSetArmedAndReturnsConservative() {
        val tmp = Files.createTempDirectory("da20-07-arm").toFile()
        try {
            // 将目录替换成普通文件以稳定触发落盘 IOException
            val blockedDir = File(tmp, "not-a-dir").apply { writeText("blocker") }
            val guard = BootGuard(blockedDir, "com.host:main", generation = 1L)
            val mode = guard.selectBootMode()
            assertEquals("布防写入失败必须保守降级为 CONSERVATIVE", BootMode.CONSERVATIVE, mode)
            assertFalse("布防写入失败不得将 armed 置 true（因此 markHealthy 必须返回 false）", guard.markHealthy())
        } finally {
            tmp.deleteRecursively()
        }
    }

    @Test
    fun resetWriteFailure_preservesPreviousState() {
        val tmp = Files.createTempDirectory("da20-07-reset").toFile()
        try {
            val guard = BootGuard(tmp, "com.host:main", generation = 1L)
            assertEquals(BootMode.NORMAL, guard.selectBootMode())
            // 将状态文件替换成同名目录以触发原子写替换失败
            assertTrue(guard.stateFile.delete())
            assertTrue(guard.stateFile.mkdir())
            assertFalse("reset 写盘失败必须返回 false", guard.reset())
            // 恢复状态文件可写后，原有 armed 态必须仍然保留（markHealthy 仍能成功清零）
            assertTrue(guard.stateFile.delete())
            assertTrue("reset 写盘失败不得提前清除 armed 状态", guard.markHealthy())
        } finally {
            tmp.deleteRecursively()
        }
    }

    @Test
    fun selfCrashWriteFailure_returnsFalse() {
        val tmp = Files.createTempDirectory("da20-07-self").toFile()
        try {
            val blockedDir = File(tmp, "blocker").apply { writeText("x") }
            val guard = BootGuard(blockedDir, "com.host:main", generation = 1L)
            val recorded = guard.recordSelfAttributedCrash(
                thread = Thread.currentThread(),
                throwable = RuntimeException("self"),
                moduleClassLoader = javaClass.classLoader ?: ClassLoader.getSystemClassLoader(),
                forceSelf = true,
            )
            assertFalse("自归因崩溃落盘失败必须返回 false", recorded)
        } finally {
            tmp.deleteRecursively()
        }
    }

    @Test
    fun manualOverride_doesNotCorruptAutomaticDecision() {
        val tmp = Files.createTempDirectory("da20-07-override").toFile()
        try {
            val guard = BootGuard(tmp, "com.host:main", generation = 1L)
            assertEquals(BootMode.NORMAL, guard.selectBootMode())
            assertEquals(BootMode.SAFE_MODE, guard.selectBootMode(manualSafeMode = true))
            assertEquals(BootMode.MASTER_DISABLED, guard.selectBootMode(masterEnabled = false))
            // 取消手动覆盖后必须恢复原有自动裁决 NORMAL，而不是被 SAFE_MODE 永久污染
            assertEquals(BootMode.NORMAL, guard.selectBootMode(manualSafeMode = false, masterEnabled = true))
            assertTrue(guard.markHealthy())
        } finally {
            tmp.deleteRecursively()
        }
    }

    @Test
    fun processNamesWithSameSanitizedPrefix_doNotCollide() {
        val tmp = Files.createTempDirectory("da20-07-collide").toFile()
        try {
            val longPrefix = "a".repeat(70)
            val g1 = BootGuard(tmp, "${longPrefix}_one", generation = 1L)
            val g2 = BootGuard(tmp, "${longPrefix}_two", generation = 1L)
            val g3 = BootGuard(tmp, "com.app:proc/a", generation = 1L)
            val g4 = BootGuard(tmp, "com.app:proc*a", generation = 1L)
            assertNotEquals("超长同前缀进程文件名不得碰撞", g1.stateFile.name, g2.stateFile.name)
            assertNotEquals("字符替换后相同前缀的进程文件名不得碰撞", g3.stateFile.name, g4.stateFile.name)

            assertEquals(BootMode.NORMAL, g3.selectBootMode())
            assertEquals(0, g4.currentState().strikes)
        } finally {
            tmp.deleteRecursively()
        }
    }

    @Test
    fun bootStateRequiresV2AndMatchingProcessDigest() {
        val tmp = Files.createTempDirectory("da20-07-migrate").toFile()
        try {
            val legacy = File(tmp, "boot_com.host_legacy.state")
            val v1 = "5:3:2:12345\n"
            legacy.writeText(v1)
            val guard = BootGuard(tmp, "com.host:legacy", generation = 5L)
            val empty = BootGuard.StateSnapshot(5L, 0, 0, 0L)
            assertEquals(empty, guard.currentState())
            for (invalid in listOf(v1, "v2:5:3:2:12345", "v2:5:3:2:12345:other")) {
                guard.stateFile.writeText(invalid)
                assertEquals(empty, guard.currentState())
            }
            assertEquals(BootMode.NORMAL, guard.selectBootMode())
            assertEquals(1, guard.currentState().strikes)
            val next = BootGuard(tmp, "com.host:legacy", generation = 5L, maxStrikes = 2)
            assertEquals(BootMode.CONSERVATIVE, next.selectBootMode())
            assertTrue(next.markHealthy())
            assertEquals(0, guard.currentState().strikes)
            assertEquals(v1, legacy.readText())
        } finally {
            tmp.deleteRecursively()
        }
    }

    @Test
    fun counterNearIntMax_saturates() {
        val tmp = Files.createTempDirectory("da20-07-sat").toFile()
        try {
            val guard = BootGuard(tmp, "com.host:sat", generation = 1L, maxStrikes = Int.MAX_VALUE, maxSelfStrikes = Int.MAX_VALUE)
            assertEquals(BootMode.NORMAL, guard.selectBootMode())
            // 写入接近 Int.MAX_VALUE 的状态
            val digest = guard.stateFile.name.removeSuffix(".state").substringAfterLast('_')
            guard.stateFile.writeText("v2:1:${Int.MAX_VALUE}:${Int.MAX_VALUE}:100:$digest\n", Charsets.UTF_8)
            val recorded = guard.recordSelfAttributedCrash(
                thread = Thread.currentThread(),
                throwable = RuntimeException("self"),
                moduleClassLoader = javaClass.classLoader ?: ClassLoader.getSystemClassLoader(),
                forceSelf = true,
            )
            assertTrue(recorded)
            assertEquals(Int.MAX_VALUE, guard.currentState().selfStrikes)
        } finally {
            tmp.deleteRecursively()
        }
    }

    @Test
    fun concurrentInstances_noLostStrike() {
        val tmp = Files.createTempDirectory("da20-07-conc").toFile()
        val pool = Executors.newFixedThreadPool(4)
        try {
            val file = File(tmp, "quarantine.json")
            val start = CountDownLatch(1)
            val tasks = (0 until 8).map { idx ->
                pool.submit {
                    start.await()
                    val store = FeatureQuarantineStore(file, strikesToQuarantine = 10, clockMs = { 10_000L + idx })
                    val _ = store.recordStrike("feat.shared", "crash-$idx", nowMs = 10_000L + idx)
                }
            }
            start.countDown()
            tasks.forEach { it.get(10, TimeUnit.SECONDS) }

            val verifier = FeatureQuarantineStore(file, strikesToQuarantine = 8, clockMs = { 10_100L })
            val finalRes = verifier.recordStrike("feat.shared", "final", nowMs = 10_100L)
            assertEquals("并发多实例读改写不得丢失任何 strike", 9, finalRes.strikesInWindow)
            assertTrue(finalRes.quarantined)
        } finally {
            pool.shutdownNow()
            tmp.deleteRecursively()
        }
    }

    @Test
    fun oversizedStore_remainsReadableAndBounded() {
        val tmp = Files.createTempDirectory("da20-07-size").toFile()
        try {
            val file = File(tmp, "q-large.json")
            val store = FeatureQuarantineStore(file, strikesToQuarantine = 2, clockMs = { 50_000L })
            for (i in 0 until 320) {
                val _ = store.recordStrike("feat_$i", "reason_" + "x".repeat(400), nowMs = 50_000L + i)
            }
            assertTrue("落盘文件不得超过读取上限 512 KiB", file.length() <= 512L * 1024L)
            val reloaded = FeatureQuarantineStore(file, strikesToQuarantine = 2, clockMs = { 50_500L })
            // 最新功能仍可正常读出与更新
            val res = reloaded.recordStrike("feat_319", "again", nowMs = 50_500L)
            assertEquals(2, res.strikesInWindow)
            assertTrue(res.quarantined)
        } finally {
            tmp.deleteRecursively()
        }
    }

    @Test
    fun crashDuringPersistence_originalHandlerStillRuns() {
        val tmp = Files.createTempDirectory("da20-07-crash-persist").toFile()
        try {
            // 构造只读/目录阻碍，使 FeatureQuarantineStore 持久化失败
            val blockedFile = File(tmp, "q-dir").apply { mkdirs() }
            val store = FeatureQuarantineStore(blockedFile)
            val stack = ActiveHookStack()
            val tok = stack.push("feat.crash", "sym.crash")
            val delivered = AtomicReference<Throwable?>()
            val prev = Thread.UncaughtExceptionHandler { _, e -> delivered.set(e) }
            val holder = AtomicReference<Thread.UncaughtExceptionHandler?>(prev)
            val handler = JavaCrashBlackboxHandler(
                moduleClassLoader = javaClass.classLoader ?: ClassLoader.getSystemClassLoader(),
                activeStack = stack,
                quarantineStore = store,
                getDefaultHandler = { holder.get() },
                setDefaultHandler = { holder.set(it) },
            )
            handler.install()
            val orig = IllegalStateException("orig-crash")
            try {
                handler.uncaughtException(Thread.currentThread(), orig)
            } finally {
                stack.pop(tok)
            }
            assertEquals(orig, delivered.get())
        } finally {
            tmp.deleteRecursively()
        }
    }

    @Test
    fun crashPathLockWait_boundedWhenInstanceLockContended() {
        val tmp = Files.createTempDirectory("da20-07-bounded").toFile()
        try {
            // 1. BootGuard 实例锁被普通线程长时间占用时，崩溃线程必须在 250ms 预算内及时放弃而非无限等待
            val enteredBootPerm = CountDownLatch(1)
            val releaseBootPerm = CountDownLatch(1)
            val guard = BootGuard(
                dir = tmp,
                processName = "com.host:bounded",
                generation = 1L,
                onPermissions = {
                    enteredBootPerm.countDown()
                    val _ = releaseBootPerm.await(5, TimeUnit.SECONDS)
                },
            )
            val holderThread = Thread {
                val _ = guard.selectBootMode()
            }
            holderThread.start()
            assertTrue(enteredBootPerm.await(5, TimeUnit.SECONDS))
            try {
                val startNanos = System.nanoTime()
                val recorded = guard.recordSelfAttributedCrash(
                    thread = Thread.currentThread(),
                    throwable = RuntimeException("self"),
                    moduleClassLoader = javaClass.classLoader ?: ClassLoader.getSystemClassLoader(),
                    forceSelf = true,
                )
                val elapsedMs = (System.nanoTime() - startNanos) / 1_000_000L
                assertFalse("实例锁阻塞超时时崩溃记录应跳过并返回 false", recorded)
                assertTrue("BootGuard 崩溃路径等待必须有界（实际 ${elapsedMs}ms）", elapsedMs < 1_000L)
            } finally {
                releaseBootPerm.countDown()
                holderThread.join(5_000L)
            }

            // 2. FeatureQuarantineStore 实例锁被普通线程占用时，recordStrike 同样有界返回不卡死崩溃链
            val qFile = File(tmp, "q-bounded.json")
            val seedStore = FeatureQuarantineStore(qFile, strikesToQuarantine = 2, clockMs = { 10_000L })
            val _ = seedStore.recordStrike("feat.a", "seed", nowMs = 10_000L)

            val enteredClearClock = CountDownLatch(1)
            val releaseClearClock = CountDownLatch(1)
            val blockClock = AtomicBoolean(true)
            val store = FeatureQuarantineStore(
                file = qFile,
                strikesToQuarantine = 2,
                clockMs = {
                    if (blockClock.get()) {
                        enteredClearClock.countDown()
                        val _ = releaseClearClock.await(5, TimeUnit.SECONDS)
                    }
                    10_100L
                },
            )
            val clearThread = Thread {
                val _ = store.clearFeature("feat.a")
            }
            clearThread.start()
            assertTrue(enteredClearClock.await(5, TimeUnit.SECONDS))
            try {
                val startNanos = System.nanoTime()
                val res = store.recordStrike("feat.b", "crash", nowMs = 10_200L)
                val elapsedMs = (System.nanoTime() - startNanos) / 1_000_000L
                assertEquals("feat.b", res.featureId)
                assertTrue("FeatureQuarantineStore 崩溃路径等待必须有界（实际 ${elapsedMs}ms）", elapsedMs < 1_000L)
            } finally {
                blockClock.set(false)
                releaseClearClock.countDown()
                clearThread.join(5_000L)
            }
        } finally {
            tmp.deleteRecursively()
        }
    }

    @Test
    fun quarantineEmptyStateRefreshesAcrossProcesses_andReadFailureDoesNotOverwriteHistory() {
        val tmp = Files.createTempDirectory("da20-07-empty-fail").toFile()
        try {
            val file = File(tmp, "quarantine.json")
            val procA = FeatureQuarantineStore(file, strikesToQuarantine = 1, clockMs = { 1_000L })
            val procB = FeatureQuarantineStore(file, strikesToQuarantine = 1, clockMs = { 1_000L })

            // 1. 进程 A 隔离唯一功能 F，进程 B 读入缓存
            val strikeRes = procA.recordStrike("feat.only", "boom", nowMs = 1_000L)
            assertTrue(strikeRes.quarantined)
            assertTrue(procB.isQuarantined("feat.only", nowMs = 1_100L))

            // 2. 进程 A 清除最后一个隔离项，写入合法空状态 {"features":{}}；进程 B 必须刷新为空
            assertTrue(procA.clearFeature("feat.only"))
            assertFalse("合法空隔离状态跨进程必须刷新内存", procB.isQuarantined("feat.only", nowMs = 1_200L))
            assertTrue(procB.quarantinedFeatures(nowMs = 1_200L).isEmpty())

            // 3. 写入 reset token 与新隔离记录后，制造磁盘损坏（读取失败）：
            //    查询应保留内存快照，后续写操作必须中止而不覆写历史内容
            assertTrue(procA.applyResetToken("tok-keep-1"))
            val _ = procA.recordStrike("feat.keep", "crash", nowMs = 2_000L)
            assertTrue(procB.isQuarantined("feat.keep", nowMs = 2_100L))

            val corruptedText = "{corrupted-json-not-parseable"
            file.writeText(corruptedText, Charsets.UTF_8)
            assertTrue("读取失败时应保留已有内存隔离快照", procB.isQuarantined("feat.keep", nowMs = 2_200L))
            assertFalse("读取失败时 clearFeature 不得覆写磁盘", procB.clearFeature("feat.keep"))
            assertFalse("读取失败时 applyResetToken 不得覆写磁盘历史", procB.applyResetToken("tok-new-2"))
            val _ = procB.recordStrike("feat.other", "crash2", nowMs = 2_300L)
            assertEquals("读取失败期间磁盘文件不得被空状态静默覆盖", corruptedText, file.readText(Charsets.UTF_8))
        } finally {
            tmp.deleteRecursively()
        }
    }

    @Test
    fun bootGuardPermissionsCallbackThrows_stillArmsAndDoesNotDoubleCount() {
        val tmp = Files.createTempDirectory("da20-07-perm").toFile()
        try {
            val permCalls = AtomicInteger(0)
            val guard = BootGuard(
                dir = tmp,
                processName = "com.host:perm",
                generation = 1L,
                maxStrikes = 2,
                onPermissions = {
                    permCalls.incrementAndGet()
                    throw SecurityException("chmod denied")
                },
            )
            assertEquals("原子写盘已成功，权限回调异常不得否定 NORMAL 裁决", BootMode.NORMAL, guard.selectBootMode())
            assertEquals(1, guard.currentState().strikes)
            assertEquals(1, permCalls.get())
            // 同次冷启再次调用 selectBootMode() 必须命中已布防态，绝不重复自增导致误熔断
            assertEquals(BootMode.NORMAL, guard.selectBootMode())
            assertEquals("同次冷启重复调用不得再次递增 strikes", 1, guard.currentState().strikes)
            // markHealthy 同样以原子写盘为提交点，返回 true 并清零计数
            assertTrue(guard.markHealthy())
            assertEquals(0, guard.currentState().strikes)
        } finally {
            tmp.deleteRecursively()
        }
    }

    @Test
    fun crashLock_registryContention_respectsDeadline() {
        val tmp = Files.createTempDirectory("da20-07-r02-reg").toFile()
        val pool = Executors.newFixedThreadPool(8)
        val stop = AtomicBoolean(false)
        try {
            val hotTarget = File(tmp, "hot.state")
            val lockHeld = CountDownLatch(1)
            val releaseLock = CountDownLatch(1)
            // 线程 1 长时间持有 hotTarget 的路径锁；其余线程持续高并发争抢其他路径注册表槽位
            val holder = Thread {
                val _ = io.github.wzgrx.dexadapt.io.BoundedStateFile.withFileLock(hotTarget, maxWaitMs = 0L) {
                    lockHeld.countDown()
                    val _ = releaseLock.await(5, TimeUnit.SECONDS)
                    Unit
                }
            }
            holder.start()
            assertTrue(lockHeld.await(5, TimeUnit.SECONDS))
            val churnFutures = (0 until 6).map { idx ->
                pool.submit {
                    var n = 0
                    while (!stop.get()) {
                        val f = File(tmp, "churn_${idx}_${n and 7}.state")
                        val _ = io.github.wzgrx.dexadapt.io.BoundedStateFile.withFileLock(f, maxWaitMs = 20L) { Unit }
                        n++
                    }
                }
            }
            try {
                val startNanos = System.nanoTime()
                val deadlineNanos = startNanos + TimeUnit.MILLISECONDS.toNanos(60L)
                val ran = AtomicBoolean(false)
                val res = io.github.wzgrx.dexadapt.io.BoundedStateFile.withFileLockUntil(hotTarget, deadlineNanos) {
                    ran.set(true)
                    true
                }
                val elapsedMs = (System.nanoTime() - startNanos) / 1_000_000L
                assertFalse("路径锁被占用且超时时不得执行 block", ran.get())
                assertEquals(null, res)
                assertTrue("注册表高并发争抢下仍须严格遵守截止时间（实际 ${elapsedMs}ms）", elapsedMs < 500L)
            } finally {
                stop.set(true)
                releaseLock.countDown()
                holder.join(5_000L)
                churnFutures.forEach { it.get(5, TimeUnit.SECONDS) }
            }
        } finally {
            pool.shutdownNow()
            tmp.deleteRecursively()
        }
    }

    @Test
    fun crashLock_expiredBeforeFileTryLock_skipsMutation() {
        val tmp = Files.createTempDirectory("da20-07-r02-exp").toFile()
        try {
            val target = File(tmp, "expired.state")
            val mutated = AtomicBoolean(false)
            // 传入已经过期的绝对 deadlineNanos：即使锁文件完全空闲，也绝不可执行 block 写盘
            val expiredDeadline = System.nanoTime() - TimeUnit.MILLISECONDS.toNanos(1L)
            val result = io.github.wzgrx.dexadapt.io.BoundedStateFile.withFileLockUntil(target, expiredDeadline) {
                mutated.set(true)
                target.writeText("mutated")
                true
            }
            assertEquals("已过期 deadlineNanos 必须返回 null", null, result)
            assertFalse("已过期 deadlineNanos 绝不可进入 block 修改文件", mutated.get())
            assertFalse(target.exists())
        } finally {
            tmp.deleteRecursively()
        }
    }

    @Test
    fun crashLock_nestedAcquisition_preservesOriginalDeadline() {
        val tmp = Files.createTempDirectory("da20-07-r02-nested").toFile()
        try {
            // 构造场景：跨进程文件锁长期占用 + 实例锁短暂占用，验证 BootGuard / FeatureQuarantineStore
            // 在实例锁之后共享原始 deadlineNanos（绝不按毫秒重算超出总预算），且不执行写盘
            val file = File(tmp, "quarantine-nested.json")
            val lockFile = File(tmp, ".${file.name}.lock")
            java.nio.channels.FileChannel.open(
                lockFile.toPath(),
                java.nio.file.StandardOpenOption.CREATE,
                java.nio.file.StandardOpenOption.WRITE,
            ).use { ch ->
                val extLock = ch.lock()
                try {
                    val store = FeatureQuarantineStore(file, strikesToQuarantine = 1, clockMs = { 10_000L })
                    val startNanos = System.nanoTime()
                    val res = store.recordStrike("feat.nested", "boom", nowMs = 10_000L)
                    val elapsedMs = (System.nanoTime() - startNanos) / 1_000_000L
                    assertEquals("feat.nested", res.featureId)
                    assertFalse("文件锁被占且超出单调截止时间时不得落盘覆写", file.exists())
                    assertTrue("实例锁 + 路径锁 + 文件锁共享原始 250ms 截止时间（实际 ${elapsedMs}ms）", elapsedMs < 900L)
                } finally {
                    extLock.release()
                }
            }
        } finally {
            tmp.deleteRecursively()
        }
    }
}
