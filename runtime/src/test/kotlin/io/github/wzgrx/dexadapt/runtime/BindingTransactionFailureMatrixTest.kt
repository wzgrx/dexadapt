package io.github.wzgrx.dexadapt.runtime

import io.github.wzgrx.dexadapt.Resolved
import io.github.wzgrx.dexadapt.SymbolTable
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.util.concurrent.CancellationException
import java.util.concurrent.atomic.AtomicReference

class BindingTransactionFailureMatrixTest {
    private val oldTable = SymbolTable(10L, "a".repeat(64), mapOf("s1" to Resolved.Class("Old")), packageName = "com.host")
    private val newTable = SymbolTable(10L, "a".repeat(64), mapOf("s1" to Resolved.Class("New")), packageName = "com.host")

    private fun runIsolated(block: () -> Unit) {
        val failure = AtomicReference<Throwable?>()
        val t = Thread({
            try {
                block()
            } catch (e: Throwable) {
                failure.set(e)
            }
        }, "binding-tx-test")
        t.start()
        t.join(5_000L)
        assertFalse(t.isAlive)
        assertFalse(Thread.currentThread().isInterrupted)
        failure.get()?.let { throw it }
    }

    @Test
    fun rollbackCancellation_continuesRemainingIndependentCleanups() {
        val order = ArrayList<String>()
        var current: SymbolTable? = oldTable
        var paused = false
        var n1Installs = 0
        var n2Installs = 0

        val n1 = object : BindingTransaction.Node {
            override val id = "n1"
            override val installed = true
            override val startupOnly = false
            override val dependsOn = emptySet<String>()
            override val symbols = setOf("s1")
            override fun uninstall() {
                order += "uninstall:n1"
            }
            override fun install(): Boolean {
                n1Installs++
                order += "install:n1:$n1Installs"
                return true
            }
            override fun requireRestart() {}
        }
        val n2 = object : BindingTransaction.Node {
            override val id = "n2"
            override val installed = true
            override val startupOnly = false
            override val dependsOn = emptySet<String>()
            override val symbols = setOf("s1")
            private var uninstallCount = 0
            override fun uninstall() {
                uninstallCount++
                order += "uninstall:n2:$uninstallCount"
                // 第二次卸载即回滚新装节点时抛出 CancellationException，不得阻断 n1 的卸载与旧表恢复
                if (uninstallCount == 2) throw CancellationException("rollback-cancel")
            }
            override fun install(): Boolean {
                n2Installs++
                order += "install:n2:$n2Installs"
                return true
            }
            override fun requireRestart() {}
        }
        val n3 = object : BindingTransaction.Node {
            override val id = "n3"
            override val installed = true
            override val startupOnly = false
            override val dependsOn = emptySet<String>()
            override val symbols = setOf("s1")
            override fun uninstall() {
                order += "uninstall:n3"
            }
            override fun install(): Boolean {
                order += "install:n3"
                return false // 触发回滚
            }
            override fun requireRestart() {}
        }

        try {
            val _ = BindingTransaction.apply(
                old = oldTable,
                next = newTable,
                nodes = listOf(n1, n2, n3),
                replace = { current = it },
                pause = { paused = it },
            )
            fail("回滚期 CancellationException 必须在清理完成后传播")
        } catch (_: CancellationException) {
            // 预期传播
        }
        // n2 回滚抛取消后，仍必须继续卸载 n1 并恢复旧表，且因回滚不完整保持暂停
        assertEquals(oldTable, current)
        assertTrue("回滚不完整必须保持暂停态", paused)
        val rollbackIdxN2 = order.indexOf("uninstall:n2:2")
        val rollbackIdxN1 = order.lastIndexOf("uninstall:n1")
        assertTrue("新节点必须严格逆序卸载（先 n2 后 n1）：$order", rollbackIdxN2 in 0 until rollbackIdxN1)
    }

    @Test
    fun installInterrupted_rollsBackCleanlyPreservesInterruptAndOriginalException() {
        runIsolated {
            var current: SymbolTable? = oldTable
            var paused = false
            val events = ArrayList<String>()
            val primaryInterrupt = InterruptedException("install-interrupted")

            val n1 = object : BindingTransaction.Node {
                override val id = "n1"
                override val installed = true
                override val startupOnly = false
                override val dependsOn = emptySet<String>()
                override val symbols = setOf("s1")
                override fun uninstall() { events += "un:n1" }
                override fun install(): Boolean { events += "in:n1"; return true }
                override fun requireRestart() {}
            }
            val n2 = object : BindingTransaction.Node {
                override val id = "n2"
                override val installed = true
                override val startupOnly = false
                override val dependsOn = emptySet<String>()
                override val symbols = setOf("s1")
                override fun uninstall() { events += "un:n2" }
                override fun install(): Boolean {
                    if (current === newTable) throw primaryInterrupt
                    events += "in:n2-old"
                    return true
                }
                override fun requireRestart() {}
            }

            try {
                val _ = BindingTransaction.apply(
                    old = oldTable,
                    next = newTable,
                    nodes = listOf(n1, n2),
                    replace = { current = it },
                    pause = { paused = it },
                )
                fail("InterruptedException 不得被 Result(false) 吞噬")
            } catch (e: InterruptedException) {
                assertSame(primaryInterrupt, e)
                assertTrue("必须恢复中断标志", Thread.currentThread().isInterrupted)
            }
            assertEquals(oldTable, current)
            assertFalse("干净回滚后可恢复运行", paused)
            assertTrue("n2 旧绑定必须恢复", "in:n2-old" in events)
        }
    }

    @Test
    fun uninstallOldThrows_keepsPausedDueToAmbiguousSideEffect() {
        var paused = false
        val restored = ArrayList<String>()
        val n1 = object : BindingTransaction.Node {
            override val id = "n1"
            override val installed = true
            override val startupOnly = false
            override val dependsOn = emptySet<String>()
            override val symbols = setOf("s1")
            override fun uninstall() { throw IllegalStateException("partial-uninstall") }
            override fun install(): Boolean { restored += "n1"; return true }
            override fun requireRestart() {}
        }
        val n2 = object : BindingTransaction.Node {
            override val id = "n2"
            override val installed = true
            override val startupOnly = false
            override val dependsOn = emptySet<String>()
            override val symbols = setOf("s1")
            override fun uninstall() {}
            override fun install(): Boolean { restored += "n2"; return true }
            override fun requireRestart() {}
        }
        val res = BindingTransaction.apply(oldTable, newTable, listOf(n1, n2), {}, { paused = it })
        assertFalse(res.applied)
        assertTrue(res.rollbackFailed)
        assertEquals(BindingTransaction.Status.ROLLBACK_FAILED, res.status)
        assertTrue("旧节点卸载产生不确定副作用时必须保持暂停态", paused)
        assertTrue("失败节点 n1 的 ID 应记录在 failed 中", res.failed.any { it.contains("n1") })
    }

    @Test
    fun sameExceptionInstanceDuringRollback_noSelfSuppression() {
        val shared = IllegalStateException("reused-exception")
        var current: SymbolTable? = oldTable
        val n1 = object : BindingTransaction.Node {
            override val id = "n1"
            override val installed = true
            override val startupOnly = false
            override val dependsOn = emptySet<String>()
            override val symbols = setOf("s1")
            override fun uninstall() {}
            override fun install(): Boolean = throw shared
            override fun requireRestart() {}
        }
        val res = BindingTransaction.apply(
            old = oldTable,
            next = newTable,
            nodes = listOf(n1),
            replace = { target ->
                if (target === oldTable) throw shared
                current = target
            },
            pause = {},
        )
        assertFalse(res.applied)
        assertTrue(res.rollbackFailed)
        assertEquals(0, shared.suppressed.size)
        assertEquals(newTable, current)
    }

    @Test
    fun linkageErrorDuringInstall_rollsBackAndRethrowsOriginal() {
        var current: SymbolTable? = oldTable
        var paused = false
        val linkErr = LinkageError("missing-host-symbol")
        val n1 = object : BindingTransaction.Node {
            override val id = "n1"
            override val installed = true
            override val startupOnly = false
            override val dependsOn = emptySet<String>()
            override val symbols = setOf("s1")
            override fun uninstall() {}
            override fun install(): Boolean {
                if (current === newTable) throw linkErr
                return true
            }
            override fun requireRestart() {}
        }
        try {
            val _ = BindingTransaction.apply(oldTable, newTable, listOf(n1), { current = it }, { paused = it })
            fail("LinkageError 必须传播")
        } catch (e: LinkageError) {
            assertSame(linkErr, e)
        }
        assertEquals(oldTable, current)
        assertFalse(paused)
    }

    @Test
    fun oomDuringInstall_emergencyAbortStaysPaused() {
        var paused = false
        val oom = OutOfMemoryError("sim-oom")
        val n1 = object : BindingTransaction.Node {
            override val id = "n1"
            override val installed = true
            override val startupOnly = false
            override val dependsOn = emptySet<String>()
            override val symbols = setOf("s1")
            override fun uninstall() {}
            override fun install(): Boolean = throw oom
            override fun requireRestart() {}
        }
        try {
            val _ = BindingTransaction.apply(oldTable, newTable, listOf(n1), {}, { paused = it })
            fail("OOM 必须立即传播")
        } catch (e: OutOfMemoryError) {
            assertSame(oom, e)
        }
        assertTrue("VM 严重错误紧急终止必须保持暂停态", paused)
    }

    @Test
    fun resumeFailure_isDetectableAndNotSwallowed() {
        val resumeErr = IllegalStateException("resume-failed")
        val n1 = object : BindingTransaction.Node {
            override val id = "n1"
            override val installed = true
            override val startupOnly = false
            override val dependsOn = emptySet<String>()
            override val symbols = setOf("s1")
            override fun uninstall() {}
            override fun install(): Boolean = true
            override fun requireRestart() {}
        }
        try {
            val _ = BindingTransaction.apply(
                old = oldTable,
                next = newTable,
                nodes = listOf(n1),
                replace = {},
                pause = { p -> if (!p) throw resumeErr },
            )
            fail("pause(false) 失败必须可被检测并传播")
        } catch (e: IllegalStateException) {
            assertSame(resumeErr, e)
        }
    }
}
