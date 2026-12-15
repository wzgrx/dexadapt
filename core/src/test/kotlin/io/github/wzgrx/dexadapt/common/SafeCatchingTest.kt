package io.github.wzgrx.dexadapt.common

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.IOException
import java.util.concurrent.CancellationException
import java.util.concurrent.atomic.AtomicReference

class SafeCatchingTest {
    private fun runInIsolatedThread(block: () -> Unit) {
        val failure = AtomicReference<Throwable?>()
        val thread = Thread({
            try {
                block()
            } catch (t: Throwable) {
                failure.set(t)
            }
        }, "safe-catching-test")
        thread.start()
        thread.join(5_000L)
        assertFalse("测试线程未在超时内退出", thread.isAlive)
        assertFalse("主测试线程中断标志不得被污染", Thread.currentThread().isInterrupted)
        failure.get()?.let { throw it }
    }

    @Test
    fun catchingNonFatal_returnsSuccess() {
        val result = catchingNonFatal { 42 }
        assertTrue(result.isSuccess)
        assertEquals(42, result.getOrNull())
        assertEquals("ok", catchingNonFatalOrNull { "ok" })
    }

    @Test
    fun catchingNonFatal_preservesExceptionIdentity() {
        val expected = IllegalStateException("boom")
        val result = catchingNonFatal<Int> { throw expected }
        assertTrue(result.isFailure)
        assertSame(expected, result.exceptionOrNull())
        assertNull(catchingNonFatalOrNull<Int> { throw IOException("io") })
    }

    @Test
    fun catchingNonFatal_rethrowsCancellation() {
        val cancel = CancellationException("cancelled")
        try {
            val _ = catchingNonFatal<Unit> { throw cancel }
            fail("CancellationException 必须原实例重抛")
        } catch (e: CancellationException) {
            assertSame(cancel, e)
        }
    }

    @Test
    fun catchingNonFatal_restoresInterruptedFlag() {
        runInIsolatedThread {
            val interrupted = InterruptedException("stop")
            try {
                val _ = catchingNonFatal<Unit> { throw interrupted }
                fail("InterruptedException 必须原实例重抛")
            } catch (e: InterruptedException) {
                assertSame(interrupted, e)
                assertTrue("重抛后必须恢复当前线程中断标志", Thread.currentThread().isInterrupted)
            }
        }
    }

    @Test
    fun catchingNonFatalOrNull_restoresInterruptedFlag() {
        runInIsolatedThread {
            val interrupted = InterruptedException("stop-or-null")
            try {
                val _ = catchingNonFatalOrNull<String> { throw interrupted }
                fail("InterruptedException 必须重抛")
            } catch (e: InterruptedException) {
                assertSame(interrupted, e)
                assertTrue(Thread.currentThread().isInterrupted)
            }
        }
    }

    @Test
    fun catchingNonFatal_rethrowsOutOfMemoryError() {
        val oom = OutOfMemoryError("simulated")
        try {
            val _ = catchingNonFatal<Unit> { throw oom }
            fail("OutOfMemoryError 必须原实例重抛")
        } catch (e: OutOfMemoryError) {
            assertSame(oom, e)
        }
    }

    @Test
    fun catchingNonFatal_rethrowsStackOverflowError() {
        val soe = StackOverflowError("simulated")
        try {
            val _ = catchingNonFatal<Unit> { throw soe }
            fail("StackOverflowError 必须原实例重抛")
        } catch (e: StackOverflowError) {
            assertSame(soe, e)
        }
    }

    @Test
    fun catchingNonFatal_rethrowsLinkageErrorByDefault() {
        val err = NoClassDefFoundError("missing")
        try {
            val _ = catchingNonFatal<Unit> { throw err }
            fail("LinkageError 默认必须传播")
        } catch (e: NoClassDefFoundError) {
            assertSame(err, e)
        }
    }

    @Test
    fun diagnosticCallback_isolatesOrdinaryException() {
        var reached = false
        runDiagnosticCallback {
            reached = true
            throw RuntimeException("diag failure")
        }
        assertTrue(reached)
    }

    @Test
    fun diagnosticCallback_rethrowsCancellation() {
        val cancel = CancellationException("diag cancel")
        try {
            runDiagnosticCallback { throw cancel }
            fail("诊断回调 CancellationException 必须重抛")
        } catch (e: CancellationException) {
            assertSame(cancel, e)
        }
    }

    @Test
    fun diagnosticCallback_preservesInterrupt() {
        runInIsolatedThread {
            val interrupted = InterruptedException("diag interrupt")
            try {
                runDiagnosticCallback { throw interrupted }
                fail("诊断回调 InterruptedException 必须重抛")
            } catch (e: InterruptedException) {
                assertSame(interrupted, e)
                assertTrue(Thread.currentThread().isInterrupted)
            }
        }
    }

    @Test
    fun diagnosticCallback_preservesExistingInterruptFlag() {
        runInIsolatedThread {
            Thread.currentThread().interrupt()
            runDiagnosticCallback {
                throw IllegalArgumentException("ordinary error while already interrupted")
            }
            assertTrue("既有中断标志不得被普通异常隔离清除", Thread.currentThread().isInterrupted)
        }
    }
}
