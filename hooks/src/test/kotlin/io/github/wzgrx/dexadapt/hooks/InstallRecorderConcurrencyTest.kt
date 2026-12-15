package io.github.wzgrx.dexadapt.hooks

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.util.Collections
import java.util.concurrent.CancellationException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

class InstallRecorderConcurrencyTest {
    @Test
    fun installIsolated_concurrentThreadsDoNotCrossRollback() {
        val recorder = SafeHook.InstallRecorder()
        val unhooked = Collections.synchronizedList(ArrayList<String>())
        val bothRecorded = CountDownLatch(2)
        val t1Done = CountDownLatch(1)
        val t2Failure = AtomicReference<Throwable?>()

        val t1 = Thread({
            try {
                recorder.installIsolated {
                    record { unhooked += "t1-a" }
                    record { unhooked += "t1-b" }
                    bothRecorded.countDown()
                    assertTrue(bothRecorded.await(5, TimeUnit.SECONDS))
                    throw IllegalStateException("t1-fail")
                }
            } catch (_: IllegalStateException) {
                // 预期 t1 仅回滚自身句柄
            } finally {
                t1Done.countDown()
            }
        }, "rec-t1")

        val t2 = Thread({
            try {
                recorder.installIsolated {
                    record { unhooked += "t2-a" }
                    record { unhooked += "t2-b" }
                    bothRecorded.countDown()
                    assertTrue(bothRecorded.await(5, TimeUnit.SECONDS))
                    assertTrue(t1Done.await(5, TimeUnit.SECONDS))
                }
            } catch (t: Throwable) {
                t2Failure.set(t)
            }
        }, "rec-t2")

        t1.start()
        t2.start()
        t1.join(5_000L)
        t2.join(5_000L)
        t2Failure.get()?.let { throw it }

        assertEquals("t1 必须仅逆序回滚自身句柄，绝不误卸 t2", listOf("t1-b", "t1-a"), unhooked)
        assertEquals("t2 的两个句柄必须完整提交到公共 recorder", 2, recorder.size)

        recorder.uninstallAll()
        assertEquals(listOf("t1-b", "t1-a", "t2-b", "t2-a"), unhooked)
    }

    @Test
    fun installIsolated_nestedMergesIntoParentAndReversesOnOuterFailure() {
        val recorder = SafeHook.InstallRecorder()
        val order = ArrayList<String>()
        try {
            recorder.installIsolated {
                record { order += "outer-1" }
                installIsolated {
                    record { order += "inner-1" }
                    record { order += "inner-2" }
                }
                record { order += "outer-2" }
                throw RuntimeException("outer-fail")
            }
            fail("预期外层异常传播")
        } catch (_: RuntimeException) {
        }
        assertEquals(listOf("outer-2", "inner-2", "inner-1", "outer-1"), order)
        assertEquals(0, recorder.size)
    }

    @Test
    fun installIsolated_interruptDuringRollbackCompletesRemainingCleanupsAndPreservesPrimary() {
        val failure = AtomicReference<Throwable?>()
        val t = Thread({
            try {
                val recorder = SafeHook.InstallRecorder()
                val order = ArrayList<String>()
                val primary = IllegalStateException("primary-install-error")
                val rollbackInterrupt = InterruptedException("rollback-interrupted")
                try {
                    recorder.installIsolated {
                        record { order += "h1" }
                        record {
                            order += "h2"
                            throw rollbackInterrupt
                        }
                        record {
                            order += "h3"
                            throw CancellationException("rollback-cancel")
                        }
                        throw primary
                    }
                    fail("必须传播原异常")
                } catch (e: IllegalStateException) {
                    assertSame(primary, e)
                    assertTrue("回滚遇中断后必须保持线程中断标志", Thread.currentThread().isInterrupted)
                    assertEquals(2, e.suppressed.size)
                }
                assertEquals("即使回滚中遇取消与中断，所有独立句柄仍必须完整逆序卸载", listOf("h3", "h2", "h1"), order)
            } catch (e: Throwable) {
                failure.set(e)
            }
        }, "rec-interrupt-test")
        t.start()
        t.join(5_000L)
        assertFalse(Thread.currentThread().isInterrupted)
        failure.get()?.let { throw it }
    }

    @Test
    fun installIsolated_sameExceptionInstance_noSelfSuppression() {
        val recorder = SafeHook.InstallRecorder()
        val same = CancellationException("reused-cancel")
        try {
            recorder.installIsolated {
                record { throw same }
                throw same
            }
            fail("预期传播原取消异常")
        } catch (e: CancellationException) {
            assertSame(same, e)
            assertEquals(0, e.suppressed.size)
        }
    }
}
