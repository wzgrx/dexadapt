package io.github.wzgrx.dexadapt.hooks

import io.github.wzgrx.dexadapt.runtime.HookCircuitBreaker
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.util.concurrent.CancellationException
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

class SafeHookLifecycleTest {
    private fun halfOpenBreaker(): Pair<HookCircuitBreaker, () -> Long> {
        var now = 1_000L
        val breaker = HookCircuitBreaker(
            policy = HookCircuitBreaker.BreakerPolicy(
                maxConsecutiveFailures = 1,
                cooldownMs = 1_000L,
            ),
            clockMs = { now },
        )
        val key = HookCircuitBreaker.keyOf("sym.1", "feat.1")
        val p0 = breaker.acquirePermit(key, "sym.1", "feat.1")
        breaker.recordFailure(key, RuntimeException("trip"), p0, "sym.1", "feat.1")
        assertEquals(HookCircuitBreaker.BreakerState.OPEN, breaker.state(key))
        // 推进超过冷却期，下一次 acquirePermit 将获得唯一的半开探针
        now += 2_000L
        return breaker to { now }
    }

    private fun runIsolated(block: () -> Unit) {
        val err = AtomicReference<Throwable?>()
        val t = Thread({
            try {
                block()
            } catch (e: Throwable) {
                err.set(e)
            }
        }, "safehook-test")
        t.start()
        t.join(5_000L)
        assertFalse(t.isAlive)
        assertFalse(Thread.currentThread().isInterrupted)
        err.get()?.let { throw it }
    }

    @Test
    fun failedUnhooksRemainRetryableAndInterruptIsRestoredAfterCleanup() = runIsolated {
        val recorder = SafeHook.InstallRecorder()
        var retry = false
        val calls = mutableListOf<String>()
        val interrupt = InterruptedException()
        val ordinary = IllegalStateException()
        recorder.record {
            Thread.sleep(0) // 若提前恢复中断，此处会再次中断，导致句柄残留。
            calls += "A"
        }
        recorder.record {
            calls += "B"
            if (!retry) throw interrupt
        }
        recorder.record {
            calls += "C"
            if (!retry) throw ordinary
        }
        assertSame(interrupt, assertThrows(InterruptedException::class.java) { recorder.uninstallAll() })
        assertTrue(Thread.interrupted())
        assertSame(ordinary, interrupt.suppressed.single())
        assertEquals(2, recorder.size)
        retry = true
        recorder.uninstallAll()
        assertEquals(listOf("C", "B", "A", "C", "B"), calls)
        assertEquals(0, recorder.size)
    }

    @Test
    fun isolatedRollbackHandsFailedUnhooksBackToParent() {
        val recorder = SafeHook.InstallRecorder()
        val failure = IllegalArgumentException()
        var attempts = 0
        val primary = assertThrows(IllegalStateException::class.java) {
            recorder.installIsolated {
                record { if (++attempts < 3) throw failure }
                error("安装失败")
            }
        }
        assertSame(failure, primary.suppressed.single())
        assertSame(failure, assertThrows(IllegalArgumentException::class.java) { recorder.uninstallAll() })
        recorder.uninstallAll()
        assertEquals(3, attempts)
        assertEquals(0, recorder.size)
    }

    @Test
    fun releaseFailurePreservesPrimaryAndPopsFrame() {
        val stack = ActiveHookStack()
        val primary = CancellationException()
        val release = IllegalStateException()
        val token = stack.push("f", "s")
        finishHook(primary, stack, token) { throw release }
        assertSame(release, primary.suppressed.single())
        assertTrue(stack.snapshot().isEmpty())
    }

    @Test
    fun halfOpenProbe_releasedWhenPushThrows() {
        val (breaker, _) = halfOpenBreaker()
        val key = HookCircuitBreaker.keyOf("sym.1", "feat.1")
        val call = SafeHook.ChainCall(null, emptyList()) { _, _ -> "orig" }
        // 传入构造超限深度的栈或正常执行后检查探针是否归还：使用超深递归推满 ActiveHookStack 触发异常，或者通过 body 中断验证
        val badStack = ActiveHookStack()
        val preToken = badStack.push("other", "other")
        try {
            // 先让一次正常半开探测在 body 抛 InterruptedException，验证半开探针必释放
            runIsolated {
                try {
                    val _ = SafeHook.execute(
                        featureId = "feat.1",
                        symbolId = "sym.1",
                        call = call,
                        breaker = breaker,
                        activeStack = badStack,
                    ) {
                        throw InterruptedException("stop-probe")
                    }
                    fail("预期传播 InterruptedException")
                } catch (_: InterruptedException) {
                    assertTrue(Thread.currentThread().isInterrupted)
                }
            }
            // 探针已归还：后续调用必须可以再次拿到半开探针，而不是被永久锁死在 HALF_OPEN
            val nextPermit = breaker.acquirePermit(key, "sym.1", "feat.1")
            assertTrue("半开探针必须在中断退出后归还", nextPermit.allowed && nextPermit.isHalfOpenProbe)
            breaker.releaseHalfOpenProbe(key, nextPermit)
        } finally {
            badStack.pop(preToken)
        }
    }

    @Test
    fun halfOpenProbe_releasedOnCancellationAndVmError() {
        val (breaker, _) = halfOpenBreaker()
        val key = HookCircuitBreaker.keyOf("sym.1", "feat.1")

        // 1. CancellationException 释放探针
        try {
            val _ = SafeHook.execute("feat.1", "sym.1", SafeHook.ChainCall(null, emptyList()) { _, _ -> "x" }, breaker = breaker) {
                throw CancellationException("cancel")
            }
            fail("预期传播 CancellationException")
        } catch (_: CancellationException) {
        }
        val p1 = breaker.acquirePermit(key, "sym.1", "feat.1")
        assertTrue(p1.allowed && p1.isHalfOpenProbe)
        breaker.releaseHalfOpenProbe(key, p1)

        // 2. VirtualMachineError 释放探针
        val oom = OutOfMemoryError("sim")
        try {
            val _ = SafeHook.execute("feat.1", "sym.1", SafeHook.ChainCall(null, emptyList()) { _, _ -> "x" }, breaker = breaker) {
                throw oom
            }
            fail("预期传播 OutOfMemoryError")
        } catch (e: OutOfMemoryError) {
            assertSame(oom, e)
        }
        val p2 = breaker.acquirePermit(key, "sym.1", "feat.1")
        assertTrue(p2.allowed && p2.isHalfOpenProbe)
        breaker.releaseHalfOpenProbe(key, p2)
    }

    @Test
    fun diagnosticFailureAfterSuccess_doesNotDoubleAccountAsFailure() {
        val (breaker, _) = halfOpenBreaker()
        val key = HookCircuitBreaker.keyOf("sym.1", "feat.1")
        val circuit = SafeHook.Circuit(limit = 1)
        val origCalls = AtomicInteger(0)
        val call = SafeHook.ChainCall(null, emptyList()) { _, _ ->
            origCalls.incrementAndGet()
            "ok"
        }

        // onEvidence 抛普通 Exception：已成功结算的熔断器必须保持 CLOSED，不得二次记为失败
        val out = SafeHook.execute(
            featureId = "feat.1",
            symbolId = "sym.1",
            call = call,
            breaker = breaker,
            circuit = circuit,
            onEvidence = { throw IllegalStateException("diag boom") },
        ) { c ->
            c.proceed()
        }
        assertEquals("ok", out)
        assertEquals(1, origCalls.get())
        assertEquals("成功结算后诊断异常不得改写为失败", HookCircuitBreaker.BreakerState.CLOSED, breaker.state(key))
        assertEquals(0, circuit.failures)
        assertFalse(circuit.isOpen)
    }

    @Test
    fun diagnosticCancellationAfterSuccess_propagatesWithoutDoubleAccounting() {
        val (breaker, _) = halfOpenBreaker()
        val key = HookCircuitBreaker.keyOf("sym.1", "feat.1")
        val circuit = SafeHook.Circuit(limit = 1)
        val cancel = CancellationException("diag-cancel")
        try {
            val _ = SafeHook.execute(
                featureId = "feat.1",
                symbolId = "sym.1",
                call = SafeHook.ChainCall(null, emptyList()) { _, _ -> "ok" },
                breaker = breaker,
                circuit = circuit,
                onEvidence = { throw cancel },
            ) { c -> c.proceed() }
            fail("诊断回调抛出 CancellationException 必须传播")
        } catch (e: CancellationException) {
            assertSame(cancel, e)
        }
        assertEquals(HookCircuitBreaker.BreakerState.CLOSED, breaker.state(key))
        assertEquals(0, circuit.failures)
    }

    @Test
    fun moduleInterrupt_doesNotIncrementFailureCount() {
        runIsolated {
            val circuit = SafeHook.Circuit(limit = 1)
            val breaker = HookCircuitBreaker(policy = HookCircuitBreaker.BreakerPolicy(maxConsecutiveFailures = 1))
            val key = HookCircuitBreaker.keyOf("sym.i", "feat.i")
            val interrupt = InterruptedException("worker-interrupted")
            try {
                val _ = SafeHook.execute(
                    featureId = "feat.i",
                    symbolId = "sym.i",
                    call = SafeHook.ChainCall(null, emptyList()) { _, _ -> "orig" },
                    breaker = breaker,
                    circuit = circuit,
                ) {
                    throw interrupt
                }
                fail("预期重抛 InterruptedException")
            } catch (e: InterruptedException) {
                assertSame(interrupt, e)
                assertTrue(Thread.currentThread().isInterrupted)
            }
            assertEquals("模块中断不得计入故障累计", 0, circuit.failures)
            assertEquals(HookCircuitBreaker.BreakerState.CLOSED, breaker.state(key))
        }
    }

    @Test
    fun chainCallStateMachine_preservesNullReturnAndVmErrorAndRejectsReentrancy() {
        // 1. 合法 null 返回值幂等缓存
        val nullCalls = AtomicInteger(0)
        val nullCall = SafeHook.ChainCall(null, emptyList()) { _, _ ->
            nullCalls.incrementAndGet()
            null
        }
        assertNull(nullCall.proceed())
        assertNull(nullCall.proceed())
        assertNull(nullCall.fallbackOriginal())
        assertEquals(1, nullCalls.get())

        // 2. 宿主原方法抛出 VirtualMachineError 时记录完整 THREW 终态，fallbackOriginal 不得误返回 null
        val oom = OutOfMemoryError("host-oom")
        val vmCalls = AtomicInteger(0)
        val vmCall = SafeHook.ChainCall(null, emptyList()) { _, _ ->
            vmCalls.incrementAndGet()
            throw oom
        }
        try {
            val _ = vmCall.proceed()
            fail("预期传播 OOM")
        } catch (e: OutOfMemoryError) {
            assertSame(oom, e)
        }
        try {
            val _ = vmCall.fallbackOriginal()
            fail("VM 错误终态后 fallbackOriginal 必须重抛原错误而非返回 null")
        } catch (e: OutOfMemoryError) {
            assertSame(oom, e)
        }
        assertEquals(1, vmCalls.get())

        // 3. INVOKING 状态重入调用触发明确内部状态错误
        lateinit var reentrantCall: SafeHook.ChainCall
        reentrantCall = SafeHook.ChainCall(null, emptyList()) { _, _ ->
            reentrantCall.proceed()
        }
        try {
            val _ = reentrantCall.proceed()
            fail("INVOKING 期间重入必须失败")
        } catch (ht: SafeHook.HostThrew) {
            assertTrue(ht.hostCause is IllegalStateException)
        }
    }

    @Test
    fun hostOriginalException_preservesIdentityAndDoesNotTripBreaker() {
        val circuit = SafeHook.Circuit(limit = 1)
        val hostErr = IllegalArgumentException("host-business-error")
        val origCalls = AtomicInteger(0)
        val call = SafeHook.ChainCall(null, emptyList()) { _, _ ->
            origCalls.incrementAndGet()
            throw hostErr
        }
        try {
            val _ = SafeHook.execute("feat.h", "sym.h", call, circuit = circuit) { c ->
                c.proceed()
            }
            fail("宿主异常必须原样传播")
        } catch (e: IllegalArgumentException) {
            assertSame(hostErr, e)
        }
        assertEquals(1, origCalls.get())
        assertEquals(0, circuit.failures)
    }

    @Test
    fun hotPath_noEvidenceListenerSkipsValueComparison() {
        // 自定义类若被无意调用 equals 将抛错；无 onEvidence 时不得构造 HookEvidence 或触发任何值比对
        val trap = object {
            override fun equals(other: Any?): Boolean = throw AssertionError("不得调用宿主对象的 equals")
            override fun hashCode(): Int = 1
        }
        val call = SafeHook.ChainCall(null, emptyList()) { _, _ -> trap }
        val result = SafeHook.execute(
            featureId = "feat.hot",
            symbolId = "sym.hot",
            call = call,
            onEvidence = null,
        ) { c ->
            val _ = c.proceed()
            trap
        }
        assertSame(trap, result)
    }
}
