package io.github.wzgrx.dexadapt.runtime

import io.github.wzgrx.dexadapt.Resolved
import io.github.wzgrx.dexadapt.SymbolTable
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/**
 * Astra 审查修复回归单测（`:runtime`）：覆盖 P1-S1（`HookCircuitBreaker` 探针代际校验）与 P2-4（`AdaptPolicy.compare` 含 `multiEntries`）。
 */
class AstraHardeningRuntimeTest {
    @Test
    fun `P1-S1 旧 CLOSED 在途调用迟到成功与迟到失败不得误关或误杀 HALF_OPEN 新探针`() {
        val now = AtomicLong(1_000L)
        val breaker = HookCircuitBreaker(
            policy = HookCircuitBreaker.BreakerPolicy(
                maxConsecutiveFailures = 2,
                maxFailuresInWindow = 5,
                cooldownMs = 1_000L,
                halfOpenSuccessesToClose = 1,
            ),
            clockMs = now::get,
        )
        val key = "feat::sym"

        // 1. 慢速调用 A 在 CLOSED 期获得放行凭据
        val stalePermit = breaker.acquirePermit(key)
        assertTrue(stalePermit.allowed)
        assertFalse(stalePermit.isHalfOpenProbe)

        // 2. 随后连续两次失败触发熔断 OPEN
        val _ = breaker.recordFailure(key, IllegalStateException("e1"))
        val _ = breaker.recordFailure(key, IllegalStateException("e2"))
        assertEquals(HookCircuitBreaker.BreakerState.OPEN, breaker.state(key))

        // 3. 冷却到期，探针 B 合法进入 HALF_OPEN
        now.addAndGet(1_500L)
        val probePermit = breaker.acquirePermit(key)
        assertTrue(probePermit.allowed)
        assertTrue(probePermit.isHalfOpenProbe)
        assertEquals(HookCircuitBreaker.BreakerState.HALF_OPEN, breaker.state(key))
        // 并发第二个请求被阻断
        assertFalse(breaker.acquirePermit(key).allowed)

        // 4. 早期 CLOSED 期的慢速调用 A 此时迟到调用 recordSuccess / recordFailure：均不得影响探针 B！
        breaker.recordSuccess(key, stalePermit)
        assertEquals("旧在途成功不得关闭 HALF_OPEN", HookCircuitBreaker.BreakerState.HALF_OPEN, breaker.state(key))
        assertFalse("旧在途成功不得释放活跃探针锁", breaker.acquirePermit(key).allowed)

        val stateAfterStaleFail = breaker.recordFailure(key, RuntimeException("stale"), stalePermit)
        assertEquals("旧在途失败不得打回 OPEN", HookCircuitBreaker.BreakerState.HALF_OPEN, stateAfterStaleFail)

        // 显式申请的探针没有线程凭据，无凭据的三种回报都不能动它。
        breaker.releaseHalfOpenProbe(key)
        assertFalse(breaker.acquirePermit(key).allowed)
        breaker.recordSuccess(key)
        assertEquals(HookCircuitBreaker.BreakerState.HALF_OPEN, breaker.recordFailure(key, RuntimeException()))
        assertFalse(breaker.acquirePermit(key).allowed)

        // 5. 真正的探针 B 成功后才恢复 CLOSED
        breaker.recordSuccess(key, probePermit)
        assertEquals(HookCircuitBreaker.BreakerState.CLOSED, breaker.state(key))
    }

    @Test
    fun `P1-S1 跨线程传统 allowExecution 与 recordSuccess 路径同样受代际隔离保护`() {
        val now = AtomicLong(10_000L)
        val breaker = HookCircuitBreaker(
            policy = HookCircuitBreaker.BreakerPolicy(maxConsecutiveFailures = 1, cooldownMs = 500L),
            clockMs = now::get,
        )
        val key = "legacy::sym"

        // 线程 A 在 CLOSED 期 allowExecution()
        val staleAllowed = AtomicBoolean(false)
        val acquiredInThreadA = CountDownLatch(1)
        val allowThreadAFinish = CountDownLatch(1)
        val tA = Thread {
            staleAllowed.set(breaker.allowExecution(key))
            acquiredInThreadA.countDown()
            // 等待主线程将熔断器推进到 HALF_OPEN 后，线程 A 迟到调用 recordSuccess()
            val _ = allowThreadAFinish.await(5, TimeUnit.SECONDS)
            breaker.recordSuccess(key)
        }
        // 先建立 slot（记录一次非触发状态或让 tA 先拿 permit 后主线程打穿）
        breaker.recordSuccess(key)
        tA.start()
        assertTrue(acquiredInThreadA.await(5, TimeUnit.SECONDS))
        assertTrue(staleAllowed.get())

        // 主线程触发熔断并进入 HALF_OPEN 探针
        val _ = breaker.recordFailure(key, RuntimeException("boom"))
        assertEquals(HookCircuitBreaker.BreakerState.OPEN, breaker.state(key))
        now.addAndGet(600L)
        assertTrue(breaker.allowExecution(key))
        assertEquals(HookCircuitBreaker.BreakerState.HALF_OPEN, breaker.state(key))

        allowThreadAFinish.countDown()
        tA.join(2_000L)
        // tA 迟到的 recordSuccess 不应误关 HALF_OPEN
        assertEquals(HookCircuitBreaker.BreakerState.HALF_OPEN, breaker.state(key))

        // 主线程探针本身调用 recordSuccess 后恢复 CLOSED
        breaker.recordSuccess(key)
        assertEquals(HookCircuitBreaker.BreakerState.CLOSED, breaker.state(key))
    }

    @Test
    fun `同线程同键嵌套时内层先结算且外层仍持有旧凭据`() {
        val breaker = HookCircuitBreaker()
        assertTrue(breaker.allowExecution("k"))
        breaker.reset("k")
        assertTrue(breaker.allowExecution("k"))
        val _ = breaker.recordFailure("k", RuntimeException())
        breaker.recordSuccess("k")
        assertEquals(1, breaker.snapshots().getValue("k").consecutiveFailures)
    }

    @Test
    fun `单键复位使建槽前和建槽后的凭据都失效`() {
        val breaker = HookCircuitBreaker()
        val early = breaker.acquirePermit("k")
        breaker.reset("k")
        val _ = breaker.recordFailure("k", RuntimeException(), early)
        assertTrue(breaker.snapshots().isEmpty())
        val _ = breaker.recordFailure("k", RuntimeException())
        val stale = breaker.acquirePermit("k")
        breaker.reset("k")
        assertEquals(HookCircuitBreaker.BreakerState.CLOSED, breaker.state("k"))
        val _ = breaker.recordFailure("k", RuntimeException(), stale)
        assertTrue(breaker.snapshots().isEmpty())
    }

    @Test
    fun `P2-4 AdaptPolicy compare 同时对比 entries 与 multiEntries 差异`() {
        val bundled = SymbolTable(
            versionCode = 1L,
            dexSha256 = "a".repeat(64),
            entries = mapOf("s.a" to Resolved.Class("p.A")),
            multiEntries = mapOf(
                "m.same" to listOf(Resolved.Class("p.M1")),
                "m.diff" to listOf(Resolved.Class("p.X1")),
                "m.onlyBundled" to listOf(Resolved.Class("p.B1")),
            ),
        )
        val local = SymbolTable(
            versionCode = 1L,
            dexSha256 = "a".repeat(64),
            entries = mapOf("s.a" to Resolved.Class("p.A")),
            multiEntries = mapOf(
                "m.same" to listOf(Resolved.Class("p.M1")),
                "m.diff" to listOf(Resolved.Class("p.X2")),
                "m.onlyLocal" to listOf(Resolved.Class("p.L1")),
            ),
        )
        val result = AdaptPolicy.compare(bundled, local, 3L)
        assertEquals(2, result.same) // s.a + m.same
        assertEquals(listOf("m.diff"), result.different)
        assertEquals(listOf("m.onlyBundled"), result.onlyBundled)
        assertEquals(listOf("m.onlyLocal"), result.onlyLocal)
    }

    @Test
    fun `P2-01 HookCircuitBreaker 在新一轮 CLOSED 与 resetAll 后拒绝旧代际迟到失败与迟到成功`() {
        val now = AtomicLong(20_000L)
        val breaker = HookCircuitBreaker(
            policy = HookCircuitBreaker.BreakerPolicy(
                maxConsecutiveFailures = 2,
                maxFailuresInWindow = 3,
                cooldownMs = 1_000L,
                halfOpenSuccessesToClose = 1,
            ),
            clockMs = now::get,
        )
        val key = "p201::sym"

        // 1. 首次 CLOSED 期（尚无槽位）拿到的旧凭据
        val preSlotPermit = breaker.acquirePermit(key)
        assertTrue(preSlotPermit.allowed)
        // 触发一次失败建立槽位后再拿一个同代际旧凭据
        val _ = breaker.recordFailure(key, RuntimeException("f1"), preSlotPermit)
        val sameCyclePermit = breaker.acquirePermit(key)
        assertTrue(sameCyclePermit.allowed)

        // 2. 再次失败熔断 OPEN -> 冷却到期 HALF_OPEN -> 探针成功恢复新一轮 CLOSED
        val _ = breaker.recordFailure(key, RuntimeException("f2"), sameCyclePermit)
        assertEquals(HookCircuitBreaker.BreakerState.OPEN, breaker.state(key))
        now.addAndGet(1_200L)
        val probe = breaker.acquirePermit(key)
        assertTrue(probe.allowed && probe.isHalfOpenProbe)
        breaker.recordSuccess(key, probe)
        assertEquals(HookCircuitBreaker.BreakerState.CLOSED, breaker.state(key))

        // 3. 早期 CLOSED 期旧凭据在新一轮 CLOSED 后迟到失败：均必须忽略，不得计入连续或窗口失败
        assertEquals(HookCircuitBreaker.BreakerState.CLOSED, breaker.recordFailure(key, RuntimeException("stale1"), preSlotPermit))
        assertEquals(HookCircuitBreaker.BreakerState.CLOSED, breaker.recordFailure(key, RuntimeException("stale2"), sameCyclePermit))
        val snapAfterStale = checkNotNull(breaker.snapshots()[key])
        assertEquals(0, snapAfterStale.consecutiveFailures)
        assertEquals(0, snapAfterStale.windowFailures)

        // 4. 新一轮 CLOSED 记录 1 次真实失败后，旧代际迟到成功不得抹掉本轮失败计数
        val freshPermit = breaker.acquirePermit(key)
        val _ = breaker.recordFailure(key, RuntimeException("fresh1"), freshPermit)
        assertEquals(1, checkNotNull(breaker.snapshots()[key]).consecutiveFailures)
        breaker.recordSuccess(key, preSlotPermit)
        assertEquals("旧代际成功不得清零新一轮 CLOSED 的失败计数", 1, checkNotNull(breaker.snapshots()[key]).consecutiveFailures)

        // 5. resetAll() 后，复位前凭据迟到失败同样被拒绝且不污染新状态
        val beforeResetPermit = breaker.acquirePermit(key)
        breaker.resetAll()
        assertEquals(HookCircuitBreaker.BreakerState.CLOSED, breaker.recordFailure(key, RuntimeException("pre-reset"), beforeResetPermit))
        assertTrue(breaker.snapshots().isEmpty())
    }
}
