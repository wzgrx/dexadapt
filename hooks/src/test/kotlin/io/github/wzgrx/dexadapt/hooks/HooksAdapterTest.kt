package io.github.wzgrx.dexadapt.hooks

import io.github.libxposed.api.XposedInterface
import io.github.wzgrx.dexadapt.Contract
import io.github.wzgrx.dexadapt.MethodQuery
import io.github.wzgrx.dexadapt.MethodSymbol
import io.github.wzgrx.dexadapt.Resolved
import io.github.wzgrx.dexadapt.SymbolTable
import io.github.wzgrx.dexadapt.ValueRule
import io.github.wzgrx.dexadapt.hooks.android.AndroidUpgradeEvents
import io.github.wzgrx.dexadapt.hooks.ezxhelper.EzHookScope
import io.github.wzgrx.dexadapt.hooks.libxposed.hook
import io.github.wzgrx.dexadapt.hooks.xposed.OPEN_EXTRA
import io.github.wzgrx.dexadapt.hooks.yuki.YukiHookScope
import io.github.wzgrx.dexadapt.runtime.ContractMonitor
import io.github.wzgrx.dexadapt.runtime.SymbolHooks
import io.github.wzgrx.dexadapt.runtime.SymbolLinker
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.lang.reflect.Executable
import java.lang.reflect.Proxy

class HooksAdapterTest {
    class SampleTarget {
        fun compute(x: Int): Int = x + 1
    }

    @Test
    fun `LibXposedHooks skips missing symbols, respects observation gate, and executes body when open`() {
        val targetSym = MethodSymbol("sample.compute", MethodQuery())
        val missingSym = MethodSymbol("sample.missing", MethodQuery())
        val table = SymbolTable(
            versionCode = 1,
            dexSha256 = "a".repeat(64),
            entries = mapOf(
                "sample.compute" to Resolved.Method(SampleTarget::class.java.name, "compute", listOf("int"), "int"),
            ),
            missing = mapOf("sample.missing" to "no match"),
        )
        val linker = SymbolLinker(table, SampleTarget::class.java.classLoader!!)
        val contract = Contract(minCalls = 2, returns = ValueRule.Range(0.0, 1000.0))
        val monitor = ContractMonitor(
            contracts = mapOf("sample.compute" to contract),
            tableKey = "test-table-1",
            classOf = { runCatching { Class.forName(it) }.getOrNull() },
        )
        val hooks = SymbolHooks(linker, contracts = { monitor })

        var capturedInterceptor: XposedInterface.Hooker? = null
        var capturedMember: Executable? = null
        var configured = false
        val fakeHandle = Proxy.newProxyInstance(
            XposedInterface.HookHandle::class.java.classLoader,
            arrayOf(XposedInterface.HookHandle::class.java),
        ) { _, method, _ ->
            when (method.name) {
                "getExecutable" -> capturedMember
                else -> null
            }
        } as XposedInterface.HookHandle

        val fakeBuilder = Proxy.newProxyInstance(
            XposedInterface.HookBuilder::class.java.classLoader,
            arrayOf(XposedInterface.HookBuilder::class.java),
        ) { proxy, method, args ->
            when (method.name) {
                "intercept" -> {
                    capturedInterceptor = args?.get(0) as XposedInterface.Hooker
                    fakeHandle
                }
                else -> proxy
            }
        } as XposedInterface.HookBuilder

        val fakeXposed = Proxy.newProxyInstance(
            XposedInterface::class.java.classLoader,
            arrayOf(XposedInterface::class.java),
        ) { _, method, args ->
            if (method.name == "hook") {
                capturedMember = args?.get(0) as Executable
                fakeBuilder
            } else null
        } as XposedInterface

        // 1. 缺失符号不挂钩、返回 null
        assertNull(fakeXposed.hook(hooks, missingSym) { it.proceed() })
        assertNull(capturedMember)

        // 2. 有效符号挂钩成功，观察期只放行 proceed() 并采集契约样本，不跑 body
        var bodyRuns = 0
        val handle = fakeXposed.hook(hooks, targetSym, configure = { configured = true }) {
            bodyRuns++
            999
        }
        assertNotNull(handle)
        assertTrue(configured)
        val interceptor = capturedInterceptor
        assertNotNull(interceptor)

        val instance = SampleTarget()
        fun chain(arg: Int): XposedInterface.Chain = Proxy.newProxyInstance(
            XposedInterface.Chain::class.java.classLoader,
            arrayOf(XposedInterface.Chain::class.java),
        ) { _, m, _ ->
            when (m.name) {
                "getThisObject" -> instance
                "getArgs" -> listOf<Any?>(arg)
                "proceed" -> instance.compute(arg)
                else -> null
            }
        } as XposedInterface.Chain

        // 前两次调用处于观察期（minCalls = 2），返回原值并推进契约状态
        assertEquals(11, interceptor!!.intercept(chain(10)))
        assertEquals(0, bodyRuns)
        assertEquals(21, interceptor.intercept(chain(20)))
        assertEquals(0, bodyRuns)

        // 第 3 次调用契约已通过、闸门放开，执行 Hook body！
        assertEquals(999, interceptor.intercept(chain(30)))
        assertEquals(1, bodyRuns)
    }

    @Test
    fun `AndroidUpgradeEvents filters package broadcasts accurately`() {
        val hosts = setOf("com.tencent.mm", "com.xingin.xhs")
        assertTrue(AndroidUpgradeEvents.shouldNotifyPackageEvent(AndroidUpgradeEvents.ACTION_REPLACED, "com.tencent.mm", replacing = true, hosts))
        assertTrue(AndroidUpgradeEvents.shouldNotifyPackageEvent(AndroidUpgradeEvents.ACTION_ADDED, "com.tencent.mm", replacing = false, hosts))
        assertFalse(AndroidUpgradeEvents.shouldNotifyPackageEvent(AndroidUpgradeEvents.ACTION_ADDED, "com.tencent.mm", replacing = true, hosts))
        assertTrue(AndroidUpgradeEvents.shouldNotifyPackageEvent(AndroidUpgradeEvents.ACTION_REMOVED, "com.tencent.mm", replacing = false, hosts))
        assertFalse(AndroidUpgradeEvents.shouldNotifyPackageEvent(AndroidUpgradeEvents.ACTION_REMOVED, "com.tencent.mm", replacing = true, hosts))
        assertFalse(AndroidUpgradeEvents.shouldNotifyPackageEvent(AndroidUpgradeEvents.ACTION_REPLACED, "com.other.app", replacing = false, hosts))
        assertFalse(AndroidUpgradeEvents.shouldNotifyPackageEvent("android.intent.action.BOOT_COMPLETED", "com.tencent.mm", replacing = false, hosts))
        assertFalse(AndroidUpgradeEvents.shouldNotifyPackageEvent(AndroidUpgradeEvents.ACTION_REPLACED, null, replacing = false, hosts))
    }

    @Test
    fun `YukiHookScope, EzHookScope and Xposed OPEN_EXTRA are properly wired`() {
        val yuki = YukiHookScope()
        assertNull(yuki.before)
        assertNull(yuki.after)
        yuki.before {}
        yuki.after {}
        assertNotNull(yuki.before)
        assertNotNull(yuki.after)

        val ez = EzHookScope()
        assertNull(ez.before)
        assertNull(ez.after)
        ez.before {}
        ez.after {}
        assertNotNull(ez.before)
        assertNotNull(ez.after)

        assertEquals("__da_g", OPEN_EXTRA)
        assertFalse(OPEN_EXTRA.contains("dexadapt"))
    }
}
