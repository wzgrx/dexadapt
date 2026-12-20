package io.github.wzgrx.dexadapt.hooks.stealth

import io.github.wzgrx.dexadapt.runtime.stealth.EnvironmentConcealmentPolicy
import io.github.wzgrx.dexadapt.runtime.stealth.StackTraceSanitizer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.lang.reflect.Method

class StealthHookInstallerTest {

    @Test
    fun installsSystemBoundaryHooksAndSanitizesDynamically() {
        val handlers = LinkedHashMap<String, (StealthHookInstaller.HookInvocation) -> Any?>()
        val events = ArrayList<String>()
        var hideStack = true
        var hideA11y = true
        var hideDev = true

        val sanitizer = StackTraceSanitizer(
            modulePrefixes = setOf("io.github.wzgrx.testmod"),
            protectedHostPrefixes = setOf("tv.danmaku.bili"),
        )
        val count = StealthHookInstaller.install(
            policy = StealthHookInstaller.Policy(
                sanitizer = sanitizer,
                sanitizeStackTraces = { hideStack },
                hideAccessibility = { hideA11y },
                hideDeveloperAndAdb = { hideDev },
                blockAdShakeSensors = { true },
                onEvent = { events.add(it) },
            ),
            hookMethod = { target: Method, handler ->
                handlers["${target.declaringClass.simpleName}#${target.name}(${target.parameterCount})"] = handler
            },
        )
        assertTrue(count >= 8)

        // 1. 验证 Throwable.getStackTrace 钩子清洗
        val stackHandler = handlers.getValue("Throwable#getStackTrace(0)")
        val rawFrames = arrayOf(
            StackTraceElement("tv.danmaku.bili.MainActivity", "onCreate", "MainActivity.kt", 10),
            StackTraceElement("LSPHooker_99", "hook", "Unknown", 0),
            StackTraceElement("io.github.wzgrx.testmod.Entry", "run", "Entry.kt", 22),
        )
        val cleaned = stackHandler(
            object : StealthHookInstaller.HookInvocation {
                override val thisObject: Any? = RuntimeException()
                override val args: List<Any?> = emptyList()
                override fun proceed(): Any = rawFrames
            },
        ) as Array<*>
        assertEquals(1, cleaned.size)

        hideStack = false
        val passthrough = stackHandler(
            object : StealthHookInstaller.HookInvocation {
                override val thisObject: Any? = RuntimeException()
                override val args: List<Any?> = emptyList()
                override fun proceed(): Any = rawFrames
            },
        ) as Array<*>
        assertEquals(3, passthrough.size)

        // 2. 验证 Settings.Global.getInt(adb_enabled) 隐藏
        val globalGetInt = handlers.getValue("Global#getInt(2)")
        val spoofedAdb = globalGetInt(
            object : StealthHookInstaller.HookInvocation {
                override val thisObject: Any? = null
                override val args: List<Any?> = listOf(null, EnvironmentConcealmentPolicy.KEY_ADB_ENABLED)
                override fun proceed(): Any = 1
            },
        )
        assertEquals(0, spoofedAdb)

        hideDev = false
        hideA11y = false
        val realAdb = globalGetInt(
            object : StealthHookInstaller.HookInvocation {
                override val thisObject: Any? = null
                override val args: List<Any?> = listOf(null, EnvironmentConcealmentPolicy.KEY_ADB_ENABLED)
                override fun proceed(): Any = 1
            },
        )
        assertEquals(1, realAdb)
        assertTrue(events.contains("stack_trace"))
        assertTrue(events.contains("settings_int:adb_enabled"))

        // 3. 验证动态 Policy 回调内部重入调用同一系统接口时，最外层 nonReentrant 守卫立即阻断递归栈溢出
        lateinit var recursiveStackHandler: (StealthHookInstaller.HookInvocation) -> Any?
        var policyCallDepth = 0
        StealthHookInstaller.install(
            policy = StealthHookInstaller.Policy(
                sanitizer = sanitizer,
                sanitizeStackTraces = {
                    policyCallDepth++
                    // 模拟动态配置读取内部触发了 Throwable.getStackTrace()
                    val nested = recursiveStackHandler(
                        object : StealthHookInstaller.HookInvocation {
                            override val thisObject: Any? = RuntimeException()
                            override val args: List<Any?> = emptyList()
                            override fun proceed(): Any = rawFrames
                        },
                    ) as Array<*>
                    // 重入层必须直接透传原始结果而不再次进入 sanitizeStackTraces
                    assertEquals(3, nested.size)
                    true
                },
            ),
            hookMethod = { target: Method, handler ->
                if (target.declaringClass == Throwable::class.java && target.name == "getStackTrace") {
                    recursiveStackHandler = handler
                }
            },
        )
        val topCleaned = recursiveStackHandler(
            object : StealthHookInstaller.HookInvocation {
                override val thisObject: Any? = RuntimeException()
                override val args: List<Any?> = emptyList()
                override fun proceed(): Any = rawFrames
            },
        ) as Array<*>
        assertEquals(1, policyCallDepth)
        assertEquals(1, topCleaned.size)

        // 4. P1-08: 反射调用包装的 InvocationTargetException 必须解包原样重抛 Error / CancellationException / InterruptedException
        var oomRethrown = false
        try {
            StealthHookInstaller.catchingReflectiveOrNull {
                throw java.lang.reflect.InvocationTargetException(AssertionError("fatal_host_error"))
            }
        } catch (_: AssertionError) {
            oomRethrown = true
        }
        assertTrue("反射包装的 Error 绝不得被吞为 null", oomRethrown)

        var cancelRethrown = false
        try {
            StealthHookInstaller.catchingReflectiveOrNull {
                throw java.lang.reflect.InvocationTargetException(java.util.concurrent.CancellationException("cancel_host"))
            }
        } catch (_: java.util.concurrent.CancellationException) {
            cancelRethrown = true
        }
        assertTrue("反射包装的 CancellationException 绝不得被吞为 null", cancelRethrown)

        val nonFatalWrapped = StealthHookInstaller.catchingReflectiveOrNull<String> {
            throw java.lang.reflect.InvocationTargetException(IllegalStateException("normal_reflective_err"))
        }
        assertEquals(null, nonFatalWrapped)
    }
}
