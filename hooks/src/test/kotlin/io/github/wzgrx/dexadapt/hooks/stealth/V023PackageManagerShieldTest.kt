package io.github.wzgrx.dexadapt.hooks.stealth

import android.content.Intent
import android.content.pm.PackageManager
import io.github.wzgrx.dexadapt.runtime.stealth.StackTraceSanitizer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.lang.reflect.Method

class V023PackageManagerShieldTest {
    @Suppress("unused")
    class FakeApplicationPackageManager {
        fun getPackageInfo(packageName: String, flags: Int): String = "pkg:$packageName:$flags"
        fun getLaunchIntentForPackage(packageName: String): Intent? = Intent()
        fun checkPermission(permName: String, pkgName: String): Int = PackageManager.PERMISSION_GRANTED
    }

    @Test
    fun `installPackageManagerShield rewrites concealed package lookup to host sentinel and filters launch and permission checks`() {
        val sanitizer = StackTraceSanitizer(
            modulePrefixes = setOf("io.github.wzgrx.shuclear"),
            protectedHostPrefixes = setOf("com.xingin.xhs"),
        )
        var hideEnabled = true
        val events = ArrayList<String>()
        val handlers = LinkedHashMap<String, (StealthHookInstaller.HookInvocation) -> Any?>()

        val installed = StealthHookInstaller.installPackageManagerShield(
            sanitizer = sanitizer,
            hidePackages = { hideEnabled },
            hostPackageName = "com.xingin.xhs",
            targetClassOverride = FakeApplicationPackageManager::class.java,
            onEvent = { events += it },
        ) { method: Method, handler ->
            handlers[method.name] = handler
        }
        assertTrue(installed >= 3)

        val target = FakeApplicationPackageManager()
        fun invokeHook(name: String, vararg initialArgs: Any?): Any? {
            val h = handlers.getValue(name)
            var currentArgs: Array<out Any?> = initialArgs
            val call = object : StealthHookInstaller.ArgumentRewritingHookInvocation {
                override val thisObject: Any = target
                override val args: List<Any?> get() = currentArgs.toList()
                override fun proceed(): Any? = FakeApplicationPackageManager::class.java.declaredMethods
                    .first { it.name == name }
                    .invoke(target, *currentArgs)

                override fun proceedWithArgs(args: Array<out Any?>): Any? {
                    currentArgs = args
                    return proceed()
                }
            }
            return h(call)
        }

        // Concealed module & disguised HMAL package get rewritten to com.xingin.xhs.__concealed_pkg__
        assertEquals("pkg:com.xingin.xhs.__concealed_pkg__:0", invokeHook("getPackageInfo", "io.github.wzgrx.shuclear", 0))
        assertEquals("pkg:com.xingin.xhs.__concealed_pkg__:0", invokeHook("getPackageInfo", "com.google.android.hmal", 0))
        // Protected host & normal apps pass through untouched
        assertEquals("pkg:com.xingin.xhs:0", invokeHook("getPackageInfo", "com.xingin.xhs", 0))
        assertEquals("pkg:com.google.android.gms:0", invokeHook("getPackageInfo", "com.google.android.gms", 0))

        assertNull(invokeHook("getLaunchIntentForPackage", "org.lsposed.manager"))
        assertEquals(PackageManager.PERMISSION_DENIED, invokeHook("checkPermission", "android.permission.INTERNET", "io.github.wzgrx.shuclear"))
        assertEquals(PackageManager.PERMISSION_GRANTED, invokeHook("checkPermission", "android.permission.INTERNET", "com.xingin.xhs"))

        // Dynamic hot-off passes concealed package straight through
        hideEnabled = false
        assertEquals("pkg:io.github.wzgrx.shuclear:0", invokeHook("getPackageInfo", "io.github.wzgrx.shuclear", 0))
        assertTrue(events.contains("pm_lookup:getPackageInfo"))
    }
}
