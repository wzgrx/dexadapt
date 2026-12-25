package io.github.wzgrx.dexadapt.runtime.stealth

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

class V023StealthAndSensorTest {
    @Test
    fun `StackTraceSanitizer hides disguised com_google_android_hmal and extra packages while preserving GMS and host`() {
        val sanitizer = StackTraceSanitizer(
            modulePrefixes = setOf("io.github.wzgrx.shuclear"),
            protectedHostPrefixes = setOf("com.xingin.xhs"),
            extraHiddenPackages = setOf("com.android.customstub", "com.google.android.fakemgr"),
        )

        // DA23-01 regression: disguised manager packages under com.google.android.* / com.android.* MUST be hidden
        assertTrue(sanitizer.shouldHidePackage("com.google.android.hmal"))
        assertTrue(sanitizer.shouldHidePackage("com.android.customstub"))
        assertTrue(sanitizer.shouldHidePackage("com.google.android.fakemgr"))
        assertTrue(sanitizer.shouldHidePackage("io.github.huskydg.magisk"))
        assertTrue(sanitizer.shouldHidePackage("io.github.wzgrx.shuclear"))

        // Core system / GMS / Play Store / host packages MUST NEVER be hidden
        assertFalse(sanitizer.shouldHidePackage("android"))
        assertFalse(sanitizer.shouldHidePackage("com.android.systemui"))
        assertFalse(sanitizer.shouldHidePackage("com.android.vending"))
        assertFalse(sanitizer.shouldHidePackage("com.google.android.gms"))
        assertFalse(sanitizer.shouldHidePackage("com.google.android.webview"))
        assertFalse(sanitizer.shouldHidePackage("com.xingin.xhs"))

        // Stack-frame class protection for androidx / com.google.android.material remains intact
        assertFalse(sanitizer.shouldHideClass("com.google.android.material.button.MaterialButton"))
        assertFalse(sanitizer.shouldHideClass("com.android.internal.os.ZygoteInit"))
        assertTrue(sanitizer.shouldHideClass("io.github.wzgrx.shuclear.hook.MainHook"))
    }

    @Test
    fun `sanitizeProcLines returns identical reference when clean and strips mixed-case markers without trailing newline drift`() {
        val sanitizer = StackTraceSanitizer(
            modulePrefixes = setOf("io.github.wzgrx.shuclear"),
            moduleArtifactPaths = setOf("/data/app/~~abc==/io.github.wzgrx.shuclear-1/base.apk"),
        )
        val cleanMaps = "7f0000-7f1000 r-xp 00000000 /apex/com.android.art/lib64/libart.so\n7f2000-7f3000 r--p 00000000 /system/lib64/libc.so"
        assertSame(cleanMaps, sanitizer.sanitizeProcLines(cleanMaps))

        val dirtyMaps = listOf(
            "7f0000-7f1000 r-xp 00000000 /apex/com.android.art/lib64/libart.so",
            "7f1000-7f2000 r-xp 00000000 /data/adb/LSPD/framework/lspd.dex",
            "7f2000-7f3000 r-xp 00000000 /data/user/0/com.xingin.xhs/cache/LIBDEXKIT.SO",
            "7f3000-7f4000 r--p 00000000 /data/app/~~abc==/io.github.wzgrx.shuclear-1/base.apk",
            "7f4000-7f5000 r--p 00000000 /system/lib64/libc.so",
        ).joinToString("\n")

        val sanitized = sanitizer.sanitizeProcLines(dirtyMaps)
        assertEquals(
            "7f0000-7f1000 r-xp 00000000 /apex/com.android.art/lib64/libart.so\n7f4000-7f5000 r--p 00000000 /system/lib64/libc.so",
            sanitized,
        )
    }

    @Test
    fun `PackageConcealmentPolicy avoids sentinel recursion and preserves list identity when untouched`() {
        val sanitizer = StackTraceSanitizer(modulePrefixes = setOf("io.github.wzgrx.shuclear"))
        val sentinel = PackageConcealmentPolicy.sentinelPackageFor("com.xingin.xhs")
        assertEquals("com.xingin.xhs.__concealed_pkg__", sentinel)
        assertTrue(PackageConcealmentPolicy.shouldConcealPackage(sanitizer, "io.github.wzgrx.shuclear", sentinel))
        assertTrue(PackageConcealmentPolicy.shouldConcealPackage(sanitizer, "com.google.android.hmal", sentinel))
        assertFalse(PackageConcealmentPolicy.shouldConcealPackage(sanitizer, sentinel, sentinel))
        assertFalse(PackageConcealmentPolicy.shouldConcealPackage(sanitizer, "com.xingin.xhs", sentinel))

        val cleanList = listOf("com.xingin.xhs", "com.tencent.mm")
        assertSame(cleanList, PackageConcealmentPolicy.filterList(cleanList, sanitizer) { it })

        val mixedList = listOf("com.xingin.xhs", "org.lsposed.manager", "com.google.android.hmal", "com.tencent.mm")
        assertEquals(listOf("com.xingin.xhs", "com.tencent.mm"), PackageConcealmentPolicy.filterList(mixedList, sanitizer) { it })
    }

    @Test
    fun `AdSdkSensorClassifier and CompiledPolicy recognize 2026 Play Global and CN ad shake SDKs while honoring exemptions`() {
        val compiled = AdSdkSensorClassifier.CompiledPolicy(
            extraAdPrefixes = setOf("com.custom.adnetwork"),
            exemptPrefixes = setOf("com.xingin.camera", "androidx.media3.ui"),
        )

        val playAndCnSdks = listOf(
            "com.google.android.gms.ads.nonagon.ad.MotionAdTracker",
            "com.applovin.impl.sdk.ad.AppLovinAdImpl",
            "com.unity3d.ads.core.domain.AndroidSendDiagnosticEvent",
            "com.moloco.sdk.xenoss.sdkdevkit.android.adrenderer.Banner",
            "sg.bigo.ads.ad.splash.SplashShakeBridge",
            "xyz.adscope.amps.ad.splash.AMPSAdSplash",
            "com.windmill.sdk.splash.WMSplashAd",
            "com.tobid.sdk.ad.SplashPresenter",
            "com.custom.adnetwork.ShakeController",
            "com.unknown.vendor.SplashTwistViewHelper",
        )
        for (cls in playAndCnSdks) {
            assertTrue("Expected ad class: $cls", compiled.isAdClass(cls))
            assertTrue(
                "Expected sensor block for: $cls",
                compiled.shouldBlock(
                    sensorType = AdSdkSensorClassifier.TYPE_ACCELEROMETER,
                    callerClassNames = listOf("android.hardware.SensorManager", cls, "android.app.Activity"),
                ),
            )
        }

        // Exempt camera / video rotation frames override ad detection
        assertFalse(
            compiled.shouldBlock(
                sensorType = AdSdkSensorClassifier.TYPE_ACCELEROMETER,
                callerClassNames = listOf("com.xingin.camera.OrientationSensorHelper", "com.applovin.impl.sdk.Host"),
            ),
        )
        // Non-motion sensors (e.g. TYPE_MAGNETIC_FIELD = 2 or light sensor = 5) are never blocked
        assertFalse(
            compiled.shouldBlock(
                sensorType = 5,
                callerClassNames = listOf("com.bytedance.sdk.openadsdk.ShakeSensor"),
                strictBlockAllMotion = true,
            ),
        )
    }
}
