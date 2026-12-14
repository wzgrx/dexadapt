package io.github.wzgrx.dexadapt.buildlogic

import org.gradle.api.GradleException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

/**
 * 验证 `AndroidSdkSettingsPlugin.resolveForGradle` 在非法覆盖场景下严格抛出 [GradleException]，
 * 确保与 `settings.gradle.kts` 真实异常类型完全一致。
 */
class AndroidSdkSettingsPluginTest {
    @get:Rule
    val temp = TemporaryFolder()

    @Test
    fun `显式 JAR 或平台不存在时抛出 GradleException`() {
        val sdk = temp.newFolder("sdk")
        val missingJar = File(temp.root, "missing-android.jar")
        val e1 = assertThrows(GradleException::class.java) {
            AndroidSdkSettingsPlugin.resolveForGradle(
                env = mapOf("DEXADAPT_ANDROID_JAR" to missingJar.absolutePath),
                sdkRoots = listOf("env:ANDROID_HOME" to sdk),
            )
        }
        assertEquals(true, e1.message?.contains("DEXADAPT_ANDROID_JAR"))

        val e2 = assertThrows(GradleException::class.java) {
            AndroidSdkSettingsPlugin.resolveForGradle(
                env = mapOf("DEXADAPT_ANDROID_PLATFORM" to "android-99"),
                sdkRoots = listOf("env:ANDROID_HOME" to sdk),
            )
        }
        assertEquals(true, e2.message?.contains("DEXADAPT_ANDROID_PLATFORM"))
    }
}
