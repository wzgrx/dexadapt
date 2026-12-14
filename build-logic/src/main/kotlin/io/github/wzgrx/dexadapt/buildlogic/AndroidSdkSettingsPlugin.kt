package io.github.wzgrx.dexadapt.buildlogic

import org.gradle.api.GradleException
import org.gradle.api.Plugin
import org.gradle.api.initialization.Settings
import java.io.File

/**
 * DexAdapt Gradle Settings 插件：封装 [AndroidSdkSelector] 并将配置异常统一转换为 [GradleException]。
 */
class AndroidSdkSettingsPlugin : Plugin<Settings> {
    override fun apply(settings: Settings) {
        // 插件注册本身无副作用，由 settings.gradle.kts 显式调用 resolveForGradle() 以控制模块纳入顺序与日志输出
    }

    companion object {
        /** 供 `settings.gradle.kts` 直接调用的 Gradle 异常边界封装入口。 */
        fun resolveForGradle(
            env: Map<String, String> = System.getenv(),
            sdkRoots: List<Pair<String, File>> = AndroidSdkSelector.candidateSdkRoots(env),
        ): AndroidSdkSelector.ResolvedSdk? = try {
            AndroidSdkSelector.resolve(env = env, sdkRoots = sdkRoots)
        } catch (e: AndroidSdkSelector.SelectionException) {
            throw GradleException(e.message ?: "Android SDK 平台选择失败", e)
        }
    }
}
