import io.github.wzgrx.dexadapt.buildlogic.AndroidSdkSettingsPlugin

pluginManagement {
    includeBuild("build-logic")
    repositories {
        gradlePluginPortal()
        mavenCentral()
    }
}

plugins {
    id("io.github.wzgrx.dexadapt.android-sdk")
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        mavenCentral()
        google()
        // 传统 Xposed API（de.robv.android.xposed:api:82）只在这里有
        maven("https://api.xposed.info/") { content { includeGroup("de.robv.android.xposed") } }
    }
}

rootProject.name = "dexadapt"

include(":core")
include(":bom")
include(":apk-lite")
include(":apk")
include(":dexlib")
include(":dexkit")
include(":dexkit-desktop")
include(":diff")
include(":synth")
include(":libs")
include(":runtime")
// Hook 框架适配要编译期的 android.jar（Android SDK）；没有 SDK 或显式关闭时仅构建 13 个 JVM 模块
val resolvedAndroidSdk = AndroidSdkSettingsPlugin.resolveForGradle()
val resolvedAndroidJar = resolvedAndroidSdk?.jar
if (resolvedAndroidSdk != null) {
    println("[dexadapt] 已选中 Android SDK 平台：platform=${resolvedAndroidSdk.platformId}, jar=${resolvedAndroidSdk.jar.absolutePath}, source=${resolvedAndroidSdk.source}")
    include(":hooks")
    include(":android-runtime")
} else {
    println("[dexadapt] 未启用 Android SDK（模式=jvm-only，跳过 :hooks 与 :android-runtime）")
}
include(":cli")
include(":jadx-plugin")

// 全部 8 个公开库模块（供根工程 ABI 守卫与 :bom 统一引用，单一真相源）
gradle.extra["publicLibraryModules"] = listOf(
    "core",
    "runtime",
    "android-runtime",
    "dexkit",
    "dexlib",
    "apk-lite",
    "apk",
    "hooks",
)
gradle.extra["androidJar"] = resolvedAndroidJar?.path
gradle.extra["androidPlatformId"] = resolvedAndroidSdk?.platformId
