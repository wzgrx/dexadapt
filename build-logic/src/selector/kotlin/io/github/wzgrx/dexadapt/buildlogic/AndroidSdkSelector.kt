package io.github.wzgrx.dexadapt.buildlogic

import java.io.File

/**
 * Android SDK 平台版本元组与确定性 `android.jar` 选择器（`settings.gradle.kts` 与单测共享的唯一生产实现）：
 * - 按 `(major, minor, extension)` 数值降序选择最高版本，杜绝字典序误排（如 `android-37.2 > android-37.10`）；
 * - 显式拒绝版本分量数值溢出（绝不静默归零）；
 * - 支持 `DEXADAPT_ANDROID_JAR` / `DEXADAPT_ANDROID_PLATFORM` 显式覆盖与 `none`/`off` 显式关闭。
 */
object AndroidSdkSelector {
    /** 平台目录解析或显式覆盖失败时抛出的配置异常（由 Gradle 插件层统一包装为 `GradleException`）。 */
    class SelectionException(message: String) : IllegalStateException(message)

    /** 解析后的 Android SDK 平台版本元组（按主版本、次版本、扩展版本数值比较）。 */
    data class PlatformVersion(
        val major: Int,
        val minor: Int,
        val extension: Int,
        val dirName: String,
    ) : Comparable<PlatformVersion> {
        override fun compareTo(other: PlatformVersion): Int {
            if (major != other.major) return major.compareTo(other.major)
            if (minor != other.minor) return minor.compareTo(other.minor)
            if (extension != other.extension) return extension.compareTo(other.extension)
            return dirName.compareTo(other.dirName)
        }
    }

    /** 已解析的 `android.jar` 结果，包含路径、平台标识与探测来源。 */
    data class ResolvedSdk(
        val jar: File,
        val platformId: String,
        val source: String,
    )

    private val PLATFORM_REGEX = Regex("^android-(\\d+)(?:\\.(\\d+))?(?:-ext(\\d+))?$")
    private val PREVIEW_PLATFORM_REGEX = Regex("^android-[A-Za-z][A-Za-z0-9._-]*$")

    /**
     * 解析平台目录名（如 `android-37.2`、`android-37.0`、`android-36-ext15`、`android-36.1-ext12`、`android-35`）
     * 为数值版本元组；非法格式、预览非数值名或任一数值分量溢出 `Int` 时均返回 `null`。
     */
    fun parsePlatformVersion(dirName: String): PlatformVersion? {
        val trimmed = dirName.trim()
        val match = PLATFORM_REGEX.matchEntire(trimmed) ?: return null
        val major = match.groupValues[1].toIntOrNull() ?: return null
        val minorText = match.groupValues[2]
        val minor = if (minorText.isEmpty()) 0 else minorText.toIntOrNull() ?: return null
        val extText = match.groupValues[3]
        val ext = if (extText.isEmpty()) 0 else extText.toIntOrNull() ?: return null
        return PlatformVersion(major = major, minor = minor, extension = ext, dirName = trimmed)
    }

    /** 规范化显式平台标识（同时接受 `36`、`37.2`、`android-36-ext15`）。 */
    fun normalizePlatformId(raw: String): String {
        val trimmed = raw.trim()
        return if (trimmed.startsWith("android-")) trimmed else "android-$trimmed"
    }

    /** 根据环境变量与用户主目录生成有序候选 Android SDK 根目录列表。 */
    fun candidateSdkRoots(
        env: Map<String, String> = System.getenv(),
        userHome: String = System.getProperty("user.home"),
    ): List<Pair<String, File>> = buildList {
        env["ANDROID_HOME"]?.trim()?.takeIf { it.isNotEmpty() }?.let { add("env:ANDROID_HOME" to File(it)) }
        env["ANDROID_SDK_ROOT"]?.trim()?.takeIf { it.isNotEmpty() }?.let { add("env:ANDROID_SDK_ROOT" to File(it)) }
        env["LOCALAPPDATA"]?.trim()?.takeIf { it.isNotEmpty() }?.let { add("local:LOCALAPPDATA" to File(it, "Android/Sdk")) }
        if (userHome.isNotBlank()) {
            add("local:home-Android-Sdk" to File(userHome, "Android/Sdk"))
            add("local:home-Library-Android-sdk" to File(userHome, "Library/Android/sdk"))
        }
    }

    /**
     * 探测确定版本的 `android.jar`：
     * - `DEXADAPT_ANDROID_JAR` / `DEXADAPT_ANDROID_PLATFORM` 为 `none` 或 `off` 时返回 `null`（进入 `jvm-only` 模式）；
     * - 显式指定但文件/平台不存在时抛出 [SelectionException]（绝不静默回退）；
     * - 否则按完整版本元组数值降序选择最高版本，若仅存在预览目录则按目录名降序兜底。
     */
    fun resolve(
        env: Map<String, String> = System.getenv(),
        sdkRoots: List<Pair<String, File>> = candidateSdkRoots(env),
    ): ResolvedSdk? {
        val explicitJar = env["DEXADAPT_ANDROID_JAR"]?.trim().orEmpty()
        if (explicitJar.equals("none", ignoreCase = true) || explicitJar.equals("off", ignoreCase = true)) {
            return null
        }
        if (explicitJar.isNotEmpty()) {
            val jarFile = File(explicitJar)
            if (!jarFile.isFile) {
                throw SelectionException("DEXADAPT_ANDROID_JAR 指向的文件不存在：$explicitJar")
            }
            val platformId = jarFile.parentFile?.name?.takeIf { it.isNotBlank() } ?: "explicit-jar"
            return ResolvedSdk(jar = jarFile, platformId = platformId, source = "env:DEXADAPT_ANDROID_JAR")
        }

        val explicitPlatform = env["DEXADAPT_ANDROID_PLATFORM"]?.trim().orEmpty()
        if (explicitPlatform.equals("none", ignoreCase = true) || explicitPlatform.equals("off", ignoreCase = true)) {
            return null
        }
        if (explicitPlatform.isNotEmpty()) {
            val targetDirName = normalizePlatformId(explicitPlatform)
            for ((source, sdk) in sdkRoots) {
                val jar = File(File(sdk, "platforms"), "$targetDirName/android.jar")
                if (jar.isFile) {
                    return ResolvedSdk(jar = jar, platformId = targetDirName, source = "env:DEXADAPT_ANDROID_PLATFORM@$source")
                }
            }
            throw SelectionException("DEXADAPT_ANDROID_PLATFORM 指定的平台未找到：$targetDirName（已检索 ${sdkRoots.size} 个 SDK 根目录）")
        }

        for ((source, sdk) in sdkRoots) {
            val platformsDir = File(sdk, "platforms")
            if (!platformsDir.isDirectory) continue
            val dirs = platformsDir.listFiles().orEmpty().filter { it.isDirectory }
            val rankedNumeric = dirs.mapNotNull { dir ->
                val version = parsePlatformVersion(dir.name) ?: return@mapNotNull null
                val jar = File(dir, "android.jar")
                if (jar.isFile) version to jar else null
            }.sortedByDescending { it.first }
            if (rankedNumeric.isNotEmpty()) {
                val (bestVersion, bestJar) = rankedNumeric.first()
                return ResolvedSdk(jar = bestJar, platformId = bestVersion.dirName, source = source)
            }
            // 仅存在非数值预览平台目录时的兜底选择（排除数值溢出等非法数字目录名）
            val fallback = dirs
                .filter { PREVIEW_PLATFORM_REGEX.matches(it.name) }
                .sortedByDescending { it.name }
                .firstNotNullOfOrNull { dir -> File(dir, "android.jar").takeIf { it.isFile }?.let { dir.name to it } }
            if (fallback != null) {
                return ResolvedSdk(jar = fallback.second, platformId = fallback.first, source = "$source(fallback)")
            }
        }
        return null
    }
}
