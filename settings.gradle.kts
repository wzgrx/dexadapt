pluginManagement {
    repositories {
        gradlePluginPortal()
        mavenCentral()
    }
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
include(":apk-lite")
include(":apk")
include(":dexlib")
include(":dexkit")
include(":dexkit-desktop")
include(":diff")
include(":synth")
include(":libs")
include(":runtime")
// Hook 框架适配要编译期的 android.jar（Android SDK）；没有 SDK 的机器上不构建这两个模块
val resolvedAndroidJar = androidJar()
if (resolvedAndroidJar != null) { include(":hooks"); include(":android-runtime") }
include(":cli")
include(":jadx-plugin")

/** 解析平台目录名（如 `android-36`、`android-36-ext15`）中的主 API 数值，按数值降序选择最新 `android.jar`。 */
fun parsePlatformApiLevel(dirName: String): Int {
    if (!dirName.startsWith("android-")) return -1
    val rest = dirName.removePrefix("android-")
    val digits = rest.takeWhile { it.isDigit() }
    return digits.toIntOrNull() ?: -1
}

/** 探测 Android SDK 中最新版本的 android.jar（依次检查 ANDROID_HOME、ANDROID_SDK_ROOT、Windows LocalAppData 及 ~/Android/Sdk）。 */
fun androidJar(): File? {
    val candidates = buildList {
        System.getenv("ANDROID_HOME")?.takeIf { it.isNotBlank() }?.let { add(File(it)) }
        System.getenv("ANDROID_SDK_ROOT")?.takeIf { it.isNotBlank() }?.let { add(File(it)) }
        System.getenv("LOCALAPPDATA")?.takeIf { it.isNotBlank() }?.let { add(File(it, "Android/Sdk")) }
        add(File(System.getProperty("user.home"), "Android/Sdk"))
        add(File(System.getProperty("user.home"), "Library/Android/sdk"))
    }
    for (sdk in candidates) {
        val platformsDir = File(sdk, "platforms")
        if (!platformsDir.isDirectory) continue
        val jar = platformsDir.listFiles().orEmpty()
            .filter { it.isDirectory }
            .sortedWith(
                compareByDescending<File> { parsePlatformApiLevel(it.name) }
                    .thenByDescending { it.name },
            )
            .map { File(it, "android.jar") }
            .firstOrNull { it.isFile }
        if (jar != null) return jar
    }
    return null
}

gradle.extra["androidJar"] = resolvedAndroidJar?.path
