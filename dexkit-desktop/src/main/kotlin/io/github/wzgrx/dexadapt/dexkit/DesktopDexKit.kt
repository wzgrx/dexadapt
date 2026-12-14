package io.github.wzgrx.dexadapt.dexkit

import java.io.File
import java.util.Locale

/**
 * 电脑上加载 DexKit 原生库。
 *
 * 默认在 `$DEXKIT_DESKTOP_HOME/<版本>/`（未设时为 `~/tools/dexkit-desktop/<版本>/`）下按当前操作系统规范查找动态库：
 * 使用 [System.mapLibraryName] 兼容 Windows（`dexkit.dll` / 备选 `libdexkit.dll`）、macOS（`libdexkit.dylib`）
 * 与 Linux（`libdexkit.so`），同时支持 `<os>-<arch>/` 子目录布局。
 */
object DesktopDexKit {
    private val homeDir: File
        get() = File(
            System.getenv("DEXKIT_DESKTOP_HOME")?.takeIf { it.isNotBlank() }
                ?: (System.getProperty("user.home") + "/tools/dexkit-desktop"),
        )

    /** 按优先级返回当前平台候选原生库路径列表（可供多平台单测直接验证）。 */
    fun candidateLibraries(
        baseDir: File = homeDir,
        version: String = DexKitInfo.VERSION,
        osName: String = System.getProperty("os.name").orEmpty(),
        osArch: String = System.getProperty("os.arch").orEmpty(),
    ): List<File> {
        val versionDir = File(baseDir, version)
        val names = libraryFileNames(osName)
        val platformDir = platformTag(osName, osArch)
        val out = LinkedHashSet<File>()
        for (n in names) out += File(versionDir, n)
        if (platformDir != null) {
            val sub = File(versionDir, platformDir)
            for (n in names) out += File(sub, n)
        }
        return out.toList()
    }

    /** 期望的原生库位置：若任一候选文件存在则返回命中的文件，否则返回当前平台首选路径。 */
    val library: File
        get() {
            val candidates = candidateLibraries()
            return candidates.firstOrNull { it.isFile } ?: candidates.first()
        }

    val available: Boolean get() = library.isFile

    @Volatile
    private var loaded = false

    /** 加载一次；库不存在时抛出说明怎么构建的错误。 */
    @Synchronized
    fun load() {
        if (loaded) return
        val target = library
        check(target.isFile) { "没有桌面版 DexKit：先运行 scripts/build-dexkit-desktop.sh（找的是 $target）" }
        System.load(target.absolutePath)
        loaded = true
    }

    /** 统一操作系统分类：优先匹配 Darwin/macOS，避免 `"darwin"` 含 `"win"` 子串被误判为 Windows。 */
    internal fun classifyOs(osName: String): String? {
        val lower = osName.trim().lowercase(Locale.ROOT)
        return when {
            "darwin" in lower || "mac" in lower -> "macos"
            lower.startsWith("windows") || lower == "win32" || lower == "win64" -> "windows"
            "linux" in lower || "nix" in lower || "nux" in lower -> "linux"
            else -> null
        }
    }

    internal fun libraryFileNames(osName: String): List<String> {
        val os = classifyOs(osName)
        val mapped = when (os) {
            "macos" -> "libdexkit.dylib"
            "windows" -> "dexkit.dll"
            "linux" -> "libdexkit.so"
            else -> System.mapLibraryName("dexkit")
        }
        val currentMapped = System.mapLibraryName("dexkit")
        val list = LinkedHashSet<String>()
        // 当前真实运行 OS 与传入 osName 一致时以 System.mapLibraryName 为第一优先
        val currentOs = classifyOs(System.getProperty("os.name").orEmpty())
        if (os != null && os == currentOs) {
            list += currentMapped
        }
        list += mapped
        if (os == "windows") {
            list += "libdexkit.dll"
        }
        return list.toList()
    }

    private fun platformTag(osName: String, osArch: String): String? {
        val os = classifyOs(osName) ?: return null
        val arch = when (osArch.trim().lowercase(Locale.ROOT)) {
            "amd64", "x86_64" -> "x86_64"
            "aarch64", "arm64" -> "arm64"
            else -> osArch.trim().lowercase(Locale.ROOT).ifBlank { return null }
        }
        return "$os-$arch"
    }
}
