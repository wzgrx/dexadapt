package io.github.wzgrx.dexadapt.android

import android.content.Context
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import io.github.wzgrx.dexadapt.apk.ApkLiteInspector
import io.github.wzgrx.dexadapt.apk.ArscTable
import io.github.wzgrx.dexadapt.apk.ManifestSummary
import io.github.wzgrx.dexadapt.runtime.InstalledDexIdentityCache
import java.io.File
import java.util.concurrent.CancellationException

/**
 * 轻量级 Android 宿主安装包探测器（基于零 `apksig` 的 `:apk-lite` + `PackageManager`）：
 * - [inspectInstalled] 统一兼容 Android API 33+ `PackageInfoFlags.of(0)` 与低版本接口，自动拆出 `baseApk`、`splits` 与含 DEX 的 `codeFiles`；
 * - [detectFromSourceDir] 零反射直接从 `sourceDir` 解析二进制 `AndroidManifest.xml`，在 `PackageLoadedParam` 早期或
 *   Android 16/17 HiddenAPI 进一步收紧场景下仍能可靠获取 `packageName` / 64 位 `versionCode` / `versionName`。
 */
object HostApkInspector {
    /** 已安装宿主包的完整只读档案。 */
    data class InstalledHostInfo(
        val packageName: String,
        val versionCode: Long,
        val versionName: String,
        val baseApk: File,
        val splits: List<File>,
        val codeFiles: List<File>,
        val installation: InstalledDexIdentityCache.Installation,
        val lastUpdateTime: Long,
    )

    /** 查询系统中已安装的 [packageName] 宿主包档案；未安装或不可见返回 null。 */
    fun inspectInstalled(context: Context, packageName: String): InstalledHostInfo? {
        if (packageName.isBlank()) return null
        val pkgInfo = getPackageInfoCompat(context.packageManager, packageName) ?: return null
        val appInfo = pkgInfo.applicationInfo ?: return null
        val sourceDir = appInfo.sourceDir?.takeIf { it.isNotBlank() } ?: return null
        val baseApk = File(sourceDir)
        if (!baseApk.isFile) return null
        val splits = appInfo.splitSourceDirs.orEmpty()
            .asSequence()
            .filter { it.isNotBlank() }
            .map(::File)
            .filter { it.isFile }
            .toList()
        val allFiles = buildList {
            add(baseApk)
            addAll(splits)
        }
        val codeFiles = ApkLiteInspector.codeApks(allFiles)
        val versionCode = readLongVersionCode(pkgInfo)
        val versionName = pkgInfo.versionName.orEmpty()
        val lastUpdateTime = pkgInfo.lastUpdateTime
        val installation = InstalledDexIdentityCache.Installation(
            versionCode = versionCode,
            lastUpdateTime = lastUpdateTime,
            files = codeFiles.ifEmpty { allFiles },
        )
        return InstalledHostInfo(
            packageName = packageName,
            versionCode = versionCode,
            versionName = versionName,
            baseApk = baseApk,
            splits = splits,
            codeFiles = codeFiles,
            installation = installation,
            lastUpdateTime = lastUpdateTime,
        )
    }

    /** 零反射直接读取 [sourceDir] 指向 APK 的二进制 `AndroidManifest.xml` 摘要（抗 HiddenAPI 收紧）。 */
    fun detectFromSourceDir(
        sourceDir: String?,
        maxBytes: Int = ApkLiteInspector.DEFAULT_MAX_MANIFEST_BYTES,
    ): ManifestSummary? {
        val path = sourceDir?.takeIf { it.isNotBlank() } ?: return null
        return ApkLiteInspector.readManifestSummary(File(path), maxBytes)
    }

    /** 直接从 [sourceDir] 指向 APK 读取二进制 `resources.arsc` 资源表。 */
    fun readResourcesFromSourceDir(
        sourceDir: String?,
        maxBytes: Int = ArscTable.DEFAULT_MAX_BYTES,
    ): ArscTable? {
        val path = sourceDir?.takeIf { it.isNotBlank() } ?: return null
        return ApkLiteInspector.readResources(File(path), maxBytes)
    }

    @Suppress("DEPRECATION")
    internal fun getPackageInfoCompat(pm: PackageManager, packageName: String): PackageInfo? = try {
        if (Build.VERSION.SDK_INT >= 33) {
            pm.getPackageInfo(packageName, PackageManager.PackageInfoFlags.of(0L))
        } else {
            pm.getPackageInfo(packageName, 0)
        }
    } catch (e: CancellationException) {
        throw e
    } catch (e: VirtualMachineError) {
        throw e
    } catch (_: Throwable) {
        null
    }

    @Suppress("DEPRECATION")
    internal fun readLongVersionCode(info: PackageInfo): Long =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) info.longVersionCode else info.versionCode.toLong()
}
