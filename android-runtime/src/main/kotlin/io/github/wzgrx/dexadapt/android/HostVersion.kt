package io.github.wzgrx.dexadapt.android

import android.annotation.SuppressLint
import android.content.Context
import io.github.wzgrx.dexadapt.SymbolTable
import io.github.wzgrx.dexadapt.apk.ApkLiteInspector
import io.github.wzgrx.dexadapt.runtime.InstalledDexIdentityCache
import java.io.File
import java.util.concurrent.CancellationException

/**
 * Android 宿主版本、安装身份与早期上下文读取工具（兼容 API 33+ 与 Android 16/17 HiddenAPI 收紧）：
 * - 优先使用显式传入的 [Context] / [HostApkInspector] 读取版本与安装信息；
 * - 当 `Context` 不可用或反射 `ActivityThread` 受 HiddenAPI / 早期生命周期限制返回 null 时，
 *   绝不崩溃，自动降级至零反射的 [ApkLiteInspector.readManifestSummary] 直接解析 `fallbackSourceDir` 的二进制 AXML！
 */
object HostVersion {
    /** 读取宿主 64 位版本码（直接读取轻量 `PackageInfo`，不枚举全部 APK ZIP；失败且提供 [fallbackSourceDir] 时回退二进制 AXML）。 */
    @JvmOverloads
    fun readVersionCode(
        packageName: String,
        context: Context? = ownContext(packageName),
        fallbackSourceDir: String? = null,
    ): Long? {
        if (context != null && packageName.isNotBlank()) {
            HostApkInspector.getPackageInfoCompat(context.packageManager, packageName)?.let {
                return HostApkInspector.readLongVersionCode(it)
            }
        }
        return HostApkInspector.detectFromSourceDir(fallbackSourceDir)?.versionCode
    }

    /** 读取宿主版本名（直接读取轻量 `PackageInfo`，不枚举全部 APK ZIP；失败且提供 [fallbackSourceDir] 时回退二进制 AXML）。 */
    @JvmOverloads
    fun readVersionName(
        packageName: String,
        context: Context? = ownContext(packageName),
        fallbackSourceDir: String? = null,
    ): String? {
        if (context != null && packageName.isNotBlank()) {
            HostApkInspector.getPackageInfoCompat(context.packageManager, packageName)?.let {
                return it.versionName.orEmpty()
            }
        }
        return HostApkInspector.detectFromSourceDir(fallbackSourceDir)?.versionName
    }

    /** 生成宿主 APK 安装身份串（`path:size:lastUpdateTime`）；仅读取 `PackageInfo` 轻量元数据，不打开拆分包 ZIP。 */
    @JvmOverloads
    fun apkIdentity(
        packageName: String,
        context: Context? = ownContext(packageName),
        fallbackSourceDir: String? = null,
    ): String? {
        if (context != null && packageName.isNotBlank()) {
            val pkgInfo = HostApkInspector.getPackageInfoCompat(context.packageManager, packageName)
            val sourceDir = pkgInfo?.applicationInfo?.sourceDir?.takeIf { it.isNotBlank() }
            if (pkgInfo != null && sourceDir != null) {
                val baseApk = File(sourceDir)
                if (baseApk.isFile) {
                    return SymbolTable.apkIdentity(baseApk.absolutePath, baseApk.length(), pkgInfo.lastUpdateTime)
                }
            }
        }
        val path = fallbackSourceDir?.takeIf { it.isNotBlank() } ?: return null
        val file = File(path)
        if (!file.isFile) return null
        return SymbolTable.apkIdentity(file.absolutePath, file.length(), file.lastModified())
    }

    /**
     * 生成覆盖 `base.apk` + 全部已安装 `splitSourceDirs` 的完整安装身份指纹：
     * - 单包应用与 [apkIdentity] 完全等价；
     * - Split-APK 应用把主包与全部已安装拆分包的 `(canonicalPath, length, lastModified)` 稳定排序编码，
     *   当动态特性拆分包（Feature Split）单独热更新而 `base.apk` 未变时立即触发身份变更。
     */
    @JvmOverloads
    fun installationIdentity(
        packageName: String,
        context: Context? = ownContext(packageName),
        fallbackSourceDir: String? = null,
    ): String? {
        if (context != null && packageName.isNotBlank()) {
            val pkgInfo = HostApkInspector.getPackageInfoCompat(context.packageManager, packageName)
            val appInfo = pkgInfo?.applicationInfo
            val sourceDir = appInfo?.sourceDir?.takeIf { it.isNotBlank() }
            if (pkgInfo != null && sourceDir != null) {
                val baseApk = File(sourceDir)
                if (baseApk.isFile) {
                    val splits = appInfo.splitSourceDirs.orEmpty()
                        .asSequence()
                        .filter { it.isNotBlank() }
                        .map(::File)
                        .filter { it.isFile }
                        .sortedBy { it.name }
                        .toList()
                    return installationIdentityOfFiles(listOf(baseApk) + splits, pkgInfo.lastUpdateTime)
                }
            }
        }
        val path = fallbackSourceDir?.takeIf { it.isNotBlank() } ?: return null
        val file = File(path)
        if (!file.isFile) return null
        return installationIdentityOfFiles(listOf(file), file.lastModified())
    }

    /** 纯文件列表的确定性安装身份构建器（单文件保持与 [SymbolTable.apkIdentity] 一致，多拆包拼接排序后的拆包尺寸与修改时间）。 */
    fun installationIdentityOfFiles(files: List<File>, lastUpdateTime: Long): String? {
        val valid = files.filter { it.isFile }
        if (valid.isEmpty()) return null
        if (valid.size == 1) {
            val single = valid.single()
            return SymbolTable.apkIdentity(single.absolutePath, single.length(), lastUpdateTime)
        }
        val base = valid.first()
        val splitsPart = valid.drop(1)
            .sortedBy { it.name }
            .joinToString(";") { f -> "${f.name}:${f.length()}:${f.lastModified()}" }
        return "${SymbolTable.apkIdentity(base.absolutePath, base.length(), lastUpdateTime)}|splits=$splitsPart"
    }

    /** 构造 [InstalledDexIdentityCache.Installation]，自动筛除不含 `classes*.dex` 的纯资源/ABI 拆分包。 */
    @JvmOverloads
    fun installation(
        versionCode: Long,
        files: List<File>,
        lastUpdateTime: Long = files.maxOfOrNull { it.lastModified() } ?: 0L,
    ): InstalledDexIdentityCache.Installation {
        val codeFiles = ApkLiteInspector.codeApks(files)
        return InstalledDexIdentityCache.Installation(
            versionCode = versionCode,
            lastUpdateTime = lastUpdateTime,
            files = codeFiles.ifEmpty { files.filter { it.isFile } },
        )
    }

    /**
     * 安全尝试获取当前进程或目标包 [Context]：
     * 反射 `android.app.ActivityThread` 失败时（如 Android 16/17 HiddenAPI 限制或早期启动阶段）绝不抛出异常，安全返回 null；
     * 对 `InvocationTargetException` 解包并透传 [CancellationException] 与 [VirtualMachineError]。
     */
    @SuppressLint("PrivateApi")
    fun ownContext(packageName: String? = null): Context? {
        val app = try {
            val atClass = Class.forName("android.app.ActivityThread")
            val curApp = atClass.getDeclaredMethod("currentApplication").apply { isAccessible = true }.invoke(null) as? Context
            curApp ?: run {
                val thread = atClass.getDeclaredMethod("currentActivityThread").apply { isAccessible = true }.invoke(null)
                thread?.let {
                    atClass.getDeclaredMethod("getSystemContext").apply { isAccessible = true }.invoke(it) as? Context
                }
            }
        } catch (e: java.lang.reflect.InvocationTargetException) {
            when (val cause = e.targetException) {
                is CancellationException -> throw cause
                is VirtualMachineError -> throw cause
                else -> null
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: VirtualMachineError) {
            throw e
        } catch (_: Throwable) {
            null
        } ?: return null

        if (packageName.isNullOrBlank() || app.packageName == packageName) return app
        return try {
            app.createPackageContext(packageName, Context.CONTEXT_IGNORE_SECURITY)
        } catch (e: CancellationException) {
            throw e
        } catch (e: VirtualMachineError) {
            throw e
        } catch (_: Throwable) {
            app
        }
    }
}
