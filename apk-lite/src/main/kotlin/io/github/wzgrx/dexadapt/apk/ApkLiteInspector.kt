package io.github.wzgrx.dexadapt.apk

import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.util.concurrent.CancellationException
import java.util.zip.ZipFile

/**
 * 轻量 APK 清单摘要（零 `apksig`、零 Android 依赖）：
 * - 完整合并 Android API 28+ 的 64 位版本号（`versionCodeMajor` 与 `versionCode`）；
 * - 可在桌面工具与 Android 运行时/宿主进程中直接复用，避免反射 `PackageManager` / `ActivityThread`。
 */
data class ManifestSummary(
    val packageName: String,
    val versionCode: Long,
    val versionName: String,
    val minSdk: Int? = null,
    val targetSdk: Int? = null,
    val compileSdk: Int? = null,
)

/**
 * 无 `apksig` 依赖的轻量 APK 探测入口：
 * - 检查 APK/ZIP 是否包含根目录 `classes*.dex` 并过滤代码拆包；
 * - 带并发安全有界 LRU 缓存与 ZIP 炸弹字节上限防护地解析 `AndroidManifest.xml` 摘要；
 * - 委托 [ArscTable.fromApk] 解析 `resources.arsc`。
 */
object ApkLiteInspector {
    /** 默认允许读取的 `AndroidManifest.xml` 最大字节数（4 MiB）。 */
    const val DEFAULT_MAX_MANIFEST_BYTES: Int = 4 * 1024 * 1024

    private const val MAX_CACHE_ENTRIES: Int = 128
    private val CLASSES_DEX = Regex("classes\\d*\\.dex")

    private data class CacheKey(
        val canonicalPath: String,
        val length: Long,
        val lastModified: Long,
    )

    private data class CachedManifest(
        val summary: ManifestSummary,
        val splitName: String?,
        val manifestBytes: Int,
    )

    private val cacheLock = Any()
    private val manifestCache = object : LinkedHashMap<CacheKey, CachedManifest>(32, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<CacheKey, CachedManifest>?): Boolean =
            size > MAX_CACHE_ENTRIES
    }

    /** 检查指定 APK/ZIP 是否包含根目录 `classes*.dex` 文件。 */
    fun hasDex(file: File): Boolean {
        if (!file.isFile) return false
        return try {
            ZipFile(file).use { zip ->
                zip.entries().asSequence().any { !it.isDirectory && it.name.matches(CLASSES_DEX) }
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: VirtualMachineError) {
            throw e
        } catch (_: Exception) {
            false
        }
    }

    /** 从一组 APK 文件中过滤出包含根目录 `classes*.dex` 的代码包。 */
    fun codeApks(files: List<File>): List<File> = files.filter(::hasDex)

    private fun readCachedManifest(apk: File, maxBytes: Int): CachedManifest? {
        require(maxBytes > 0) { "maxBytes 必须 > 0：$maxBytes" }
        if (!apk.isFile) return null
        val key = CacheKey(
            canonicalPath = canonicalPathOf(apk),
            length = apk.length(),
            lastModified = apk.lastModified(),
        )
        synchronized(cacheLock) {
            val cached = manifestCache[key]
            if (cached != null) {
                return if (cached.manifestBytes <= maxBytes) cached else null
            }
        }
        val parsed = try {
            ZipFile(apk).use { zip ->
                val entry = zip.getEntry("AndroidManifest.xml") ?: return null
                if (entry.size > maxBytes.toLong()) return null
                val bytes = zip.getInputStream(entry).use { readLimitedOrNull(it, maxBytes) } ?: return null
                val root = BinaryXml.parse(bytes)
                val splitAttr = root.attrs["split"]?.trim()?.takeIf { it.isNotEmpty() }
                CachedManifest(parseManifestSummary(root), splitAttr, bytes.size)
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: VirtualMachineError) {
            throw e
        } catch (_: Exception) {
            return null
        }
        synchronized(cacheLock) {
            manifestCache[key] = parsed
        }
        return parsed
    }

    /**
     * 读取 APK 中的 `AndroidManifest.xml` 摘要（含 64 位 `versionCodeMajor` 合并与有界缓存）。
     * 文件不存在、非合法 ZIP、缺少清单或清单体积超过 [maxBytes] 时安全返回 null。
     */
    fun readManifestSummary(apk: File, maxBytes: Int = DEFAULT_MAX_MANIFEST_BYTES): ManifestSummary? =
        readCachedManifest(apk, maxBytes)?.summary

    /** 读取拆分包 `AndroidManifest.xml` 根 `<manifest split="...">` 属性；主包或无法解析时返回 null。 */
    @JvmOverloads
    fun readSplitName(apk: File, maxBytes: Int = DEFAULT_MAX_MANIFEST_BYTES): String? =
        readCachedManifest(apk, maxBytes)?.splitName

    /** 当且仅当 APK 含有可解析的 `AndroidManifest.xml` 且根 `<manifest>` 不带非空 `split` 属性时返回 true。 */
    @JvmOverloads
    fun isBaseApk(apk: File, maxBytes: Int = DEFAULT_MAX_MANIFEST_BYTES): Boolean {
        val cached = readCachedManifest(apk, maxBytes) ?: return false
        return cached.splitName == null
    }

    /** 从已解析的二进制 XML 根元素提取 [ManifestSummary]，完整合并 64 位 `versionCodeMajor` 与 `versionCode`。 */
    fun parseManifestSummary(root: XmlElement): ManifestSummary {
        val sdk = root.child("uses-sdk")
        return ManifestSummary(
            packageName = root.attrs["package"].orEmpty(),
            versionCode = combineVersionCode(root.attrs["versionCodeMajor"], root.attrs["versionCode"]),
            versionName = root.attrs["versionName"].orEmpty(),
            minSdk = parseSdkAttr(sdk?.attrs?.get("minSdkVersion")),
            targetSdk = parseSdkAttr(sdk?.attrs?.get("targetSdkVersion")),
            compileSdk = parseSdkAttr(root.attrs["compileSdkVersion"]),
        )
    }

    /** 从单个 APK 读取 `resources.arsc` 资源表（委托 [ArscTable.fromApk]）。 */
    fun readResources(apk: File, maxBytes: Int = ArscTable.DEFAULT_MAX_BYTES): ArscTable? =
        ArscTable.fromApk(apk, maxBytes)

    /** 清空清单摘要内存缓存。 */
    fun clearCache() {
        synchronized(cacheLock) {
            manifestCache.clear()
        }
    }

    internal fun combineVersionCode(majorRaw: String?, minorRaw: String?): Long {
        val major = parseUint32Attr(majorRaw) ?: 0L
        val minor = parseUint32Attr(minorRaw) ?: 0L
        return ((major and 0xffffffffL) shl 32) or (minor and 0xffffffffL)
    }

    /** 解析 32 位版本码段（支持有符号 32 位与无符号 32 位十六进制/十进制，超出 32 位范围拒绝截断）。 */
    private fun parseUint32Attr(raw: String?): Long? {
        val text = raw?.trim()?.takeIf { it.isNotEmpty() } ?: return null
        val value = if (text.startsWith("0x", ignoreCase = true)) {
            text.substring(2).toLongOrNull(16)
        } else {
            text.toLongOrNull()
        } ?: return null
        return if (value in Int.MIN_VALUE.toLong()..0xffffffffL) value else null
    }

    /** 解析非负 SDK 版本属性（必须在 `0..Int.MAX_VALUE` 内，防止超界 Long 截断成错误版本）。 */
    private fun parseSdkAttr(raw: String?): Int? {
        val text = raw?.trim()?.takeIf { it.isNotEmpty() } ?: return null
        val value = if (text.startsWith("0x", ignoreCase = true)) {
            text.substring(2).toLongOrNull(16)
        } else {
            text.toLongOrNull()
        } ?: return null
        return if (value in 0L..Int.MAX_VALUE.toLong()) value.toInt() else null
    }

    private fun canonicalPathOf(file: File): String = try {
        file.canonicalPath
    } catch (_: IOException) {
        file.absolutePath
    }

    private fun readLimitedOrNull(input: InputStream, maxBytes: Int): ByteArray? {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(16 * 1024)
        var total = 0
        while (true) {
            val n = input.read(buf)
            if (n < 0) break
            total += n
            if (total > maxBytes) return null
            out.write(buf, 0, n)
        }
        return out.toByteArray()
    }
}
