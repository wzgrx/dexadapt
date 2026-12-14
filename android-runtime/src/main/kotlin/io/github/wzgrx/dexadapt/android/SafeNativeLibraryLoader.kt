package io.github.wzgrx.dexadapt.android

import android.os.Build
import android.os.Process
import android.system.Os
import android.system.OsConstants
import io.github.wzgrx.dexadapt.Hex
import io.github.wzgrx.dexadapt.io.AtomicFiles
import java.io.File
import java.io.IOException
import java.io.RandomAccessFile
import java.nio.file.Files
import java.nio.file.LinkOption
import java.security.MessageDigest
import java.util.concurrent.CancellationException
import java.util.concurrent.ConcurrentHashMap
import java.util.zip.ZipFile

/**
 * 宿主进程与模块进程通用的安全原生库（`.so`）加载与 `code_cache` 提取器：
 * 1. 可选先尝试 `System.loadLibrary`；
 * 2. 失败或禁用直载时，沿 [ClassLoader]（`BaseDexClassLoader` / `findLibrary`）或显式 APK 列表定位模块 APK 内对应 ABI 的 `.so`；
 * 3. 对目标 `code_cache` 目录及既有缓存文件执行 `Os.lstat` UID 所有权核验并拒绝符号链接，防止低权限/第三方篡改劫持；
 * 4. 使用跨进程 `FileChannel.lock()` 文件锁互斥；
 * 5. 流式核验 SHA-256 摘要，不一致或缺失时经唯一临时文件 + `fsync` + `0400` 只读权限 + [AtomicFiles.moveReplace] 原子提取；
 * 6. 通过 `System.load` 加载已验证的只读路径，彻底消除各业务仓重复维护多份原生库加载器。
 */
class SafeNativeLibraryLoader @JvmOverloads constructor(
    private val codeCacheDir: File,
    private val osOps: OsOps = DefaultAndroidOsOps,
    private val systemLoadLibrary: (String) -> Unit = System::loadLibrary,
    private val systemLoadPath: (String) -> Unit = System::load,
    private val supportedAbis: () -> List<String> = Companion::defaultSupportedAbis,
) {
    /** 底层 OS 权限与 UID 校验抽象（生产环境走 `android.system.Os`，JVM 单测可注入实现）。 */
    interface OsOps {
        fun myUid(): Int
        /** 核验路径非符号链接且归属 [expectedUid]（路径不存在时返回 true）。 */
        fun verifyOwnedNonSymlink(path: File, expectedUid: Int): Boolean
        /** 将已提取的 `.so` 设为 `0400`（仅属主只读可执行/只读，兼容 SELinux `code_cache` 约束）。 */
        fun setReadOnly0400(path: File)
    }

    /** 加载结果元数据。 */
    data class LoadResult(
        val libraryName: String,
        val loadedPath: String?,
        val abi: String?,
        val sha256: String?,
        val usedSystemLoadLibrary: Boolean,
        val extractedFromCache: Boolean,
    )

    /**
     * 安全加载名为 [libName]（不含 `lib` 前缀与 `.so` 后缀，例如 `"dexkit"`）的共享库：
     * - [trySystemLoadLibrary] 为 true 时先尝试 `System.loadLibrary`；
     * - 否则（或直载失败后）从 [apkFiles] / [classLoader] 中按 ABI 优先顺序查找 `lib/<abi>/lib<libName>.so` 并安全提取加载。
     */
    fun load(
        libName: String,
        classLoader: ClassLoader? = SafeNativeLibraryLoader::class.java.classLoader,
        apkFiles: List<File> = emptyList(),
        trySystemLoadLibrary: Boolean = true,
        expectedSha256: String? = null,
    ): LoadResult {
        require(libName.isNotBlank() && '/' !in libName && '\\' !in libName && ".." !in libName) {
            "非法原生库名：$libName"
        }
        if (trySystemLoadLibrary && expectedSha256 == null) {
            val loaded = try {
                systemLoadLibrary(libName)
                true
            } catch (e: CancellationException) {
                throw e
            } catch (e: VirtualMachineError) {
                throw e
            } catch (_: UnsatisfiedLinkError) {
                false
            } catch (_: SecurityException) {
                false
            }
            if (loaded) {
                return LoadResult(
                    libraryName = libName,
                    loadedPath = null,
                    abi = null,
                    sha256 = null,
                    usedSystemLoadLibrary = true,
                    extractedFromCache = false,
                )
            }
        }

        val candidates = collectCandidateApks(apkFiles, classLoader)
        require(candidates.isNotEmpty()) { "未找到包含 $libName 的模块 APK 路径" }

        val mappedFileName = "lib$libName.so"
        val abis = supportedAbis().ifEmpty { defaultFallbackAbis() }
        val located = locateEntry(candidates, abis, mappedFileName)
            ?: throw IOException("在模块 APK 中未找到适配 ABI(${abis.joinToString()}) 的 $mappedFileName")

        val extracted = extractVerified(
            apk = located.apk,
            entryName = located.entryName,
            libName = libName,
            abi = located.abi,
            expectedSha256 = expectedSha256,
        )
        systemLoadPath(extracted.file.absolutePath)
        return LoadResult(
            libraryName = libName,
            loadedPath = extracted.file.absolutePath,
            abi = located.abi,
            sha256 = extracted.sha256,
            usedSystemLoadLibrary = false,
            extractedFromCache = extracted.reused,
        )
    }

    private data class LocatedSo(val apk: File, val abi: String, val entryName: String)
    private data class ExtractedSo(val file: File, val sha256: String, val reused: Boolean)

    private fun locateEntry(apks: List<File>, abis: List<String>, mappedFileName: String): LocatedSo? {
        for (abi in abis) {
            val entryName = "lib/$abi/$mappedFileName"
            for (apk in apks) {
                if (!apk.isFile) continue
                val found = try {
                    ZipFile(apk).use { zip -> zip.getEntry(entryName) != null }
                } catch (_: IOException) {
                    false
                }
                if (found) return LocatedSo(apk, abi, entryName)
            }
        }
        return null
    }

    private fun extractVerified(
        apk: File,
        entryName: String,
        libName: String,
        abi: String,
        expectedSha256: String?,
    ): ExtractedSo {
        val uid = osOps.myUid()
        val cacheRoot = File(codeCacheDir, CACHE_SUBDIR)
        if (!cacheRoot.exists()) {
            val _ = Files.createDirectories(cacheRoot.toPath())
        }
        if (!osOps.verifyOwnedNonSymlink(cacheRoot, uid)) {
            throw SecurityException("code_cache 目录所有权或符号链接校验失败：${cacheRoot.absolutePath}")
        }

        val lockFile = File(cacheRoot, "$libName-$abi.lock")
        if (!osOps.verifyOwnedNonSymlink(lockFile, uid)) {
            throw SecurityException("文件锁路径不安全：${lockFile.absolutePath}")
        }

        val lockKey = try {
            lockFile.canonicalPath
        } catch (_: IOException) {
            lockFile.absolutePath
        }
        val inProcessLock = inProcessLocks.computeIfAbsent(lockKey) { Any() }

        // 先按规范路径获取进程内互斥锁，再获取跨进程 FileChannel.lock()，彻底杜绝同进程多线程 OverlappingFileLockException
        return synchronized(inProcessLock) {
            RandomAccessFile(lockFile, "rw").use { raf ->
                raf.channel.lock().use {
                    val sourceDigest = computeZipEntrySha256(apk, entryName)
                    if (expectedSha256 != null && !sourceDigest.equals(expectedSha256, ignoreCase = true)) {
                        throw SecurityException("APK 内 $entryName SHA-256 校验失败：期望 $expectedSha256，实际 $sourceDigest")
                    }
                    val targetName = "lib${libName}_${abi}_${sourceDigest.take(16)}.so"
                    val target = File(cacheRoot, targetName)
                    if (target.exists()) {
                        if (!osOps.verifyOwnedNonSymlink(target, uid)) {
                            throw SecurityException("缓存原生库所有权或符号链接校验失败：${target.absolutePath}")
                        }
                        val existingDigest = try {
                            computeFileSha256(target)
                        } catch (_: IOException) {
                            null
                        }
                        if (existingDigest != null && existingDigest.equals(sourceDigest, ignoreCase = true)) {
                            osOps.setReadOnly0400(target)
                            return@use ExtractedSo(target, sourceDigest, reused = true)
                        }
                    }

                    val tmpPath = Files.createTempFile(cacheRoot.toPath(), ".so-$libName-", ".tmp")
                    var moved = false
                    try {
                        val actualDigest = ZipFile(apk).use { zip ->
                            val entry = zip.getEntry(entryName) ?: throw IOException("ZIP 条目丢失：$entryName")
                            val md = MessageDigest.getInstance("SHA-256")
                            zip.getInputStream(entry).use { input ->
                                tmpPath.toFile().outputStream().use { out ->
                                    val buf = ByteArray(64 * 1024)
                                    var written = 0L
                                    while (true) {
                                        val n = input.read(buf)
                                        if (n < 0) break
                                        written += n
                                        if (written > MAX_SO_BYTES) {
                                            throw SecurityException("原生库超过最大安全解压上限（$MAX_SO_BYTES 字节）：$entryName")
                                        }
                                        md.update(buf, 0, n)
                                        out.write(buf, 0, n)
                                    }
                                    out.fd.sync()
                                }
                            }
                            Hex.of(md.digest())
                        }
                        if (!actualDigest.equals(sourceDigest, ignoreCase = true)) {
                            throw SecurityException("解压后 SHA-256 不一致：$entryName")
                        }
                        osOps.setReadOnly0400(tmpPath.toFile())
                        AtomicFiles.moveReplace(tmpPath, target.toPath())
                        moved = true
                        osOps.setReadOnly0400(target)
                        if (!osOps.verifyOwnedNonSymlink(target, uid)) {
                            throw SecurityException("落盘原生库所有权二次核验失败：${target.absolutePath}")
                        }
                        ExtractedSo(target, actualDigest, reused = false)
                    } finally {
                        if (!moved) {
                            try {
                                val _ = tmpPath.toFile().setWritable(true)
                                val _ = Files.deleteIfExists(tmpPath)
                            } catch (_: Exception) {
                                // 忽略临时文件清理异常
                            }
                        }
                    }
                }
            }
        }
    }

    private fun collectCandidateApks(explicit: List<File>, classLoader: ClassLoader?): List<File> {
        val out = LinkedHashMap<String, File>()
        for (f in explicit) {
            if (f.isFile) out[f.absolutePath] = f
        }
        if (classLoader != null) {
            for (path in extractApkPathsFromClassLoader(classLoader)) {
                val f = File(path)
                if (f.isFile) out.putIfAbsent(f.absolutePath, f)
            }
        }
        return out.values.toList()
    }

    private fun computeZipEntrySha256(apk: File, entryName: String): String = ZipFile(apk).use { zip ->
        val entry = zip.getEntry(entryName) ?: throw IOException("未找到 ZIP 条目：$entryName")
        val md = MessageDigest.getInstance("SHA-256")
        zip.getInputStream(entry).use { input ->
            val buf = ByteArray(64 * 1024)
            var total = 0L
            while (true) {
                val n = input.read(buf)
                if (n < 0) break
                total += n
                if (total > MAX_SO_BYTES) throw SecurityException("原生库条目超限：$entryName")
                md.update(buf, 0, n)
            }
        }
        Hex.of(md.digest())
    }

    private fun computeFileSha256(file: File): String {
        val md = MessageDigest.getInstance("SHA-256")
        file.inputStream().use { input ->
            val buf = ByteArray(64 * 1024)
            while (true) {
                val n = input.read(buf)
                if (n < 0) break
                md.update(buf, 0, n)
            }
        }
        return Hex.of(md.digest())
    }

    /** 生产环境 Android `Os.lstat` / `Os.chmod(0400)` / `Process.myUid()` 实现（JVM 无 Android 框架时回落标准 NIO）。 */
    object DefaultAndroidOsOps : OsOps {
        override fun myUid(): Int = try {
            Process.myUid()
        } catch (e: VirtualMachineError) {
            throw e
        } catch (_: Throwable) {
            -1
        }

        override fun verifyOwnedNonSymlink(path: File, expectedUid: Int): Boolean {
            if (Files.isSymbolicLink(path.toPath())) return false
            if (!Files.exists(path.toPath(), LinkOption.NOFOLLOW_LINKS)) return true
            return try {
                val stat = Os.lstat(path.absolutePath)
                if (OsConstants.S_ISLNK(stat.st_mode)) return false
                expectedUid < 0 || stat.st_uid == expectedUid
            } catch (e: VirtualMachineError) {
                throw e
            } catch (_: Throwable) {
                !Files.isSymbolicLink(path.toPath())
            }
        }

        override fun setReadOnly0400(path: File) {
            val applied = try {
                Os.chmod(path.absolutePath, 0x100) // 0400 (r--------)
                true
            } catch (e: VirtualMachineError) {
                throw e
            } catch (_: Throwable) {
                false
            }
            if (!applied) {
                val _ = path.setWritable(false, false)
                val _ = path.setReadable(false, false)
                val _ = path.setReadable(true, true)
            }
        }
    }

    companion object {
        private const val CACHE_SUBDIR = "da-native-so"
        private const val MAX_SO_BYTES = 128L * 1024 * 1024
        private val FALLBACK_64_BIT_ABIS = listOf("arm64-v8a", "x86_64")
        private val FALLBACK_32_BIT_ABIS = listOf("armeabi-v7a", "x86")
        private val FALLBACK_ABIS = listOf("arm64-v8a", "armeabi-v7a", "x86_64", "x86")
        private val APK_PATH_REGEX = Regex("""(?:/[^:\s,\[\]"]+?\.(?:apk|zip|jar))""")
        private val inProcessLocks = ConcurrentHashMap<String, Any>()

        /** 按当前 Android SDK 版本与进程位数精准选择 ABI 列表（纯函数，便于 JVM 确定性单测）。 */
        internal fun selectAbisForBitness(
            sdkInt: Int,
            is64Bit: Boolean,
            abis64: Array<String>?,
            abis32: Array<String>?,
            abisAll: Array<String>?,
        ): List<String> {
            val raw = if (sdkInt >= 23) {
                if (is64Bit) abis64 else abis32
            } else {
                abisAll
            }
            val cleaned = raw?.filter { it.isNotBlank() }.orEmpty()
            if (cleaned.isNotEmpty()) return cleaned
            return if (sdkInt >= 23) {
                if (is64Bit) FALLBACK_64_BIT_ABIS else FALLBACK_32_BIT_ABIS
            } else {
                FALLBACK_ABIS
            }
        }

        internal fun defaultFallbackAbis(): List<String> = try {
            if (Build.VERSION.SDK_INT >= 23) {
                if (Process.is64Bit()) FALLBACK_64_BIT_ABIS else FALLBACK_32_BIT_ABIS
            } else {
                FALLBACK_ABIS
            }
        } catch (e: VirtualMachineError) {
            throw e
        } catch (_: Throwable) {
            FALLBACK_ABIS
        }

        internal fun defaultSupportedAbis(): List<String> = try {
            val sdk = Build.VERSION.SDK_INT
            val is64 = if (sdk >= 23) Process.is64Bit() else false
            selectAbisForBitness(
                sdkInt = sdk,
                is64Bit = is64,
                abis64 = Build.SUPPORTED_64_BIT_ABIS,
                abis32 = Build.SUPPORTED_32_BIT_ABIS,
                abisAll = Build.SUPPORTED_ABIS,
            )
        } catch (e: VirtualMachineError) {
            throw e
        } catch (_: Throwable) {
            defaultFallbackAbis()
        }

        /** 只读从 `BaseDexClassLoader` / `URLClassLoader` 文本与字段提取宿主/模块 APK 路径。 */
        internal fun extractApkPathsFromClassLoader(loader: ClassLoader): List<String> {
            val found = LinkedHashSet<String>()
            var cur: ClassLoader? = loader
            var depth = 0
            while (cur != null && depth < 8) {
                if (cur is java.net.URLClassLoader) {
                    for (url in cur.urLs) {
                        if (url.protocol == "file") {
                            try {
                                val _ = found.add(File(url.toURI()).absolutePath)
                            } catch (_: Exception) {
                                // 忽略非法 URI
                            }
                        }
                    }
                }
                val text = try {
                    cur.toString()
                } catch (_: Exception) {
                    ""
                }
                for (m in APK_PATH_REGEX.findAll(text)) {
                    val _ = found.add(m.value)
                }
                cur = cur.parent
                depth++
            }
            return found.toList()
        }
    }
}
