package io.github.wzgrx.dexadapt.android

import android.os.Build
import android.os.Process
import android.system.Os
import android.system.OsConstants
import android.util.Log
import io.github.wzgrx.dexadapt.Hex
import io.github.wzgrx.dexadapt.common.catchingNonFatalOrNull
import io.github.wzgrx.dexadapt.io.AtomicFiles
import java.io.File
import java.io.IOException
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.file.Files
import java.nio.file.LinkOption
import java.security.MessageDigest
import java.util.concurrent.CancellationException
import java.util.concurrent.ConcurrentHashMap
import java.util.zip.ZipEntry
import java.util.zip.ZipFile

/**
 * 宿主进程与模块进程通用的安全原生库（`.so`）加载与 `code_cache` 提取器：
 * 1. 可选先尝试 `System.loadLibrary`；
 * 2. 失败或禁用直载时，沿 [ClassLoader]（`BaseDexClassLoader` / `findLibrary`）或显式 APK 列表定位模块 APK 内对应 ABI 的 `.so`；
 * 3. 对目标 `code_cache` 目录及既有缓存文件执行 `Os.lstat` UID 所有权核验并拒绝符号链接，防止低权限/第三方篡改劫持；
 * 4. 锁外单次流式解压至独立临时文件，同步计算 SHA-256 并刷盘；
 * 5. 按长度和摘要复用缓存，缺失或损坏时在跨进程文件锁内以 `0400` 权限原子发布；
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

        val abis = supportedAbis().ifEmpty { defaultFallbackAbis() }
        val extracted = extractPreferred(candidates, abis, libName, expectedSha256)
        systemLoadPath(extracted.file.absolutePath)
        return LoadResult(
            libraryName = libName,
            loadedPath = extracted.file.absolutePath,
            abi = extracted.abi,
            sha256 = extracted.sha256,
            usedSystemLoadLibrary = false,
            extractedFromCache = extracted.reused,
        )
    }

    private data class LocatedSo(val zip: ZipFile, val abiIndex: Int, val entry: ZipEntry)
    private data class ExtractedSo(val file: File, val abi: String, val sha256: String, val reused: Boolean)

    private fun extractPreferred(
        apks: List<File>,
        abis: List<String>,
        libName: String,
        expectedSha256: String?,
    ): ExtractedSo {
        // 每个 APK 最多打开一次。保留当前最佳候选，后续拆分包只查更优先的 ABI。
        var best: LocatedSo? = null
        try {
            for (apk in apks) {
                val zip = try {
                    ZipFile(apk)
                } catch (_: IOException) {
                    continue
                }
                try {
                    for (index in 0 until (best?.abiIndex ?: abis.size)) {
                        val entry = zip.getEntry("lib/${abis[index]}/lib$libName.so") ?: continue
                        val previous = best
                        best = LocatedSo(zip, index, entry)
                        previous?.zip?.close()
                        break
                    }
                } finally {
                    if (best?.zip !== zip) zip.close()
                }
                if (best?.abiIndex == 0) break
            }
            val source = best ?: throw IOException("在模块 APK 中未找到适配 ABI(${abis.joinToString()}) 的 lib$libName.so")
            return extractVerified(source, libName, abis[source.abiIndex], expectedSha256)
        } finally {
            best?.zip?.close()
        }
    }

    private fun extractVerified(
        source: LocatedSo,
        libName: String,
        abi: String,
        expectedSha256: String?,
    ): ExtractedSo {
        val uid = osOps.myUid()
        val cacheRoot = File(codeCacheDir, CACHE_SUBDIR)
        val _ = Files.createDirectories(cacheRoot.toPath())
        requireOwned(cacheRoot, uid)
        val entry = source.entry
        if (entry.size > MAX_SO_BYTES) throw SecurityException("原生库条目超限：${entry.name}")
        val tmp = Files.createTempFile(cacheRoot.toPath(), ".so-$libName-", ".tmp").toFile()
        try {
            val md = MessageDigest.getInstance("SHA-256")
            var written = 0L
            source.zip.getInputStream(entry).use { input ->
                tmp.outputStream().use { out ->
                    val buf = ByteArray(64 * 1024)
                    while (true) {
                        val n = input.read(buf)
                        if (n < 0) break
                        written += n
                        if (written > MAX_SO_BYTES) throw SecurityException("原生库条目超限：${entry.name}")
                        md.update(buf, 0, n)
                        out.write(buf, 0, n)
                    }
                    if (entry.size >= 0 && written != entry.size) throw IOException("原生库长度不一致：${entry.name}")
                    out.fd.sync()
                }
            }
            val digest = Hex.of(md.digest())
            if (expectedSha256 != null && !digest.equals(expectedSha256, ignoreCase = true)) {
                throw SecurityException("APK 内 ${entry.name} SHA-256 校验失败：期望 $expectedSha256，实际 $digest")
            }
            if (androidValueOrNull { Os.sysconf(OsConstants._SC_PAGESIZE) } == PAGE_16K &&
                isElf64AlignedFor16K(tmp) == false
            ) {
                val _ = Log.w("DexAdapt", "${entry.name} 的 ELF64 PT_LOAD 未满足 16KB 页对齐要求，加载可能失败")
            }
            val target = File(cacheRoot, "lib${libName}_${abi}_${digest.take(16)}.so")
            val lockFile = File(cacheRoot, "$libName-$abi.lock")
            val reused = publishOrReuse(tmp, target, lockFile, uid, written, digest)
            return ExtractedSo(target, abi, digest, reused)
        } finally {
            val _ = catchingNonFatalOrNull { Files.deleteIfExists(tmp.toPath()) }
        }
    }

    private fun requireOwned(file: File, uid: Int) {
        if (!osOps.verifyOwnedNonSymlink(file, uid)) {
            throw SecurityException("原生库路径所有权或符号链接校验失败：${file.absolutePath}")
        }
    }

    private fun publishOrReuse(tmp: File, target: File, lockFile: File, uid: Int, size: Long, digest: String): Boolean {
        val lockKey = try {
            lockFile.canonicalPath
        } catch (_: IOException) {
            lockFile.absolutePath
        }
        val inProcessLock = inProcessLocks.computeIfAbsent(lockKey) { Any() }
        while (true) {
            requireOwned(target, uid)
            val existed = target.isFile
            if (existed && target.length() == size && catchingNonFatalOrNull { computeFileSha256(target) } == digest) {
                osOps.setReadOnly0400(target)
                return true
            }
            synchronized(inProcessLock) {
                requireOwned(lockFile, uid)
                RandomAccessFile(lockFile, "rw").use { raf ->
                    raf.channel.lock().use {
                        requireOwned(target.parentFile!!, uid)
                        requireOwned(tmp, uid)
                        requireOwned(target, uid)
                        // 等锁时其他进程已发布，退回锁外核验，避免持锁读取整个缓存。
                        if (!existed && target.isFile) return@synchronized
                        osOps.setReadOnly0400(tmp)
                        AtomicFiles.moveReplace(tmp, target)
                        requireOwned(target, uid)
                        osOps.setReadOnly0400(target)
                        return false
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
        override fun myUid(): Int = androidValueOrNull { Process.myUid() } ?: -1

        override fun verifyOwnedNonSymlink(path: File, expectedUid: Int): Boolean {
            if (Files.isSymbolicLink(path.toPath())) return false
            if (!Files.exists(path.toPath(), LinkOption.NOFOLLOW_LINKS)) return true
            return androidValueOrNull {
                val stat = Os.lstat(path.absolutePath)
                !OsConstants.S_ISLNK(stat.st_mode) && (expectedUid < 0 || stat.st_uid == expectedUid)
            } ?: !Files.isSymbolicLink(path.toPath())
        }

        override fun setReadOnly0400(path: File) {
            val applied = androidValueOrNull {
                Os.chmod(path.absolutePath, 0x100) // 0400 (r--------)
            }
            if (applied == null) {
                val _ = path.setWritable(false, false)
                val _ = path.setReadable(false, false)
                val _ = path.setReadable(true, true)
            }
        }
    }

    companion object {
        private const val CACHE_SUBDIR = "da-native-so"
        private const val MAX_SO_BYTES = 128L * 1024 * 1024
        private const val PAGE_16K = 16_384L
        private val FALLBACK_64_BIT_ABIS = listOf("arm64-v8a", "x86_64")
        private val FALLBACK_32_BIT_ABIS = listOf("armeabi-v7a", "x86")
        private val FALLBACK_ABIS = listOf("arm64-v8a", "armeabi-v7a", "x86_64", "x86")
        private val APK_PATH_REGEX = Regex("""(?:/[^:\s,\[\]"]+?\.(?:apk|zip|jar))""")
        private val inProcessLocks = ConcurrentHashMap<String, Any>()

        // JVM 可能没有 Android 框架类，或只有会抛出普通异常的 SDK 桩。
        private inline fun <T> androidValueOrNull(block: () -> T): T? = try {
            catchingNonFatalOrNull(block)
        } catch (_: LinkageError) {
            null
        }

        /** 只读取 ELF64 文件头和程序头。非 ELF64 返回 null，不干预系统链接器。 */
        internal fun isElf64AlignedFor16K(file: File): Boolean? = RandomAccessFile(file, "r").use { input ->
            val length = input.length()
            if (length < 64) return null
            val header = ByteBuffer.allocate(64)
            input.readFully(header.array())
            if (header.getInt(0) != 0x7f454c46 || header.get(4).toInt() != 2) return null
            val order = when (header.get(5).toInt()) {
                1 -> ByteOrder.LITTLE_ENDIAN
                2 -> ByteOrder.BIG_ENDIAN
                else -> return false
            }
            val _ = header.order(order)
            val offset = header.getLong(32)
            val stride = header.getShort(54).toInt() and 0xffff
            val count = header.getShort(56).toInt() and 0xffff
            if (stride < 56 || offset < 64 || offset > length - stride.toLong() * count) return false
            val segment = ByteBuffer.allocate(56).order(order)
            var hasLoad = false
            for (i in 0 until count) {
                input.seek(offset + i.toLong() * stride)
                input.readFully(segment.array())
                if (segment.getInt(0) != 1) continue // PT_LOAD
                hasLoad = true
                val fileOffset = segment.getLong(8)
                val virtualAddress = segment.getLong(16)
                val alignment = segment.getLong(48)
                if (alignment < PAGE_16K || alignment and (alignment - 1) != 0L ||
                    (fileOffset xor virtualAddress) and (PAGE_16K - 1) != 0L
                ) return false
            }
            hasLoad
        }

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

        internal fun defaultFallbackAbis(): List<String> = androidValueOrNull {
            if (Build.VERSION.SDK_INT >= 23) {
                if (Process.is64Bit()) FALLBACK_64_BIT_ABIS else FALLBACK_32_BIT_ABIS
            } else {
                FALLBACK_ABIS
            }
        } ?: FALLBACK_ABIS

        internal fun defaultSupportedAbis(): List<String> = androidValueOrNull {
            val sdk = Build.VERSION.SDK_INT
            val is64 = if (sdk >= 23) Process.is64Bit() else false
            selectAbisForBitness(
                sdkInt = sdk,
                is64Bit = is64,
                abis64 = Build.SUPPORTED_64_BIT_ABIS,
                abis32 = Build.SUPPORTED_32_BIT_ABIS,
                abisAll = Build.SUPPORTED_ABIS,
            )
        } ?: defaultFallbackAbis()

        /** 只读从 `BaseDexClassLoader` / `URLClassLoader` 文本与字段提取宿主/模块 APK 路径。 */
        internal fun extractApkPathsFromClassLoader(loader: ClassLoader): List<String> {
            val found = LinkedHashSet<String>()
            var cur: ClassLoader? = loader
            var depth = 0
            while (cur != null && depth < 8) {
                if (cur is java.net.URLClassLoader) {
                    for (url in cur.urLs) {
                        if (url.protocol == "file") {
                            val _ = catchingNonFatalOrNull { found.add(File(url.toURI()).absolutePath) }
                        }
                    }
                }
                val text = catchingNonFatalOrNull { cur.toString() }.orEmpty()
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
