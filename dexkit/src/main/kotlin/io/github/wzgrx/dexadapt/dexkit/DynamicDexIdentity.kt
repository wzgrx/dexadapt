package io.github.wzgrx.dexadapt.dexkit

import io.github.wzgrx.dexadapt.Hex
import io.github.wzgrx.dexadapt.resolve.DexDigest
import org.luckypray.dexkit.DexKitBridge
import java.io.File
import java.lang.reflect.Field
import java.net.URLClassLoader
import java.nio.file.Files
import java.security.MessageDigest

/**
 * 动态 DEX / 加固壳 `ClassLoader` 与内存 DEX 的真实确定性身份计算器。
 *
 * 彻底修复 `DexKitScan.ofClassLoader` 硬编码 `"classloader"` 假身份的缺陷：
 * 无论物理 APK、Split/Tinker 热修 `BaseDexClassLoader` 还是纯内存 `InMemoryDexClassLoader`，
 * 均产出严格符合 64 位小写十六进制 SHA-256 规范的身份字符串，与 `HostCodeIdentity` 完全兼容。
 */
object DynamicDexIdentity {
    /** 动态 DEX 身份哈希域分隔前缀。 */
    const val PREFIX: String = "dyn-dex-v1\n"

    private val SHA256_PATTERN = Regex("[0-9a-f]{64}")

    /** 校验字符串是否为合法 64 位小写十六进制 SHA-256 摘要。 */
    fun isValidSha256(digest: String): Boolean = SHA256_PATTERN.matches(digest)

    /** 计算内存 DEX 字节数组列表的 64 位小写 SHA-256 摘要（与 [DexDigest] 拼接顺序一致）。 */
    fun ofDexBytes(dexes: List<ByteArray>): String {
        require(dexes.isNotEmpty()) { "no dex" }
        val md = MessageDigest.getInstance("SHA-256")
        dexes.forEach(md::update)
        return Hex.of(md.digest())
    }

    /**
     * 仅当 [loader] 的全部 DEX 均可解析为磁盘可读物理文件（无纯内存/虚拟路径 DEX）时，
     * 不加载原生 `DexKitBridge` 直接计算跨冷启稳定的 64 位 SHA-256；存在内存 DEX 或无法提取物理文件时返回 null。
     */
    fun ofClassLoaderFilesOrNull(loader: ClassLoader): String? {
        val tokens = ArrayList<String>()
        val fallbackMeta = ArrayList<String>()
        val hasInMemoryOrUnreadable = collectBaseDexElements(loader, tokens, fallbackMeta)
        if (hasInMemoryOrUnreadable) return null
        if (tokens.isEmpty() && loader is URLClassLoader) {
            val hasNonFileUrl = !collectUrlClassLoaderFilesOnly(loader, tokens)
            if (hasNonFileUrl) return null
        }
        if (tokens.isEmpty()) return null
        return hashClassLoaderTokens(loader, dexNum = null, tokens = tokens)
    }

    /**
     * 为运行中的 [ClassLoader] 计算确定性 64 位小写 SHA-256 身份：
     * 1. 优先反射检查 Android `BaseDexClassLoader.pathList.dexElements` 中的物理 APK/DEX/JAR 文件并按真实字节算摘要；
     *    严禁将 ART `DexFile.mCookie`（ASLR 堆指针）混入持久化身份令牌；
     * 2. 兼容 JVM `URLClassLoader` 本地文件/URL 集合；
     * 3. 只要未提取到物理文件或检测到内存/不可读 DEX 且传入了 [bridge]，立即通过 `bridge.exportDexFile(...)` 计算真实内容 SHA-256；
     * 4. 仅在无 [bridge] 或导出失败时才退化到不含 ASLR 指针与对象内存地址的稳定元数据，保证跨冷启 100% 确定一致。
     */
    fun ofClassLoader(loader: ClassLoader, bridge: DexKitBridge? = null): String {
        val tokens = ArrayList<String>()
        val fallbackMeta = ArrayList<String>()
        val hasInMemoryOrUnreadable = collectBaseDexElements(loader, tokens, fallbackMeta)
        var purePhysicalFiles = tokens.isNotEmpty() && !hasInMemoryOrUnreadable
        if (tokens.isEmpty() && loader is URLClassLoader) {
            val allFiles = collectUrlClassLoaderEntriesWithFileCheck(loader, tokens)
            purePhysicalFiles = allFiles && tokens.isNotEmpty()
        }
        if ((tokens.isEmpty() || hasInMemoryOrUnreadable) && bridge != null) {
            exportBridgeDexDigests(bridge, tokens)
        }
        if (tokens.isEmpty() && fallbackMeta.isNotEmpty()) {
            tokens.addAll(fallbackMeta)
        }
        // 当全部条目均为真实可读物理文件时，文件内容 SHA-256 列表已完全决定 DEX 个数与字节，不混入 bridge 专属 dexNum，
        // 从而保证 ofClassLoaderFilesOrNull(loader)（加载 libdexkit 前的冷缓存快查）与 ofClassLoader(loader, bridge) 100% 一致。
        val dexNum = if (purePhysicalFiles) null else readDexNumQuietly(bridge)
        return hashClassLoaderTokens(loader, dexNum = dexNum, tokens = tokens)
    }

    private fun hashClassLoaderTokens(loader: ClassLoader, dexNum: Int?, tokens: List<String>): String {
        val md = MessageDigest.getInstance("SHA-256")
        md.update(PREFIX.toByteArray(Charsets.UTF_8))
        md.update("loader=${loader.javaClass.name}\n".toByteArray(Charsets.UTF_8))
        if (dexNum != null) {
            md.update("dexNum=$dexNum\n".toByteArray(Charsets.UTF_8))
        }
        if (tokens.isNotEmpty()) {
            for (t in tokens) {
                md.update(t.toByteArray(Charsets.UTF_8))
                md.update('\n'.code.toByte())
            }
        } else {
            // 严禁写入 loader.toString() 中的 identityHashCode，保持跨冷启确定性
            md.update("fallbackClass=${loader.javaClass.name}\n".toByteArray(Charsets.UTF_8))
        }
        return Hex.of(md.digest())
    }

    /** 返回是否发现无物理可读文件的内存 DEX / 虚拟路径 DEX（需由 [exportBridgeDexDigests] 补齐内容摘要）。 */
    private fun collectBaseDexElements(
        loader: ClassLoader,
        out: MutableList<String>,
        fallbackMeta: MutableList<String>,
    ): Boolean {
        val pathList = readFieldValue(loader, "pathList") ?: return false
        val elements = readFieldValue(pathList, "dexElements") as? Array<*> ?: return false
        var hasInMemory = false
        var memCount = 0
        for (el in elements) {
            if (el == null) continue
            val file = (readFieldValue(el, "path") as? File)
                ?: (readFieldValue(el, "file") as? File)
                ?: (readFieldValue(el, "zip") as? File)
            if (file != null && file.isFile && file.canRead()) {
                val digest = fileContentDigest(file)
                out += "file:${file.absolutePath}:${file.length()}:$digest"
                continue
            }
            val dexFileObj = readFieldValue(el, "dexFile")
            if (dexFileObj != null) {
                val mFileName = readFieldValue(dexFileObj, "mFileName") as? String
                if (!mFileName.isNullOrBlank()) {
                    val f = File(mFileName)
                    if (f.isFile && f.canRead()) {
                        out += "dexFile:${f.absolutePath}:${f.length()}:${fileContentDigest(f)}"
                        continue
                    }
                    // 虚拟或不可读路径：标记存在内存/虚拟 DEX，仅记录不含 mCookie 指针的稳定文件名元数据作兜底
                    hasInMemory = true
                    fallbackMeta += "dexFileName:$mFileName"
                } else {
                    // 纯内存 DEX（InMemoryDexClassLoader）：绝不写入 mCookie ASLR 指针，交由 bridge 导出真实内容摘要
                    hasInMemory = true
                    memCount++
                }
            }
        }
        if (memCount > 0) {
            fallbackMeta += "memDexCount:$memCount"
        }
        return hasInMemory
    }

    private fun collectUrlClassLoaderFilesOnly(loader: URLClassLoader, out: MutableList<String>): Boolean =
        collectUrlClassLoaderEntriesWithFileCheck(loader, out, requireAllPhysicalFiles = true)

    private fun collectUrlClassLoaderEntriesWithFileCheck(
        loader: URLClassLoader,
        out: MutableList<String>,
        requireAllPhysicalFiles: Boolean = false,
    ): Boolean {
        val urls = try {
            loader.urLs
        } catch (_: Exception) {
            return false
        }
        var allPhysical = true
        for (url in urls) {
            if (url.protocol == "file") {
                val f = try {
                    File(url.toURI())
                } catch (_: Exception) {
                    File(url.path)
                }
                if (f.isFile && f.canRead()) {
                    out += "urlFile:${f.absolutePath}:${f.length()}:${fileContentDigest(f)}"
                    continue
                }
            }
            allPhysical = false
            if (requireAllPhysicalFiles) {
                out.clear()
                return false
            }
            out += "url:${url.toExternalForm()}"
        }
        return allPhysical
    }

    private fun exportBridgeDexDigests(bridge: DexKitBridge, out: MutableList<String>) {
        val tmpDir = try {
            Files.createTempDirectory("da-dyn-dex-").toFile()
        } catch (_: Exception) {
            return
        }
        try {
            bridge.exportDexFile(tmpDir.absolutePath)
            val files = tmpDir.listFiles { f -> f.isFile && f.name.endsWith(".dex") }
                .orEmpty()
                .sortedWith(compareBy({ it.name.length }, { it.name }))
            for (f in files) {
                out += "exported:${f.name}:${f.length()}:${sha256File(f)}"
            }
        } catch (_: Exception) {
            // 某些环境不允许导出内存 DEX，回退至基础指纹
        } finally {
            try {
                val _ = tmpDir.deleteRecursively()
            } catch (_: Exception) {
            }
        }
    }

    private fun fileContentDigest(file: File): String = try {
        if (DexDigest.hasCode(file)) DexDigest.of(file) else sha256File(file)
    } catch (_: Exception) {
        try {
            sha256File(file)
        } catch (_: Exception) {
            "mtime=${file.lastModified()}"
        }
    }

    private fun sha256File(file: File): String {
        val md = MessageDigest.getInstance("SHA-256")
        val buf = ByteArray(1 shl 16)
        file.inputStream().use { input ->
            while (true) {
                val n = input.read(buf)
                if (n < 0) break
                md.update(buf, 0, n)
            }
        }
        return Hex.of(md.digest())
    }

    private fun readDexNumQuietly(bridge: DexKitBridge?): Int? {
        if (bridge == null) return null
        return try {
            bridge.getDexNum()
        } catch (_: Exception) {
            null
        }
    }

    private fun readFieldValue(target: Any, name: String): Any? {
        var cur: Class<*>? = target.javaClass
        while (cur != null) {
            val field: Field? = try {
                cur.getDeclaredField(name)
            } catch (_: NoSuchFieldException) {
                null
            } catch (_: Exception) {
                return null
            }
            if (field != null) {
                return try {
                    field.isAccessible = true
                    field.get(target)
                } catch (_: Exception) {
                    null
                }
            }
            cur = cur.superclass
        }
        return null
    }
}
