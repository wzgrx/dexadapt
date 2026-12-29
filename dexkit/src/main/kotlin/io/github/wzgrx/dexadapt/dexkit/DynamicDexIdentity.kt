package io.github.wzgrx.dexadapt.dexkit

import io.github.wzgrx.dexadapt.Hex
import io.github.wzgrx.dexadapt.common.catchingNonFatalOrNull
import io.github.wzgrx.dexadapt.resolve.DexDigest
import org.luckypray.dexkit.DexKitBridge
import java.io.DataInputStream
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

    internal enum class TrustLevel { STRONG_CONTENT, WEAK_METADATA }
    internal data class IdentityResult(val digest: String, val trustLevel: TrustLevel)

    private const val MAX_EXPORT_BYTES = 512L * 1024 * 1024
    private const val MAX_EXPORT_FILES = 128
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
    fun ofClassLoaderFilesOrNull(loader: ClassLoader): String? =
        classLoaderIdentity(loader).takeIf { it.trustLevel == TrustLevel.STRONG_CONTENT }?.digest

    /** 保留原字符串接口。仅凭摘要格式无法区分真实内容与稳定元数据。 */
    fun ofClassLoader(loader: ClassLoader, bridge: DexKitBridge? = null): String =
        classLoaderIdentity(loader, bridge).digest

    internal fun classLoaderIdentity(
        loader: ClassLoader,
        bridge: DexKitBridge? = null,
        cacheDir: File? = null,
        checkCancelled: () -> Unit = {},
    ): IdentityResult {
        checkCancelled()
        val tokens = ArrayList<String>()
        val metadata = ArrayList<String>()
        collectBaseDexElements(loader, tokens, metadata)
        if (tokens.isEmpty() && metadata.isEmpty() && loader is URLClassLoader) {
            collectUrlClassLoaderEntries(loader, tokens, metadata)
        }
        if (tokens.isNotEmpty() && metadata.isEmpty()) {
            return IdentityResult(hashClassLoaderTokens(loader, null, tokens), TrustLevel.STRONG_CONTENT)
        }
        val dexNum = bridge?.let { catchingNonFatalOrNull { it.getDexNum() } }
        if (bridge != null && dexNum != null && dexNum in 1..MAX_EXPORT_FILES) {
            val exported = exportBridgeDexDigests(bridge, dexNum, cacheDir, checkCancelled)
            if (exported != null) {
                tokens.addAll(exported)
                return IdentityResult(hashClassLoaderTokens(loader, dexNum, tokens), TrustLevel.STRONG_CONTENT)
            }
        }
        tokens.addAll(metadata)
        return IdentityResult(hashClassLoaderTokens(loader, dexNum, tokens), TrustLevel.WEAK_METADATA)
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

    private fun collectBaseDexElements(
        loader: ClassLoader,
        out: MutableList<String>,
        metadata: MutableList<String>,
    ) {
        val pathList = readFieldValue(loader, "pathList") ?: return
        val elements = readFieldValue(pathList, "dexElements") as? Array<*> ?: return
        var memCount = 0
        for (el in elements) {
            if (el == null) {
                memCount++
                continue
            }
            val file = (readFieldValue(el, "path") as? File)
                ?: (readFieldValue(el, "file") as? File)
                ?: (readFieldValue(el, "zip") as? File)
            if (file != null && file.isFile && file.canRead()) {
                collectFile("file", file, out, metadata)
                continue
            }
            val dexFile = readFieldValue(el, "dexFile")
            val name = dexFile?.let { readFieldValue(it, "mFileName") as? String }
            if (name.isNullOrBlank()) {
                // 纯内存或不可识别的条目，绝不使用 mCookie 指针。
                memCount++
            } else {
                val f = File(name)
                if (f.isFile && f.canRead()) collectFile("dexFile", f, out, metadata)
                else metadata += "dexFileName:$name"
            }
        }
        if (memCount > 0) metadata += "memDexCount:$memCount"
    }

    private fun collectUrlClassLoaderEntries(
        loader: URLClassLoader,
        out: MutableList<String>,
        metadata: MutableList<String>,
    ) {
        val urls = catchingNonFatalOrNull { loader.urLs } ?: return
        for (url in urls) {
            if (url.protocol == "file") {
                val f = catchingNonFatalOrNull { File(url.toURI()) } ?: File(url.path)
                if (f.isFile && f.canRead()) {
                    collectFile("urlFile", f, out, metadata)
                    continue
                }
            }
            metadata += "url:${url.toExternalForm()}"
        }
    }

    private fun collectFile(kind: String, file: File, out: MutableList<String>, metadata: MutableList<String>) {
        val prefix = "$kind:${file.absolutePath}:${file.length()}:"
        val digest = catchingNonFatalOrNull { if (DexDigest.hasCode(file)) DexDigest.of(file) else null }
            ?: catchingNonFatalOrNull { sha256File(file) }
        if (digest == null) metadata += "${prefix}mtime=${file.lastModified()}"
        else out += prefix + digest
    }

    /** 仅在整批导出、核验和清理均成功时返回摘要，避免部分结果进入强身份。 */
    private fun exportBridgeDexDigests(
        bridge: DexKitBridge,
        dexNum: Int,
        cacheDir: File? = null,
        checkCancelled: () -> Unit = {},
    ): List<String>? = catchingNonFatalOrNull {
        checkCancelled()
        val dir = cacheDir?.takeIf { it.isDirectory && it.canWrite() && !Files.isSymbolicLink(it.toPath()) }
        val tmp = if (dir == null) Files.createTempDirectory("da-dyn-dex-")
            else Files.createTempDirectory(dir.toPath(), "da-dyn-dex-")
        try {
            // JNI 仅支持一次性按目录导出。调用前限制数量，返回后先核算整批预算再读取。
            bridge.exportDexFile(tmp.toString())
            checkCancelled()
            val files = checkNotNull(tmp.toFile().listFiles())
            require(files.size == dexNum)
            var remaining = MAX_EXPORT_BYTES
            for (file in files) {
                require(file.extension == "dex" && !Files.isSymbolicLink(file.toPath()) && file.isFile)
                val size = file.length()
                require(size in 112L..remaining)
                remaining -= size
            }
            files.sortedWith(compareBy({ it.name.length }, { it.name })).map { file ->
                checkCancelled()
                val size = file.length()
                val digest = sha256File(file, size, checkCancelled)
                "exported:${file.name}:$size:$digest"
            }
        } finally {
            Files.walk(tmp).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach(Files::delete) }
        }
    }

    private fun sha256File(file: File, dexSize: Long? = null, checkCancelled: () -> Unit = {}): String {
        val md = MessageDigest.getInstance("SHA-256")
        val buf = ByteArray(1 shl 16)
        DataInputStream(file.inputStream()).use { input ->
            var total = 0L
            if (dexSize != null) {
                // 校验 DEX 魔数及小端 file_size，拒绝中途截断的导出。
                input.readFully(buf, 0, 36)
                require(buf.decodeToString(0, 4) == "dex\n" && buf[7] == 0.toByte())
                val declared = java.nio.ByteBuffer.wrap(buf).order(java.nio.ByteOrder.LITTLE_ENDIAN).getInt(32)
                require(declared.toLong() == dexSize)
                md.update(buf, 0, 36)
                total = 36L
            }
            while (true) {
                checkCancelled()
                val n = input.read(buf)
                if (n < 0) break
                total += n
                require(dexSize == null || total <= dexSize)
                md.update(buf, 0, n)
            }
            require(dexSize == null || total == dexSize)
        }
        return Hex.of(md.digest())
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
