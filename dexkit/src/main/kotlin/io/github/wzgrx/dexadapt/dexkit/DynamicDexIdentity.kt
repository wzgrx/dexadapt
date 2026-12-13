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
     * 为运行中的 [ClassLoader] 计算确定性 64 位小写 SHA-256 身份：
     * 1. 优先反射检查 Android `BaseDexClassLoader.pathList.dexElements` 中的物理 APK/DEX/JAR 文件或内存 DEX 元数据；
     * 2. 兼容 JVM `URLClassLoader` 本地文件/URL 集合；
     * 3. 若未提取到物理文件且传入了 [bridge]，尝试通过 `bridge.exportDexFile(...)` 到临时目录计算真实内存 DEX 内容摘要后立即清理；
     * 4. 最终兜底结合 `PREFIX`、加载器类名、字符串描述与 `bridge?.dexNum` 生成确定性 64 位 SHA-256（绝不返回非法字面量）。
     */
    fun ofClassLoader(loader: ClassLoader, bridge: DexKitBridge? = null): String {
        val tokens = ArrayList<String>()
        collectBaseDexElements(loader, tokens)
        if (tokens.isEmpty() && loader is URLClassLoader) {
            collectUrlClassLoaderEntries(loader, tokens)
        }
        if (tokens.isEmpty() && bridge != null) {
            exportBridgeDexDigests(bridge, tokens)
        }
        val md = MessageDigest.getInstance("SHA-256")
        md.update(PREFIX.toByteArray(Charsets.UTF_8))
        md.update("loader=${loader.javaClass.name}\n".toByteArray(Charsets.UTF_8))
        val dexNum = readDexNumQuietly(bridge)
        if (dexNum != null) {
            md.update("dexNum=$dexNum\n".toByteArray(Charsets.UTF_8))
        }
        if (tokens.isNotEmpty()) {
            for (t in tokens) {
                md.update(t.toByteArray(Charsets.UTF_8))
                md.update('\n'.code.toByte())
            }
        } else {
            md.update("fallback=${loader}\n".toByteArray(Charsets.UTF_8))
        }
        return Hex.of(md.digest())
    }

    private fun collectBaseDexElements(loader: ClassLoader, out: MutableList<String>) {
        val pathList = readFieldValue(loader, "pathList") ?: return
        val elements = readFieldValue(pathList, "dexElements") as? Array<*> ?: return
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
                val mCookie = readFieldValue(dexFileObj, "mCookie")
                val cookieDesc = when (mCookie) {
                    is LongArray -> mCookie.joinToString(",")
                    is IntArray -> mCookie.joinToString(",")
                    else -> mCookie?.toString().orEmpty()
                }
                if (!mFileName.isNullOrBlank()) {
                    val f = File(mFileName)
                    if (f.isFile && f.canRead()) {
                        out += "dexFile:${f.absolutePath}:${f.length()}:${fileContentDigest(f)}"
                    } else {
                        out += "dexFileName:$mFileName:$cookieDesc"
                    }
                } else if (cookieDesc.isNotEmpty()) {
                    out += "memDex:$cookieDesc"
                }
            }
        }
    }

    private fun collectUrlClassLoaderEntries(loader: URLClassLoader, out: MutableList<String>) {
        val urls = try {
            loader.urLs
        } catch (_: Exception) {
            return
        }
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
            out += "url:${url.toExternalForm()}"
        }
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
