package io.github.wzgrx.dexadapt.libs

import io.github.wzgrx.dexadapt.io.AtomicFiles
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.InputStream
import java.net.URI
import java.net.URISyntaxException
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.file.Files
import java.time.Duration
import java.util.Locale
import java.util.concurrent.CancellationException

/**
 * 从 Maven 仓库取开源库的官方构件（建指纹库用）。只发构件坐标，不带任何 App 或用户的信息；下载的文件缓存在 [cache]。
 */
class Maven @JvmOverloads constructor(
    private val cache: File = defaultCache(),
    private val repos: List<String> = DEFAULT_REPOS,
    private val allowLoopbackHttp: Boolean,
    private val maxMetadataBytes: Long = DEFAULT_MAX_METADATA_BYTES,
    private val maxArtifactBytes: Long = DEFAULT_MAX_ARTIFACT_BYTES,
) {
    /** 兼容 v0.17.0 双参默认构造器及 Kotlin `$default` 桥接签名。 */
    @JvmOverloads
    constructor(
        cache: File = defaultCache(),
        repos: List<String> = DEFAULT_REPOS,
    ) : this(
        cache = cache,
        repos = repos,
        allowLoopbackHttp = false,
        maxMetadataBytes = DEFAULT_MAX_METADATA_BYTES,
        maxArtifactBytes = DEFAULT_MAX_ARTIFACT_BYTES,
    )
    private val validatedRepos: List<Pair<String, URI>> = repos.map { raw ->
        val trimmed = raw.trimEnd('/')
        val uri = parseAndValidateRepoUri(trimmed)
        trimmed to uri
    }

    init {
        require(maxMetadataBytes > 0L) { "元数据大小上限必须大于 0" }
        require(maxArtifactBytes > 0L) { "构件大小上限必须大于 0" }
    }

    // 关闭自动跳转，由请求循环手动逐跳校验协议、主机与跳转次数，防止跨主机或降级重定向泄露
    private val http = HttpClient.newBuilder()
        .connectTimeout(Duration.ofSeconds(20))
        .followRedirects(HttpClient.Redirect.NEVER)
        .build()

    /** 已发布的版本（按仓库元数据的顺序，旧的在前）。 */
    fun versions(group: String, artifact: String): List<String> {
        validateGroup(group)
        validateArtifact(artifact)
        val groupPath = group.replace('.', '/')
        for ((repoStr, repoUri) in validatedRepos) {
            val text = get("$repoStr/$groupPath/$artifact/maven-metadata.xml", repoUri, maxMetadataBytes)
                ?.toString(Charsets.UTF_8) ?: continue
            return VERSION.findAll(text).map { it.groupValues[1] }.toList()
        }
        error("$group:$artifact 在 Maven 仓库里找不到")
    }

    /** 下载（或从缓存取）一个版本的 jar，没有 jar 时取 aar。 */
    fun artifact(group: String, artifact: String, version: String): File {
        validateGroup(group)
        validateArtifact(artifact)
        validateVersion(version)

        val cacheRoot = cache.toPath().toAbsolutePath().normalize()
        val dirPath = cacheRoot.resolve(group).resolve(artifact).resolve(version).normalize()
        require(dirPath.startsWith(cacheRoot) && dirPath != cacheRoot) {
            "Maven 缓存目录越出缓存根目录：$group:$artifact:$version"
        }

        for (ext in listOf("jar", "aar")) {
            val candidatePath = dirPath.resolve("$artifact-$version.$ext").normalize()
            require(candidatePath.startsWith(dirPath)) { "Maven 构件路径非法：$group:$artifact:$version" }
            val candidate = candidatePath.toFile()
            if (!Files.isSymbolicLink(candidatePath) && candidate.isFile) return candidate
        }

        val groupPath = group.replace('.', '/')
        for (ext in listOf("jar", "aar")) {
            val targetPath = dirPath.resolve("$artifact-$version.$ext").normalize()
            require(targetPath.startsWith(dirPath)) { "Maven 构件路径非法：$group:$artifact:$version" }
            for ((repoStr, repoUri) in validatedRepos) {
                val url = "$repoStr/$groupPath/$artifact/$version/$artifact-$version.$ext"
                val bytes = get(url, repoUri, maxArtifactBytes) ?: continue
                val f = targetPath.toFile()
                AtomicFiles.writeBytes(f, bytes)
                return f
            }
        }
        error("$group:$artifact:$version 没有 jar 或 aar")
    }

    private fun parseAndValidateRepoUri(raw: String): URI {
        val uri = try {
            URI(raw)
        } catch (e: URISyntaxException) {
            throw IllegalArgumentException("非法的 Maven 仓库地址：$raw", e)
        }
        val scheme = uri.scheme?.lowercase(Locale.ROOT)
        val host = uri.host?.lowercase(Locale.ROOT)
        require(!host.isNullOrBlank()) { "Maven 仓库地址缺少主机名：$raw" }
        val allowed = scheme == "https" || (allowLoopbackHttp && scheme == "http" && isLoopbackHost(host))
        require(allowed) { "Maven 仓库仅允许 HTTPS 协议：$raw" }
        return uri
    }

    private fun isAllowedRedirect(originRepo: URI, current: URI, next: URI): Boolean {
        val nextScheme = next.scheme?.lowercase(Locale.ROOT) ?: return false
        val currentScheme = current.scheme?.lowercase(Locale.ROOT) ?: return false
        val nextHost = next.host?.lowercase(Locale.ROOT) ?: return false
        val originHost = originRepo.host?.lowercase(Locale.ROOT) ?: return false
        if (nextHost != originHost) return false
        if (currentScheme == "https" && nextScheme != "https") return false
        return nextScheme == "https" || (allowLoopbackHttp && nextScheme == "http" && isLoopbackHost(nextHost))
    }

    private fun get(url: String, repoUri: URI, maxBytes: Long): ByteArray? {
        var current = URI(url)
        for (hop in 0..MAX_REDIRECTS) {
            val req = HttpRequest.newBuilder(current).timeout(Duration.ofMinutes(2)).GET().build()
            val res = try {
                http.send(req, HttpResponse.BodyHandlers.ofInputStream())
            } catch (e: InterruptedException) {
                Thread.currentThread().interrupt()
                throw e
            } catch (e: CancellationException) {
                throw e
            } catch (e: VirtualMachineError) {
                throw e
            } catch (_: Exception) {
                return null
            }
            val status = res.statusCode()
            if (status in REDIRECT_STATUSES) {
                // 关闭未消费的重定向响应流再决定是否继续跳转
                closeQuietly(res.body())
                if (hop == MAX_REDIRECTS) return null
                val location = res.headers().firstValue("location").orElse(null) ?: return null
                val next = try {
                    current.resolve(location)
                } catch (_: IllegalArgumentException) {
                    return null
                }
                if (!isAllowedRedirect(repoUri, current, next)) return null
                current = next
                continue
            }
            if (status != 200) {
                // 非 200 状态码直接关闭响应体，绝不将超大错误响应读入堆内存
                closeQuietly(res.body())
                return null
            }
            val contentLength = res.headers().firstValueAsLong("content-length")
            if (contentLength.isPresent && contentLength.asLong > maxBytes) {
                closeQuietly(res.body())
                return null
            }
            return try {
                res.body().use { body -> readBounded(body, maxBytes) }
            } catch (e: CancellationException) {
                throw e
            } catch (e: VirtualMachineError) {
                throw e
            } catch (_: Exception) {
                null
            }
        }
        return null
    }

    private fun readBounded(input: InputStream, maxBytes: Long): ByteArray? {
        val out = ByteArrayOutputStream(minOf(maxBytes, 64L * 1024L).toInt())
        val buf = ByteArray(16 * 1024)
        var total = 0L
        while (true) {
            val n = input.read(buf)
            if (n <= 0) break
            total += n
            if (total > maxBytes) return null
            out.write(buf, 0, n)
        }
        return out.toByteArray()
    }

    private fun closeQuietly(stream: InputStream?) {
        if (stream == null) return
        try {
            stream.close()
        } catch (e: CancellationException) {
            throw e
        } catch (e: VirtualMachineError) {
            throw e
        } catch (_: Exception) {
            // 忽略关闭底层响应流时的非致命异常
        }
    }

    companion object {
        const val DEFAULT_MAX_METADATA_BYTES: Long = 4L * 1024 * 1024
        const val DEFAULT_MAX_ARTIFACT_BYTES: Long = 64L * 1024 * 1024
        private val DEFAULT_REPOS: List<String> = listOf("https://repo1.maven.org/maven2", "https://dl.google.com/dl/android/maven2")
        private fun defaultCache(): File = File(System.getProperty("user.home"), ".cache/dexadapt/maven")
        private const val MAX_REDIRECTS = 5
        private val REDIRECT_STATUSES = setOf(301, 302, 303, 307, 308)
        private val VERSION = Regex("<version>([^<]+)</version>")
        private val STABLE = Regex("\\d+(\\.\\d+)*")
        private val GROUP_PATTERN = Regex("^[A-Za-z0-9_-]+(\\.[A-Za-z0-9_-]+)*$")
        private val ARTIFACT_PATTERN = Regex("^[A-Za-z0-9._-]+$")
        private val VERSION_COORD_PATTERN = Regex("^[A-Za-z0-9._+-]+$")

        private fun isLoopbackHost(host: String): Boolean =
            host == "127.0.0.1" || host == "localhost" || host == "::1" || host == "[::1]"

        internal fun validateGroup(group: String) {
            require(group.isNotEmpty() && GROUP_PATTERN.matches(group)) { "非法的 Maven group 坐标：$group" }
        }

        internal fun validateArtifact(artifact: String) {
            require(
                artifact.isNotEmpty() &&
                    artifact != "." &&
                    artifact != ".." &&
                    ".." !in artifact &&
                    ARTIFACT_PATTERN.matches(artifact),
            ) { "非法的 Maven artifact 坐标：$artifact" }
        }

        internal fun validateVersion(version: String) {
            require(
                version.isNotEmpty() &&
                    version != "." &&
                    version != ".." &&
                    ".." !in version &&
                    VERSION_COORD_PATTERN.matches(version),
            ) { "非法的 Maven version 坐标：$version" }
        }

        /** 正式版（不要 alpha、beta、rc、快照）。 */
        fun stable(v: String) = STABLE.matches(v)
    }

    /** 版本号按数字逐段比较（`3.14.9` < `4.0.0`，支持超过 `Int` 范围的超长数字段）。 */
    object VersionOrder : Comparator<String> {
        override fun compare(a: String, b: String): Int {
            val x = a.split('.')
            val y = b.split('.')
            for (i in 0 until maxOf(x.size, y.size)) {
                val sx = x.getOrElse(i) { "0" }
                val sy = y.getOrElse(i) { "0" }
                val c = compareSegment(sx, sy)
                if (c != 0) return c
            }
            return 0
        }

        private fun compareSegment(a: String, b: String): Int {
            val aDigits = a.isNotEmpty() && a.all(Char::isDigit)
            val bDigits = b.isNotEmpty() && b.all(Char::isDigit)
            if (aDigits && bDigits) {
                val na = a.trimStart('0').ifEmpty { "0" }
                val nb = b.trimStart('0').ifEmpty { "0" }
                if (na.length != nb.length) return na.length.compareTo(nb.length)
                return na.compareTo(nb)
            }
            return a.compareTo(b)
        }
    }
}
