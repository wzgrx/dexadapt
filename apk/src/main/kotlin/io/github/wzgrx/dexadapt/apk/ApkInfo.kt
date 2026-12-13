package io.github.wzgrx.dexadapt.apk

import com.android.apksig.ApkVerifier
import io.github.wzgrx.dexadapt.Hex
import io.github.wzgrx.dexadapt.io.AtomicFiles
import kotlinx.serialization.Serializable
import java.io.File
import java.io.InputStream
import java.io.OutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import java.security.MessageDigest
import java.util.Locale
import java.util.concurrent.CancellationException
import java.util.zip.CRC32
import java.util.zip.ZipEntry
import java.util.zip.ZipFile

/** 一个安装包（base.apk 加拆分包）的档案：版本、签名、清单、代码和原生库。纯数据，可以序列化进报告。 */
@Serializable
data class ApkInfo(
    val packageName: String,
    val versionCode: Long,
    val versionName: String,
    val minSdk: Int?,
    val targetSdk: Int?,
    val compileSdk: Int?,
    /** 安装包里的每个文件（base 在前）：文件名和大小。 */
    val files: List<FileEntry>,
    val signers: List<Signer>,
    /** 签名是否通过校验（apksig）。 */
    val verified: Boolean,
    val signatureSchemes: List<String>,
    /** Google Play 的 source stamp（有就说明是 Play 下发的）。 */
    val sourceStamp: Boolean,
    /** base 里 META-INF 下的签名文件（v1 签名、Google Play 的 GOOGPLAY.*、镜像站重签留下的 BNDLTOOL.* 等）。 */
    val signatureFiles: List<String> = emptyList(),
    val manifest: Manifest,
    /** base.apk 根目录的 `classes*.dex`。 */
    val dex: List<FileEntry>,
    /** 非标准根目录 `classes*.dex` 的额外 dex（例如 assets/ 下的插件、热修复或加固壳；不再混入代码 split）。 */
    val extraDex: List<FileEntry> = emptyList(),
    val nativeLibs: List<NativeLib>,
    /** assets、res 等其它文件个数和总大小。 */
    val otherFiles: Int,
    val otherBytes: Long,
    // ---- v0.15.0 Split-APK 区分与签名一致性扩展（均有默认值，兼容旧 JSON） ----
    /** 代码拆分包（如 `split_delivery.apk!classes.dex`）中的根目录 `classes*.dex`。 */
    val splitDex: List<FileEntry> = emptyList(),
    /** 所有拆分包的签名证书是否均校验通过且与 `base.apk` 完全一致。 */
    val splitSignaturesConsistent: Boolean = true,
    /** 拆分包签名校验失败或与 `base.apk` 证书不一致的详细原因。 */
    val splitSignatureErrors: List<String> = emptyList(),
) {
    @Serializable
    data class FileEntry(val name: String, val size: Long)

    @Serializable
    data class Signer(val subject: String, val sha256: String)

    @Serializable
    data class NativeLib(val abi: String, val name: String, val size: Long, val crc: Long)

    val abis: Set<String> get() = nativeLibs.mapTo(sortedSetOf()) { it.abi }

    /** Google Play 下发的包（带 Play 的签名文件或 source stamp）。 */
    val fromPlay: Boolean get() = sourceStamp || signatureFiles.any { it.startsWith("META-INF/GOOGPLAY.") }
    val label: String get() = "$packageName $versionName ($versionCode)"
}

@Serializable
data class Manifest(
    val usesPermissions: List<String>,
    val permissions: List<String>,
    val components: List<Component>,
    /** application 下的 meta-data：名字 → 值。 */
    val metaData: Map<String, String>,
    val applicationClass: String?,
    val debuggable: Boolean,
) {
    @Serializable
    data class Component(
        /** activity / activity-alias / service / receiver / provider */
        val kind: String,
        val name: String,
        val exported: Boolean?,
        val process: String?,
        val permission: String?,
        val authorities: String?,
        val actions: List<String>,
        val categories: List<String>,
        /** intent-filter 里的 data：scheme://host/path 这类，拼成一行。 */
        val data: List<String>,
    )

    companion object {
        fun of(root: XmlElement): Manifest {
            val pkg = root.attrs["package"].orEmpty()
            fun qualify(n: String?) = when {
                n == null -> ""
                n.startsWith(".") -> pkg + n
                '.' !in n -> "$pkg.$n"
                else -> n
            }
            val app = root.child("application")
            val kinds = setOf("activity", "activity-alias", "service", "receiver", "provider")
            val components = app?.children.orEmpty().filter { it.name in kinds }.map { c ->
                val filters = c.all("intent-filter")
                Component(
                    kind = c.name, name = qualify(c.attrs["name"]), exported = c.attrs["exported"]?.toBooleanStrictOrNull(),
                    process = c.attrs["process"], permission = c.attrs["permission"], authorities = c.attrs["authorities"],
                    actions = filters.flatMap { f -> f.all("action").mapNotNull { it.attrs["name"] } }.distinct(),
                    categories = filters.flatMap { f -> f.all("category").mapNotNull { it.attrs["name"] } }.distinct(),
                    data = filters.flatMap { f ->
                        f.all("data").map { d ->
                            buildString {
                                d.attrs["scheme"]?.let { append(it).append("://") }
                                d.attrs["host"]?.let(::append)
                                (d.attrs["path"] ?: d.attrs["pathPrefix"] ?: d.attrs["pathPattern"])?.let(::append)
                                d.attrs["mimeType"]?.let { if (isNotEmpty()) append(' '); append(it) }
                            }
                        }.filter { it.isNotEmpty() }
                    }.distinct(),
                )
            }
            return Manifest(
                usesPermissions = root.all("uses-permission").mapNotNull { it.attrs["name"] }.distinct().sorted(),
                permissions = root.all("permission").mapNotNull { it.attrs["name"] }.distinct().sorted(),
                components = components,
                metaData = app?.all("meta-data").orEmpty().associate { (it.attrs["name"] ?: "") to (it.attrs["value"] ?: it.attrs["resource"] ?: "") },
                applicationClass = app?.attrs?.get("name")?.let(::qualify),
                debuggable = app?.attrs?.get("debuggable") == "true",
            )
        }
    }
}

object ApkInspector {
    private val CLASSES_DEX = Regex("classes\\d*\\.dex")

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

    private fun verifyApkSignature(file: File): ApkVerifier.Result? = try {
        ApkVerifier.Builder(file).build().verify()
    } catch (e: CancellationException) {
        throw e
    } catch (e: VirtualMachineError) {
        throw e
    } catch (_: Exception) {
        null
    }

    /** 检查一组安装包文件（[ApkSet.files]，base 在前）。 */
    fun inspect(set: ApkSet): ApkInfo {
        val base = set.files.first()
        val manifestXml = ZipFile(base).use { z -> z.getInputStream(z.getEntry("AndroidManifest.xml") ?: error("$base has no AndroidManifest.xml")).readBytes() }
        val root = BinaryXml.parse(manifestXml)
        val sdk = root.child("uses-sdk")
        val dex = ArrayList<ApkInfo.FileEntry>()
        val splitDex = ArrayList<ApkInfo.FileEntry>()
        val extraDex = ArrayList<ApkInfo.FileEntry>()
        val libs = ArrayList<ApkInfo.NativeLib>()
        var otherFiles = 0
        var otherBytes = 0L
        val sigFiles = ArrayList<String>()
        for (f in set.files) ZipFile(f).use { z ->
            for (e in z.entries()) {
                if (e.isDirectory) continue
                val n = e.name
                when {
                    f == base && n.matches(CLASSES_DEX) -> dex += ApkInfo.FileEntry(n, e.size)
                    f != base && n.matches(CLASSES_DEX) -> splitDex += ApkInfo.FileEntry("${f.name}!$n", e.size)
                    n.endsWith(".dex") -> extraDex += ApkInfo.FileEntry(if (f == base) n else "${f.name}!$n", e.size)
                    n.startsWith("lib/") && n.endsWith(".so") -> {
                        val parts = n.split('/')
                        if (parts.size >= 3) libs += ApkInfo.NativeLib(parts[1], parts.drop(2).joinToString("/"), e.size, e.crc)
                    }
                    n.startsWith("META-INF/") -> if (f == base && n.matches(Regex("META-INF/[^/]+\\.(RSA|DSA|EC|SF)"))) sigFiles += n
                    else -> { otherFiles++; otherBytes += e.size }
                }
            }
        }
        val sig = verifyApkSignature(base)
        val signers = sig?.signerCertificates.orEmpty().map { c ->
            ApkInfo.Signer(c.subjectX500Principal.name, Hex.of(MessageDigest.getInstance("SHA-256").digest(c.encoded)))
        }
        val schemes = buildList {
            if (sig?.isVerifiedUsingV1Scheme == true) add("v1")
            if (sig?.isVerifiedUsingV2Scheme == true) add("v2")
            if (sig?.isVerifiedUsingV3Scheme == true) add("v3")
            if (sig?.isVerifiedUsingV31Scheme == true) add("v3.1")
            if (sig?.isVerifiedUsingV4Scheme == true) add("v4")
        }

        // 核验所有拆分包的签名与 base.apk 一致性
        val baseSignerDigests = signers.map { it.sha256 }.toSet()
        val splitSigErrors = ArrayList<String>()
        for (split in set.files.drop(1)) {
            val splitSig = verifyApkSignature(split)
            if (splitSig == null || !splitSig.isVerified) {
                splitSigErrors += "${split.name}: 签名校验未通过"
            } else if (baseSignerDigests.isNotEmpty()) {
                val splitDigests = splitSig.signerCertificates.orEmpty().map { c ->
                    Hex.of(MessageDigest.getInstance("SHA-256").digest(c.encoded))
                }.toSet()
                if (splitDigests != baseSignerDigests) {
                    splitSigErrors += "${split.name}: 签名证书与 ${base.name} 不一致"
                }
            }
        }

        return ApkInfo(
            packageName = root.attrs["package"].orEmpty(),
            versionCode = root.attrs["versionCode"]?.toLongOrNull() ?: 0,
            versionName = root.attrs["versionName"].orEmpty(),
            minSdk = sdk?.attrs?.get("minSdkVersion")?.toIntOrNull(),
            targetSdk = sdk?.attrs?.get("targetSdkVersion")?.toIntOrNull(),
            compileSdk = root.attrs["compileSdkVersion"]?.toIntOrNull(),
            files = set.files.map { ApkInfo.FileEntry(it.name, it.length()) },
            signers = signers,
            verified = sig?.isVerified == true,
            signatureSchemes = schemes,
            sourceStamp = sig?.sourceStampInfo != null,
            signatureFiles = sigFiles.sorted(),
            manifest = Manifest.of(root),
            dex = dex.sortedWith(compareBy({ it.name.length }, { it.name })),
            extraDex = extraDex.sortedBy { it.name },
            nativeLibs = libs.sortedWith(compareBy({ it.abi }, { it.name })),
            otherFiles = otherFiles,
            otherBytes = otherBytes,
            splitDex = splitDex.sortedWith(compareBy({ it.name.substringBefore('!') }, { it.name.length }, { it.name })),
            splitSignaturesConsistent = splitSigErrors.isEmpty(),
            splitSignatureErrors = splitSigErrors,
        )
    }
}

/**
 * 一个安装包：单个 `.apk`、拆分包目录（base.apk + split_*.apk）、或打包好的 `.apks` / `.xapk` / `.apkm`（zip 里是若干 apk）。
 * [files] 第一个是 base（带清单和代码的那个）。解开的临时文件放在 [workDir]。
 */
class ApkSet private constructor(val source: File, val files: List<File>) {
    val base: File get() = files.first()

    companion object {
        private const val EDGE_SAMPLE_BYTES = 64 * 1024
        private const val CACHE_MANIFEST_NAME = ".dexadapt-cache.v3"
        private val INVALID_PATH_CHARS = setOf(34, 42, 58, 60, 62, 63, 92, 124)

        /**
         * 打开单个 `.apk`、拆分包目录（含 `bundletool` 风格的 `splits` 子目录拆分包），或打包好的 `.apks` / `.xapk` / `.apkm`。
         *
         * @param strictExtract 为 `false`（默认）时启用外层快路径校验（基于外层文件 size + 首尾 64KB + ZIP Central Directory
         * 条目 `(name, size, crc)` 摘要定位已验证缓存目录，并对磁盘成员校验长度与 CRC32，命中时跳过重复全量解压读取）；
         * 为 `true` 时始终对 ZIP 成员执行全量 SHA-256 内容寻址与完整性校验。
         */
        fun open(
            path: File,
            workDir: File = File(System.getProperty("java.io.tmpdir"), "dexadapt-apks"),
            strictExtract: Boolean = false,
        ): ApkSet {
            if (path.isDirectory) {
                val apks = collectDirectoryApks(path)
                require(apks.isNotEmpty()) { "$path 里没有 apk" }
                return ApkSet(path, order(apks))
            }
            return ZipFile(path).use { zip ->
                if (zip.getEntry("AndroidManifest.xml") != null) {
                    return@use ApkSet(path, listOf(path))
                }
                val entries = zip.entries().asSequence()
                    .filter { !it.isDirectory && it.name.endsWith(".apk", ignoreCase = true) }
                    .toList()
                if (entries.isEmpty()) {
                    ApkSet(path, listOf(path))
                } else {
                    ApkSet(path, order(extract(path, zip, entries, workDir, strictExtract)))
                }
            }
        }

        /** 递归收集目录内的 `.apk` 文件（支持根目录及 `splits` 等子目录，跳过符号链接防越界）。 */
        private fun collectDirectoryApks(root: File): List<File> {
            val rootPath = root.toPath().toAbsolutePath().normalize()
            val out = ArrayList<File>()
            fun walk(dir: Path, depth: Int) {
                if (depth > 4 || !Files.isDirectory(dir, NOFOLLOW_LINKS)) return
                Files.list(dir).use { stream ->
                    val children = stream.sorted().toList()
                    for (child in children) {
                        if (Files.isSymbolicLink(child)) continue
                        if (Files.isRegularFile(child, NOFOLLOW_LINKS)) {
                            val name = child.fileName?.toString().orEmpty()
                            if (name.endsWith(".apk", ignoreCase = true)) {
                                out += child.toFile()
                            }
                        } else if (Files.isDirectory(child, NOFOLLOW_LINKS)) {
                            walk(child, depth + 1)
                        }
                    }
                }
            }
            walk(rootPath, 0)
            return out
        }

        private data class Member(val entry: ZipEntry, val digest: String, val actualSize: Long)

        private data class ExtractStats(val size: Long, val crc: Long, val sha256: String)

        /** 校验压缩包内的拆分 APK 条目路径：允许合法相对子路径（如 `splits/base-master.apk`），严拒越界、反斜杠、控制字符与重名/大小写冲突。 */
        private fun validateArchiveEntries(entries: List<ZipEntry>) {
            val normalizedPaths = HashSet<String>(entries.size * 2)
            val leafNames = HashSet<String>(entries.size * 2)
            for (e in entries) {
                val raw = e.name
                require(raw.isNotEmpty() && !raw.startsWith('/') && !raw.endsWith('/')) { "拆包 APK 文件名无效：$raw" }
                require(raw.none { it.code in 0..31 || it.code in INVALID_PATH_CHARS }) { "拆包 APK 文件名无效：$raw" }
                val segments = raw.split('/')
                for (seg in segments) {
                    require(seg.isNotEmpty() && seg != "." && seg != ".." && !seg.endsWith(' ') && !seg.endsWith('.')) {
                        "拆包 APK 路径段无效：$raw"
                    }
                }
                require(normalizedPaths.add(raw.lowercase(Locale.ROOT))) { "拆包包含重名 APK：$raw" }
                val leaf = segments.last().lowercase(Locale.ROOT)
                require(leafNames.add(leaf)) { "拆包包含重名 APK：$raw" }
            }
        }

        private fun extract(
            archive: File,
            zip: ZipFile,
            entries: List<ZipEntry>,
            workDir: File,
            strictExtract: Boolean,
        ): List<File> {
            validateArchiveEntries(entries)
            val sortedEntries = entries.sortedBy { it.name }
            val canFastPath = !strictExtract && sortedEntries.all { it.size >= 0L && it.crc >= 0L }
            return if (canFastPath) {
                extractFastPath(archive, zip, sortedEntries, workDir)
            } else {
                extractStrict(zip, sortedEntries, workDir)
            }
        }

        /**
         * 快路径提取：按外层压缩包 size + 首尾 64KB + Central Directory 各成员 `(name, size, crc)` 定位缓存目录；
         * 对每个磁盘成员核对常规文件属性、长度与 CRC32，完整命中时零重复解压；任意成员缺失或损坏时精准修复。
         */
        private fun extractFastPath(
            archive: File,
            zip: ZipFile,
            entries: List<ZipEntry>,
            workDir: File,
        ): List<File> {
            val fastKey = outerFastKey(archive, entries)
            val baseDir = workDir.toPath().toAbsolutePath().normalize().resolve("splits-v3-$fastKey")
            ensureSafeDirectory(baseDir)
            var repairedAny = false
            val files = entries.map { entry ->
                val target = resolveSafeTarget(baseDir, entry.name)
                val valid = Files.isRegularFile(target, NOFOLLOW_LINKS) &&
                    Files.size(target) == entry.size &&
                    crc32OfFile(target) == entry.crc
                if (!valid) {
                    repairedAny = true
                    val parent = target.parent ?: baseDir
                    ensureSafeDirectoryTree(baseDir, parent)
                    val temp = Files.createTempFile(parent, "extract-", ".tmp")
                    try {
                        val stats = zip.getInputStream(entry).use { input ->
                            Files.newOutputStream(temp).use { output -> streamWithStats(input, output) }
                        }
                        require(stats.size == entry.size && stats.crc == entry.crc) {
                            "拆包内容校验失败：${entry.name}"
                        }
                        AtomicFiles.moveReplace(temp, target)
                    } finally {
                        val _ = Files.deleteIfExists(temp)
                    }
                }
                target.toFile()
            }
            val manifest = baseDir.resolve(CACHE_MANIFEST_NAME)
            if (repairedAny || !Files.isRegularFile(manifest, NOFOLLOW_LINKS)) {
                val manifestText = buildString {
                    appendLine("fast-key=$fastKey")
                    for (e in entries) {
                        appendLine("${e.name}\t${e.size}\t${e.crc}")
                    }
                }
                AtomicFiles.writeText(manifest, manifestText)
            }
            return files
        }

        /** 严格提取模式：全量流式计算所有 ZIP 成员 SHA-256 并按内容指纹落盘校验。 */
        private fun extractStrict(zip: ZipFile, entries: List<ZipEntry>, workDir: File): List<File> {
            val members = entries.map { e ->
                val stats = zip.getInputStream(e).use { streamWithStats(it, null) }
                Member(e, stats.sha256, stats.size)
            }
            val identity = MessageDigest.getInstance("SHA-256")
            for (m in members) {
                identity.update(m.entry.name.toByteArray(Charsets.UTF_8))
                identity.update(0.toByte())
                identity.update(m.digest.toByteArray(Charsets.UTF_8))
                identity.update(0.toByte())
            }
            val dir = workDir.toPath().toAbsolutePath().normalize().resolve("splits-v2-" + Hex.of(identity.digest()))
            ensureSafeDirectory(dir)
            return members.map { m ->
                val target = resolveSafeTarget(dir, m.entry.name)
                val valid = Files.isRegularFile(target, NOFOLLOW_LINKS) &&
                    Files.size(target) == m.actualSize &&
                    Files.newInputStream(target).use { streamWithStats(it, null).sha256 } == m.digest
                if (!valid) {
                    val parent = target.parent ?: dir
                    ensureSafeDirectoryTree(dir, parent)
                    val temp = Files.createTempFile(parent, "extract-", ".tmp")
                    try {
                        val actual = zip.getInputStream(m.entry).use { input ->
                            Files.newOutputStream(temp).use { output -> streamWithStats(input, output) }
                        }
                        require(actual.sha256 == m.digest && actual.size == m.actualSize) {
                            "拆包内容校验失败：${m.entry.name}"
                        }
                        AtomicFiles.moveReplace(temp, target)
                    } finally {
                        val _ = Files.deleteIfExists(temp)
                    }
                }
                target.toFile()
            }
        }

        /** 计算外层归档快路径摘要：文件总长度 + 首尾各 64KB 字节 + ZIP Central Directory 各条目元信息。 */
        private fun outerFastKey(archive: File, entries: List<ZipEntry>): String {
            val sha = MessageDigest.getInstance("SHA-256")
            sha.update("dexadapt-splits-fast-v1\n".toByteArray(Charsets.UTF_8))
            val lenBuf = ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN)
            FileChannel.open(archive.toPath(), StandardOpenOption.READ).use { ch ->
                val size = ch.size()
                lenBuf.clear()
                lenBuf.putLong(size)
                sha.update(lenBuf.array())
                val headLen = minOf(size, EDGE_SAMPLE_BYTES.toLong()).toInt()
                if (headLen > 0) {
                    sha.update(readChannelSlice(ch, 0L, headLen))
                }
                val tailLen = minOf(size, EDGE_SAMPLE_BYTES.toLong()).toInt()
                if (tailLen > 0) {
                    val tailOff = (size - tailLen).coerceAtLeast(0L)
                    sha.update(readChannelSlice(ch, tailOff, tailLen))
                }
            }
            val metaBuf = ByteBuffer.allocate(28).order(ByteOrder.LITTLE_ENDIAN)
            for (e in entries) {
                sha.update(e.name.toByteArray(Charsets.UTF_8))
                sha.update(0.toByte())
                metaBuf.clear()
                metaBuf.putLong(e.size)
                metaBuf.putLong(e.compressedSize)
                metaBuf.putLong(e.crc)
                metaBuf.putInt(e.method)
                sha.update(metaBuf.array())
            }
            return Hex.of(sha.digest())
        }

        private fun readChannelSlice(ch: FileChannel, offset: Long, length: Int): ByteArray {
            val out = ByteArray(length)
            val buf = ByteBuffer.wrap(out)
            val _ = ch.position(offset)
            var total = 0
            while (total < length) {
                val n = ch.read(buf)
                if (n < 0) break
                total += n
            }
            return if (total == length) out else out.copyOf(total)
        }

        private fun ensureSafeDirectory(dir: Path) {
            val _ = Files.createDirectories(dir)
            require(Files.isDirectory(dir, NOFOLLOW_LINKS) && !Files.isSymbolicLink(dir)) { "拆包缓存目录无效：$dir" }
        }

        private fun ensureSafeDirectoryTree(root: Path, dir: Path) {
            val normalizedRoot = root.toAbsolutePath().normalize()
            val normalizedDir = dir.toAbsolutePath().normalize()
            require(normalizedDir.startsWith(normalizedRoot)) { "拆包目标目录越界：$dir" }
            val _ = Files.createDirectories(normalizedDir)
            var cur: Path? = normalizedDir
            while (cur != null && cur.startsWith(normalizedRoot)) {
                require(Files.isDirectory(cur, NOFOLLOW_LINKS) && !Files.isSymbolicLink(cur)) {
                    "拆包目录包含非法符号链接：$cur"
                }
                if (cur == normalizedRoot) break
                cur = cur.parent
            }
        }

        private fun resolveSafeTarget(baseDir: Path, entryName: String): Path {
            val normalizedBase = baseDir.toAbsolutePath().normalize()
            val target = normalizedBase.resolve(entryName).normalize()
            require(target.startsWith(normalizedBase) && target != normalizedBase) { "拆包目标路径越界：$entryName" }
            require(!Files.isSymbolicLink(target)) { "拆包目标为符号链接：$target" }
            return target
        }

        private fun crc32OfFile(path: Path): Long {
            val crc = CRC32()
            val buffer = ByteArray(64 * 1024)
            Files.newInputStream(path).use { input ->
                while (true) {
                    val n = input.read(buffer)
                    if (n < 0) break
                    crc.update(buffer, 0, n)
                }
            }
            return crc.value
        }

        private fun streamWithStats(input: InputStream, output: OutputStream?): ExtractStats {
            val sha = MessageDigest.getInstance("SHA-256")
            val crc = CRC32()
            val buffer = ByteArray(64 * 1024)
            var total = 0L
            while (true) {
                val size = input.read(buffer)
                if (size < 0) break
                sha.update(buffer, 0, size)
                crc.update(buffer, 0, size)
                output?.write(buffer, 0, size)
                total += size
            }
            return ExtractStats(total, crc.value, Hex.of(sha.digest()))
        }

        private fun hasZipEntry(file: File, entryName: String): Boolean {
            if (!file.isFile) return false
            return try {
                ZipFile(file).use { it.getEntry(entryName) != null }
            } catch (e: CancellationException) {
                throw e
            } catch (e: VirtualMachineError) {
                throw e
            } catch (_: Exception) {
                false
            }
        }

        /** base 在前：优先 `base.apk` / `base-master.apk`，其次带清单与 DEX 的包，再其次带 DEX 或清单的包；其余按名字排。 */
        private fun order(apks: List<File>): List<File> {
            val base = apks.firstOrNull { it.name == "base.apk" }
                ?: apks.firstOrNull { it.name == "base-master.apk" }
                ?: apks.firstOrNull { hasZipEntry(it, "AndroidManifest.xml") && ApkInspector.hasDex(it) }
                ?: apks.firstOrNull { ApkInspector.hasDex(it) }
                ?: apks.firstOrNull { hasZipEntry(it, "AndroidManifest.xml") }
                ?: apks.first()
            return listOf(base) + apks.filter { it != base }.sortedWith(compareBy({ it.name }, { it.path }))
        }
    }
}
