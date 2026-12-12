package io.github.wzgrx.dexadapt.apk

import com.android.apksig.ApkVerifier
import io.github.wzgrx.dexadapt.Hex
import kotlinx.serialization.Serializable
import java.io.File
import java.io.InputStream
import java.io.OutputStream
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.StandardCopyOption
import java.security.MessageDigest
import java.util.Locale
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
        val sig = runCatching { ApkVerifier.Builder(base).build().verify() }.getOrNull()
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
            val splitSig = runCatching { ApkVerifier.Builder(split).build().verify() }.getOrNull()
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
        fun open(path: File, workDir: File = File(System.getProperty("java.io.tmpdir"), "dexadapt-apks")): ApkSet {
            if (path.isDirectory) {
                val apks = path.listFiles { f -> f.isFile && f.name.endsWith(".apk") }.orEmpty().toList()
                require(apks.isNotEmpty()) { "$path 里没有 apk" }
                return ApkSet(path, order(apks))
            }
            return ZipFile(path).use { zip ->
                val entries = zip.entries().asSequence().filter {
                    !it.isDirectory && it.name.endsWith(".apk") && '/' !in it.name
                }.toList()
                if (zip.getEntry("AndroidManifest.xml") != null || entries.isEmpty()) {
                    ApkSet(path, listOf(path))
                } else {
                    ApkSet(path, order(extract(zip, entries, workDir)))
                }
            }
        }

        private data class Member(val entry: ZipEntry, val digest: String)

        private fun extract(zip: ZipFile, entries: List<ZipEntry>, workDir: File): List<File> {
            require(entries.all { e -> e.name.none { it.code in 0..31 || it.code in listOf(34, 42, 58, 60, 62, 63, 92, 124) } }) { "拆包 APK 文件名无效" }
            require(entries.map { it.name.lowercase(Locale.ROOT) }.distinct().size == entries.size) { "拆包包含重名 APK" }
            val members = entries.map { e -> Member(e, zip.getInputStream(e).use { digest(it) }) }
            val identity = MessageDigest.getInstance("SHA-256")
            for (m in members) {
                identity.update(m.entry.name.toByteArray(Charsets.UTF_8))
                identity.update(0.toByte())
                identity.update(m.digest.toByteArray(Charsets.UTF_8))
                identity.update(0.toByte())
            }
            val dir = workDir.toPath().resolve("splits-v2-" + Hex.of(identity.digest()))
            Files.createDirectories(dir)
            require(Files.isDirectory(dir, NOFOLLOW_LINKS)) { "拆包缓存目录无效" }
            return members.map { m ->
                val target = dir.resolve(m.entry.name)
                val valid = Files.isRegularFile(target, NOFOLLOW_LINKS) && Files.size(target) == m.entry.size &&
                    Files.newInputStream(target).use { digest(it) } == m.digest
                if (!valid) {
                    val temp = Files.createTempFile(dir, "extract-", ".tmp")
                    try {
                        val actual = zip.getInputStream(m.entry).use { input ->
                            Files.newOutputStream(temp).use { output -> digest(input, output) }
                        }
                        require(actual == m.digest && Files.size(temp) == m.entry.size) { "拆包内容校验失败：${m.entry.name}" }
                        Files.move(temp, target, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
                    } finally {
                        Files.deleteIfExists(temp)
                    }
                }
                target.toFile()
            }
        }

        private fun digest(input: InputStream, output: OutputStream? = null): String {
            val sha = MessageDigest.getInstance("SHA-256")
            val buffer = ByteArray(64 * 1024)
            while (true) {
                val size = input.read(buffer)
                if (size < 0) break
                sha.update(buffer, 0, size)
                output?.write(buffer, 0, size)
            }
            return Hex.of(sha.digest())
        }

        /** base 在前：名字叫 base.apk 的，或者带代码（classes.dex）的那个；其余按名字排。 */
        private fun order(apks: List<File>): List<File> {
            val base = apks.firstOrNull { it.name == "base.apk" }
                ?: apks.firstOrNull { f -> ZipFile(f).use { it.getEntry("classes.dex") != null } }
                ?: apks.first()
            return listOf(base) + apks.filter { it != base }.sortedBy { it.name }
        }
    }
}
