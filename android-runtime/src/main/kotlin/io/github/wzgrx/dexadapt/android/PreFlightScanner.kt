package io.github.wzgrx.dexadapt.android

import io.github.wzgrx.dexadapt.Catalog
import io.github.wzgrx.dexadapt.Hex
import io.github.wzgrx.dexadapt.SymbolTable
import io.github.wzgrx.dexadapt.apk.ApkLiteInspector
import io.github.wzgrx.dexadapt.audit.AuditEngine
import io.github.wzgrx.dexadapt.audit.AuditPolicy
import io.github.wzgrx.dexadapt.audit.AuditVerdict
import io.github.wzgrx.dexadapt.audit.BuildAuditReport
import io.github.wzgrx.dexadapt.resolve.DexDigest
import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.security.MessageDigest
import java.util.zip.ZipFile

/**
 * 只读升级预检沙箱（APK / Split-APK 聚类预检 + 防 ZIP 炸弹有界 `codeSnapshot` + 三档升级判定）：
 * - 在用户真正覆盖安装新版宿主前，对未安装的单个 `.apk` 或 Split-APK 目录执行只读聚类核验；
 * - 严格限制 APK 数量（[MAX_APKS]）、DEX 文件数（[MAX_DEX_FILES]）与解压总字节（[MAX_DEX_BYTES]），
 *   并在流式读 DEX 时逐块校验未超读且与条目声明尺寸完全一致（`n <= left && left == 0L`），彻底防范 ZIP 炸弹；
 * - 结合 `:core` 的 [AuditEngine] 输出三档升级结论：[AuditVerdict.SAFE_UPGRADE]、[AuditVerdict.PARTIAL_DEGRADE]、[AuditVerdict.HOLD_UPGRADE]。
 */
object PreFlightScanner {
    const val MAX_APKS: Int = 256
    const val MAX_DEX_FILES: Int = 512
    const val MAX_DEX_BYTES: Long = 1L shl 30 // 1 GiB

    private val CLASSES_DEX = Regex("classes\\d*\\.dex")

    /** 单个 APK 归档基础元数据（在 Android 上可由 `PackageManager.getPackageArchiveInfo` 填充）。 */
    data class ArchiveIdentity(
        val file: File,
        val packageName: String,
        val versionCode: Long,
        val versionName: String = versionCode.toString(),
        val isSplit: Boolean = false,
    )

    /** 单个 DEX 条目的只读流式核验摘要。 */
    data class DexEntryDigest(
        val apkName: String,
        val entryName: String,
        val sizeBytes: Long,
        val sha256: String,
    )

    /** 有界防 ZIP 炸弹的只读代码快照。 */
    data class CodeSnapshot(
        val orderedFiles: List<File>,
        val codeFiles: List<File>,
        val dexEntries: List<DexEntryDigest>,
        val totalDexBytes: Long,
        val dexSha256: String,
    )

    /** 升级预检综合结论。 */
    data class PreFlightReport(
        val verdict: AuditVerdict,
        val summary: String,
        val snapshot: CodeSnapshot,
        val audit: BuildAuditReport,
    )

    /**
     * 对一组待检 APK 执行只读整簇校验并按类加载顺序排列（`base.apk` 在前，其余拆分包按名称稳定排序）：
     * - 拒绝空列表、超量 APK、符号链接或不存在路径；
     * - 当提供 [inspectArchive] 时，强制核验整簇所有 APK 属于同一 `packageName`（若指定 [expectedPackageName] 则必须匹配）与同一 `versionCode`，
     *   防止目录中混入无关 APK 或不同版本拆包。
     */
    fun orderedCluster(
        apks: List<File>,
        expectedPackageName: String? = null,
        maxApks: Int = MAX_APKS,
        inspectArchive: ((File) -> ArchiveIdentity?)? = null,
    ): List<File> {
        require(apks.isNotEmpty()) { "预检 APK 列表为空" }
        require(apks.size <= maxApks) { "APK 数量 ${apks.size} 超过上限 $maxApks" }
        val unique = LinkedHashMap<String, File>()
        for (file in apks) {
            val path = file.toPath()
            if (Files.isSymbolicLink(path)) throw SecurityException("拒绝预检符号链接 APK：${file.path}")
            if (!file.isFile) throw IOException("预检文件不存在或不是常规文件：${file.path}")
            val canonical = try {
                file.canonicalPath
            } catch (_: IOException) {
                file.absolutePath
            }
            unique.putIfAbsent(canonical, file)
        }
        val files = unique.values.toList()
        var baseFromMeta: File? = null
        if (inspectArchive != null) {
            var clusterPkg = expectedPackageName?.takeIf { it.isNotBlank() }
            var clusterVersion: Long? = null
            for (file in files) {
                val meta = inspectArchive(file) ?: throw IOException("无法解析 APK 归档清单：${file.name}")
                if (meta.packageName.isBlank()) throw IOException("APK 缺少 packageName：${file.name}")
                if (clusterPkg == null) {
                    clusterPkg = meta.packageName
                } else if (meta.packageName != clusterPkg) {
                    throw SecurityException("拆包聚类混入不同包名：期望 $clusterPkg，${file.name} 为 ${meta.packageName}")
                }
                if (clusterVersion == null) {
                    clusterVersion = meta.versionCode
                } else if (meta.versionCode != clusterVersion) {
                    throw SecurityException("拆包聚类混入不同版本号：期望 $clusterVersion，${file.name} 为 ${meta.versionCode}")
                }
                if (!meta.isSplit && baseFromMeta == null) {
                    baseFromMeta = file
                }
            }
        }
        val base = baseFromMeta
            ?: files.firstOrNull { it.name.equals("base.apk", ignoreCase = true) }
            ?: files.firstOrNull { it.name.equals("base-master.apk", ignoreCase = true) }
            ?: files.firstOrNull { ApkLiteInspector.isBaseApk(it) && hasClassesDex(it) }
            ?: files.firstOrNull { ApkLiteInspector.isBaseApk(it) }
            ?: files.firstOrNull { hasClassesDex(it) }
            ?: files.first()
        return listOf(base) + files.filter { it !== base }.sortedBy { it.name }
    }

    /**
     * 只读流式构建有界防 ZIP 炸弹的 [CodeSnapshot]：
     * - 校验 `classes*.dex` 总数不超过 [maxDexFiles]、总字节数不超过 [maxDexBytes]；
     * - 逐块读取时强制校验 `n <= left` 与流结束时 `left == 0L`，发现压缩包声明长度与实际解压流不符立即阻断；
     * - 计算出的 [CodeSnapshot.dexSha256] 与 `:core` 的 [DexDigest.of] / [DexDigest.combine] 算法 100% 一致。
     */
    fun codeSnapshot(
        orderedApks: List<File>,
        maxApks: Int = MAX_APKS,
        maxDexFiles: Int = MAX_DEX_FILES,
        maxDexBytes: Long = MAX_DEX_BYTES,
    ): CodeSnapshot {
        require(orderedApks.isNotEmpty()) { "APK 列表为空" }
        require(orderedApks.size <= maxApks) { "APK 数量 ${orderedApks.size} 超过上限 $maxApks" }
        val dexEntries = ArrayList<DexEntryDigest>()
        val codeFiles = ArrayList<File>()
        val apkDigests = ArrayList<String>()
        var totalDexCount = 0
        var totalDexBytes = 0L
        val buf = ByteArray(64 * 1024)

        for (apk in orderedApks) {
            if (Files.isSymbolicLink(apk.toPath())) throw SecurityException("拒绝读取符号链接：${apk.path}")
            ZipFile(apk).use { zip ->
                val entries = zip.entries().asSequence()
                    .filter { !it.isDirectory && it.name.matches(CLASSES_DEX) }
                    .sortedWith(compareBy({ it.name.length }, { it.name }))
                    .toList()
                if (entries.isEmpty()) return@use

                val apkMd = MessageDigest.getInstance("SHA-256")
                for (entry in entries) {
                    totalDexCount++
                    if (totalDexCount > maxDexFiles) {
                        throw SecurityException("DEX 条目总数超过安全上限 $maxDexFiles")
                    }
                    val declared = entry.size
                    if (declared < 0L) {
                        throw SecurityException("拒绝未知声明尺寸的 DEX 条目（防 ZIP 炸弹）：${apk.name}!${entry.name}")
                    }
                    if (declared > maxDexBytes - totalDexBytes) {
                        throw SecurityException("DEX 解压总字节超过安全上限 $maxDexBytes")
                    }
                    val entryMd = MessageDigest.getInstance("SHA-256")
                    var left = declared
                    zip.getInputStream(entry).use { input ->
                        while (true) {
                            val n = input.read(buf)
                            if (n < 0) break
                            if (n.toLong() > left) {
                                throw SecurityException("检测到 ZIP 炸弹超读：${apk.name}!${entry.name} 实际解压字节超出声明值 $declared")
                            }
                            entryMd.update(buf, 0, n)
                            apkMd.update(buf, 0, n)
                            left -= n.toLong()
                        }
                    }
                    if (left != 0L) {
                        throw SecurityException("DEX 条目解压尺寸与声明值不一致：${apk.name}!${entry.name} 剩余 $left 字节")
                    }
                    totalDexBytes += declared
                    dexEntries += DexEntryDigest(
                        apkName = apk.name,
                        entryName = entry.name,
                        sizeBytes = declared,
                        sha256 = Hex.of(entryMd.digest()),
                    )
                }
                codeFiles += apk
                apkDigests += Hex.of(apkMd.digest())
            }
        }
        require(apkDigests.isNotEmpty()) { "待预检安装包不含任何 classes*.dex 代码" }
        val combined = DexDigest.combine(apkDigests)
        return CodeSnapshot(
            orderedFiles = orderedApks.toList(),
            codeFiles = codeFiles,
            dexEntries = dexEntries,
            totalDexBytes = totalDexBytes,
            dexSha256 = combined,
        )
    }

    /**
     * 执行完整只读升级预检：聚类校验 → 有界 `codeSnapshot` → 调用 [scan] 产表 → [AuditEngine.evaluateBuild] 输出三档裁决。
     */
    fun preFlight(
        apks: List<File>,
        catalog: Catalog,
        label: String,
        buildId: String,
        channel: String,
        packageName: String,
        versionName: String,
        policy: AuditPolicy = AuditPolicy(),
        inspectArchive: ((File) -> ArchiveIdentity?)? = null,
        scan: (CodeSnapshot) -> SymbolTable,
    ): PreFlightReport {
        val started = System.nanoTime()
        val ordered = orderedCluster(apks, expectedPackageName = packageName.takeIf { it.isNotBlank() }, inspectArchive = inspectArchive)
        val snapshot = codeSnapshot(ordered)
        val table = scan(snapshot)
        require(table.dexSha256.equals(snapshot.dexSha256, ignoreCase = true)) {
            "预检扫描产出的 dexSha256(${table.dexSha256}) 与快照(${snapshot.dexSha256})不一致"
        }
        val elapsedMs = (System.nanoTime() - started) / 1_000_000L
        val audit = AuditEngine.evaluateBuild(
            catalog = catalog,
            table = table,
            label = label,
            buildId = buildId,
            channel = channel,
            packageName = packageName,
            versionName = versionName,
            policy = policy,
            elapsedMs = elapsedMs,
        )
        return PreFlightReport(
            verdict = audit.verdict,
            summary = audit.verdictReason,
            snapshot = snapshot,
            audit = audit,
        )
    }

    private fun hasClassesDex(apk: File): Boolean = try {
        ZipFile(apk).use { zip -> zip.entries().asSequence().any { !it.isDirectory && it.name.matches(CLASSES_DEX) } }
    } catch (_: IOException) {
        false
    }
}
