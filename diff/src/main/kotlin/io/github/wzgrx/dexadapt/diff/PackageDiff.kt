package io.github.wzgrx.dexadapt.diff

import io.github.wzgrx.dexadapt.apk.ApkInfo
import io.github.wzgrx.dexadapt.apk.Manifest
import kotlinx.serialization.Serializable

/** 增删改的一组名字。 */
@Serializable
data class Delta(val added: List<String> = emptyList(), val removed: List<String> = emptyList(), val changed: List<String> = emptyList()) {
    val empty: Boolean get() = added.isEmpty() && removed.isEmpty() && changed.isEmpty()

    companion object {
        fun of(old: Collection<String>, new: Collection<String>): Delta {
            val o = old.toSet()
            val n = new.toSet()
            return Delta((n - o).sorted(), (o - n).sorted())
        }
    }
}

/** 两个安装包签名证书的比较状态。 */
@Serializable
enum class SignerStatus {
    /** 两侧均获取到签名证书，且证书指纹集合一致。 */
    SAME,
    /** 两侧均获取到签名证书，但证书指纹集合不一致（换签或重签）。 */
    DIFFERENT,
    /** 至少一侧缺少签名证书证据，无法判定是否相同。 */
    UNKNOWN,
}

/** 包和清单这一层的差异（不看代码）。 */
@Serializable
data class PackageDiff(
    val old: String,
    val new: String,
    /** 版本号、SDK 等字段的变化：字段 → “旧 → 新”。 */
    val fields: Map<String, String>,
    /** 签名证书是否确认相同；仅当两侧均存在签名证书且指纹集合一致时为 true。 */
    val sameSigner: Boolean,
    val signatureFiles: Delta,
    val files: Delta,
    val dexCount: Pair<Int, Int>,
    val dexBytes: Pair<Long, Long>,
    val extraDex: Delta,
    /** 原生库：`abi/名字`；改了的是大小或 CRC 变了。 */
    val nativeLibs: Delta,
    val usesPermissions: Delta,
    val permissions: Delta,
    /** 组件：`kind 名字`；改了的写明哪里变（导出、进程、权限、intent-filter）。 */
    val components: Delta,
    /** 外部能唤起的 scheme://host。 */
    val deepLinks: Delta,
    val metaData: Delta,
    /** 签名证书比较的三态结论（带默认值以兼容历史 JSON）。 */
    val signerStatus: SignerStatus = if (sameSigner) SignerStatus.SAME else SignerStatus.DIFFERENT,
    /** 旧版/新版签名校验状态（均为可空默认值以兼容历史 JSON）。 */
    val verifiedOld: Boolean? = null,
    val verifiedNew: Boolean? = null,
    /** 拆分包内根目录 `classes*.dex` 数量（旧版 / 新版）。 */
    val splitDexOld: Int = 0,
    val splitDexNew: Int = 0,
    /** 拆分包签名校验失败或与 base 证书不一致的诊断列表。 */
    val splitSignatureIssues: List<String> = emptyList(),
) {
    companion object {
        fun of(a: ApkInfo, b: ApkInfo): PackageDiff {
            val fields = LinkedHashMap<String, String>()
            fun field(name: String, x: Any?, y: Any?) { if (x != y) fields[name] = "$x → $y" }
            field("包名", a.packageName, b.packageName)
            field("versionCode", a.versionCode, b.versionCode)
            field("versionName", a.versionName, b.versionName)
            field("minSdk", a.minSdk, b.minSdk)
            field("targetSdk", a.targetSdk, b.targetSdk)
            field("compileSdk", a.compileSdk, b.compileSdk)
            field("签名方案", a.signatureSchemes.joinToString(), b.signatureSchemes.joinToString())
            field("签名校验", a.verified, b.verified)
            field("Application", a.manifest.applicationClass, b.manifest.applicationClass)
            field("debuggable", a.manifest.debuggable, b.manifest.debuggable)
            field("ABI", a.abis.joinToString(), b.abis.joinToString())
            fun libs(i: ApkInfo) = i.nativeLibs.associate { "${it.abi}/${it.name}" to "${it.size}:${it.crc}" }
            val la = libs(a)
            val lb = libs(b)
            fun comps(m: Manifest) = m.components.associateBy { "${it.kind} ${it.name}" }
            val ca = comps(a.manifest)
            val cb = comps(b.manifest)
            val changedComponents = ca.keys.intersect(cb.keys).sorted().mapNotNull { k ->
                val x = ca.getValue(k)
                val y = cb.getValue(k)
                val what = buildList {
                    if (x.exported != y.exported) add("导出 ${x.exported} → ${y.exported}")
                    if (x.process != y.process) add("进程 ${x.process} → ${y.process}")
                    if (x.permission != y.permission) add("权限 ${x.permission} → ${y.permission}")
                    if (x.actions.toSet() != y.actions.toSet() || x.data.toSet() != y.data.toSet()) add("intent-filter 变了")
                }
                if (what.isEmpty()) null else "$k：${what.joinToString("，")}"
            }
            fun links(m: Manifest) = m.components.flatMap { it.data.filter { d -> "://" in d } }
            val oldSigners = a.signers.map { it.sha256 }.toSet()
            val newSigners = b.signers.map { it.sha256 }.toSet()
            val signerStatus = when {
                oldSigners.isEmpty() || newSigners.isEmpty() -> SignerStatus.UNKNOWN
                oldSigners == newSigners -> SignerStatus.SAME
                else -> SignerStatus.DIFFERENT
            }
            val splitIssues = buildList {
                if (!a.splitSignaturesConsistent || a.splitSignatureErrors.isNotEmpty()) {
                    if (a.splitSignatureErrors.isNotEmpty()) {
                        a.splitSignatureErrors.forEach { add("旧版：$it") }
                    } else {
                        add("旧版：拆分包签名不一致")
                    }
                }
                if (!b.splitSignaturesConsistent || b.splitSignatureErrors.isNotEmpty()) {
                    if (b.splitSignatureErrors.isNotEmpty()) {
                        b.splitSignatureErrors.forEach { add("新版：$it") }
                    } else {
                        add("新版：拆分包签名不一致")
                    }
                }
            }
            return PackageDiff(
                old = a.label,
                new = b.label,
                fields = fields,
                sameSigner = signerStatus == SignerStatus.SAME,
                signatureFiles = Delta.of(a.signatureFiles, b.signatureFiles),
                files = Delta.of(a.files.map { it.name }, b.files.map { it.name }),
                dexCount = a.dex.size to b.dex.size,
                dexBytes = a.dex.sumOf { it.size } to b.dex.sumOf { it.size },
                extraDex = Delta.of(a.extraDex.map { it.name }, b.extraDex.map { it.name }),
                nativeLibs = Delta.of(la.keys, lb.keys).copy(changed = la.keys.intersect(lb.keys).filter { la[it] != lb[it] }.sorted()),
                usesPermissions = Delta.of(a.manifest.usesPermissions, b.manifest.usesPermissions),
                permissions = Delta.of(a.manifest.permissions, b.manifest.permissions),
                components = Delta.of(ca.keys, cb.keys).copy(changed = changedComponents),
                deepLinks = Delta.of(links(a.manifest), links(b.manifest)),
                metaData = Delta.of(a.manifest.metaData.map { "${it.key}=${it.value}" }, b.manifest.metaData.map { "${it.key}=${it.value}" }),
                signerStatus = signerStatus,
                verifiedOld = a.verified,
                verifiedNew = b.verified,
                splitDexOld = a.splitDex.size,
                splitDexNew = b.splitDex.size,
                splitSignatureIssues = splitIssues,
            )
        }
    }
}
