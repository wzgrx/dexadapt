package io.github.wzgrx.dexadapt.cli

import io.github.wzgrx.dexadapt.Resolved
import io.github.wzgrx.dexadapt.SymbolTable
import io.github.wzgrx.dexadapt.apk.ApkInfo
import kotlinx.serialization.Serializable
import java.util.Locale

/** 扁平的名字表：符号 id → 位置（类名 / `类#方法(参数)返回` / `类#字段:类型`），给按名字表工作的模块用。 */
@Serializable
data class NameTable @JvmOverloads constructor(
    val versionCode: Long,
    val dexSha256: String,
    val names: Map<String, String>,
    val missing: List<String>,
    val multiNames: Map<String, List<String>> = emptyMap(),
    val notApplicable: List<String> = emptyList(),
) {
    companion object {
        private fun formatResolved(r: Resolved): String = when (r) {
            is Resolved.Class -> r.name
            is Resolved.Method -> "${r.owner}#${r.name}(${r.params.joinToString(",")})${r.returns}"
            is Resolved.Field -> "${r.owner}#${r.name}:${r.type}"
        }

        fun of(t: SymbolTable) = NameTable(
            versionCode = t.versionCode,
            dexSha256 = t.dexSha256,
            names = t.entries.mapValues { (_, r) -> formatResolved(r) }.toSortedMap(),
            missing = t.missing.keys.sorted(),
            multiNames = t.multiEntries.mapValues { (_, list) -> list.map(::formatResolved) }.toSortedMap(),
            notApplicable = t.notApplicable.sorted(),
        )
    }
}

object Report {
    fun size(bytes: Long): String = when {
        bytes >= 1L shl 20 -> String.format(Locale.US, "%.1f MB", bytes / 1048576.0)
        bytes >= 1L shl 10 -> String.format(Locale.US, "%.1f KB", bytes / 1024.0)
        else -> "$bytes B"
    }

    /** 转义 Markdown 表格单元格与单行文本中的竖线、换行及 HTML 尖括号，防止破坏表格结构。 */
    internal fun mdCell(text: String): String = text
        .replace("\r\n", " ")
        .replace('\r', ' ')
        .replace('\n', ' ')
        .replace("|", "\\|")
        .replace("<", "&lt;")
        .replace(">", "&gt;")

    internal fun mdCode(text: String): String {
        val clean = text.replace("\r\n", " ").replace('\r', ' ').replace('\n', ' ').replace("|", "\\|")
        var fence = "`"
        while (fence in clean) fence += "`"
        val padded = if (clean.startsWith('`') || clean.endsWith('`')) " $clean " else clean
        return "$fence$padded$fence"
    }

    /** 安装包档案的 Markdown。 */
    fun inspect(i: ApkInfo): String = buildString {
        appendLine("# ${mdCell(i.label)}")
        appendLine()
        appendLine("| 项 | 值 |")
        appendLine("|---|---|")
        appendLine("| 文件 | ${i.files.joinToString { "${mdCell(it.name)}（${size(it.size)}）" }} |")
        appendLine("| SDK | min ${i.minSdk ?: "?"} / target ${i.targetSdk ?: "?"} / compile ${i.compileSdk ?: "?"} |")
        appendLine("| 签名 | ${if (i.verified) "校验通过" else "**校验失败**"}（${mdCell(i.signatureSchemes.joinToString("、"))}） |")
        i.signers.forEach { appendLine("| 证书 | ${mdCell(it.subject)}，SHA-256 ${mdCode(it.sha256)} |") }
        appendLine("| 签名文件 | ${mdCell(i.signatureFiles.joinToString().ifEmpty { "无" })}${if (i.fromPlay) "（Google Play 下发）" else ""} |")
        appendLine("| dex | ${i.dex.size} 个，共 ${size(i.dex.sumOf { it.size })} |")
        if (i.splitDex.isNotEmpty()) appendLine("| 拆分包 dex | ${i.splitDex.size} 个，共 ${size(i.splitDex.sumOf { it.size })} |")
        if (i.extraDex.isNotEmpty()) appendLine("| 另外的 dex | ${i.extraDex.joinToString { "${mdCell(it.name)}（${size(it.size)}）" }}（运行时另外加载：插件、热修复或加固壳） |")
        if (!i.splitSignaturesConsistent) appendLine("| 拆分包签名 | **不一致**：${mdCell(i.splitSignatureErrors.joinToString("；"))} |")
        appendLine("| 原生库 | ${mdCell(i.abis.joinToString("、").ifEmpty { "无" })}：${i.nativeLibs.size} 个，共 ${size(i.nativeLibs.sumOf { it.size })} |")
        appendLine("| 其它文件 | ${i.otherFiles} 个，共 ${size(i.otherBytes)} |")
        val m = i.manifest
        appendLine("| 权限 | 申请 ${m.usesPermissions.size} 个，自定义 ${m.permissions.size} 个 |")
        val byKind = m.components.groupingBy { it.kind }.eachCount()
        appendLine("| 组件 | ${byKind.entries.joinToString { "${mdCell(it.key)} ${it.value}" }}；导出的 ${m.components.count { it.exported == true }} 个 |")
        m.applicationClass?.let { appendLine("| Application | ${mdCode(it)} |") }
        if (m.debuggable) appendLine("| debuggable | **是** |")
        appendLine()
        val launchers = m.components.filter { "android.intent.action.MAIN" in it.actions && "android.intent.category.LAUNCHER" in it.categories }
        if (launchers.isNotEmpty()) appendLine("启动页：" + launchers.joinToString { mdCode(it.name) })
        val schemes = m.components.flatMap { c -> c.data.filter { "://" in it }.map { it.substringBefore("://") } }.distinct().sorted()
        if (schemes.isNotEmpty()) appendLine("\n外部可唤起的 scheme：" + schemes.joinToString("、") { mdCell(it) })
    }
}
