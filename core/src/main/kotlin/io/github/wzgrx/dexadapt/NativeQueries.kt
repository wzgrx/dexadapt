package io.github.wzgrx.dexadapt

import kotlinx.serialization.Serializable

/**
 * 原生库（`.so` ELF 与 Flutter `libapp.so` AOT 快照）声明式校验查询。
 * 与 DEX [Symbol] / [Resolved] 解耦，避免破坏既有使用方对 `sealed interface Resolved` 的穷举分支。
 */
@Serializable
data class NativeQuery(
    /** 目标共享库文件名，例如 `libapp.so`、`libwechatnormsg.so`。 */
    val library: String,
    /** 限定 ABI（如 `arm64-v8a`）；null 时自动优先 `arm64-v8a` / `armeabi-v7a` / `x86_64` / `x86`。 */
    val abi: String? = null,
    /** 必须导出的符号名（全部存在且为全局/弱导出符号）。 */
    val exportedSymbols: List<String> = emptyList(),
    /** 必须导入的外部符号名（UNDEF 动态符号）。 */
    val importedSymbols: List<String> = emptyList(),
    /** 负向排斥：不得导出的符号名。 */
    val excludeExportedSymbols: List<String> = emptyList(),
    /** 必须依赖的共享库（`DT_NEEDED`）。 */
    val neededLibs: List<String> = emptyList(),
    /** 导出符号的最小尺寸断言（`st_size >= minSize`）。 */
    val minSymbolSize: Map<String, Long> = emptyMap(),
    /** 是否要求该库包含有效的 Flutter AOT 快照（`_kDartVmSnapshotData` / `_kDartIsolateSnapshotData` + Dart magic）。 */
    val flutterSnapshotRequired: Boolean = false,
    /** 期望的 Flutter Dart AOT `snapshot_hash`（32 位十六进制），为 null 时不限定具体版本哈希。 */
    val expectedSnapshotHash: String? = null,
    /** 必须在 Flutter 快照数据段（字符串池）中出现的标记字符串列表。 */
    val requiredSnapshotStrings: List<String> = emptyList(),
)

/** 一个原生库校验符号定义。 */
class NativeSymbol(val id: String, val query: NativeQuery) {
    override fun toString() = id
}

/** 单个解析出的原生导出符号元数据（含 ELF `st_value` 与 `st_size`）。 */
@Serializable
data class NativeExport(
    val name: String,
    val address: Long,
    val size: Long,
)

/** 解析通过的原生符号结果。 */
@Serializable
data class NativeResolved(
    val id: String,
    val library: String,
    val abi: String,
    val buildId: String? = null,
    val soname: String? = null,
    val resolvedExports: Map<String, NativeExport> = emptyMap(),
    val flutterSnapshotHash: String? = null,
    val flutterFeatures: String? = null,
)

/** 一组原生符号的批量核验结果。 */
@Serializable
data class NativeVerificationResult(
    val resolved: Map<String, NativeResolved> = emptyMap(),
    val missing: Map<String, String> = emptyMap(),
) {
    val ok: Boolean get() = missing.isEmpty()
}
