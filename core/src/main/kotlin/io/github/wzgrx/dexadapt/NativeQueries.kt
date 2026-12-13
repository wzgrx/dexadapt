package io.github.wzgrx.dexadapt

import kotlinx.serialization.Serializable

/** 多 ABI 原生库校验模式。 */
@Serializable
enum class AbiMode {
    /** 仅校验指定 ABI 或按优先序命中的单个 ABI（默认，保持历史行为）。 */
    PREFERRED_ONE,
    /** 校验安装包内该原生库存在的所有 ABI，任一 ABI 失败则整条校验失败。 */
    ALL_PRESENT,
}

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
    // ---- v0.17.0 深度 ELF / AOB / PLT / ARM64 Xref / 多 ABI 增量扩展（均有默认值，100% 向后兼容） ----
    /** 多 ABI 校验模式（默认单选优先 ABI）。 */
    val abiMode: AbiMode = AbiMode.PREFERRED_ONE,
    /** 期望的 ELF 架构（如 `AARCH64`、`ARM`、`X86_64`、`X86`），为 null 时不限定。 */
    val expectedMachine: String? = null,
    /** 必须存在于 PLT 重定位表（`.rela.plt` / `.rel.plt`）中的符号名（服务 bHook 等 PLT Hook 核验）。 */
    val pltImports: List<String> = emptyList(),
    /** 掩码字节模式（AOB）定位表：名称 → 模式串（如 `"FD 7B ?? A9"`），要求在可执行段唯一命中并产出虚拟地址偏移。 */
    val bytePatterns: Map<String, String> = emptyMap(),
    /** 必须在 `.rodata` / 只读数据段中出现的特征字符串。 */
    val rodataStrings: List<String> = emptyList(),
    /** 必须存在 ARM64 `ADRP+ADD/LDR` 指令交叉引用的 `.rodata` 特征字符串。 */
    val arm64StringXrefs: List<String> = emptyList(),
    /** 在 Flutter `_kDartIsolateSnapshotInstructions` 指令段内按 AOB 掩码模式锚定函数偏移。 */
    val flutterInstructionPatterns: Map<String, String> = emptyMap(),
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
    // ---- v0.17.0 偏移表与深度元数据（默认空/null，不破坏旧 JSON） ----
    /** ELF 目标架构名（如 `AARCH64`、`ARM`、`X86_64`、`X86`）。 */
    val machine: String? = null,
    /** AOB 掩码模式或 Flutter 指令模式唯一锚定出的虚拟地址偏移表（名称 → 虚拟地址）。 */
    val resolvedOffsets: Map<String, Long> = emptyMap(),
    /** 命中的 PLT 重定位 GOT 槽位偏移表（符号名 → `r_offset`）。 */
    val resolvedPlt: Map<String, Long> = emptyMap(),
    /** ARM64 `ADRP+ADD/LDR` 字符串交叉引用指令地址表（字符串 → 引用指令虚拟地址列表）。 */
    val resolvedXrefs: Map<String, List<Long>> = emptyMap(),
    /** 从同 ABI `libflutter.so` 提取的 Flutter 引擎版本/提交标识。 */
    val flutterEngineVersion: String? = null,
    /** 从同 ABI `libflutter.so` 提取的 Dart SDK 版本号。 */
    val dartSdkVersion: String? = null,
    /** `AbiMode.ALL_PRESENT` 时每个 ABI 的明细结果映射。 */
    val perAbi: Map<String, NativeResolved> = emptyMap(),
)

/** 一组原生符号的批量核验结果。 */
@Serializable
data class NativeVerificationResult(
    val resolved: Map<String, NativeResolved> = emptyMap(),
    val missing: Map<String, String> = emptyMap(),
) {
    val ok: Boolean get() = missing.isEmpty()
}
