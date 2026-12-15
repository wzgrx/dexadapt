package io.github.wzgrx.dexadapt.android

import io.github.wzgrx.dexadapt.Catalog
import io.github.wzgrx.dexadapt.SymbolTable
import io.github.wzgrx.dexadapt.runtime.HostCodeIdentity
import java.io.File

/**
 * 单会话分阶段与增量目录扫描执行器（DA20-11）：
 * 协调器单次调用本接口完成同一数据源、同一解析会话下的优先批交付（[onStage]）与最终完整表返回，
 * 彻底消除优先批之后重新打开数据源、重复全量扫描目录的二次开销。
 */
fun interface CatalogScanRunner {
    fun scan(
        codeFiles: List<File>,
        identity: HostCodeIdentity,
        catalog: Catalog,
        priorityIds: Set<String>,
        seed: SymbolTable?,
        onStage: (SymbolTable) -> Unit,
        onProgress: (done: Int, total: Int) -> Unit,
    ): SymbolTable
}
