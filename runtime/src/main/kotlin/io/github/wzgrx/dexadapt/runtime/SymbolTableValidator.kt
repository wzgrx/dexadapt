package io.github.wzgrx.dexadapt.runtime

import io.github.wzgrx.dexadapt.Catalog
import io.github.wzgrx.dexadapt.SymbolTable
import io.github.wzgrx.dexadapt.isStagedPartial

/**
 * 统一的 [SymbolTable] 身份与结构一致性校验入口（DA20-08）：
 * 杜绝分阶段标志冲突（`partial != staged`）、集合交集冲突（`entries`/`multiEntries`/`missing`/`absent`）、
 * 空白符号 ID 及错误宿主/目录身份流入持久化缓存或交付路径。
 */
object SymbolTableValidator {
    /** 校验表自身结构一致性（阶段标志矩阵、空白 ID、四集合两两互斥）。 */
    fun requireConsistent(table: SymbolTable) {
        val stagedFlag = table.staged
        // 允许 (partial=true, staged=false) 表示“全量扫描已完结但含可选缺失”，禁止 (partial=false, staged=true) 矛盾态
        require(!(stagedFlag == true && !table.partial)) {
            "符号表阶段标志冲突：partial=${table.partial}, staged=$stagedFlag"
        }
        val entryKeys = table.entries.keys
        val multiKeys = table.multiEntries.keys
        val missingKeys = table.missing.keys
        val absentSet = LinkedHashSet<String>(table.absent.size)
        for (id in table.absent) {
            require(id.isNotBlank()) { "符号表 absent 包含空白符号 ID" }
            absentSet.add(id)
        }
        for (id in entryKeys) {
            require(id.isNotBlank()) { "符号表 entries 包含空白符号 ID" }
        }
        for (id in multiKeys) {
            require(id.isNotBlank()) { "符号表 multiEntries 包含空白符号 ID" }
        }
        for (id in missingKeys) {
            require(id.isNotBlank()) { "符号表 missing 包含空白符号 ID" }
        }
        for (id in table.notApplicable) {
            require(id.isNotBlank()) { "符号表 notApplicable 包含空白符号 ID" }
        }

        requireDisjoint("entries", entryKeys, "multiEntries", multiKeys)
        requireDisjoint("entries", entryKeys, "missing", missingKeys)
        requireDisjoint("entries", entryKeys, "absent", absentSet)
        requireDisjoint("multiEntries", multiKeys, "missing", missingKeys)
        requireDisjoint("multiEntries", multiKeys, "absent", absentSet)
        requireDisjoint("missing", missingKeys, "absent", absentSet)
    }

    /** 校验完整表：结构一致 + 非分阶段半成品 + 宿主身份精确匹配 + 目录指纹匹配。 */
    fun requireComplete(
        table: SymbolTable,
        identity: HostCodeIdentity,
        catalogFingerprint: String,
    ) {
        require(catalogFingerprint.isNotBlank()) { "目录指纹不能为空" }
        requireConsistent(table)
        require(!table.isStagedPartial) {
            "完整表不得携带分阶段标志：partial=${table.partial}, staged=${table.staged}"
        }
        require(identity.matches(table)) {
            "完整表宿主身份不匹配：table=(${table.packageName},${table.versionCode},${table.dexSha256.take(12)}), " +
                "expected=(${identity.packageName},${identity.versionCode},${identity.dexSha256.take(12)})"
        }
        require(table.catalog == catalogFingerprint) {
            "完整表目录指纹不匹配：actual=${table.catalog}, expected=$catalogFingerprint"
        }
    }

    /** 校验分阶段部分表：结构一致 + 明确分阶段半成品 + 宿主身份精确匹配 + 目录指纹匹配。 */
    fun requireStaged(
        table: SymbolTable,
        identity: HostCodeIdentity,
        catalogFingerprint: String,
    ) {
        require(catalogFingerprint.isNotBlank()) { "目录指纹不能为空" }
        requireConsistent(table)
        require(table.isStagedPartial) {
            "分阶段表必须标记为阶段半成品：partial=${table.partial}, staged=${table.staged}"
        }
        require(identity.matches(table)) {
            "分阶段表宿主身份不匹配：table=(${table.packageName},${table.versionCode},${table.dexSha256.take(12)}), " +
                "expected=(${identity.packageName},${identity.versionCode},${identity.dexSha256.take(12)})"
        }
        require(table.catalog == catalogFingerprint) {
            "分阶段表目录指纹不匹配：actual=${table.catalog}, expected=$catalogFingerprint"
        }
    }

    /** 内部辅助：校验扫描刚产出的未盖章表与目标身份/目录一致（允许未填写的空包名与空目录指纹）。 */
    internal fun requireRawScanMatches(
        table: SymbolTable,
        identity: HostCodeIdentity,
        catalogFingerprint: String,
        catalog: Catalog? = null,
    ) {
        requireConsistent(table)
        require(table.versionCode == identity.versionCode && table.dexSha256 == identity.dexSha256) {
            "原始扫描表版本或 DEX 身份不匹配：table=(${table.versionCode},${table.dexSha256.take(12)}), " +
                "expected=(${identity.versionCode},${identity.dexSha256.take(12)})"
        }
        require(table.packageName.isEmpty() || table.packageName == identity.packageName) {
            "原始扫描表包名不匹配：actual=${table.packageName}, expected=${identity.packageName}"
        }
        require(table.catalog.isEmpty() || table.catalog == catalogFingerprint) {
            "原始扫描表目录指纹不匹配：actual=${table.catalog}, expected=$catalogFingerprint"
        }
        if (catalog != null) {
            val internalIds = catalog.symbols.filter { it.internal }.mapTo(HashSet()) { it.id }
            if (internalIds.isNotEmpty()) {
                val leaked = (table.entries.keys + table.multiEntries.keys + table.missing.keys)
                    .filter { it in internalIds }
                require(leaked.isEmpty()) { "交付表不得暴露内部符号：$leaked" }
            }
            val validMultiIds = catalog.multiSymbols.mapTo(HashSet()) { it.id }
            val strayMulti = table.multiEntries.keys.filter { it !in validMultiIds }
            require(strayMulti.isEmpty()) { "multiEntries 包含未声明为多命中的符号：$strayMulti" }
        }
    }

    /** 非抛异常形式的一致性判定，供选表/缓存过滤路径复用。 */
    internal fun isConsistent(table: SymbolTable): Boolean = try {
        requireConsistent(table)
        true
    } catch (_: IllegalArgumentException) {
        false
    }

    private fun requireDisjoint(
        leftName: String,
        left: Set<String>,
        rightName: String,
        right: Set<String>,
    ) {
        if (left.isEmpty() || right.isEmpty()) return
        val (smaller, larger) = if (left.size <= right.size) left to right else right to left
        for (id in smaller) {
            require(id !in larger) {
                "符号表状态冲突：符号 $id 同时存在于 $leftName 与 $rightName"
            }
        }
    }
}
