package io.github.wzgrx.dexadapt.runtime

import io.github.wzgrx.dexadapt.SymbolTable
import io.github.wzgrx.dexadapt.isStagedPartial

/**
 * 三层适配的决策（纯函数，模块 App 和宿主进程各用一半）：内置表 → 本机适配的表 → 降级。
 *
 * 本机表的“身份”：[SymbolTable.catalog]（生成时的目录指纹，模块更新改了查询就变）和 [SymbolTable.apk]
 * （生成时对着的宿主安装包，同版本号换了灰度包 / 渠道包就变）。
 *
 * v0.17.0 升级：
 * - 基于 [SymbolTable.isStagedPartial] 精准区分“分阶段未完成部分表”与“全量扫完但含可选缺失符号的表”，
 *   彻底杜绝可选符号缺失被误判为不可缓存的 `partial` 表；
 * - 新增 [canonicalDelivery] 与 [equivalentDelivery]：当模块新版补齐了与本机表等价的内置表时，
 *   宿主可在 [chooseVerified] 中安全退出观察模式切换至内置表。
 */
object AdaptPolicy {
    /** 宿主进程选表的结果。 */
    data class Choice(val table: SymbolTable?, val source: Source, val needsAdaptation: Boolean) {
        /**
         * 这张表要不要先观察（[ContractMonitor]）：本机 DexKit 适配出的表没在电脑上验证过，带契约的 Hook 点先观察；
         * 内置表和下载的共享表（[SharedTables]，CI 生成）在电脑上验证过，直接用。
         */
        val observe: Boolean get() = (source == Source.LOCAL || source == Source.STALE_LOCAL) && table?.generator != SharedTables.GENERATOR
    }

    enum class Source { LOCAL, BUNDLED, STALE_LOCAL, NONE }

    /**
     * 规范化交付表内容（剥离仅属于单次交付的临时元数据：`recoveryToken`、`generatedAt`、`seconds`、`reason`、
     * `module`、`apk`、`generator`，并对集合排序），用于判断两份交付表是否携带完全等价的符号解析结果。
     */
    fun canonicalDelivery(table: SymbolTable): SymbolTable = table.copy(
        entries = table.entries.toSortedMap(),
        missing = table.missing.toSortedMap(),
        absent = table.absent.sorted(),
        guesses = table.guesses.toSortedMap(),
        notApplicable = table.notApplicable.toSortedSet(),
        multiEntries = table.multiEntries.toSortedMap(),
        dexProofs = table.dexProofs.toSortedMap(),
        confidenceScores = table.confidenceScores.toSortedMap(),
        deoptimizeCallers = table.deoptimizeCallers.toSortedMap(),
        partial = table.isStagedPartial,
        staged = null,
        generator = "",
        generatedAt = 0L,
        module = "",
        apk = "",
        seconds = 0L,
        reason = "",
        recoveryToken = "",
        diagnostics = emptyMap(),
    )

    /**
     * 判断两张符号表的实际交付内容是否等价（忽略临时交付元数据；当任意一方 `catalog` 为空如内置表时放行目录比对，
     * 包名若一方为空也按同包兼容），常用于判断内置表是否已经追平旧本机表从而安全退出观察模式或跳过冗余重发。
     */
    fun equivalentDelivery(a: SymbolTable?, b: SymbolTable?): Boolean {
        if (a == null || b == null) return false
        if (a.versionCode != b.versionCode || a.dexSha256 != b.dexSha256) return false
        if (a.packageName.isNotEmpty() && b.packageName.isNotEmpty() && a.packageName != b.packageName) return false
        if (a.catalog.isNotEmpty() && b.catalog.isNotEmpty() && a.catalog != b.catalog) return false
        val ca = canonicalDelivery(a).copy(packageName = "", catalog = "")
        val cb = canonicalDelivery(b).copy(packageName = "", catalog = "")
        return ca == cb
    }

    /**
     * 判断一张表是否可持久化缓存及被冷启恢复：只有非分阶段部分表（`!table.isStagedPartial`）才可缓存；
     * 全量扫完后哪怕存在可选符号 `missing.isNotEmpty()`，只要 `staged == false`（或旧表 `partial == false`）仍可安全缓存！
     */
    fun isCacheableComplete(table: SymbolTable): Boolean = !table.isStagedPartial

    /**
     * 宿主进程启动时用哪张表：
     * 1. 本机表，且是这一版目录、对着这个安装包生成的（同版本号但代码和内置表不一致时，App 生成它来覆盖内置表）；
     * 2. 内置表；
     * 3. 模块更新前生成、但确实对着这个安装包的本机表（查询旧了、位置还对），比没有强，同时请 App 重扫；
     * 4. 都没有：全部降级，请 App 本机适配。
     * 安装包对不上的本机表一律不用：宁可先降级、等重扫后热替换，也不拿别的包的位置去 Hook。
     * [apkIdentity] 读不到、或旧表没记安装包时不核对安装包。
     */
    fun choose(local: SymbolTable?, bundled: SymbolTable?, catalog: String, apkIdentity: String?): Choice {
        fun sameApk(t: SymbolTable) = apkIdentity == null || t.apk.isEmpty() || t.apk == apkIdentity
        fun current(t: SymbolTable) = t.catalog == catalog && sameApk(t)
        return when {
            local != null && current(local) -> Choice(local, Source.LOCAL, false)
            bundled != null -> Choice(bundled, Source.BUNDLED, false)
            local != null && sameApk(local) -> Choice(local, Source.STALE_LOCAL, true)
            else -> Choice(null, Source.NONE, true)
        }
    }

    /** 新表严格核对包名；旧内置表的空包名由调用方按资源路径隔离后兼容。 */
    fun chooseForPackage(packageName: String, local: SymbolTable?, bundled: SymbolTable?, catalog: String, apkIdentity: String?): Choice =
        choose(
            local?.takeIf { it.packageName.isEmpty() || it.packageName == packageName },
            bundled?.takeIf { it.packageName.isEmpty() || it.packageName == packageName },
            catalog,
            apkIdentity,
        )

    /**
     * 严格身份选表：未得到完整 DEX 身份时不选表；分阶段部分表（[SymbolTable.isStagedPartial]）只能由本次扫描交给活动进程，
     * 不能从磁盘恢复。若同时存在与当前有效本机表等价的内置表，非 CI 共享表（[SharedTables.GENERATOR]）优先切换至内置表以安全退出观察模式；
     * 已签名的 CI 共享表本身不处于观察模式，保持 [Source.LOCAL] 选择规则不变。
     */
    fun chooseVerified(identity: HostCodeIdentity?, local: SymbolTable?, bundled: SymbolTable?, catalog: String): Choice {
        if (identity == null) return Choice(null, Source.NONE, true)
        val localReady = local != null && !local.isStagedPartial &&
            SymbolTableValidator.isConsistent(local) &&
            local.catalog == catalog && identity.matches(local)
        val bundledReady = bundled != null && !bundled.isStagedPartial &&
            SymbolTableValidator.isConsistent(bundled) &&
            (bundled.catalog.isEmpty() || bundled.catalog == catalog) && identity.matches(bundled)
        if (localReady) {
            if (bundledReady && local.generator != SharedTables.GENERATOR && equivalentDelivery(local, bundled)) {
                return Choice(bundled, Source.BUNDLED, false)
            }
            return Choice(local, Source.LOCAL, false)
        }
        if (bundledReady) {
            return Choice(bundled, Source.BUNDLED, false)
        }
        return Choice(null, Source.NONE, true)
    }

    fun decideForPackage(
        packageName: String,
        host: String,
        bundled: SymbolTable?,
        local: SymbolTable?,
        catalog: String,
        apkIdentity: String,
        dexDigest: () -> String?,
    ): Decision = decide(
        host,
        bundled?.takeIf { it.packageName.isEmpty() || it.packageName == packageName },
        local?.takeIf { it.packageName.isEmpty() || it.packageName == packageName },
        catalog,
        apkIdentity,
        dexDigest,
    )

    /** 模块 App 侧要不要扫描。 */
    sealed interface Decision {
        /** 不用扫；[clearLocal] 为真时本机表已经多余（内置表核对一致），可以清掉。 */
        data class Skip(val clearLocal: Boolean) : Decision
        data class Scan(val reason: String) : Decision
    }

    /**
     * App 侧判断：有内置表时核对安装包的 dex 摘要（[dexDigest] 只在需要时才算，比较慢），一致就用内置表；
     * 不一致（灰度包、渠道包）或没有内置表时，看本机表是否还能用（目录指纹、安装包身份、是否分阶段未完）。
     */
    fun decide(host: String, bundled: SymbolTable?, local: SymbolTable?, catalog: String, apkIdentity: String, dexDigest: () -> String?): Decision {
        val localOk = local != null && !local.isStagedPartial && local.catalog == catalog && local.apk == apkIdentity
        if (bundled != null) {
            if (dexDigest() == bundled.dexSha256) return Decision.Skip(clearLocal = true)
            return if (localOk) Decision.Skip(false) else Decision.Scan("$host 的代码和内置适配不一致（可能是灰度或渠道包），用本机适配覆盖")
        }
        return when {
            local == null -> Decision.Scan("$host 没有内置适配")
            local.isStagedPartial -> Decision.Scan("上次本机适配没做完，重新适配")
            local.catalog != catalog -> Decision.Scan("模块更新后符号定义变了，重新适配")
            local.apk != apkIdentity -> Decision.Scan("宿主安装包变了，重新适配")
            else -> Decision.Skip(false)
        }
    }

    /** 本机生成的表盖上“身份”：目录指纹、生成方式、模块版本、安装包、用时、原因。 */
    fun stamp(table: SymbolTable, catalog: String, module: String, apkIdentity: String, seconds: Long, reason: String, now: Long = System.currentTimeMillis()) =
        table.copy(catalog = catalog, generator = "dexkit", generatedAt = now, module = module, apk = apkIdentity, seconds = seconds, reason = reason)

    /** 自检：内置表和本机重新解析的结果逐条比较。 */
    data class CheckResult(val same: Int, val different: List<String>, val onlyBundled: List<String>, val onlyLocal: List<String>, val seconds: Long)

    fun compare(bundled: SymbolTable, local: SymbolTable, seconds: Long): CheckResult {
        val left: Map<String, Any> = bundled.entries + bundled.multiEntries
        val right: Map<String, Any> = local.entries + local.multiEntries
        val ids = left.keys + right.keys
        val same = ids.count { it in left && it in right && left[it] == right[it] }
        val different = ids.filter { it in left && it in right && left[it] != right[it] }.sorted()
        val onlyBundled = left.keys.filter { it !in right }.sorted()
        val onlyLocal = right.keys.filter { it !in left }.sorted()
        return CheckResult(same, different, onlyBundled, onlyLocal, seconds)
    }
}
