package io.github.wzgrx.dexadapt.android

/**
 * Android 多用户 / 应用分身（如 MIUI/HyperOS 双开 `999`、工作资料 `10`、安全文件夹 `150`）
 * UID 算术与跨用户 `<userId>@<authority>` ContentProvider 路由解析工具（纯 JVM 可测）。
 */
object AndroidMultiUser {
    /** Android `UserHandle.PER_USER_RANGE` 标准常量。 */
    const val PER_USER_RANGE: Int = 100_000

    /** 普通第三方应用 `appId` 起始值（`Process.FIRST_APPLICATION_UID`）。 */
    const val FIRST_APPLICATION_UID: Int = 10_000

    /** 普通第三方应用 `appId` 结束值（`Process.LAST_APPLICATION_UID`）。 */
    const val LAST_APPLICATION_UID: Int = 19_999

    /** 解析后的 ContentProvider authority（例如 `"0@com.example.bridge"` -> `ParsedAuthority(0, "com.example.bridge")`）。 */
    data class ParsedAuthority(
        val userId: Int?,
        val authority: String,
    )

    /** 提取 [uid] 所属 Android 用户编号（主用户为 `0`，双开常见为 `999`）。 */
    fun userIdOf(uid: Int): Int = if (uid >= 0) uid / PER_USER_RANGE else 0

    /** 提取跨用户恒定的应用 `appId`（`uid % 100_000`）。 */
    fun appIdOf(uid: Int): Int = if (uid >= 0) uid % PER_USER_RANGE else uid

    /** 组合指定 [userId] 与 [appId] 生成完整 UID。 */
    fun uidForUser(userId: Int, appId: Int): Int {
        require(userId >= 0) { "userId 不能为负：$userId" }
        require(appId in 0 until PER_USER_RANGE) { "appId 超出范围 [0, $PER_USER_RANGE)：$appId" }
        return userId * PER_USER_RANGE + appId
    }

    /** 判断 [uid] 是否属于普通已安装应用（`appId` 位于 `10000..19999`，排除 `root`/`system`/`shell`）。 */
    fun isApplicationUid(uid: Int): Boolean =
        uid >= 0 && appIdOf(uid) in FIRST_APPLICATION_UID..LAST_APPLICATION_UID

    /** 判断 [uid] 是否运行在非主用户（分身 / 工作资料，`userId > 0`）。 */
    fun isSecondaryUser(uid: Int): Boolean = userIdOf(uid) > 0

    /**
     * 判断两个 UID 是否对应同一已安装应用：
     * - 同用户下要求 `uidA == uidB`；
     * - 当 [allowCrossUser] 为 `true` 时，仅允许普通应用 UID（`10000..19999`）按相同 `appId` 跨用户匹配，
     *   严格拒绝 `system`（`1000`）或 `shell`（`2000`）借跨用户算术伪装。
     */
    @JvmOverloads
    fun isSameApp(uidA: Int, uidB: Int, allowCrossUser: Boolean = true): Boolean = when {
        uidA < 0 || uidB < 0 -> false
        uidA == uidB -> true
        !allowCrossUser -> false
        else -> isApplicationUid(uidA) && isApplicationUid(uidB) && appIdOf(uidA) == appIdOf(uidB)
    }

    /** 解析可选 `<userId>@<authority>` 格式的 ContentProvider authority。 */
    fun parseAuthority(rawAuthority: String?): ParsedAuthority {
        val trimmed = rawAuthority?.trim().orEmpty()
        val at = trimmed.indexOf('@')
        if (at <= 0 || at >= trimmed.length - 1) {
            return ParsedAuthority(userId = null, authority = trimmed)
        }
        val prefix = trimmed.substring(0, at)
        val parsedUser = if (prefix.all { it in '0'..'9' }) prefix.toIntOrNull() else null
        val rest = trimmed.substring(at + 1).trim()
        return if (parsedUser != null && parsedUser >= 0 && rest.isNotEmpty()) {
            ParsedAuthority(userId = parsedUser, authority = rest)
        } else {
            ParsedAuthority(userId = null, authority = trimmed)
        }
    }

    /** 构造显式带用户前缀的 `<userId>@<authority>` 字符串。 */
    fun authorityWithUser(authority: String, userId: Int): String {
        require(userId >= 0) { "userId 不能为负：$userId" }
        val base = parseAuthority(authority).authority
        require(base.isNotEmpty()) { "authority 不能为空" }
        return "$userId@$base"
    }

    /**
     * 按当前进程 [currentUid] 生成 ContentProvider 候选 authority 顺序：
     * - 主用户（`userId == primaryUserId`）仅返回 `[base]`；
     * - 分身/子用户优先尝试当前用户内的 `[base]`（若模块也被装入分身），再回退主用户 `["$primaryUserId@$base"]`。
     */
    @JvmOverloads
    fun candidateProviderAuthorities(
        baseAuthority: String,
        currentUid: Int,
        primaryUserId: Int = 0,
    ): List<String> {
        require(primaryUserId >= 0) { "primaryUserId 不能为负：$primaryUserId" }
        val base = parseAuthority(baseAuthority).authority
        if (base.isEmpty()) return emptyList()
        return if (userIdOf(currentUid) == primaryUserId) {
            listOf(base)
        } else {
            listOf(base, "$primaryUserId@$base")
        }
    }
}
