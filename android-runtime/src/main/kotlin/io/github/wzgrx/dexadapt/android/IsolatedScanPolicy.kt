package io.github.wzgrx.dexadapt.android

import java.io.File

/**
 * 非 Root 独立 `:adapter` 扫描进程准入守卫：
 * - 强制校验 Binder 调用方 UID 等于模块自身 UID，拒绝跨 UID 未授权调用；
 * - 强制要求 DexKit 等重内存原生扫描仅在模块独立的 `:adapter` 子进程内执行，
 *   既避免污染宿主进程内存与 `/proc/maps`，也防止大包扫描峰值内存 OOM 杀掉模块主 UI 进程。
 */
object IsolatedScanPolicy {
    const val DEFAULT_PROCESS_SUFFIX = ":adapter"

    /** 准入评估结果。 */
    data class Admission(val allowed: Boolean, val reason: String)

    /** 校验 Binder 调用方 UID 严格等于模块自身 UID（同包同签非跨应用调用）。 */
    fun verifyCallingUid(callingUid: Int, myUid: Int): Boolean = callingUid > 0 && callingUid == myUid

    /**
     * 校验当前进程是否属于允许执行 DexKit 扫描的隔离进程：
     * - 进程名必须以 [expectedSuffix] 结尾（默认 `:adapter`）；
     * - 若传入 [expectedPackage]，必须精确匹配 `"$expectedPackage$expectedSuffix"`，防止宿主进程或主 UI 进程越权加载。
     */
    fun verifyIsolatedProcess(
        processName: String?,
        expectedPackage: String? = null,
        expectedSuffix: String = DEFAULT_PROCESS_SUFFIX,
    ): Boolean {
        val name = processName?.trim().orEmpty()
        if (name.isEmpty()) return false
        require(expectedSuffix.startsWith(":") && expectedSuffix.length > 1) {
            "隔离进程后缀必须形如 :adapter，收到：$expectedSuffix"
        }
        return if (!expectedPackage.isNullOrBlank()) {
            name == "$expectedPackage$expectedSuffix"
        } else {
            name.endsWith(expectedSuffix) && name.length > expectedSuffix.length
        }
    }

    /** 综合评估调用方 UID 与当前进程名准入状态。 */
    fun evaluate(
        callingUid: Int,
        myUid: Int,
        processName: String?,
        expectedPackage: String? = null,
        expectedSuffix: String = DEFAULT_PROCESS_SUFFIX,
    ): Admission {
        if (!verifyCallingUid(callingUid, myUid)) {
            return Admission(false, "拒绝跨 UID 扫描调用：callingUid=$callingUid != myUid=$myUid")
        }
        if (!verifyIsolatedProcess(processName, expectedPackage, expectedSuffix)) {
            val expect = if (expectedPackage.isNullOrBlank()) "*$expectedSuffix" else "$expectedPackage$expectedSuffix"
            return Admission(false, "拒绝在非隔离进程执行 DexKit 扫描：current=$processName，要求=$expect")
        }
        return Admission(true, "已通过独立扫描进程准入核验（$processName, uid=$myUid）")
    }

    /** 未通过准入核验时抛出 [SecurityException]。 */
    fun requireAdmitted(
        callingUid: Int,
        myUid: Int,
        processName: String?,
        expectedPackage: String? = null,
        expectedSuffix: String = DEFAULT_PROCESS_SUFFIX,
    ) {
        val verdict = evaluate(callingUid, myUid, processName, expectedPackage, expectedSuffix)
        if (!verdict.allowed) throw SecurityException(verdict.reason)
    }

    /** 通过 `/proc/self/cmdline` 零反射读取当前 Linux 进程名（非 Linux 环境返回 null）。 */
    fun readProcSelfProcessName(): String? = try {
        val file = File("/proc/self/cmdline")
        if (!file.isFile) null else {
            file.readBytes().takeWhile { it != 0.toByte() }.toByteArray().toString(Charsets.UTF_8).trim().ifEmpty { null }
        }
    } catch (_: Exception) {
        null
    }
}
