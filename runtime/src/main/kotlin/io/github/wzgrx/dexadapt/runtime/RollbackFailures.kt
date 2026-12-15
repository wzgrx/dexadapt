package io.github.wzgrx.dexadapt.runtime

/**
 * 事务回滚期次生异常安全附加工具（DA20-05）：
 * 杜绝自抑制（`IllegalArgumentException: Self-suppression not permitted`），
 * 并在回滚清理遇到多个异常或延迟取消/中断时保持确定性保留原异常。
 */
internal object RollbackFailures {
    /** 将次生异常 [secondary] 安全附加到 [primary]，严禁将异常自身附加为 suppressed。 */
    fun addSuppressedSafe(primary: Throwable, secondary: Throwable) {
        if (primary === secondary) return
        try {
            primary.addSuppressed(secondary)
        } catch (_: Throwable) {
            // 极端情况下（如自定义不可变 Throwable）绝不因 addSuppressed 覆盖主异常
        }
    }
}
