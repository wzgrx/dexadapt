package io.github.wzgrx.dexadapt.hooks

/**
 * [JavaCrashBlackboxHandler] 不可变代理链快照（DA20-03）：
 * 通过单一 `@Volatile` 引用原子发布安装态、最初前任、当前代理与代际号，
 * 避免多线程崩溃时读取到半更新的代理组合。
 */
internal class CrashDispatchState(
    val installed: Boolean,
    val initial: Thread.UncaughtExceptionHandler?,
    val delegate: Thread.UncaughtExceptionHandler?,
    val generation: Long,
) {
    companion object {
        val UNINSTALLED = CrashDispatchState(
            installed = false,
            initial = null,
            delegate = null,
            generation = 0L,
        )
    }
}
