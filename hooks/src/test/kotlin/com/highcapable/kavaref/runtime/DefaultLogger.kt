package com.highcapable.kavaref.runtime

/**
 * 仅供 `:hooks` JVM 单元测试使用：`kavaref-core:1.1.1` 纯 JAR 构件省略了平台默认日志实现，
 * 在 JVM 单测环境下提供空实现以完成 `KavaRefRuntime` 静态初始化；不会打包进生产产物。
 */
internal class DefaultLogger : KavaRefRuntime.Logger {
    override val tag: String = "KavaRef"
    override fun debug(msg: Any?, throwable: Throwable?) {}
    override fun info(msg: Any?, throwable: Throwable?) {}
    override fun warn(msg: Any?, throwable: Throwable?) {}
    override fun error(msg: Any?, throwable: Throwable?) {}
}
