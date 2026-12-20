package io.github.wzgrx.dexadapt.hooks.libxposed;

import io.github.libxposed.api.XposedInterface;

/**
 * API 102 将接收者标为非空，但静态调用从 Java 传入的接收者可以为 null。
 * 在包内桥接，避免 Kotlin 对覆盖方法生成的入口非空检查抢先抛错。
 */
abstract class StaticAwareChain implements XposedInterface.Chain {
    @Override
    public final Object proceedWith(Object receiver, Object[] args) throws Throwable {
        return proceedWithArgs(receiver, args);
    }

    abstract Object proceedWithArgs(Object receiver, Object[] args) throws Throwable;
}
