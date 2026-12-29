# DexAdapt 可选 Hook 框架（libxposed API 102）的 R8 消费规则
# Optional hook framework integration declared as compileOnly in dexadapt-hooks.
# Unused adapters remain eligible for R8 shrinking.

-dontwarn io.github.libxposed.api.**
