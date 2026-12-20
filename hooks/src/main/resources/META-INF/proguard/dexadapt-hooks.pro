# DexAdapt 可选 Hook 框架的 R8 消费规则
# Optional hook framework integrations declared as compileOnly in dexadapt-hooks.
# Unused adapters remain eligible for R8 shrinking.

-dontwarn de.robv.android.xposed.**
-dontwarn io.github.libxposed.api.**
-dontwarn com.highcapable.yukihookapi.**
-dontwarn com.highcapable.kavaref.**
-dontwarn com.github.kyuubiran.ezxhelper.**
