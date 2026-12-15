# DexAdapt

当前版本：[0.20.0](https://github.com/wzgrx/dexadapt/releases/tag/v0.20.0)。

- **v0.20.0 生产级可靠性加固、跨版本 Warm-Start 增量解析、R8 开箱消费与 BOM 对齐（100% 向后兼容、0 BREAKING ABI）**：
  - **R8 消费规则与统一 BOM（`DA20-01` / `DA20-18` / `DA20-20`）**：`dexadapt-hooks` 内嵌 `META-INF/proguard/dexadapt-hooks.pro` 精准声明 5 组可选框架 `-dontwarn`，下游 Android Release 开 R8 零手写规则即过；新增 `:bom`（`io.github.wzgrx.dexadapt:dexadapt-bom`）对齐 8 个公开库版本；独立消费者校验脚本补齐 POM-only + GMM 双模式、BOM、`runtime` 零 `apksig` 及真实 Android Release R8 实测与全套负向自检。
  - **全仓异常边界、崩溃黑匣子、SafeHook、事务回滚与状态一致性（`DA20-02`–`DA20-08`）**：新增 `SafeCatching` 统一传播 `VirtualMachineError`/`CancellationException`/`InterruptedException`（恢复中断位）；加固 `JavaCrashBlackboxHandler`（最外层 `finally` 必转发、OOM 最小路径、四态防重入）、`SafeHook`（探针必归还、单次结算防诊断异常二次记账）、`BindingTransaction` & `InstallRecorder.installIsolated`、`UpgradeCoordinator`（拒绝可恢复、同步执行器迭代排空、无锁序环）、`BootGuard`/`FeatureQuarantineStore`（跨进程文件锁 + 先落盘后提交内存）与 `SymbolTableValidator` 统一表身份结构门禁。
  - **跨版本 Warm-Start 增量解析与单会话分阶段管线（`DA20-09`–`DA20-11`）**：新增 `CandidateLookup`、`WarmStart` 完整候选空间等价证明与 `O(V+E)` 闭包差量补扫、`SymbolResolver.tableIncrementally` 单会话隔离与按阶段延迟联合求解、贯通 `AndroidHostAdapterCoordinator.adaptIncrementally` 与 `HostDexKitAdaptEngine.scanIncrementally`（阶段表绝不污染完整表缓存）。
  - **并发资源治理与统一诊断脱敏（`DA20-12`–`DA20-17` / `DA20-19`）**：`InstalledDexIdentityCache` 票据中断即停与代际 CAS；`HostScanDispatcher` 有界队列与 `BoundedFileReads` 流式预算；`MainThreadAnrWatchdog` 单调耗时与生命周期复验；`WeakIdentityStateStore` 消除 `LegacyXposedBridge`/`YukiHooks` 值相等与锁竞争；统一 `DiagnosticSanitizer`（含连续空格/任意词数用户目录脱敏与 `BoundedThrowableFormatter`）及 `DiagnosticSummary.Builder` 确定性无序合并。

- **v0.19.0 验证体系、性能基准、诊断契约与 CI 确定性全面升级（100% 向后兼容、0 BREAKING ABI）**：
  - **DA-05（CI 确定性与 Android SDK 完整元组选择）**：`settings.gradle.kts` 升级为完整 `(major, minor, extension)` 数值元组排序（精确识别 `android-37.2`/`36-ext15`/`35`）、支持 `DEXADAPT_ANDROID_JAR` / `DEXADAPT_ANDROID_PLATFORM` 显式覆盖与配置期路径日志输出；`.github/workflows/ci.yml` 消除 Windows SDK 静默跳过分支，清晰划分为 `jvm-only`、`android-enabled`（Linux + Windows 强制校验 14 模块）与 `release-verify` 三条确定性门禁路径。
  - **DA-01（开放 APK 独立真值夹具与跳过测试账本）**：内置零外部专有依赖的 4 类代表性开放 APK 夹具（Java/Kotlin 混编、多 DEX 多版本 v1→v2、同 `versionCode` 多渠道 + Split APK + `resources.arsc`、R8 `$r8$classId`/协程与畸形输入）及 `javac`+`d8` 实编译验证，执行 `GroundTruth == Dexlib [== DexKit]` 三方校验；`IndexCacheTest` 自动回落开放夹具消除跳过，建立 `docs/TEST_SKIP_LEDGER.md` 与 `TestSkipLedgerTest` 防意外跳过守卫。
  - **DA-02 / DA-03 / DA-04（身份缓存契约、等价性属性测试与故障注入演练）**：补齐四维身份与缓存 8 项契约矩阵（`IdentityAndCacheContractTest` / `AndroidIdentityAndCacheContractTest`）、固定种子随机等价性属性测试（`ResolutionEquivalencePropertyTest`：`Full == StagedComplete == Parallel(4) == Serial(1) == CacheHit == CacheMiss == RepeatedRun`）以及覆盖全部 9 项运行时不变量的故障注入恢复演练套件（`FaultInjectionRecoveryTest` / `AndroidFaultInjectionRecoveryTest`）。
  - **DA-07 / DA-08 / DA-10 / DA-11（正式基准、结构化诊断摘要、统一机器信封与格式兼容矩阵）**：新增 XS/S/M/L 结构化 JSON 性能基准套件（`PerformanceBenchmarkSuiteTest`）；在 `:runtime` 新增纯 Kotlin 脱敏可导出的 `DiagnosticSummary` 并在 `:hooks` 桥接 `BootGuard` / `BlackBoxFlightRecorder`；新增 CLI/MCP 统一机器可读信封 `MachineEnvelope`（支持 `--envelope` 与 MCP `structuredContent` 兼容增强）及跨入口 / JADX DSL 往返等价测试；新增全持久化格式跨版本兼容矩阵（`FormatCompatibilityMatrixTest`）、14 模块分级支持文档（[docs/SUPPORT_TIERS.md](docs/SUPPORT_TIERS.md)）与独立 Maven 消费者校验脚本（`scripts/verify-maven-consumer.ps1` / `.sh`）。

- **v0.18.0 全仓无死角安全与正确性重构（全部 14 模块 100% 审计缺陷清零，100% 向后兼容）**：
  - **17 项 P0 缺陷全部根治**：`RecoverySession`/`RecoveryTrace` 根治负 `System.nanoTime()` 死锁与迟到 `effect(A)` 覆盖交付 `B`；`OpcodeNames` 升级为 227+ 标准 Dalvik 静态表 + 无锁并发读 + 255 哨兵槽永不硬崩；`FileContractStore`/`DirectoryAdaptationStore` 按专属文件名白名单隔离淘汰并加目录级互斥锁杜绝并发互删；`RemoteFileTableChannel` 按 `(package, channel)` 加互斥锁并支持非 ASCII 渠道名往返一致；`BindingTransaction` 彻底修复回滚失败续装/误恢复并暴露 `rollbackFailed`/`status`；`ContractMonitor` 序列化持久化防旧快照覆盖新判定；`DexDumpAlign` 禁止盲信旧 `file_size` 截断非零有效数据、同步验 SHA-1+Adler-32 并明确拒绝未支持的 `041` 容器布局；`cli/Main` 严格区分取值与布尔参数根治 `--out` 缺值退化原地覆写；`SymbolGraph` 迭代化防环/防栈溢出；`DiffReport`/`LibraryReport` 防 Markdown/HTML 注入与库名 `%` 格式化崩溃；`Maven`/`JarIndex` 全面防路径穿越、防 OOM 与防嵌套 ZIP 炸弹；`DexAdaptJadxPlugin` 防注释注入与关键字/畸形描述符缺陷。
  - **`:hooks` 安全能力全框架对齐**：开放 `SafeHook.HostCallBridge` 与 `ChainCall.ofBridge`；修复 `LibXposedHooks` fast-path 绕过宿主异常边界与 `SkipHook`/`ThrowToHost`，补齐 `hookSafe(AliasSymbol)` 与热路径闭包消除；`XposedHooks`/`EzXHelperHooks`/`YukiHooks` 统一接入 `withSnapshot`、`hooks.isMainThread()`、`HookCircuitBreaker`、`ActiveHookStack`、三态防错位闸门与中性键，并补齐 `AliasSymbol` 与 `*Safe` 重载；`AndroidUpgradeEvents` 适配 Android 13–16 `RECEIVER_NOT_EXPORTED`、锁外 `enqueue` 消死锁与启动失败自动回滚注册。
  - **全仓 P1/P2 收口与 2025–2026 生态同步**：新增 `ScanContext`（零破坏接入 `SymbolResolver`/`JointSolver` 协作取消）、`StagedAdaptation.plan/run(Catalog)`（保留耦合/联合组闭包）、`Accessors` 全面消除裸 `runCatching` 并采用安全 Android 白名单；`DesktopDexKit` 修复 `"darwin"` 误判 Windows；`HostVersion` 消除轻量版本查询重复打开 APK ZIP；`KnownLibraries` 扩充至 31 个主流库（新增 OkHttp 5 / Kotlinx Serialization / Coil 2&3 / Fastjson2 / Ktor / Wire / Room / WorkManager / DataStore / Koin / Sentry / MMKV）；`cli/Mcp` 支持 `@argfile` 突破 Windows 32KB `-cp` 上限；`settings.gradle.kts` 数值排序 Android API 级别并兼容 `ANDROID_SDK_ROOT`/Windows。

- **双引擎解析与规格引擎强化（`:core` / `:dexlib` / `:dexkit` / `:dexkit-desktop`）**：新增统一原子写 `AtomicFiles` 与统一版本/摘要门面 `DexAdaptEngine`；扩展 `SymbolTable`（`isStagedPartial`、`notApplicable`、`dexProofs`、`multiEntries`、`deoptimizeCallers`）、`SymbolResolver.isAbsentInBuild`/`withInlineCallers`、`MarginReport.forBuild`/`ofBuilds`、`Spec.apps`、`Spec.nativeSymbols`（`dexadapt: 4` 扩展并贯通 `AuditEngine` / `cli audit` / MCP）、`MultiSymbol`、`InstructionStep`、`MethodShape.usesResources` 与 `R8MergeDetector`；`IndexCache` 升级 `FORMAT = 5` 两段式流式布局并开放 `DexIndex.loadMetadataOnly()`；`DexKitSource` 补齐 `usesResources`、精确描述符与注解下推，`DynamicDexIdentity` 彻底消除 ASLR `mCookie` 漂移，新增 `HostDexKitAdaptEngine`（单线程防 OOM + 退避冷却 + 内存 DEX 回退）。
- **宿主运行时熔断、防崩溃黑匣子与 libxposed API 102（`:runtime` / `:android-runtime` / `:hooks`）**：新增 `HookCircuitBreaker`（带 `ExecutionPermit` 探针代际防护）、`DynamicDexObserver`、`SymbolLinker` 多 `ClassLoader` 优先级链与热叠加 `mergeOverlay` + `resolveExecutableOrNull` + 线程局部 `MissRecorder`、`InstalledDexIdentityCache` 包上下文票据与零忙等 `awaitTicket`、`AdaptPolicy` `equivalentDelivery` 等价表退出观察模式；`:android-runtime` 依赖轻量 `:apk-lite`，内置 `StageChannel`（多进程/多包共享 Binder 隔离与脏包增量派发）、`DigestChannel`、`SafeNativeLibraryLoader`（按规范路径互斥 + `Process.is64Bit()` 精准 ABI 选择）、`DynamicDexAdapter`、`FileContractStore`、`RemoteFileTableChannel`、`IsolatedScanPolicy`、`PreFlightScanner`、`HostRuntimeAdapterClient`、`AndroidHostAdapterCoordinator` 与 `HostApkInspector`/`HostVersion`；`:hooks` 沉入 `SafeHook`（无 Lambda `HostCallBridge`）、`ActiveHookStack`（全屏障 Seqlock）+ `CrashGuard` + `FeatureQuarantineStore` + `BlackBoxFlightRecorder` + `BootGuard` + `MainThreadAnrWatchdog`（后台零唤醒）、`LibXposedHooks`（API 102 `setId`/`withSnapshot`/`hookClassInitializer`/`deoptimize`/`deoptimizeCallers`/`invoker`/`replaceHook`）与 `KavaRefBridge`。
- **轻量 `:apk-lite` 与流式 ELF / ARM64 Xref / Flutter 引擎（`:apk-lite` / `:apk` / `:diff` / `:synth` / `:libs`）**：拆分零 `apksig` 依赖的 `:apk-lite` 模块（`BinaryXml`、`ArscTable`、`ApkSet`、`ApkLiteInspector`）并由 `:apk` 无缝 `api` 暴露；`Elf` 补齐 `machine`、节头表、`pltImports`、C++ Itanium Demangler 与零拷贝 `STORED` `.so` 定位；`ElfPatternScanner`（128KB 滑窗 AOB + `ByteAhoCorasick`）与 `Arm64XrefScanner`（ARM64 `ADRP+ADD/LDR` Xref、`RegisterNatives` 候选表与 Flutter `X27(PP)` ObjectPool 偏移扫描）；`FlutterSnapshotInspector` 新增 `libflutter.so` 引擎/Dart SDK 版本扫描、AOB 锚定与 `BlutterPoolIndex`；`SymbolDiff`/`HookRisk` 输出 `R8_MERGED_CLASS` 与 `deoptimizeCandidates`；`Suggester`/`Repair` 接入 `ResolutionFunnel`；`LibraryDb` 切换 `BitSet` 破除 64 版本硬上限。
- **CLI / MCP / JADX 插件与 Kotlin 2.5.0 原生 ABI 门禁（`:cli` / `:jadx-plugin`）**：新增 `dexadapt diagnose`、`dexadapt native-inspect`（支持 `--dart-pp-offset`/`--blutter-pp`/`--blutter-query`，同步注册 MCP）与 `dexadapt align-dex`；`libs` 启用元数据段极速加载，`audit` 支持原生符号核验与 `--allow-native-miss`；`jadx-plugin` 支持 YAML / Kotlin DSL 双格式导出；8 个核心公开库模块接入 Kotlin 2.5.0 原生 `abiValidation`（`checkKotlinAbi`）。

已验证完整表可通过宿主桥接直达，缺表才进入后台扫描。

- 恢复回执区分宿主绑定和首次实际效果，重复确认不重复触发重试；安装摘要按宿主缓存，换包时失效。
- `UpgradeCoordinator` 统一宿主首次打开、升级、模块启动、定时检查与重试；重复事件合并，过时结果不发布。
- 运行时按包名、版本码与完整 DEX 选表，先解析已开启且可热安装的功能；降级可复用完全匹配的完整表。
- `.apks` / `.xapk` 解包缓存按实际 APK 内容定位；同名同大小换包不会读取旧拆包，损坏或缺失的成员会重新提取。
- 矩阵按符号和递归依赖增量解析及计算余量；整表命中时不打开 Dexlib 索引。
- 发布使用哔哩净界与红薯净界的真实 APK 验证。详见 [更新日志](CHANGELOG.md)。

给 LSPosed / Xposed 模块用的**通用版本适配工具链和运行时库**。宿主 App 一升级，混淆名全变，模块就得重新适配。
DexAdapt 让 Hook 点只写一次、跟着版本走：升级时告诉你变了什么、哪里会坏，坏了直接给出修好的查询；
用户手机上的宿主升级了，模块当场重新适配，不用等发版。

使用方：

- [红薯净界](https://github.com/wzgrx/ShuClear)（小红书模块）：本轮验证 15 个国内版和 Google Play 版 APK；
- [哔哩净界](https://github.com/wzgrx/BiliClear)（哔哩哔哩模块）：本轮验证 9 个国内版和 Google Play 版 APK，
  宿主里本来就没有的部分用 `absentIn` 标出来，不算适配失败。

设计方案见 [docs/DESIGN.md](docs/DESIGN.md)，查询语法见 [docs/SPEC.md](docs/SPEC.md)，15 模块支持分级与持久化格式兼容承诺见 [docs/SUPPORT_TIERS.md](docs/SUPPORT_TIERS.md)，测试跳过账本见 [docs/TEST_SKIP_LEDGER.md](docs/TEST_SKIP_LEDGER.md)。

## 思路

不写混淆名，写**特征**：字符串常量、没混淆的类名、Gson 字段名、注解（Retrofit 路径）、源文件名、数字常量、
调用关系、字段读写、方法形状、指令顺序……每个 Hook 点是一条“查询”，**唯一命中**才算找到，多命中、零命中都不猜。

同一套查询可用两个引擎逐条对照：

- **电脑上**用 dexlib2 全量索引：生成随模块打包的内置表、做升级分析；
- **手机上**用 DexKit 现场解析：宿主升级到没内置的版本，模块 App 在后台扫一遍，宿主当场热替换。

## 能做什么

| 问题 | 命令 / 模块 | 效果（小红书实测） |
|---|---|---|
| 升级了什么 | `inspect`、`diff` | 签名、清单、原生库、开源库、网络接口、字符串的变化；旧类 → 新类的混淆映射（9.49.1 → 9.50.0：27 万个类配上 97%，已知的 206 个类精度 100%、召回 99.5%）；输出 jadx 能加载的 `mapping.txt` |
| 模块哪里会坏 | `diff --spec` | 每个 Hook 点：位置不变 / 改名但跟上了 / 找不到（附推测位置）/ 方法体变化大 / Hook 可能不生效（会被内联、抽象方法） |
| 自动适配 | `runtime`、`dexkit` | 内置表 → 本机 DexKit 适配 → 只停用找不到的功能；表和安装包身份不符时不用 |
| 写查询、修查询 | `suggest`、`repair` | 从 jadx 里看到的目标自动写出最稳的查询（抽样 55 个类，写出 49 个，全部正确）；新版找不到的符号诊断原因、给出修好的查询（复现了历史上手工修的 attachBrowser） |
| 查询够不够稳 | `matrix` | 多版本矩阵、漂移、余量（去掉一个条件就不唯一的“单点依赖”）、DexKit 一致性 |
| 打包的开源库 | `libs` | 认出 31 个主流库（含 2025–2026 KMP/Jetpack/国内生态库）的版本，把混淆后的库类配回原名：小红书里认出 OkHttp 3.14.9、Retrofit 2.8～2.9、RxJava 2、Gson 2.9.1、协程 1.7.3 等 12 个；R8 混淆的 OkHttp 版本认对、类对应 56/60 正确 |
| 给 Agent 用 | `mcp` | 以上命令作为 MCP 工具，Claude 这类 Agent 可以直接跑“出报告 → 修查询 → 验证” |

## 模块

| 模块 | 内容 |
|---|---|
| `core` | 查询模型（Kotlin DSL / YAML / JSON，含 `nativeSymbols`）、解析器（含 `R8MergeDetector`）、符号表、目录指纹、依赖图检查、余量分析、审计引擎、版本矩阵 |
| `apk-lite` | 零 `apksig` 轻量 APK 工具：二进制 `AndroidManifest.xml`（`BinaryXml`）、`resources.arsc`（`ArscTable`）、拆分包（`ApkSet`）与快速清单/DEX 探测（`ApkLiteInspector`） |
| `apk` | 完整安装包档案（`api` 暴露 `apk-lite`）：签名（apksig）、流式 ELF/PLT/Demangler、AOB、`Arm64XrefScanner`（含 Flutter `X27` PP 扫描）、`FlutterSnapshotInspector`（含 `BlutterPoolIndex`）与原生符号核验 |
| `dexlib` | dexlib2 全量索引与 `FORMAT = 5` 两段式流式缓存（支持 `loadMetadataOnly()` 元数据极速加载） |
| `dexkit` | DexKit 数据源、`DexKitScan`、稳定 `DynamicDexIdentity` 与 `HostDexKitAdaptEngine`（手机；电脑上配 `dexkit-desktop`） |
| `dexkit-desktop` | 电脑上用 DexKit：JVM 类 + 桌面原生库加载 |
| `runtime` | 手机运行时：`SymbolLinker`（多 `ClassLoader` 链、热叠加、`resolveExecutableOrNull`、线程局部 `MissRecorder`）、`HookCircuitBreaker`（带代际防护熔断）、`DynamicDexObserver`、`AdaptPolicy`、`InstalledDexIdentityCache` |
| `android-runtime` | Android 宿主适配层（依赖 `apk-lite`）：`StageChannel`、`DigestChannel`、`SafeNativeLibraryLoader`、`DynamicDexAdapter`、`FileContractStore`、`RemoteFileTableChannel`、`IsolatedScanPolicy`、`PreFlightScanner`、`HostRuntimeAdapterClient`、`AndroidHostAdapterCoordinator`、`HostApkInspector`/`HostVersion` |
| `diff` | 升级分析：包和清单、代码、网络接口、字符串、混淆映射（含宽容分桶与 R8 合并类）、模块视角、方法体相似度、Hook 风险（含 `R8_MERGED_CLASS` 与 `deoptimizeCandidates`）、原生库 ELF/Build-ID/符号大小/Flutter 漂移 |
| `synth` | `suggest`（自动写查询与漏斗消歧）、`repair`（瓶颈导向放宽、`MethodVariant` 与负向排斥修查询） |
| `libs` | 开源库识别：Maven 官方构件 `BitSet` 无上限版本指纹库、版本判断、类对应 |
| `hooks` | 生产级 Hook 框架适配：`SafeHook`、`ActiveHookStack` + `CrashGuard` + `FeatureQuarantineStore` + `BlackBoxFlightRecorder` + `BootGuard` + `MainThreadAnrWatchdog`、libxposed API 102（含 `deoptimizeCallers`）、传统 Xposed API、YukiHookAPI、EzXHelper、`KavaRefBridge`（框架 compileOnly，内嵌 R8 消费者规则） |
| `bom` | `java-platform` 版本对齐 BOM（`io.github.wzgrx.dexadapt:dexadapt-bom`），统一约束全部 8 个公开库模块版本，零运行时依赖 |
| `cli` | 命令行和 MCP 服务（含 `diagnose`、`native-inspect`、`align-dex`、`audit` 等） |
| `jadx-plugin` | jadx 插件：右键类 / 方法 / 字段生成 YAML 或 Kotlin DSL 查询，支持 Split-APK 提示 |

## 命令行

```bash
./gradlew :cli:installDist      # 生成 cli/build/install/dexadapt/bin/dexadapt
```

```bash
dexadapt inspect app.apk                                   # 安装包档案
dexadapt resolve --spec hooks.yaml --apk app.apk --channel cn          # 按 spec 与渠道解析
dexadapt diagnose --spec hooks.yaml --apk app.apk --id feat.a --json   # 单符号过滤漏斗直查
dexadapt native-inspect app.apk --lib libapp.so --xref anchor --json   # 原生 ELF / PLT / Flutter / ARM64 Xref 探查
dexadapt align-dex dump.dex --out aligned.dex                          # 运行态 Dump DEX 4 字节尾对齐与校验和修复
dexadapt audit --spec hooks.yaml --apk v1.apk --apk v2.apk --critical antiDetect. --max-shape-only 0 --out audit/
dexadapt matrix --spec hooks.yaml --apk v1.apk --apk v2.apk --parity
dexadapt diff old.apk new.apk --spec hooks.yaml --out report/
dexadapt suggest --apk new.apk --target 'a.b.C#m(int)void' --other old.apk
dexadapt repair --spec hooks.yaml --old old.apk --new new.apk
dexadapt upgrade --spec hooks.yaml --old old.apk --new new.apk --out up/   # 一条龙：diff → matrix → repair → summary.md
dexadapt libs app.apk --out libs/
dexadapt export --spec hooks.yaml --out hooks.json
dexadapt lint --spec hooks.yaml --apk app.apk                 # spec 检查器
dexadapt import --from revanced fingerprints.kt --out imported.yaml   # 也支持 morphe、qauxiliary
dexadapt export --spec hooks.yaml --to revanced --out fingerprints.kt
dexadapt codegen --spec hooks.yaml --package my.mod --out HostAccess.kt # 类型化访问器
dexadapt keygen --out table.key && dexadapt sign --key table.key 1234-abcd.json   # 共享适配表
dexadapt mcp                                                # MCP 服务（标准输入输出）
```

jadx 插件（jadx 1.5+）：

```bash
./gradlew :jadx-plugin:pluginJar
jadx plugins --install-jar jadx-plugin/build/libs/dexadapt-jadx-plugin.jar
```

在 jadx 里右键一个类、方法或字段 →“DexAdapt：生成查询”，查询（YAML）弹窗显示并复制到剪贴板。

接到 AI 助手（MCP，标准输入输出；任何支持 MCP 的客户端都能用，下面是常见的几种，字段以各客户端文档为准）：

```bash
claude mcp add dexadapt -- /path/to/dexadapt/cli/build/install/dexadapt/bin/dexadapt mcp    # Claude Code
```

```toml
# Codex CLI：~/.codex/config.toml（diff、matrix 要几分钟，把工具超时调大）
[mcp_servers.dexadapt]
command = "/path/to/dexadapt/cli/build/install/dexadapt/bin/dexadapt"
args = ["mcp"]
tool_timeout_sec = 900
```

```json
{ "mcpServers": { "dexadapt": { "command": "/path/to/dexadapt/cli/build/install/dexadapt/bin/dexadapt", "args": ["mcp"] } } }
```

最后这种写法用于 Cursor、Gemini CLI、Cline 等。工具有 inspect、resolve、diagnose、native_inspect、probe、audit、matrix、diff、suggest、repair、upgrade、libs、decompile、lint、export；
每次调用在子进程里跑（原生库的日志不会混进通道），客户端带进度令牌时长任务每 10 秒报一次进度。给 AI 的使用说明见
[AGENTS.md](AGENTS.md)。

## 在模块里用

1. 用 Kotlin DSL 或 YAML 写查询（[docs/SPEC.md](docs/SPEC.md)），模块构建时引用 `dexadapt-core`；
2. 电脑上对已知版本生成内置表（`resolve` / `matrix`），打包进模块；
3. 宿主进程里用 `runtime` 的 `AdaptPolicy.choose` 选表、`SymbolLinker` 拿 `Method` / `Field`；
4. 模块 App 里用 `AdaptPolicy.decide` 判断要不要扫、`DexKitScan` + `SymbolResolver` 本机适配、`AdaptPolicy.stamp` 盖身份，
   再把表交给宿主进程热替换。

宿主升级、安装摘要与恢复回执接入见 [运行时升级指南](docs/UPGRADE_RUNTIME.md)；旧选表 API 保持兼容，新接入必须使用严格身份入口。

已经用了某个 Hook 框架的模块不用改写法，用 `hooks` 模块的适配（成员按符号表找、找不到不挂、观察模式自动接上）：

```kotlin
val hooks = SymbolHooks(linker, contracts = { monitor })                       // runtime 模块
xposed.hook(hooks, MySymbols.bind) { chain -> chain.proceed() }               // libxposed
hooks.hookMethod(MySymbols.bind, after = { param -> param.result = null })     // 传统 XposedBridge
hookSymbol(hooks, MySymbols.bind) { after { result = null } }                 // YukiHookAPI，写在 loadApp { } 里
hooks.createHook(MySymbols.bind) { before { param -> } }                      // EzXHelper
linker.clazz(MySymbols.feed).resolve().firstField { name = "poi" }            // KavaRef：拿到 Class 后照常用
```

红薯助手是完整的例子：`HostSymbols`、`FeatureRuntime`（宿主进程）和 `HostAdapter`（模块 App）；
哔哩净界是 libxposed + 多宿主（国内版、国际版）的例子。

### 使用方固定版本

使用方用复合构建（`includeBuild("../dexadapt")`）直接引用源码，DexAdapt 一改，旧的发版就重建不出来。所以：

- DexAdapt 按 tag 发版（`v0.2.0` …，见 [CHANGELOG.md](CHANGELOG.md)）；
- 使用方在 `gradle/dexadapt.commit` 记下用的提交，发版门禁核对 `../dexadapt` 正好在这个提交、没有未提交的改动
  （例如哔哩净界的 `scripts/verify.sh`）；
- 改了 `SymbolResolver` / `SymbolSource` / `DexKitSource` 后，使用方的解析代码摘要（`RESOLVER_SOURCES`）要跟着更新，
  各手机上的本机表才会重扫。

## 开源库识别

指纹库来自 Maven 上各库的官方构件（`dexadapt libs-db` 下载、建库，随发布打包一份常用库的）。每个版本记下用到的
“有特征的字符串”：R8 会内联、合并类，方法体整段的指纹在 App 里只剩两三成对得上，字符串即使被内联也还在。

- 版本：每个版本按“它的字符串出现了多少、只有别的版本才有的字符串出现了多少”打分，分数并列的给出一段版本；
- 类对应：库类的字符串在 App 里被哪些类用到，投票，票数明显领先才算。
- 一些“附带”的发现：小红书 Play 版的 Google 广告 SDK 里内嵌了一份改了包名的 ExoPlayer，腾讯人脸 SDK 自带一份
  改了包名的 OkHttp——报告的“包被改到了哪里”会列出来。
- 局限：R8 把一个类的代码内联进调用者后，它的字符串跟着搬家，这种类会配错或配不上（基准里 4/60 配错都是这种）。

## 开发

- JDK 17+ 运行 Gradle，`./gradlew test`；GitHub Actions 每次推送跑一遍（没有 APK 样本，相关测试跳过）。
- APK 索引记录：每个 APK 只用 dexlib2 解析一次，结果存在 `~/.cache/dexadapt/index`（小红书一个约 180 MB，读回来约 6 秒，
  直接解析约 40 秒；最多留 8 个）。`DEXADAPT_CACHE` 改目录，设成 `off` 关掉。
- 用真实 APK 的测试读 `DEXADAPT_SAMPLES`（默认 `~/projects/xhs-apks`），没有就跳过。
- DexKit 相关测试需要桌面原生库：`scripts/build-dexkit-desktop.sh`（需要 git、cmake、ninja、clang）。
- 开源库指纹库：`scripts/build-libdb.sh`（下载 Maven 构件，缓存在 `~/.cache/dexadapt/maven`）。

## 0.3.0 维护增强

索引缓存使用真实DEX内容摘要和载荷校验，默认最多64条/4GiB；`DEXADAPT_CACHE_MAX_ENTRIES`、`DEXADAPT_CACHE_MAX_BYTES`（正整数）可调整，`DEXADAPT_CACHE=off`仍可禁用。缓存格式升级后旧记录不会误用。

- `probe --spec hooks.yaml --apk old.apk --baseline previous.yaml --id player.menu --json`：只解析指定符号及其下游，不做余量扫描。对同一个包比较旧、新 spec，报告目标变化、缺失、依赖链、DEX 摘要和耗时；有缺失、退化或目标变化时返回 3。CLI 和 MCP 均可用。脚本使用 DexKit 时请加 `--out report.json`，原生库可能往终端输出日志。
- `matrix --incremental`：以包名、构建、完整 DEX 摘要和引擎隔离缓存。目录未变时直接复用表与余量，无需打开 Dexlib 索引；改目录后只解析定义或递归依赖变动的符号，并只重算失效的余量。默认仍全量计算。manifest.json 记录 `fresh/partial/reused`、是否打开索引、分段耗时、解析及余量的重算数和复用数；`--parity` 始终用 DexKit 重新验证。若使用方有意只要求已知构建一致，可以显式加 `--parity-known-only`，未知构建需另测。
- `repair --apk <额外样本> --channel <路径>=cn --out <目录> --json`：使用真实old/new-build，保留pins/absentIn/contract；候选依赖重新绑定，额外样本逐个验证原目标不变，输出repair.json和candidate-spec.json。
- `upgrade --verify-repairs --parity [--incremental]`：对独立候选重新跑全版本矩阵，原spec不覆盖。Kotlin目录作为源的使用方仍需把经审查的查询写回Kotlin，而不是只改生成YAML。上述选项亦由MCP暴露。
- 完整代码split可做桌面diff；桌面多代码表使用复合身份，base-only消费者会安全拒绝不匹配表，需要消费者支持完整代码身份后才可部署。单代码APK的身份与匹配语义不变。
- 方法差异保留操作码分数，另列字符串加载顺序、常量/调用/字段变化证据；1.0不代表语义等价。lint提示Kotlin实现名的脆弱依赖。

本次不改SymbolResolver/SymbolSource/DexKitSource匹配规则，旧消费者不必因解析语义变化强制重扫；升级依赖仍应固定提交并执行各自矩阵回归。

Android 传输模块 `android-runtime` 只依赖 `runtime`、`apk-lite`（零 `apksig`）与编译期 `android.jar`，不引入 Hook 框架。
