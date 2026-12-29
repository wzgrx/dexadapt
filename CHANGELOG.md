# 更新日志

## 0.24.0 · 现代 API 102 收口、全仓并发与信任链硬化、巨石拆薄、16KB 页对齐与 43 项 FORMAT 3 指纹库

> **升级提示**：
> - `DexAdaptEngine.RESOLVER_EPOCH` 递增至 `18`，`core/build.gradle.kts` `RESOLVER_DIGEST` 补齐至全部 22 个解析器核心文件并启用缺文件 fail-fast，下游消费方需使用 `0.24.0` 重新生成内置符号表 JSON；
> - `:hooks` 正式移除已淘汰的传统 Xposed 82 / YukiHookAPI / EzXHelper / KavaRef 适配器与 `api.xposed.info` 仓库，全面收敛至现代 `libxposed:api:102.0.0`；
> - Tier 2/3 正式退役 v0.17 过渡兼容桥（MCP 文件工具 `outputDirectory`、`DexDumpAlign`/`Suggester`/`Maven` 旧桥接重载、`Main.kt` `legacy-conflicts` 迁移、`BootGuard` v1 旧状态文件与 `RemoteFileTableChannel` v0.17 Unicode 命名回退）。

- **DA24-01（CI 13/15 模块止血、构建统一与遗留适配器彻底清理）**
  - 修复 `.github/workflows/ci.yml` 全部 4 处模块集合断言以纳入 `:bom`（纯 JVM 13 模块 / Android 完整 15 模块），补齐离线分发文档非空校验；`settings.gradle.kts` 统一导出 `publicLibraryModules` 作为根 ABI 守卫与 `:bom` 的单一真相源，删除死函数 `androidJar()` 与 `cli/build.gradle.kts` 缺失 `LICENSE` 静默条目；
  - 彻底删除 `XposedHooks`、`LegacyXposedBridge`、`YukiHooks`、`EzXHelperHooks`、`KavaRefBridge`、`WeakIdentityStateStore` 及 KavaRef 测试桩，移除 `api.xposed.info` 仓库与 4 项旧坐标依赖，精简 `dexadapt-hooks.pro` 为仅 `-dontwarn io.github.libxposed.api.**` 并同步更新 `hooks/api/hooks.api` 与 `verify-maven-consumer.{sh,ps1}`；
  - 全仓 `*/src/main/` 清零裸 `catch (_: Throwable)` 并移除 84 处不可达死 `catch (e: VirtualMachineError)` 分支。
- **DA24-02（`:dexlib` `IndexCache` v5 并发锁、身份校验与有界流写入）**
  - 强制读写 `key == keyForDigest(digest)` 对齐；引入目录级跨进程 `FileLock` 统一保护发布、旧格式清理与按单次采样 `lastModified` 淘汰；读端区分格式损坏与瞬时 IO 错误并在删除前复核 `fileKey` 防止误删并发替换新文件；新增 `BoundedOutputStream` 超预算即时中止写入避免无谓 `fd.sync()`。
- **DA24-03（`:runtime` 原子代际熔断器、事务串行化与票据原子性）**
  - `HookCircuitBreaker` 以不可变 `GenerationState` 消除 `resetAll`/`reset(key)` TOCTOU 竞态，同线程同键重入 `ThreadLocal` 升级 LIFO 栈，拒绝空 `permit` 绕过 `HALF_OPEN` 探针，`guard()` 隔离 `action()` 与成功遥测异常域，默认计时切至单调纳秒时钟并在锁外按需构建遥测事件；
  - `SymbolLinker` 统一写序列化并在局部副本上合成叠加层，普通嵌套 `withSnapshot` 保持外层快照一致，叠加层覆盖符号时整体替换关联 `guesses`/`dexProofs`/`confidenceScores`/`deoptimizeCallers`，收紧 `updateDelivery` 可变边界；
  - `InstalledDexIdentityCache` 原子产出 `(identity, ticket)` 消除同版本覆盖安装错绑，统一单飞计算所有权并在读后复核安装快照与严守中断/总预算退出。
- **DA24-04（`:dexkit` 强/弱身份分级、快查提速与调度终态保障）**
  - `DynamicDexIdentity` 显式区分 `STRONG_CONTENT` 与 `WEAK_METADATA`（导出数量校验 + 支持私有 `cacheDir` + 协作取消），修复 `HostDexKitAdaptEngine` 身份循环自证并禁止弱身份写入持久缓存或作为 WarmStart 种子，缓存快查优先命中标准 `hostCode.dexSha256` 避免多余全量 APK 哈希；
  - `HostScanDispatcher` 合并键纳入 `ClassLoader` 实例标识，淘汰旧排队任务在锁外交付 `superseded` 终态，新增单键监听器上限并删除死代码。
- **DA24-05（`:android-runtime` 通道并发硬化、单次流式原生库加载 + 16KB 预检与协调器拆薄）**
  - `DigestChannel` 改用 `ConcurrentHashMap.compute` 彻底消除并发淘汰竞态，修复负 `overflow` 泄漏 `inFlight`，默认线程池开启 `allowCoreThreadTimeOut(true)`，按 UTF-8 字节限长并增加过期任务超时中断；`StageChannel` 改为先入表再 `linkToDeath`（同步死亡精确回滚）；`HostRuntimeAdapterClient` 排空缓冲后再开放实时门控并按订阅代际过滤通知、调度失败自动复位；
  - `SafeNativeLibraryLoader` 优化为单次打开 `ZipFile` + 锁外流式解压同步算 SHA-256 + 锁内原子发布，并新增 Android 15–17 ELF64 `PT_LOAD` 16KB 页对齐预检；
  - `RemoteFileTableChannel` 退役 v0.17 Unicode/无渠道旧命名回退、收紧纯 ASCII 文件名校验、强制非空 `expectedRecoveryToken` 与统一作用域锁；`AndroidHostAdapterCoordinator`（1,074 行 → 300 行）拆薄为 4 个内聚文件并在 `resyncRemote` 强校验包名一致。
- **DA24-06（`:hooks` 护盾硬化、`CrashGuard` 拆薄与 API 102 增量增强）**
  - `SafeHook` `InstallRecorder` 保留卸载失败句柄供重试并在回滚循环末单次恢复中断位，`execute` 删除 3 处提前释放 permit；`LibXposedHooks` 升级四态 `GuardedXposedChain`、嵌套 `finally` 防活跃栈泄漏、单次表快照 `deoptimizeCallers`，新增 `HookHandle.replaceHookSafe(...)`；`ActiveHookStack` 核验线程对象引用并节流清理；
  - `CrashGuard.kt`（1,000 行 → 255 行）拆薄为 `CrashGuard.kt`、`FeatureQuarantineStore.kt`、`JavaCrashBlackboxHandler.kt`（入口核验 `installed` 并隔离委派二次异常兜底）；`MainThreadAnrWatchdog` 改代际锁门控提交隔离、复用单 `Handler` 与有界堆栈格式化；`BootGuard` 彻底退役 v1 旧状态路径；`StealthHookInstaller` 新增 `installAllHandles(...)` 可回滚句柄入口。
- **DA24-07（`:core` `SymbolResolver` 3,070 行巨石拆薄、WarmStart 提速与 ARM64/ELF/指纹库升级）**
  - `SymbolResolver.kt`（3,070 行）拆薄为 6 个 `<750` 行内聚文件（`SymbolResolver`、`ResolverDiagnostics`、`ResolverMatcher`、`IncrementalAndTableRunner`、`StagedAndJointResolver`、`ResolverTypeHelpers`，公开 ABI 零差异），全部纳入 22 文件 fail-fast `RESOLVER_DIGEST`，`RESOLVER_EPOCH` 升至 `18`；`WarmStart` 消除 O(N^2) 全量重灌并支持协作取消与三类失效细分；诊断快照改为 `AtomicReference` 原子发布；
  - `:apk-lite` 抽离共享 `Arm64InsnDecoder` 消除与 `:apk` 的解码重复；`:apk` `Elf.LoadSegment` 兼容补充 `align` 并新增 `Elf.is16KbPageAligned`；
  - 重建内置 `libs/src/main/resources/dexadapt/libs.json.gz` 为覆盖 43 项 `KnownLibraries.ALL` 的 `FORMAT = 3` 指纹库；全仓与 BOM 升级至 `0.24.0` 并更新 `AGENTS.md` / `README.md` / `docs/SUPPORT_TIERS.md`。

## 0.23.0 · 内存回退身份修复、多用户分身运行时、Split/XAPK 真主包识别、包可见性护盾与 Warm-Start 全引擎加速

8 个公开库保留全部既有签名（零破坏纯增量扩展）。`RESOLVER_DIGEST` 的 8 个核心输入文件保持不变，升级无需因解析摘要变化重建既有内置符号表。

- **DA23-01（`StackTraceSanitizer` 伪装包名过滤修复与 `/proc` 零分配清洗）** 修复 `DEFAULT_PROTECTED_PREFIXES`（`com.google.android` / `com.android`）在初始化与查询时误过滤 `com.google.android.hmal` 及用户自定义伪装包名的问题（引入精细 `CORE_UNHIDEABLE_PACKAGES` 严格保护 `gms`/`vending`/`systemui`/`webview` 等核心系统包且不影响栈帧类保护）；`sanitizeProcLines` 与 `shouldHidePath` 改为基于原串切片的 ASCII 零分配扫描，无敏感行时直接原样返回输入引用。
- **DA23-02（`HostDexKitAdaptEngine` 内存 `ClassLoader` 回退校验修复与免 JNI 冷缓存快查）** 修复物理 APK 不可读回退至 `openClassLoaderScan`（`classloader_memory`）后因 `DynamicDexIdentity` 与物理 `hostCode.dexSha256` 不同导致 `SymbolTableValidator.requireComplete` 抛异常并误入 10 分钟 `.backoff` 冷却的缺陷；`DynamicDexIdentity` 新增 `ofClassLoaderFilesOrNull`，支持在加载 `libdexkit.so` 前直接命中物理 `ClassLoader` 落盘缓存。
- **DA23-03（Split-APK / `.xapk` `<manifest split>` 真主包判定、拆分清单合并与 JADX 直开）** `ApkLiteInspector` 新增 `readSplitName` 与 `isBaseApk`；`ApkSet.order`、`PreFlightScanner.orderedCluster` 与 `DexAdaptJadxPlugin.orderCodeApks` 按根 `<manifest>` 无 `split` 属性精准锁定真主包（彻底解决 `.xapk` 中 `ad_dynamic.apk` 排在 `<pkg>.apk` 之前误当主包的问题）；`ApkInspector` 新增动态特性拆包 `Manifest.merge`；JADX 插件支持直开 `.apks` / `.xapk` / `.apkm` 自动解包合并。
- **DA23-04（Android 多用户 / 应用分身跨用户运行时感知与全拆包安装指纹）** `:android-runtime` 新增 `AndroidMultiUser`（`uid / 100_000` 与 `<userId>@<authority>` 解析，严拒 `system`/`shell` 跨用户伪装）；`DigestChannel` 与 `StageChannel.Receiver` 支持双开/工作资料跨用户同应用校验与模块 APK 证书兜底核验；`HostVersion.installationIdentity` 覆盖全部 `splitSourceDirs`。
- **DA23-05（`PackageConcealmentPolicy`、`ApplicationPackageManager` 护盾下沉与 2026 全球/国内广告传感器分桶）** `:runtime` 新增 `PackageConcealmentPolicy` 与预编译零分配 `AdSdkSensorClassifier.CompiledPolicy`，扩充 Google Play / 全球主流商业广告 SDK（AdMob、AppLovin、Unity、IronSource、Meta、Vungle/Liftoff、InMobi、Moloco、Pangle Global、Bigo 等）及 2026 国内聚合摇一摇 SDK；`:hooks` `StealthHookInstaller` 新增 `ArgumentRewritingHookInvocation`、`Policy.withPackageConcealment` 与 `installPackageManagerShield`。
- **DA23-06（`DexIndex` + `withArsc` Warm-Start 贯通与 `Suggester` 跨拆包关系合成 5x–15x 提速）** `DexIndex` 与 `ArscSymbolSource` 实现 `CandidateLookup`（并提供 `unwrapArsc()`）；修复 `Suggester` 在 `withArsc` 包装单包与 `MultiSource` Split-APK 下丢失跨类 `calledBy` / `readIn` / `writeIn` 合成的问题，并共享单次 `SuggestSession` 消除 `ownerSym` 重复求解。
- **DA23-07（开源库指纹库扩充与版本同步）** `KnownLibraries` 由 31 项扩充至 43 项（新增 Fresco、Google Tink、BouncyCastle、gRPC、Apollo Kotlin、Jackson、Jsoup、Timber、ReLinker、Dagger、Hilt、Paging 3）；全部模块与 BOM 同步升级至 `0.23.0`。

## 0.22.0 · 后台静默升级预适配、Flutter Dart AOT 特征码定位与宿主反检测护盾

8 个公开库保留全部既有签名（零破坏增量扩展）。`RESOLVER_DIGEST` 的 8 个核心输入文件保持不变，升级无需因解析摘要变化重建既有内置符号表。

- **DA22-01（后台静默升级预适配下沉）** `:runtime` 新增 `AutoAdaptCoordinator`（按目标键单飞隔离、运行中连续升级广播合并保留最新续检、失败自愈释放槽位、同步执行器线程局部蹦床防栈溢出）；`:android-runtime` 新增 `PackageUpgradePreAdapter`（监听 `ACTION_PACKAGE_REPLACED` / `ACTION_PACKAGE_ADDED`，API 33+ `RECEIVER_NOT_EXPORTED`，自动跳过 `EXTRA_REPLACING=true` 中间广播并支持马甲换包动态包名映射）。
- **DA22-02（Flutter Dart AOT 轻量特征码与字符串交叉引用定位）** `:apk-lite`（零 `apksig` 依赖，由 `:apk` 与 `:android-runtime` 自动透传暴露）新增 `Arm64AotSignatureScanner`，直接从 APK / Split APK 或内存 ELF64 提取 Dart AOT `snapshot_hash`，支持掩码指令特征码（`AotPatternQuery`）与 `.rodata` → `ADRP+ADD/LDR` → 函数序言回溯 → `BL` 调用点（`RodataStringXrefQuery`）双重定位，多重命中或缺失一律 fail-closed（`Unique` / `Missing` / `Ambiguous`）。
- **DA22-03（宿主反检测与摇一摇广告传感器防护基座）** `:runtime` 新增 `StackTraceSanitizer`（128 槽 ASCII 分桶零正则调用栈/包名/`/proc` 映射清洗，严格豁免系统与宿主命名空间）、`AdSdkSensorClassifier`（覆盖 2026 主流三方与宿主商业广告 SDK 的摇一摇/扭一扭运动传感器注册识别与业务豁免）与 `EnvironmentConcealmentPolicy`（无障碍与开发者/USB 调试开关隐藏策略）；`:hooks` 新增框架无关 `StealthHookInstaller` 一键挂载器。
- **DA22-04** 库与 BOM 同步升级至 0.22.0，更新 ABI 快照与 JUnit 4 完整回归单测。

## 0.21.0 · 宿主异常透传、黑匣子管理与 ARM64 定位

8 个公开库保留全部既有签名。`RESOLVER_DIGEST` 的 8 个输入文件保持不变，升级无需因解析摘要变化重建符号表。

- **DA21-01** libxposed API 102 的方法、别名、安全挂钩及类初始化入口默认使用 `PASSTHROUGH`。宿主原异常与 `SafeHook.ThrowToHost` 原样交付，模块回调故障仍由既有守卫处理。可在 `configure` 中覆盖为 `PROTECTIVE`。修复静态 `proceedWith(null, args)` 丢失参数和虚拟机错误回退时丢失异常的问题。
- **DA21-02** `BlackBoxFlightRecorder.storageReport()` 统计四类日志及同目录普通 `.tmp` 文件的字节数和文件数。可分别清理飞行、崩溃、ANR 日志或调用 `clearAll()`，跳过符号链接和子目录。清理飞行日志会重置 INFO 节流并丢弃已排队的旧记录。`clearFlightLogs()` 默认保留面包屑，`clearAll()` 默认清空。
- **DA21-03** DexKit 的类、方法、字段列表新增 `uniqueOrNull()`。方法列表的 `nonSyntheticUniqueOrNull()` 只在多候选时排除合成和桥接方法。`rankedFirstOrNull(comparator)` 单遍取最小项，同序时取先遇到的候选。
- **DA21-04** `Arm64XrefScanner` 新增 `scanBranchXrefs` 与 `findEnclosingFunctionEntry` 的字节数组和流式重载。前者按调用地址去重并限制每个目标的结果数，后者优先匹配函数符号，再有界回溯序言。`native-inspect` 的 `--branch-to` 和 `--func-entry` 对应 MCP 的 `branch_to` 和 `func_entry` 字符串数组。仅按需输出 `branchXrefs` 和 `functionEntries`，入口未命中记为 `null`。
- **DA21-05** 库与 BOM 同步升级至 0.21.0，更新 ABI 快照、JUnit 4 回归测试和接入示例。

## 0.20.0 · 生产级可靠性架构加固、跨版本 Warm-Start 增量解析、R8 开箱消费与 BOM 统一版本对齐

> **升级提示**：本版本保持 8 个公开库模块 **0 BREAKING ABI / 0 删除声明** 兼容；因内部修改了 `SymbolResolver` 与 `DexKit` 增量解析路径，下游模块如使用 `DexAdaptEngine.RESOLVER_DIGEST` 绑定缓存摘要需同步更新解析代码摘要；若消费方以旧版本内联调用 `SafeHook.InstallRecorder.installTransaction`，推荐随 v0.20.0 重新编译以获得非内联 `installIsolated` 隔离回滚实现。

- **R8 消费规则与统一版本对齐（`DA20-01`、`DA20-18`、`DA20-20`）**：
  - `dexadapt-hooks` JAR 内嵌 `META-INF/proguard/dexadapt-hooks.pro` 消费者规则，精准覆盖 5 组可选 Hook 框架（`de.robv.android.xposed.**`、`io.github.libxposed.api.**`、`com.highcapable.yukihookapi.**`、`com.highcapable.kavaref.**`、`com.github.kyuubiran.ezxhelper.**`），下游 Android Release 启用 R8 时无需手写任何 `-dontwarn` 即可开箱编译；同时为 `hooks/build.gradle.kts` `AarClasses` 补齐缺失 `classes.jar` 显式报错。
  - 新增 `:bom`（`io.github.wzgrx.dexadapt:dexadapt-bom`，`java-platform`）对齐全部 8 个公开库模块版本约束且不拉入任何运行时依赖。
  - 全面升级 `scripts/verify-maven-consumer.ps1` 与 `scripts/verify-maven-consumer.sh`：发布全部 9 个公开制品至隔离临时仓库，新增 `runtime` POM 全范围禁 `apksig`、POM-only（`mavenPom()` + `ignoreGradleMetadataRedirection()`）与 Gradle Metadata（`gradleMetadata()`）双路径消费矩阵、BOM 独立/对齐消费、全部负向元数据自检，以及真实 Android Release R8 零手写 `-dontwarn` 压缩构建与负向缺失类校验。
- **全仓异常策略、崩溃黑匣子、SafeHook 与事务回滚加固（`DA20-02`、`DA20-03`、`DA20-04`、`DA20-05`）**：
  - `:core` 新增统一异常边界工具 `SafeCatching`（`catchingNonFatal`、`catchingNonFatalOrNull`、`runDiagnosticCallback`），纯 JVM 零协程依赖；全仓统一传播 `VirtualMachineError`、`CancellationException` 与 `InterruptedException`（并自动恢复线程中断标志），杜绝扫描或调度中断被静默转为普通失败。
  - `JavaCrashBlackboxHandler` 升级为单一 `@Volatile` `CrashDispatchState` 快照、最外层 `finally` 原异常链必转发（覆盖 `ThreadLocal`/状态初始化 OOM）、原异常为 `VirtualMachineError` 走最小路径跳过高分配记录、四态重入保护（`IDLE`/`RECORDING`/`FORWARDING`/`FALLBACK`）与有界代理链环检测。
  - `SafeHook` 重构 `ChainCall` 四态机（保留合法 `null` 与 `VirtualMachineError` 终态、拒绝 `INVOKING` 重入），分离业务执行、单次探针结算与诊断隔离三阶段，彻底修复 `activeStack.push()` 异常或中断/取消导致的半开探针泄漏与诊断异常二次记账，无监听器热路径零 `HookEvidence`/值比较开销。
  - `BindingTransaction` 将 `pause(true)` 纳入保护区、引入 `RollbackFailures.addSuppressedSafe` 防自抑制、回滚遇取消/中断继续独立清理并延迟传播原异常、遇 `VirtualMachineError` 紧急终止保持暂停态；`SafeHook.InstallRecorder` 新增非内联 `installIsolated` 提供单次调用独立回滚缓冲并消除跨线程误回滚。
- **调度锁序、多进程状态一致性与统一表校验（`DA20-06`、`DA20-07`、`DA20-08`）**：
  - `UpgradeCoordinator` 引入 `ScheduleState` 四态机（`IDLE`/`SCHEDULED`/`DRAINING`/`RESCHEDULE_REQUIRED`）与引用计数 `HostCommitQueue`，修复执行器拒绝后队列卡死、同步执行器递归溢出及跨包嵌套循环等待，并保证过时代际绝不确认或落盘覆写新代际；`AndroidHostAdapterCoordinator` 包锁同步改为引用计数释放。
  - `:core` 新增 `BoundedStateFile`（进程内引用计数路径锁 + 跨进程 `.lock` 文件锁 + 崩溃路径有界等待）；`BootGuard` 与 `FeatureQuarantineStore` 全部改为先原子落盘成功再提交内存态，`BootGuard` 采用防碰撞摘要文件名（支持 v1 一次性只读迁移）与饱和计数，`FeatureQuarantineStore` 实施溢出安全截止时间与确定性体积裁剪。
  - `:runtime` 新增统一入口 `SymbolTableValidator`（`requireConsistent` / `requireComplete` / `requireStaged`），贯通 `AdaptPolicy`、`UpgradeCoordinator`、`AndroidHostAdapterCoordinator` 与 `HostDexKitAdaptEngine`，从源头拦截标志冲突、集合交集、空白 ID、内部符号泄漏与身份漂移。
- **跨版本 Warm-Start 增量解析与单会话分阶段管线（`DA20-09`、`DA20-10`、`DA20-11`）**：
  - `:core` 新增 `CandidateLookup`、`ResolutionDependencyGraph`、`IncrementalResolutionPlan` 与 `WarmStart`，在当前版本完整候选空间内重新证明历史候选等价性并按 `O(V+E)` 依赖/原子组闭包计算差量补扫，经 10,000 种子差分测试证明与完整冷扫 100% 语义等价。
  - `SymbolResolver` 引入单会话 `createCatalogSession` 消除跨目录配置污染，新增 `tableIncrementally(catalog, seed, priorityIds, onStage, onProgress)` 共享单次会话、按阶段延迟求解 `JointGroup`、输出独立不可变阶段快照并保持进度单调不归零。
  - `:runtime` 新增 `WarmSeedProvider` 与 `StagedAdaptation.planIds`；`:android-runtime` 新增 `CatalogScanRunner` 与 `AndroidHostAdapterCoordinator.adaptIncrementally`；`:dexkit` 新增 `DexKitCandidateLookup` 与 `HostDexKitAdaptEngine.scanIncrementally`，全链路贯通单会话分阶段 + Warm-Start 且严格阻止阶段表进入完整表缓存。
- **并发与资源边界治理（`DA20-12`、`DA20-13`、`DA20-14`、`DA20-15`）**：
  - `InstalledDexIdentityCache` 采用 `SlotState(generation, entry)` 原子 CAS 发布，票据等待遇中断立即终止（绝不回落重型摘要），并增加单调截止时间与迭代上限。
  - `:core` 新增 `BoundedFileReads` 流式预算读取；`:dexkit` 新增 `HostScanDispatcher`（有界队列 16、同身份合并、旧任务取代、取消释放引用、不关闭外部执行器），`HostDexKitAdaptEngine` 接入单调冷却与中断不记冷却。
  - `MainThreadAnrWatchdog` 采用 `AtomicBoolean` 幂等触发、单调时长计算、中断退出恢复标志及捕获/发射前后生命周期代际复验。
  - `:hooks` 新增 `WeakIdentityStateStore`（`ConcurrentHashMap` + `WeakIdentityKey` + `ReferenceQueue` 有界回收）替换 `LegacyXposedBridge` 与 `YukiHooks` 中的 `WeakHashMap`，消除值相等碰撞与热路径全局锁竞争。
- **统一诊断脱敏、用户目录边界与确定性 Builder（`DA20-16`、`DA20-17`、`DA20-19`）**：
  - `:runtime` 新增 `DiagnosticSanitizer` 与 `BoundedThrowableFormatter` 统一 `:runtime` / `:hooks` 全部脱敏规则并集（含线性受限路径段扫描器，完整覆盖 Windows/Unix 任意词数与连续空格用户目录且不跨行、幂等、脱敏失败永不回吐原文）及有界堆栈格式化（深度 8、单异常 64 帧、suppressed 总数 8、总字符 16 KiB、循环引用检测）。
  - `DiagnosticSummary.Builder` 重构为显式/自动分槽无序合并、饱和纳秒累计、`build()` 统一单次脱敏与同优先级确定性裁决（经 10,000 种子随机乱序排列属性测试验证输出完全一致）。

## 0.19.0 · 验证体系、性能基准、诊断契约、持久化兼容矩阵与 CI 确定性全面升级

- **DA-05（CI 确定性与 Android SDK 平台版本元组选择）**：
  - `settings.gradle.kts` 升级 `resolveAndroidJar()`：按完整 `(major, minor, extension)` 数值版本元组降序排序（精确处理 `android-37.2`/`android-37.0`/`android-36-ext15`/`android-35`），支持 `DEXADAPT_ANDROID_JAR` 与 `DEXADAPT_ANDROID_PLATFORM` 显式覆盖及 `none`/`off` 纯 JVM 开关，并在配置期打印选中 `android.jar` 路径、平台标识与来源；新增参数化单测 `AndroidPlatformVersionParseParameterizedTest` 与 `AndroidSdkSelectorTest`。
  - `.github/workflows/ci.yml` 彻底消除 Windows SDK 断言静默跳过分支，清晰拆分为 `jvm-only`（12 模块）、`android-enabled`（Linux + Windows 强制校验 `:hooks` 与 `:android-runtime`）与 `release-verify`（14 模块 + 产物检查 + 独立 Maven 消费者校验）三条门禁路径。
- **DA-01（具备独立真值的开放 APK 测试夹具、三方校验与跳过测试账本）**：
  - 新增 `OpenApkFixtures`、`OpenApkGroundTruthTest` 与 `OpenApkThreeWayParityTest`：零外部专有样本确定性构建 4 类代表性真实 APK（基础 Java/Kotlin 混编含重载/桥接/构造器/泛型字段/注解；多 DEX 多版本 v1→v2 类改名/跨 DEX 迁移/新增参数；同 `versionCode` 多渠道 + Split APK + `resources.arsc` 与 `usesResources`；R8 `$r8$classId` 合并类、协程 `DebugMetadata` 与截断/畸形输入集合），附加本机 `javac` + SDK `d8` 实编译校验，并执行 `GroundTruth == Dexlib [== DexKit]` 三方校验。
  - `IndexCacheTest` 无外部样本时自动回落开放多 DEX 夹具消除跳过；新增 `docs/TEST_SKIP_LEDGER.md` 与 `TestSkipLedgerTest` 守卫全仓环境门控跳过项，新增未登记跳过自动报错。
- **DA-02（四维身份、缓存与交付一致性契约测试套件）**：
  - 新增 `IdentityAndCacheContractTest`（`:runtime`）与 `AndroidIdentityAndCacheContractTest`（`:android-runtime`），完整断言全部 8 项契约矩阵（同版本号换 DEX 字节拒复用、规则变更失效、引擎升级按 `engineFingerprint` 策略处理、仅耗时/时间变化保持 `canonicalDelivery` 等价、降级回退安全复用、缺身份字段保守拒收、分阶段半成品与完整结果严格隔离、同 `versionCode` 多渠道互不串表）。
- **DA-03（增量 / 分阶段 / 完整处理语义等价性属性测试）**：
  - 新增 `ResolutionEquivalencePropertyTest`：固定多组随机种子生成含 `absent`/`missing`/`notApplicable`、`multiEntries`、`coupledGroups`、`jointGroups` 与输入乱序的合成场景，严格验证 `Full == StagedComplete == Parallel(4) == Serial(1) == CacheHit == CacheMiss == RepeatedRun` 语义等价。
- **DA-04（多进程与事务故障注入恢复演练套件）**：
  - 新增 `FaultInjectionRecoveryTest`（`:runtime`）与 `AndroidFaultInjectionRecoveryTest`（`:android-runtime`），系统验证全部 9 项运行时不变量（写盘中途异常无半截文件、发布成功通知失败后重连自愈、旧通知迟到不覆写新表、双线程并发提交/清理保持一致有效态、恢复二次失败进入可诊断降级、回滚半败精确返回 `ROLLBACK_FAILED` 且不误放行、磁盘满/IO 失败不破坏有效表、Binder 反复断开 200 轮资源有界、高频取消重调度无死锁无悬挂）。
- **DA-07（正式性能基准测试套件）**：
  - 新增 `PerformanceBenchmarkSuiteTest`：覆盖 `XS` / `S` / `M` / `L` 四档数据集的序列化/反序列化、指纹计算、`SymbolGraph`、`IndexCache` v5 全量 vs `loadMetadataOnly`、`SymbolResolver` 串行 vs 并行、增量 vs 完整解析，输出含 P50 / P95 与峰值堆内存提示的结构化 JSON 基准报告。
- **DA-08（运行时可观测性升级：`DiagnosticSummary`）**：
  - 在 `:runtime` 新增纯 Kotlin、零破坏、可脱敏导出 JSON 的 `DiagnosticSummary`（关联 `runId`、`stage`、`source`、`cacheMissReason`、`formatVersion`、`recoveryOutcome`、`elapsedMs`、`memorySummary`、`actionableHint`、`degradedReason`、`traceSteps`、`timingPhasesMs`、`contractVerdicts`、`bootMode`、`recentBreadcrumbs` 及多轮指标聚合 `aggregate`），打通 `RecoveryTrace`、`ContractMonitor`、`ScanTiming`、`BindingTransaction`，并在 `:hooks` 新增 `DiagnosticSummaryBridge` 零耦合桥接 `BootGuard` 与 `BlackBoxFlightRecorder`。
- **DA-10（CLI / MCP / JADX 统一机器可读输出契约与跨入口等价测试）**：
  - 新增 `MachineEnvelope`（`schemaVersion`、`completed`、`supported`、`errorKind`、`partial`、`warnings`、`result`），在 CLI（支持可选 `--envelope`）与 MCP `structuredContent`（100% 保留所有既有字段并修复非 JSON 错误文本误解析缺陷）落地稳定错误分类；新增 `CrossEntryContractTest` 与 `JadxDslRoundTripContractTest`。
- **DA-11（全持久化格式跨版本兼容矩阵、模块支持分级与独立 Maven 消费者校验）**：
  - 新增 `FormatCompatibilityMatrixTest` 固化测试 `Spec` v1–v4、`SymbolTable` JSON、`IndexCache` v3–v5、`LibraryDb` FORMAT 2/3、`DiagnosticSummary`、`MachineEnvelope` / MCP 的四态兼容性；
  - 新增 [docs/SUPPORT_TIERS.md](docs/SUPPORT_TIERS.md) 明确 14 模块三级支持承诺与兼容策略；
  - 新增 `scripts/verify-maven-consumer.ps1` 与 `scripts/verify-maven-consumer.sh`，在隔离临时 Maven 仓库构建独立外部消费者工程并校验传递依赖与 `:apk-lite` 零 `apksig` 约束。
- **ABI 与全仓质量门禁**：8 个公开库模块 Kotlin ABI 增量更新 0 删除行 / 0 BREAKING，全 14 模块 `src/main` `!! = 0`、运行期裸 `runCatching = 0`、`-Werror` 0 警告，全量 `check publishToMavenLocal` 绿灯。

## 0.18.0 · 100% 全仓深度重构、全部 P0/P1 清零与全框架安全护盾对齐

- **全部 17 项 P0 严重缺陷彻底根治（零破坏向后兼容）**：
  - **`:runtime` / `:android-runtime` 状态机与并发持久化**：
    - `RecoverySession` & `RecoveryTrace`：使用可空退避截止时间与差值比较 `(now - target) >= 0L`，根治 `System.nanoTime()` 为负时 `RecoveryOutbox.next()` 永久死锁及 `RecoveryTrace.observe()` 时间戳归零；修复迟到 `effect(A)` 覆盖当前活跃交付 `B`；`publish()` 先提交回执再改本地状态；`recoveryTableFingerprint` 委托 `AdaptPolicy.canonicalDelivery` 固定 UTF-8 并剥离易变耗时。
    - `DirectoryAdaptationStore` & `FileContractStore`：按各自专属文件名模式（64 位 hex / `contract-`+64 位 hex）白名单隔离淘汰，绝不误删同目录其他业务 JSON；加目录级互斥锁覆盖写入与淘汰杜绝并发互删；增加符号链接防护与单条目字节上限校验。
    - `RemoteFileTableChannel`：为同包同渠道 `syncTable()` 与 `cleanupStale()` 加范围互斥锁杜绝并发互删新版本；统一纯 ASCII 渠道文件名编码（附 8 位哈希后缀并兼容读取旧名），支持中文及超长渠道名往返一致。
    - `BindingTransaction`：精确追踪卸载旧节点/换表/安装新节点状态，修复回滚中 `replace(old)` 失败仍继续 `node.install()` 及 `finally` 无条件恢复运行的混合态缺陷，新增零破坏衍生只读属性 `rollbackFailed`/`status`；`changed()` 补齐 `multiEntries`/`notApplicable`；绝不吞 `VirtualMachineError`/`CancellationException`。
    - `ContractMonitor`：通过 `persistLock` 序列化快照构造与落盘，杜绝并发旧快照覆写新判定；全路径透传 VME/CE 并不缓存取消异常；缓存正则且先发布失败原因再切换 `VIOLATED`。
  - **`:dexlib` / `:core` 并发解析与图安全**：
    - `OpcodeNames`：重构为全量静态 Dalvik 0x00–0xFF 操作码表（227 条标准指令 + smali payload 伪指令）与 `AtomicReferenceArray` + `ConcurrentHashMap` 无锁并发读，超额扩展名落入哨兵槽 255（`"<unknown>"`）永不硬崩；`IndexCache` 同步支持 256 槽快照与防软链读取，`DexIndex` 线程名中性缩短至 `dex-parse-N`（≤12B）且对 ZIP 内 DEX 施加 128 MiB 上限。
    - `SymbolGraph`：对 `TypeRef` 遍历增加基于对象身份的循环检测与深度上限（64），符号环检查改显式迭代栈，`topologicalLevels` 优化为 O(V+E) Kahn 分层队列。
  - **`:cli` 数据完整性与参数防误覆写**：
    - `DexDumpAlign`：禁止盲信旧 `file_size` 截断有效非零尾部数据（仅在尾部全零、前缀同时通过 SHA-1 + Adler-32 校验或显式 `--trim-to-header` 时裁剪）；同时验证 SHA-1 与 Adler-32；白名单支持标准 112B DEX `035`–`040` 并明确拒绝尚未实现容器感知的 `041`；增设 256 MiB 上限。
    - `Opts` / `Main`：严格区分布尔标志与取值参数，`--out` 等非布尔选项缺值或空串立即报错，彻底杜绝静默归入 flags 退化为原地覆写。
  - **`:diff` / `:libs` / `:jadx-plugin` 安全与防注入**：
    - `DiffReport` & `LibraryReport`：全面转义 Markdown 标题/单元格/列表/代码跨度与 HTML 尖括号；`LibraryReport` 仅格式化固定数值串根治含 `%` 库名触发 `IllegalFormatException` 崩溃。
    - `Maven` & `JarIndex`：严格校验 Maven 坐标、规范路径禁越出缓存根目录与防软链；禁用自动重定向并校验 HTTPS/限跳/防降级/防跨主机；按流式上限（4 MiB 元数据 / 64 MiB 构件）防堆耗尽；`JarIndex` 实施条目数（50,000）、单条（16 MiB）、总展开字节（256 MiB，内外层嵌套 JAR 共享预算）三重防 ZIP 炸弹门禁。
    - `DexAdaptJadxPlugin`：集中逐行转义注释防代码注入、转义全部 Kotlin 关键字与纯下划线、正确输出 `Long.MIN_VALUE`、校验畸形方法描述符防死循环、将文件扫描移出 EDT（线程名 `da-jadx-N`）并防剪贴板竞态，补齐全部 v0.17 DSL 字段。
- **`:hooks` 全框架安全对齐与 Android 13–16 加固**：
  - 开放 `SafeHook.HostCallBridge` 与 `SafeHook.ChainCall.ofBridge`/`invokeHost`；
  - 修复 `LibXposedHooks` `breaker == null && activeStack == null` fast-path 绕过 `XposedHostBoundary` 与 `SkipHook`/`ThrowToHost`，提前构造 `hookSafe` 快照闭包消除热路径分配，并补齐 `hookSafe(AliasSymbol)` 与 `deoptimizeOnInstall` 重载；
  - 全面重构 `XposedHooks`、`EzXHelperHooks`、`YukiHooks`（共享内部 `LegacyXposedBridge` 与 `YukiHookRunner`）：接入 `withSnapshot`、实例注入的 `hooks.isMainThread()`、`HookCircuitBreaker`、`ActiveHookStack`、严格三态状态机（跳过 `before` 绝不误调 `gate.record()`）与中性短键（`"__da_g"`/`"__da_yg"`/`"__da_yp"`），补齐 `featureId`/`activeStack`/`AliasSymbol` 及 `*Safe` 零破坏重载；
  - 升级 `AndroidUpgradeEvents`：API 33+ 切换 `Context.RECEIVER_NOT_EXPORTED`，锁外执行 `enqueue` 消除死锁且初始投递失败自动回滚注册状态，防护空 `applicationContext`/`sourceDir` 与广播/注销异常；
  - `CrashGuard` `FeatureQuarantineStore` 增软链校验，`BootGuard.selectBootMode` 在 `markHealthy()` 后保持幂等，`BlackBoxFlightRecorder` 脱敏 `processName`。
- **全仓高危 P1 / P2 全面收口与生态扩充**：
  - **`:core`**：新增 `ScanContext` 与 `SymbolResolver.withContext` / `tableWithVerifiedEntries(Catalog)`（协作取消与截止时间贯穿 `SymbolResolver`/`JointSolver`）；`Accessors` 默认 `explicitExceptionCatch = true` 并彻底移除全部 4 处裸 `runCatching` 生成模板，改用验证白名单 `ANDROID_PLAIN`（`ArrayAdapter`/`SparseArray` 安全回落 `Any?`）并完善派生名/分组去重与字符串转义；`AuditEngine` 切换 `classDiscriminator = "kind"`（含 `fromJson` 旧格式兼容）、集合级严格四态守恒与参数校验；`Report`/`Html`/`Matrix` 修复 XSS、`Locale.US`、多包/重复 `versionCode` 漂移对齐与无障碍属性；`SymbolResolver` 并行线程名中性化为 `bg-wk-N`；`TableSignature` 换用纯 Kotlin RFC 4648 Base64 兼容 API 24–25；`Fingerprints` 精确区分 `string`/`CONTAINS` 与完整 Dalvik→smali 操作码表；`SpecLint` 补传 `isStatic` 与字段修饰符空查判定。
  - **`:runtime` / `:android-runtime` / `:dexkit` / `:dexkit-desktop` / `:apk-lite` / `:apk`**：新增 `StagedAdaptation.plan/run(Catalog)` 保留耦合/联合组闭包；`UpgradeCoordinator` 异常退出必复位 `scheduled` 并移出磁盘 IO 到锁外、`MANUAL_SCAN` 直扫不读旧缓存；`DynamicDexAdapter` 取消后绝不再触发终态且不误关共享调度器；`AndroidHostAdapterCoordinator` 修正 `publishedNanos` 单位；`HostVersion` 轻量查 `PackageInfo` 避免反复打开 APK ZIP；`SymbolLinker` 修复嵌套快照 `table` 读取、`ClassLoader` 不可变快照与叠加表元数据同步；`DexKitScan`/`RecyclableScan` 原子关闭与引用计数租约杜绝原生桥并发泄漏；`DesktopDexKit` 修复 `"darwin"` 被 `"win"` 误判为 Windows；`ApkSet` 移除 Java 16 `Stream.toList()` 并加 1 GiB 成员上限，`ApkInfo` 保留 `port` 与 16 MiB 清单上限。
  - **`:diff` / `:synth` / `:libs` / `:cli` / 构建与脚本**：`PackageDiff` 补 `SignerStatus` 区分双空签名并含拆包字段；`CodeDiff`/`ClassMatcher` 修复默认包截断与大类 O(N²) 内存分配；`NativeDiff` 支持多共同 ABI；`KnownLibraries` 扩充至 31 个主流库（新增 OkHttp 5 / Kotlinx Serialization / Coil 2&3 / Fastjson2 / Ktor / Wire / Room / WorkManager / DataStore / Koin / Sentry / MMKV）；`MethodPrint` 固定 UTF-8 升级带长度前缀 `FORMAT = 2`；`cli` 全量切换 `AtomicFiles` 与完整 `Catalog`（`matrix`/`diff`/`repair`/`probe`/`--parity`）、`keygen` 原子 `rw-------` 消除 `0644` 竞态、`sign` 拒签 staged/残缺表、`decompile` 防路径穿越、`MatrixCache` 跨 OS 规范路径、`Mcp` 固定 UTF-8 + `@argfile` 突破 Windows 32KB `-cp` 上限 + 进程完整 `try/finally` + 注册 `align_dex`；`settings.gradle.kts` 数值排序 Android API 级别并兼容 `ANDROID_SDK_ROOT`/Windows；CI 增加 Windows 矩阵与 SDK 模块断言。
- **全仓单测补盲与 ABI 守卫**：为历史 8 个零直测文件、4 个间接测文件与 4 个薄覆盖 `:hooks` 适配器全面补齐单元测试与全部 P0/P1 回归测试；8 个公开模块 `.api` 仅含零破坏增量变更，14 模块全绿并通过 `publishToMavenLocal`。

## 0.17.0 · 宿主运行时安全熔断、API 102 深度集成、流式 ELF/ARM64/ARSC 引擎与全链路加固

- **`:core` / `:dexlib` / `:dexkit` / `:dexkit-desktop` 解析与引擎底座升级**：
  - 新增统一原子文件写入工具 `AtomicFiles`（唯一临时文件 + 可选 `fsync` + `ATOMIC_MOVE` 跨分区/Windows 回退）与统一元数据门面 `DexAdaptEngine`（自动生成 `VERSION` / `RESOLVER_DIGEST`）。
  - 扩展 `SymbolTable`（`isStagedPartial`、`notApplicable`、`dexProofs`、`multiEntries`、`deoptimizeCallers`）、`SymbolResolver.isAbsentInBuild`/`withInlineCallers`、`MarginReport.forBuild`/`ofBuilds`（支持同 `versionCode` 多渠道构建）、`Spec.apps`（多宿主包声明）、`Spec.nativeSymbols`（原生符号声明，仅非空时写出并触发 `dexadapt: 4`，贯通 `AuditEngine` / `cli audit` / MCP）、`MultiSymbol`（多目标批量绑定）、`InstructionStep`、`MethodShape.usesResources`（资源名匹配）与 `R8MergeDetector`（识别显式 `$r8$classId` 及二次混淆鉴别字段，联动 `ResolutionFunnel.r8MergedHint`）。
  - 彻底修复解析引擎边界与联合求解缺陷：`enforceCoupledGroups()` 不动点迭代、`MultiSymbol` 随依赖级联回滚、`solveJointGroups()` 拓扑/确定序求解、`tableInStages()` 完整收尾、`table(catalog)` 二次调用不丢组、`Spec.withSymbols()` 跨类型替换清理旧键、`TypeRef.OneOf` 任一候选项解析即合法、`calls`/`callsExact` 与 R8 rebinding 对齐、纯 `calledBy` 覆盖继承方法、`diagnoseClass()` 补全 `name` 过滤及 `JointSolver` 自环约束与多解差分编号修复。
  - `IndexCache` 升级 `FORMAT = 5` 两段式流式布局（元数据/字符串段与方法体段各自独立 32B SHA-256 校验，安全淘汰旧 v3/v4；单条目超 `maxBytes` 时跳过写入不误清既有缓存），开放 `DexIndex.loadMetadataOnly()`（供 `cli libs` 极速扫描）与 `callerSignaturesOf`；`DexKitSource.classByName()` 不再吞没 `CancellationException` 或对瞬时异常永久负缓存 `ABSENT`；`DynamicDexIdentity` 彻底移除 ASLR `mCookie` 指针混入并优先走桥接稳定摘要，确保内存 DEX 跨冷启 SHA-256 100% 确定一致；新增 `HostDexKitAdaptEngine`（单线程中性命名 `bg-dk-1`、失败退避冷却、`useMemoryDexFile = true` 自动回退，不将可选 `missing` 误标 `partial`）。
- **`:runtime` 生产级熔断、多 `ClassLoader` 链与热叠加**：
  - 新增 `HookCircuitBreaker`（`CLOSED -> OPEN -> HALF_OPEN`，含单调 `generationSeq` + `ExecutionPermit` 探针代际校验杜绝旧在途调用误关 `HALF_OPEN`、按 `symbolId`/`featureId` 隔离、`BreakerPolicy`、`BreakerTelemetry`、换表自动复位）与 `DynamicDexObserver`（轻量动态 DEX / 热修复只读观测器）。
  - 修复 `SymbolHooks.onMainThread()` 热点反射（`by lazy` 静态缓存 `Method` + 零反射外部注入）并在 `Gate` 中可选集成 `HookCircuitBreaker` 与 `AliasSymbol` 重载。
  - `SymbolLinker` 新增多 `ClassLoader` 优先级链 `attachClassLoader(loader, tag, priority): AutoCloseable`、热叠加 `mergeOverlay` / `mergeOverlayWithTransaction`、`AliasSymbol` 全套重载、`clazzOrNull`/`fieldOrNull`/`resolveExecutableOrNull`、`$id` 类型名解析与内置线程局部 `MissRecorder`。
  - `InstalledDexIdentityCache` 新增 `withPackageTickets` 与事件驱动 `awaitTicket` / `getOrComputeTicket`（零 `Thread.sleep` 忙等）并改用 `AtomicFiles`；`DirectoryAdaptationStore` 改用 `AtomicFiles` 并新增可选 LRU 条目/字节上限；`AdaptPolicy` 新增 `canonicalDelivery` / `equivalentDelivery`、基于 `isStagedPartial` 的精准选表并修复 `compare()` 纳入 `multiEntries`。
- **`:android-runtime` 多进程修复与宿主基础设施下沉**：
  - 修复 `StageChannel` 多进程宿主覆盖与并发缺陷（按 `(pkg, IBinder)` 复合键隔离多包共享 Binder 清理、`io.execute` 异常复位 `queued`、`dirtyPackages` 增量脏包派发、按包名多端点 `CopyOnWriteArrayList` + 单包上限 16）；`DigestChannel` 补齐 API < 28 `GET_SIGNATURES` 回退、按名 Single-Flight 并发合并、有界 `attempted` 淘汰并修复 `awaitFuture()` 保留 `CancellationException`；所有宿主默认后台线程均使用 `<=15` 字节中性名称并支持注入自定义 `Executor`。
  - 下沉 `SafeNativeLibraryLoader`（按规范路径分桶进程内互斥锁防 `OverlappingFileLockException`、按 `Process.is64Bit()` 精准选择 64/32 位 ABI、`code_cache` 提取 + `lstat` UID 校验 + 文件锁 + SHA-256 + `0400` 原子替换）、`DynamicDexAdapter`（两阶段延迟类等待器）、`FileContractStore`、`RemoteFileTableChannel`、`IsolatedScanPolicy`、`PreFlightScanner`（Split-APK 聚类与防 ZIP 炸弹预检）、`HostRuntimeAdapterClient`（`onDisconnected` 校验订阅实例防旧断连误杀新订阅、空 `epoch` 不泄漏句柄、指数退避自愈与令牌续约）、`AndroidHostAdapterCoordinator`（零 WorkManager 耦合的本机增量/全量适配编排器）与 `HostApkInspector` / `HostVersion`（依赖 `:apk-lite`，API 33+ 兼容 + 零反射 AXML 回退）。
- **`:hooks` 生产级 `SafeHook` / `CrashGuard` / 黑匣子与看门狗 / API 102 / `KavaRefBridge`**：
  - 新增 `SafeHook`（`ChainCall` + 无 Lambda `HostCallBridge`、`HostThrew` 零栈异常边界、`SkipHook`/`ThrowToHost`/`Circuit`/`sameHookValue`/`HookEvidence` 修复已修改参数后 `SkipHook`/异常的 `changed` 记录、`InstallRecorder` 修复回滚遇取消不泄漏剩余句柄）与 `ActiveHookStack`（`AtomicLong` 双向全屏障 Seqlock 杜绝 ARM64 读撕裂 + R8 混淆免疫 `ClassLoader` 归因）+ `CrashGuard` / `JavaCrashBlackboxHandler`（消除包名硬编码、4 级归因 + `HOST_CALL_BOUNDARY` / `XposedHostBoundary` 精准截断 + ANR 栈归因）+ `FeatureQuarantineStore`（2-Strike 滑动窗口隔离 + `resetToken` 复位）+ `DiagnosticRedact`。
  - 新增生产级自愈与可观测三件套：`BlackBoxFlightRecorder`（冷启原子轮转 + 256 条面包屑环 + `fd.sync()` + 崩溃/ANR 同步落盘）、`BootGuard`（`NORMAL -> CONSERVATIVE -> BOOT_GUARD_TRIPPED` 阶梯降级与代际清零）与 `MainThreadAnrWatchdog`（后台零唤醒 `Condition.await()`、中性线程名 `bg-anr-1`、2.5s 告警 / 4.5s 危急落盘并联动隔离）。
  - 全面升级 `LibXposedHooks` 至 `libxposed:api:102.0.0`：`setId(symbol.id)`、`withSnapshot`、`GuardedXposedChain` + `XposedHostBoundary` 零 Lambda 宿主边界、`AliasSymbol`、`hookClassInitializer`、`deoptimize`/`deoptimizeAll`/`deoptimizeCallers`（ART 15–17 联动 `SymbolTable.deoptimizeCallers`）、`invoker` 与 `replaceHook`。
  - 修复 `YukiHooks` `ThreadLocal<ArrayDeque<Boolean>>` 异常栈泄漏；新增 `KavaRefBridge`（`SymbolLinker.kavaClass`/`kavaMethod`/`kavaConstructor`/`kavaField`）。
- **新增轻量 `:apk-lite` 模块与 `:apk` / `:diff` / `:synth` / `:libs` 深度增强**：
  - 新增零 `apksig` 依赖的轻量模块 `:apk-lite`（下沉 `BinaryXml`、`ArscTable`、`ApkSet` 与 `ApkLiteInspector`，保留原 `io.github.wzgrx.dexadapt.apk` 包名并由 `:apk` 通过 `api(project(":apk-lite"))` 零破坏对外暴露）；修复 `ArscTable` `typeIdOffset` 方向与全部 32 位偏移 `Long` 溢出安全校验；`BinaryXml` 补齐 `versionCodeMajor` 64 位长版本码读取。
  - 修复 `Elf` `ByteBuffer.wrap(...).slice()` 恢复 APK 内零拷贝 `STORED` `.so` 定位与 C++ Itanium Demangler 替换表下标边界；`Elf` 补齐 `machine`/`machineName`、节头表、`pltImports`；新增 `ElfPatternScanner`（128KB 滑窗 AOB + `ByteAhoCorasick` + 防御性拷贝）与 `Arm64XrefScanner`（ARM64 `ADRP+ADD/LDR` 交叉引用、`RegisterNatives` 候选表与 Flutter ARM64 `X27(PP)` ObjectPool 偏移扫描）；`FlutterSnapshotInspector` 切换单遍 Aho-Corasick、新增 `libflutter.so` 引擎/Dart SDK 版本扫描、指令段 AOB 锚定与 `BlutterPoolIndex`（`pp.txt` 解析与查询）；`NativeSymbolResolver` 支持按 `(apk, entryName, abi)` 分组单次解析与多 ABI 模式 `AbiMode`。
  - `NativeDiff` 复用 `FlutterSnapshotInspector.inspectParsed` 消除双重解析并检测 `buildId` 与 `st_size` 漂移；`ClassMatcher` 支持宽容分桶、两阶段二分图方法配对与 R8 `$r8$classId` 合并类识别；`SymbolDiff` / `HookRisk` 输出结构化 `riskKinds`（含 `R8_MERGED_CLASS` / `INLINE_RISK`）与 `deoptimizeCandidates`。
  - `Suggester` / `Repair` 接入 `ResolutionFunnel` 自动生成最小负向排斥约束与参数漂移 `MethodVariant`/`paramsAt` 方案。
  - `LibraryDb` / `LibraryScanner` 升级 `BitSet`（FORMAT 3，兼容读取 FORMAT 2），彻底破除 64 版本硬上限并修复 `classCount(version)` 按该版本精确统计。
- **`:cli` / `:jadx-plugin` 增强**：
  - `MatrixCache` 与 `IncrementalMargins` 统一切换 `AtomicFiles`；`Engines.open` 自动挂载 `ArscTable`，`libs` 命令切换 `Engines.openMetadataOnly` 复用 v5 两段缓存；修复 `matrix --incremental` 忽略 `ChannelScope` 的 `absent` Bug 并为 `resolve`/`probe`/`lint` 补齐 `--channel` 参数；新增 `diagnose`、`native-inspect`（支持 `--dart-pp-offset` / `--blutter-pp` / `--blutter-query`，同步注册 MCP `diagnose` / `native_inspect` 工具）与 `align-dex` 命令；强化 `audit`（`--max-shape-only` / `--baseline` / `--max-drift-pct` / `--parity` / `--allow-native-miss` 及原生符号核验）。
  - `jadx-plugin` 新增 YAML 与 Kotlin DSL 双格式导出切换及 Split-APK 友好提示。
- **全仓质量与 ABI 门禁**：保持 100% 既有公开 API、spec v1–v3 与 `SymbolTable` JSON 向后兼容；在 8 个核心公开库模块（`:core`、`:runtime`、`:android-runtime`、`:dexkit`、`:dexlib`、`:apk-lite`、`:apk`、`:hooks`）全面启用 Kotlin 2.5.0 原生 `abiValidation`（`checkKotlinAbi` 纳入 `check` 门禁）；全仓 14 模块 `src/main` 0 `!!`、0 运行时裸 `runCatching`、Kotlin 2.5.0 `-Werror` 0 警告。

## 0.16.0

- 升级至 Kotlin 2.5.0、Gradle 9.9.4 和 DexKit 2.3.1。所有模块继续将编译警告视为错误，清除各模块 `src/main` 中的 `!!` 和未消费的 `runCatching` 结果。
- 修复类和方法按字符串前缀、子串查找时重复触发 DexKit 原生扫描的问题。类查询零命中时复用已有的字符串候选生成诊断。
- ELF 解析使用 64 位整数检查 GNU Build-ID 长度和对齐，限制 GNU 哈希桶、布隆过滤器及符号表的读取范围，忽略越界的依赖名。
- Flutter 快照按魔数字节序读取长度和类型，滑动窗口读到尾块即停止。原生符号核验复用已解析的 ELF 读取快照。
- 并行解析多个 DEX 时共享 ZIP 文件，保留原始异常和条目合并顺序。索引缓存校验变长整数、容器长度与剩余载荷，自动清理损坏记录，保持格式版本 3。
- Windows 等环境下，文件系统不支持原子移动时，本地适配表回退到普通替换写入。审计报告的 Markdown 表格统一处理回车、换行和竖线。
- 保持公开 API、spec v1/v2/v3 和 SymbolTable JSON 兼容。红薯助手、哔哩净界升级时需同步更新解析代码摘要。

## 0.15.0 · 声明式负向排斥、全局碰撞硬阻断、诊断漏斗、并行索引、Split-APK、流式 ELF/Flutter 与离线审计 CLI

- **P0 正确性、负向排斥、碰撞硬阻断与诊断漏斗（`dexadapt: 3` 扩展，100% 向后兼容旧版 spec 与使用方）**：
  - 查询 DSL 一等公民扩展：`excludeStrings`、`excludeStringContains`、`excludeMethods`、`excludeCalls`、`excludeCallsExact`、`excludeSuperclasses`、`excludePackagePrefixes`、`excludeOwnerPrefixes`、`noFieldRefs`、`anyStrings`、`stringPrefixes`、`stringContains`、`paramCount`、`minParamCount`、`paramsAt`、修饰符掩码、`searchHierarchy`、`hasAncestor`、`readsFields`/`writesFields` 及多跳 `TypeRef`（`ReturnOf` / `ParamOf` / `OwnerOf` / `FieldTypeOf`）。
  - `callsExact` / `excludeCallsExact` 完整支持精确参数与返回值描述符校验（`owner#name(p1,p2)ret`），并保留 R8 member rebinding 子类回退；修复默认包 `samePackageAs` / `classesInExactPackage` 的 `substringBeforeLast('.')` 边界 Bug。
  - 重构 `Catalog.fingerprint()` 为基于规范化紧凑 JSON 的确定性哈希，彻底脱离 `data class.toString()`，新增可选默认字段不再击穿存量缓存。
  - 新增一等公民 `AliasSymbol` 与 `ChannelScope`（`channels` / `absentInChannels` / `versionRange`）渠道版本适用矩阵；全局未声明碰撞（无论同组还是跨组）默认硬阻断（除非显式声明 `AliasSymbol` 或 `allowCollisionWith`），`SpecLint` 同步升级为 `ERROR`。
  - 0 命中与多候选歧义自动输出结构化 `ResolutionFunnel` 过滤漏斗（逐谓词候选收敛数、瓶颈条件、Top-3 近邻候选及多命中差分特征），告别冷冰冰的 `"no match"`。
- **P1 大包性能飞跃、Split-APK 加固与流式 ELF / Flutter `libapp.so` 引擎**：
  - `DexIndex` 多 DEX 并行解析（保持严格 `first-definition-wins` 顺序归并），彻底消除冷缓存重复计算两次 `DexDigest`；内置轻量二级索引（精确包、包前缀 Trie、直接父类、直接接口、`SourceFile`），惰性计算方法签名并分离字段读写集合。
  - `IndexCache` 升级至 FORMAT 3：彻底废除 64MB `ByteArrayOutputStream` 峰值，改用单遍流式 `DigestOutputStream` / `DigestInputStream` 读写与 Windows 安全的 `Files.move(..., ATOMIC_MOVE, REPLACE_EXISTING)`。
  - 修复 `DexKitSource.candidateMethodsInPackage` 丢弃 `fields` 下推参数的缺陷，补齐 `sourceFile` / 修饰符 / `paramCount` / 字符串前缀与子串下推及读写字段分离；优化 `SymbolResolver` 最小倒排表先行求交、类字符串池缓存与 `isSubclassOf` 记忆化。
  - Split-APK 全链路修复：`DexKitScan` 与 `RecyclableScan` 自动过滤无 DEX 资源/ABI 拆分包；`MultiSource.dexSha256` 原生聚合所有代码 split 复合指纹；`ApkInspector` 清晰区分 `splitDex` 与 `extraDex` 并校验拆分包签名与 `base.apk` 一致性；`dexadapt libs` 放开多代码 split 支持。
  - 重构 `Elf` 为基于 `SeekableByteChannel` 的流式随机访问（APK 内 `STORED` `.so` 零拷贝定位，`DEFLATED` 分块解压），补齐传统 SysV `DT_HASH`（tag `4`）、`st_value` / `st_size` 与 GNU Build-ID；新增 `NativeSymbol` / `NativeSymbolResolver` 与 `FlutterSnapshotInspector`（流式解析 `libapp.so` 四大 Dart AOT 导出段、校验 `0xf5f5dcdc` 魔数、提取 `snapshot_hash` / `features` 及 64KB 滑动窗口字符串池核验）；`NativeDiff` 同步切换流式解析并检测 Flutter 快照漂移。
- **P2 通用离线 `dexadapt audit` CLI / MCP 与全模块单测覆盖**：
  - 新增纯 JVM `AuditEngine` 与 `dexadapt audit` 命令（同步注册为 MCP `audit` 工具，支持 `--key=value` 参数）：输出四态守恒、碰撞统计、覆盖率、关键域 100% 门禁、缺失过滤漏斗与 Flutter AOT 指纹（JSON + Markdown）。
  - 补齐 `:dexkit`、`:android-runtime`、`:hooks` 三个历史 0 单测模块的 JVM 单元测试，并为全部 P0/P1/P2 新特性补全回归测试；修复 Windows 下 `InstalledDexIdentityCache.save` 原子替换兼容性。

## 0.13.0 · 可信摘要票据与阶段通知

- 通过认证模块通道复用完整安装摘要，合并同快照在途读取；异常回退完整校验。
- Android Binder 阶段就绪通知，核对 UID、安装身份、目录、服务代际和序号，保留轮询回退。
- 分段 CPU/耗时与逐符号包容/独占计时；手动扫描接入同一队列。
- 相同绑定更替交付令牌时转移原始首效证据，旧回执在途、成功或迟到都不会覆盖新待发箱。


## 0.12.0 · 桥接就绪补报与安装代际

- 通道恢复可立即唤醒待发箱，保留原始绑定和首效时间。
- 令牌更新保留符号链接缓存，避免重复初始化。
- 在私有目录复用已完整验证的 DEX 摘要；安装代际、文件身份或拆分顺序变动时重新读取。

## 0.11.0 · 前台恢复快路径

- 已验证完整表可通过宿主桥接立即交付；仅确实缺表才启动后台扫描。
- 去掉恢复请求固定等待，记录实际 DEX 完整读取；补报保留早于新交付的原始时间。

## 0.10.0 · 共用恢复状态机

- 统一确认、补报与有界失败预算；模块重启后为同一张已验证表重新交付，无需重扫。
- 使用同一单调时钟记录排队、解析、绑定及首次实际效果。

## 0.9.0 · 宿主恢复回执与分段计时

- 分开记录排队、DEX 身份核验、优先阶段、完整表交付、宿主绑定及首次实际功能效果；发布表不代表功能已经生效。
- 恢复回执绑定完整 DEX 身份和本次交付；拒绝过期回执，消费者可对失败的交付执行有界重试。
- 模块进程内仅对未变化的系统安装快照复用完整 DEX 摘要；换包会使旧摘要和旧回执失效。
- 回执原子区分首次确认、重复确认和拒绝；持久表不保存进程令牌，重启后重新交付。
- 按宿主分别核对摘要，安装变更立即使旧读取失效；同文件原地改写且恢复修改时间时也重新验证。

## 0.8.0 · 宿主升级后的分阶段恢复

- 统一升级、启动和重试的扫描队列；重复事件去重，旧任务不能发布到新安装包。
- 按包名、版本码与完整 DEX 核对选表及阶段提交；只持久化完整表，降级可复用完全匹配的结果。
- 先扫描已开启、可热安装的功能和依赖；启动阶段功能单独提示重启。记录消费方确认首个功能恢复的耗时。
- Android 事件适配器对接使用方的持久任务队列；既有模块需显式接入，无自动改动。

## 0.7.0 · 拆包缓存与按符号增量解析

- 修复同名、同大小的 `.apks` / `.xapk` 可能误用旧拆包的问题。按成员内容定位缓存，校验后原子替换缺失或损坏的成员。
- `matrix --incremental` 复用查询及递归依赖未变化的成功结果，只重新解析改动项和下游；独立统计解析和余量的重算数、复用数。
- 全量矩阵仍重新解析全部符号；DexKit 对照不复用 Dexlib 的解析结果。旧缓存自动失效。

## 0.6.0 · 多签名 Kotlin 访问器与增量余量

- `codegen` 为多签名符号生成按实际成员检查参数的访问器，支持构造器、静态方法及实例方法；单签名访问器不变。
- `matrix --incremental` 按符号查询和递归依赖复用余量，整表命中时不打开 Dexlib 索引；报告记录各阶段耗时与复用数量。
- 缓存记录校验内容，缺失或无法计算的余量不会被当成有效记录；双引擎核对仍使用新跑的 DexKit 结果。

## 0.5.0 · 多签名适配与回归探查（2026-11-13）

- 同一方法符号支持多套签名，可按完整 DEX 摘要或构建标识选择；没有选择器命中时合并唯一候选，拒绝歧义。
- 新增 CLI / MCP `probe`：对同一安装包比较旧、新 spec，输出缺失根因、依赖链、目标漂移和耗时，无需生成适配表或计算余量。
- 矩阵在相同构建选择器下对照 Dexlib 和 DexKit 的目标、缺失状态与完整 DEX 身份，单独检查未知构建。
- 没有使用备用签名的目录保留原查询指纹；升级依赖时使用方应重新编译，并生成各自的解析器摘要和适配证据。

## 0.4.0 · 双模块运行时一致性（2026-11-05）

- 修复契约收紧仍复用旧通过记录、范围规则接受NaN的问题；判定独立绑定规则/目标，不引入额外DEX重扫。
- 完整安装身份、代码split摘要与包名校验在桌面/手机统一，同码多渠道及灰度代码变体可同矩阵输出。
- 增加绑定事务、依赖重装、失败回退及调用快照；安装代际可用于防止已撤下入口再次干预，启动阶段功能留待重开。
- MCP接收取消/ping不再被长任务阻塞，返回结构化状态，全部非零退出标错；输出有界，取消只终止自己启动的任务。
- 修复建议增加候选依据与锚点优先级，同级不同目标不自动选择；新增可强制执行的跨应用真实角色回归。


## 0.3.0 · 多版本修复与缓存完整性（2026-11-04）

- 索引记录改为DEX内容身份、SHA-256载荷校验和可配置条目/字节预算，默认容纳十一包矩阵。
- 修复器贯通真实构建身份，保留元数据，支持额外回归、依赖恢复、结构化候选和独立复验。
- matrix增加严格身份绑定的incremental缓存、fresh/reused清单、阶段进度与冲突拒绝；parity不复用。
- 支持多代码split桌面diff；复合身份避免base相同、feature不同的表误选。
- 差异保留有序字符串证据，明确操作码相似度范围；lint新增Kotlin实现名风险。
- 手机端匹配算法与三份解析器源码未改；桌面API扩展应重新编译使用方。

版本号跟 tag（`v0.2.0` …）。使用方用复合构建引用源码，各自记下用的是哪个提交（见 README“使用方固定版本”）。

## 0.2.1（2026-10-20）

- 去掉微信相关：删除 `specs/wechat-legacy/`（微信 Xposed / root 检测面 spec）和 `legacy/`（x-clean 旧桌面验证台，
  已被 `cli` 取代）；README、DESIGN 不再提微信、x-clean、WeKit、“检测面分析”。开源库识别里的腾讯 MMKV 指纹保留。
- 解析代码（`SymbolResolver` / `SymbolSource` / `DexKitSource`）和 0.2.0 相同，使用方的解析代码摘要不用改。
- AGENTS.md 写明发版步骤和两个使用方。

## 0.2.0（2026-10-19）

- 余量分析更准：类查询里的方法条件拆成子条件（`methods[0].params`、`methods[0].strings["x"]` …）逐个去掉，
  不再整条去掉。以前方法条件里写了字符串、数字、注解，照样被标成“只靠形状”（⚠），现在按子条件本身判断；
  修复（`repair`）和推测仍然可以整条去掉方法条件，先试子条件，诊断更准。
- 符号表新增 `absent`：`absentIn` 标了“这个构建没有”的符号记在这里（没有时 JSON 不变）。运行时
  `SymbolLinker.absent(symbol)` 和 `SymbolUnavailable.absent` 据此区分“这个版本本来就没有”和“没适配上”。
- 新命令 `upgrade`（MCP 同名工具）：diff → matrix → repair 一条龙，写 `summary.md`，可以直接当更新 spec 的 PR 说明（设计 10.7）。
- `repair` 支持 `--old-build` / `--new-build`（用构建的钉子和“没有”的标注）。
- GitHub Actions：每次推送编译全部模块、跑测试。
- 测试的 JVM 加 `--enable-native-access=ALL-UNNAMED`（JDK 24 起 DexKit 桌面库 `System.load` 会警告，以后会被拦）。
- asm 9.9.1 → 9.11.1；构建脚本去掉 Gradle 10 要删的 `by configurations.creating` 写法。
- README 加上第二个使用方哔哩净界。

## 0.1.0（2026-10-16）

第一版：设计方案 M1–M8 和第 10、11 节全部完成——查询模型和解析器、dexlib / DexKit 两个引擎（逐条一致）、spec 文件、
版本矩阵和余量、升级分析（混淆映射）、suggest / repair、Android 运行时（选表、链接、契约和观察模式、共享表、远程开关、
按需解析、分级回退）、Hook 框架适配、开源库识别、lint、jadx 插件、原生层、MCP 服务。使用方：红薯助手。
