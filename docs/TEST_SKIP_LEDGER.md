# DexAdapt 测试跳过原因账本（DA-01）

本文档与自动化守卫 `TestSkipLedgerTest` 共同按**方法级主键（`模块` + `类名#方法名`）**双向校验仓库内所有环境门控 `assumeTrue` / `Assume.*` / `@Ignore` 跳过项，确保：
- 任何跳过都具备明确的方法级登记、原因、适用平台与替代覆盖，绝不允许静默 `return` 报绿；
- **新增未登记的跳过或已删除/改名的过期账本项，均将被 `TestSkipLedgerTest` 直接拦截报错**；
- 能通过自建开放 APK 夹具稳定覆盖的测试持续向“零跳过”收敛。

## 已消除的跳过项（v0.19.0）

| 原跳过项 | 原跳过原因 | v0.19.0 消除方式 |
|---|---|---|
| `dexlib` · `IndexCacheTest#record round trips the whole index` | 依赖 `DEXADAPT_SAMPLES/cn-9500803-device.apk` | 无外部样本时自动回落至 `OpenApkFixtures` 自建多 DEX 开放 APK，并在独立临时缓存目录 100% 实跑 |

## 当前登记的环境门控跳过账本（共 25 项，方法级精确双向对齐）

| 序号 | 模块 | 测试类与用例 | 跳过分类 | 适用平台 / 触发条件 | 开放夹具替代覆盖 |
|---:|---|---|---|---|---|
| 1 | `apk` | `ApkInspectorTest#single apk with genuine signature` | 外部专有真实签名样本 | 需 `DEXADAPT_SAMPLES` | `ApkLiteTest`、`SplitApkInspectorTest`、`OpenApkGroundTruthTest` |
| 2 | `apk` | `ApkInspectorTest#split directory puts base first and reads play signature files` | 外部专有 Split Play 样本 | 需 `DEXADAPT_SAMPLES` | `SplitApkInspectorTest`、`OpenApkGroundTruthTest` |
| 3 | `apk` | `ElfTest#matches readelf on real libraries` | 外部工具 + 真实样本 | 需 `DEXADAPT_SAMPLES` 与 GNU `readelf` | `ElfTest`（自建 ELF）、`StreamingElfAndFlutterTest` |
| 4 | `cli` | `ConsumerRegressionTest#consumer history roles preserve golden targets with both engines` | 外部下游消费者样本 | 需 `DEXADAPT_CONSUMER_MANIFEST` | `CrossEntryContractTest`、`V018CliRegressionTest` |
| 5 | `cli` | `UpgradeScenariosTest#upgrade lifecycle on real APKs with staged DexKit and persistent tables` | 外部真实升级证据目录 | 需 `DEXADAPT_UPGRADE_EVIDENCE` | `FaultInjectionRecoveryTest`、`IdentityAndCacheContractTest` |
| 6 | `dexkit-desktop` | `DexBytesScanTest#dex bytes give the same digest and table as the apk` | 外部样本 + 桌面原生库 | 需 `DEXADAPT_SAMPLES` 与 `libdexkit`/`dexkit.dll` | `OpenApkThreeWayParityTest` |
| 7 | `dexkit-desktop` | `EngineDataParityTest#dexlib and dexkit see the same class and method data` | 外部样本 + 桌面原生库 | 需 `DEXADAPT_SAMPLES` 与 `libdexkit`/`dexkit.dll` | `OpenApkThreeWayParityTest` |
| 8 | `dexkit-desktop` | `RecyclableScanTest#recyclable bridge gives the same table and is reused` | 外部样本 + 桌面原生库 | 需 `DEXADAPT_SAMPLES` 与 `libdexkit`/`dexkit.dll` | `DexKitUnitTest`、`OpenApkThreeWayParityTest` |
| 9 | `dexkit-desktop` | `OpenApkThreeWayParityTest#开放 APK 三方一致校验：具备桌面原生库时验证 GroundTruth == Dexlib == DexKit` | 桌面原生库环境门控 | 需构建 `libdexkit`/`dexkit.dll`（独立拆分，Dexlib 必跑用例零跳过） | `OpenApkThreeWayParityTest#开放 APK 独立真值校验：始终验证 GroundTruth == Dexlib` |
| 10 | `dexlib` | `OpcodeNamesTest#IndexCache 读取时拒绝符号链接缓存文件` | 符号链接权限环境门控 | Linux / Windows 开发者模式必跑，无软链权限沙箱跳过 | `OpcodeNamesTest` 同文件其余缓存安全断言 |
| 11 | `dexlib` | `OpenApkGroundTruthTest#存在本机 javac 与 Android SDK d8 时编译真实 Java 源码为 APK 并校验 GroundTruth == Dexlib` | 本机 `javac` + `d8.jar` 工具链门控 | 需 JDK `javac` 与 Android SDK `build-tools/lib/d8.jar`（`DEXADAPT_REQUIRE_D8=true` 时缺失直接失败） | `OpenApkGroundTruthTest` 四类自建开放 APK 必跑套件 |
| 12 | `diff` | `MatcherBenchmarkTest#mapping recovers the known renames between 9_49_1 and 9_50_0` | 外部专有历史版本基准 | 需 `DEXADAPT_SAMPLES` | `ClassMatcherTest`、`OpenApkGroundTruthTest`（v1→v2） |
| 13 | `diff` | `NativeDiffTest#lists export changes between two versions` | 外部专有真实双版本 APK | 需 `DEXADAPT_SAMPLES` | `NativeDiffTest` 自建 ELF 用例 |
| 14 | `jadx-plugin` | `JadxNodesTest#jadx nodes map to locations dexadapt knows` | 外部本地模块产物 APK | 需本机 `redbook-helper-offline` APK | `JadxDslRoundTripContractTest`、`PluginTest` |
| 15 | `libs` | `LibraryBenchmarkTest#r8 obfuscated okhttp is recognised with its version and classes` | 外部 R8 与指纹库基准 | 需 R8、`android.jar` 与完整 `libdb` | `LibraryScannerTest`、`LibraryV017EnhancementsTest` |
| 16 | `libs` | `LibraryBenchmarkTest#libraries inside xiaohongshu` | 外部专有真实大包基准 | 需 `DEXADAPT_SAMPLES` 与完整 `libdb` | `LibraryScannerTest`、`FormatCompatibilityMatrixTest` |
| 17 | `runtime` | `InstallationReuseTest#privateRecordSurvivesProcessRecreationButNotReplacementOrCorruption` | POSIX 文件属性 (`unix:fileKey`/`ctime`) | Linux/macOS 必跑，Windows NTFS 跳过 | `IdentityAndCacheContractTest`（全平台必跑） |
| 18 | `runtime` | `InstallationReuseTest#sameInodeRewriteAndSplitReorderCannotUseOldDigest` | POSIX 文件属性 (`unix:fileKey`/`ctime`) | Linux/macOS 必跑，Windows NTFS 跳过 | `IdentityAndCacheContractTest`（全平台必跑） |
| 19 | `runtime` | `InstallationReuseTest#distinctInstancesMergeConcurrentColdReadsAndUnwritableStoreFallsBack` | POSIX 文件属性 (`unix:fileKey`/`ctime`) | Linux/macOS 必跑，Windows NTFS 跳过 | `IdentityAndCacheContractTest`（全平台必跑） |
| 20 | `runtime` | `TrustedDigestTest#separatePrivateCachesReuseOnlyACompleteTicketForTheCurrentInstallation` | POSIX 文件属性 (`unix:fileKey`/`ctime`) | Linux/macOS 必跑，Windows NTFS 跳过 | `AndroidIdentityAndCacheContractTest`（全平台必跑） |
| 21 | `runtime` | `TrustedDigestTest#pendingReadIsMergedAndFailedOrForgedDocumentsCannotProduceIdentity` | POSIX 文件属性 (`unix:fileKey`/`ctime`) | Linux/macOS 必跑，Windows NTFS 跳过 | `AndroidIdentityAndCacheContractTest`（全平台必跑） |
| 22 | `runtime` | `IdentityTicketConcurrencyTest#通道读后复核安装记录且慢读取受总预算限制` | POSIX 文件属性 (`unix:fileKey`/`ctime`) | Linux/macOS 必跑，Windows NTFS 跳过 | `IdentityTicketConcurrencyTest` 同文件其余并发用例 |
| 23 | `synth` | `SynthBenchmarkTest#repair finds the real 9_50_0 fix for attachBrowser` | 外部专有历史修复基准 | 需 `DEXADAPT_SAMPLES` | `BuildAwareRepairTest`、`SuggesterAndRepairHardeningTest` |
| 24 | `synth` | `SynthBenchmarkTest#suggest writes a query for hideOverlay that survives the upgrade` | 外部专有历史修复基准 | 需 `DEXADAPT_SAMPLES` | `BuildAwareRepairTest`、`SuggesterAndRepairHardeningTest` |
| 25 | `synth` | `SynthBenchmarkTest#suggested class queries land on the right class in the other version` | 外部专有历史修复基准 | 需 `DEXADAPT_SAMPLES` | `BuildAwareRepairTest`、`SuggesterAndRepairHardeningTest` |
