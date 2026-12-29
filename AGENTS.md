# DexAdapt — 给 AI 助手的说明

DexAdapt 是面向 Android / LSPosed（libxposed API 102）模块的版本适配工具链、双引擎符号解析器与宿主防崩运行时库：宿主 App 升级、混淆名全变之后，离线分析变了什么、模块哪里会坏、给出修好的查询，手机上还能在宿主升级后通过 Warm-Start 增量与分阶段热适配无缝接管。设计见 [docs/DESIGN.md](docs/DESIGN.md)，查询语法见 [docs/SPEC.md](docs/SPEC.md)，15 模块分级与兼容承诺见 [docs/SUPPORT_TIERS.md](docs/SUPPORT_TIERS.md)。所有说明、文档与提交信息使用中文。

## 两种用法

### 1. 当工具用（适配宿主 App 新版本）

优先使用 MCP 服务，工具和命令行一一对应（文件输出型工具输出 `outputFile`，目录输出型工具输出 `outputDirectory`）：

```bash
./gradlew :cli:installDist                         # 生成 cli/build/install/dexadapt/bin/dexadapt
cli/build/install/dexadapt/bin/dexadapt mcp        # MCP 服务（标准输入输出）
```

新版本标准流程（路径统一用绝对路径）：

1. `inspect` 查看安装包档案（签名、Split/XAPK 清单合并、原生库与 16KB 页对齐状态）；
2. `diff 旧 新 --spec 模块的spec` 生成升级报告：每个符号在新版的位置、缺失、方法体变化与 Hook 风险；
3. 缺失符号用 `repair` 自动诊断瓶颈并修复，或在 JADX 右键导出 / 用 `suggest` 重新生成；
4. 修改后的 spec 先 `lint`，再 `resolve` / `matrix` 验证全部版本唯一命中、0 缺失、Dexlib ↔ DexKit 一致；
5. `libs` 识别 APK 内置 43 个主流开源库及精确版本。

步骤 1～4 可用 `upgrade` 一次串联（`diff → matrix → repair`），生成的 `summary.md` 可直接作为更新说明。

注意：`diff`、`matrix` 处理大型 APK 耗时数分钟且占用大内存，一次仅跑一个；冷解析会写入 `~/.cache/dexadapt/index`（`FORMAT = 5` 两段式流式缓存，默认上限 64 条 / 4 GiB，目录级跨进程锁保护），二次读取仅需数秒。工具生成的查询必须经过 `resolve` 实测验证。

### 2. 当代码改（开发与维护 DexAdapt 本身）

- **工具链基线**：Gradle `9.9.4`、Kotlin `2.5.0`（JVM 17 字节码、`allWarningsAsErrors = true`）、JDK 17–27（本机通用构建采用 Temurin JDK 27 + Android SDK `android-37.2`；WSL 下先 `source ~/tools/dev-env.sh`）。
- **门禁验证**：
  - 纯 JVM 13 模块门禁：`DEXADAPT_ANDROID_JAR=none ./gradlew projects check --console=plain`
  - 完整 15 模块 + ABI 守卫 + D8 强校验：`DEXADAPT_REQUIRE_D8=true ./gradlew projects check publishToMavenLocal :cli:installDist :jadx-plugin:pluginJar --console=plain`
  - 独立隔离 Maven 消费者 + BOM + POM/GMM 双路径 + 真实 Android Release R8 门禁：`bash scripts/verify-maven-consumer.sh`（Windows：`pwsh -File scripts/verify-maven-consumer.ps1`）
  - 跳过测试账本守卫：`TestSkipLedgerTest` 双向强校验 `docs/TEST_SKIP_LEDGER.md`，严禁测试内出现静默 `return`。
- **样本与原生库**：真实 APK 基准读 `DEXADAPT_SAMPLES`（默认 `~/projects/xhs-apks`）；桌面端 DexKit 测试需 `scripts/build-dexkit-desktop.sh`；开源库指纹库通过 `scripts/build-libdb.sh` 重建 `libs/src/main/resources/dexadapt/libs.json.gz`（`FORMAT = 3`，覆盖 43 项 `KnownLibraries.ALL`）。
- **解析器指纹契约**：`core/build.gradle.kts` 维护 22 个解析器核心源文件的 fail-fast `RESOLVER_DIGEST`（结合 `DexAdaptEngine.RESOLVER_EPOCH = 18`）。一旦变更解析器语义文件或纪元，下游消费方（微净界 WeClear、红薯净界 ShuClear、哔哩净界 BiliClear、万象净界 OmniClear 及 `clear-kit/starter`）需同步重建预置符号表并更新 `dexadapt` 版本与 `dexadapt.commit`。
- **BOM 与发版规范**：统一在 `build.gradle.kts` 维护版本号（当前 `0.24.0`），`settings.gradle.kts` 的 `publicLibraryModules` 为根 ABI 守卫与 `:bom` 约束的单一真相源；发版前更新 `CHANGELOG.md`、`README.md`、`docs/SUPPORT_TIERS.md` 与受影响模块 `api/*.api` 基线，通过全部门禁后再打 tag（`v0.24.0`）发布。

## 15 个模块速查

- **Tier 1（8 个 ABI 守卫公开库 + BOM 平台）**：
  - `:bom` — `dexadapt-bom` 平台版本对齐（零运行时依赖）
  - `:core` — 查询模型、DSL/YAML/JSON Spec、拆分后的 6 文件 `SymbolResolver`、Warm-Start、`SafeCatching`、`AtomicFiles`、`BoundedStateFile`、审计与代码生成
  - `:apk-lite` — 零 `apksig` 轻量 APK 解析、`BinaryXml`、`ArscTable`、`ApkSet`、共享 `Arm64InsnDecoder` 与 `Arm64AotSignatureScanner`
  - `:apk` — 完整 APK 档案与 `apksig` 签名校验、流式 ELF64（含 16KB 页对齐判定）、`Arm64XrefScanner` 与 Flutter AOT 探查
  - `:dexlib` — `smali-dexlib2` 全量索引与 `IndexCache` v5 目录锁/有界流缓存
  - `:dexkit` — 设备端 DexKit 数据源、强/弱分级 `DynamicDexIdentity`、`HostScanDispatcher` 与 `HostDexKitAdaptEngine`
  - `:runtime` — `SymbolLinker`、原子代际 `HookCircuitBreaker`、`InstalledDexIdentityCache`、`AdaptPolicy`、`UpgradeCoordinator`、`HostStealthToolkit` 与 `DiagnosticSummary`
  - `:android-runtime` — Android 宿主胶水（需 `android.jar`，零 `apksig`）：`StageChannel`、`DigestChannel`、`SafeNativeLibraryLoader`（单次流式解压 + 16KB 预检）、`RemoteFileTableChannel`、`AndroidHostAdapterCoordinator`
  - `:hooks` — 现代 libxposed API 102 适配与防崩护盾（需 `android.jar`，仅 `compileOnly libxposed:api:102.0.0` 并内嵌 R8 规则）：`SafeHook`、`LibXposedHooks`、`ActiveHookStack`、`CrashGuard`、`FeatureQuarantineStore`、`JavaCrashBlackboxHandler`、`BlackBoxFlightRecorder`、`BootGuard`、`MainThreadAnrWatchdog`、`StealthHookInstaller`
- **Tier 2（4 个可选分析库）**：`:dexkit-desktop`、`:diff`、`:synth`、`:libs`
- **Tier 3（2 个工具与插件）**：`:cli`（命令行 + MCP 服务端）、`:jadx-plugin`（JADX 1.5+ 插件）
