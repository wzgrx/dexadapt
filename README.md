# DexAdapt · Android / LSPosed 通用版本适配工具链与运行时库

[![Release](https://img.shields.io/badge/release-v0.24.0-0B6E69)](https://github.com/wzgrx/dexadapt/releases/tag/v0.24.0)
[![Kotlin](https://img.shields.io/badge/Kotlin-2.5.0-7F52FF)](#开发与本地门禁)
[![ABI](https://img.shields.io/badge/Kotlin%20ABI-8%2F8%20%E5%AE%88%E5%8D%AB-2EA043)](docs/SUPPORT_TIERS.md)
[![libxposed](https://img.shields.io/badge/libxposed-API%20102-A95728)](#在模块里接入)
[![Modules](https://img.shields.io/badge/modules-15%20(%E5%90%AB%20BOM)-2088FF)](#15-个模块与分级总览)

> 当前版本 **[v0.24.0](https://github.com/wzgrx/dexadapt/releases/tag/v0.24.0)** · 完整版本历史见 [CHANGELOG.md](CHANGELOG.md) · 支持分级与格式兼容承诺见 [docs/SUPPORT_TIERS.md](docs/SUPPORT_TIERS.md)。

**DexAdapt** 是面向 Android / LSPosed / Xposed 模块的**通用版本适配工具链、双引擎符号解析器与宿主防崩运行时库**。  
不写脆弱的混淆类名，改用稳定的语义与结构特征描述 Hook 点——**唯一命中才绑定，多命中、零命中绝不瞎猜**：电脑端离线生成内置表并分析版本差异，用户手机上宿主升级后本机热适配无缝接管，无需等模块发版。

```mermaid
flowchart LR
    Spec["查询规格<br/>(Kotlin DSL / YAML)"] --> Desktop["电脑端 Dexlib2 全量索引<br/>(内置表 / Diff / Matrix / Repair)"]
    Spec --> Mobile["手机端 DexKit 本机解析<br/>(Warm-Start 增量 / 分阶段热适配)"]
    Desktop --> Table["统一 SymbolTable<br/>(四维身份 + 引擎指纹校验)"]
    Mobile --> Table
    Table --> Runtime["宿主运行时<br/>(SymbolLinker / 熔断 / SafeHook / CrashGuard)"]
```

---

## v0.24.0 核心亮点

- **彻底收敛至现代 libxposed API 102 与全仓零遗留清理**：彻底移除已淘汰的传统 Xposed 82 / YukiHookAPI / EzXHelper / KavaRef 适配层与 `api.xposed.info` 仓库，`:hooks` 仅保留纯 `libxposed:api:102.0.0`（`compileOnly` + 精简内嵌 R8 规则）；同步退役全部 v0.17 过渡兼容桥（MCP 文件工具 `outputDirectory`、`DexDumpAlign`/`Suggester`/`Maven` 旧桥接重载、`BootGuard` v1、`RemoteFileTableChannel` Unicode 旧命名回退），清零全仓裸 `catch (_: Throwable)` 与 84 处死 `VirtualMachineError` 分支。
- **全链路并发、信任链与生命周期硬化**：
  - `:dexlib` `IndexCache` v5 补齐 key/digest 强校验、目录级跨进程 `FileLock`、删除前 `fileKey` 复核与超预算流式熔断；
  - `:runtime` `HookCircuitBreaker` 升级原子代际状态机、同键重入栈、单调时钟与锁外遥测，`SymbolLinker` 写事务全串行化并整体替换叠加层元数据，`InstalledDexIdentityCache` 原子产出票据；
  - `:dexkit` `DynamicDexIdentity` 显式区分 `STRONG_CONTENT` / `WEAK_METADATA`，修复 `HostDexKitAdaptEngine` 身份循环自证并优先命中标准冷缓存，`HostScanDispatcher` 合并键纳入加载器并保证淘汰终态通知；
  - `:android-runtime` 硬化 `DigestChannel` / `StageChannel` / `HostRuntimeAdapterClient`，`SafeNativeLibraryLoader` 改为单次打开 `ZipFile` 锁外流式解压+SHA-256 并新增 Android 15–17 16KB ELF `PT_LOAD` 页对齐预检；
  - `:hooks` 补齐 `HookHandle.replaceHookSafe(...)`、`StealthHookInstaller.installAllHandles(...)`、四态 `GuardedXposedChain`、`InstallRecorder` 失败句柄保留与重试、卸载后崩溃转发守卫及代际门控 `MainThreadAnrWatchdog`。
- **核心巨石拆薄、ARM64 解码统一与 43 项 `FORMAT 3` 指纹库重建**：
  - `SymbolResolver.kt`（3,070 行）拆薄为 6 个 `<750` 行内聚单元（公开 ABI 零差异），`AndroidHostAdapterCoordinator.kt`（1,074 行 → 300 行）与 `CrashGuard.kt`（1,000 行 → 255 行）全部拆薄；
  - `core/build.gradle.kts` 补齐全部 22 个解析器核心文件并启用缺文件 fail-fast，`DexAdaptEngine.RESOLVER_EPOCH` 递增至 `18`，`WarmStart` 消除 O(N^2) 验证退化并支持协作取消；
  - `:apk-lite` 抽离共享 `Arm64InsnDecoder`，`:apk` `Elf.LoadSegment` 补齐 `align` 与 `Elf.is16KbPageAligned`；重建 43 项 `FORMAT = 3` 内置 `libs.json.gz` 并修复 CI 13/15 模块（含 `:bom`）门禁断言。

> **升级提示**：因 `RESOLVER_EPOCH` 升级至 `18` 且 `RESOLVER_DIGEST` 补齐至 22 个核心文件，下游模块升级至 `0.24.0` 时需重新生成内置符号表 JSON；`:hooks` 仅支持现代 libxposed API 102。

---

## v0.23.0 摘要

- **内存 `ClassLoader` 兜底修复与多用户/分身感知**：修复 `HostDexKitAdaptEngine` 物理包不可读回退 `classloader_memory` 时的身份校验冲突并支持免加载 `libdexkit` 冷缓存快查（`ofClassLoaderFilesOrNull`）；新增 `AndroidMultiUser` 与跨用户 `<userId>@<authority>` 票据/阶段通知认证，原生适配双开（`999`）与工作资料进程。
- **Split-APK / `.xapk` 真主包识别与清单合并**：基于二进制 `AndroidManifest.xml` 无 `split` 属性精准锁定主包，自动合并动态特性拆包权限/组件，JADX 插件支持直开 `.apks` / `.xapk` / `.apkm` 自动解包索引。
- **包可见性护盾下沉与 2026 全球/国内广告传感器分桶**：新增 `PackageConcealmentPolicy`、`StealthHookInstaller.installPackageManagerShield` 与预编译零分配 `AdSdkSensorClassifier.CompiledPolicy`（覆盖 Google Play 全球主流商业广告 SDK 与 2026 国内聚合摇一摇 SDK），修复 `com.google.android.hmal` 伪装包名过滤并实现 `/proc/self/maps` 零分配切片清洗。
- **全引擎 Warm-Start 贯通与 `Suggester` 5x–15x 提速**：`DexIndex` 与 `withArsc` 实现 `CandidateLookup`，补齐 `withArsc` 单包与 `MultiSource` 拆包跨类 `calledBy` / `readIn` / `writeIn` 自动合成并共享单次求解会话；开源库指纹库扩充至 43 项。

8 个公开库保留既有签名，解析器摘要保持不变。BOM 继续统一管理版本，接入方式见[在模块里接入](#在模块里接入)。

---

## 净界家族生产使用方

| 项目 | 宿主 App | 应用场景 |
|---|---|---|
| **[微净界 WeClear](https://github.com/wzgrx/WeClear)** | 微信 | 离线符号表与引擎指纹校验、原子持久化与运行时防崩基础设施 |
| **[红薯净界 ShuClear](https://github.com/wzgrx/ShuClear)** | 小红书（国内版 / Google Play） | 离线双引擎对照 + 本机热适配、跨进程票据授权与 `SafeHook`/`CrashGuard` |
| **[哔哩净界 BiliClear](https://github.com/wzgrx/BiliClear)** | 哔哩哔哩（国内版 / 国际版） | 多渠道多版本矩阵（`absentIn`）、`MarginReport.ofBuilds` 与 libxposed API 102 运行时 |
| **[万象净界 OmniClear](https://github.com/wzgrx/OmniClear)** | 酷我 / 搜狗 / OPPO 等 11 目标 | 多宿主统一 `engineFingerprint`、`SafeNativeLibraryLoader` 与三层混合适配 |

---

## 核心能力一览

| 场景 | 命令 / 模块 | 实测能力 |
|---|---|---|
| **版本升级了什么** | `inspect` · `diff` | 对比签名、清单、原生库（ELF / PLT / Flutter）、开源库、网络接口与字符串；生成混淆类映射（小红书 9.49.1 → 9.50.0 匹配 97%，抽检 206 类精度 100% / 召回 99.5%）并导出 jadx `mapping.txt` |
| **哪些 Hook 点会坏** | `diff --spec` · `diagnose` | 逐条标出位置不变 / 改名跟上 / 缺失（附候选推测）/ 方法体大改 / 内联与 R8 合并风险；`diagnose` 直查单符号过滤漏斗 |
| **自动写查询 / 修查询** | `suggest` · `repair` · `upgrade` | 从目标成员自动推导高稳定查询（抽样 55 类生成 49 条全对）；失效查询自动诊断瓶颈并放宽/修复；`upgrade` 一条龙跑通 `diff → matrix → repair → summary.md` |
| **多版本稳健度与审计** | `matrix` · `audit` | 多版本矩阵、单点依赖余量分析、Dexlib ↔ DexKit 一致性核验、原生符号与关键路径审计门禁 |
| **手机端自动热适配** | `runtime` · `android-runtime` · `dexkit` | 内置表直连 → Warm-Start 增量补扫 → 分阶段热替换；按四维身份（包名 / 版本码 / 完整 DEX 摘要 / 引擎指纹）严格校验，绝不误用错表 |
| **宿主防崩与熔断** | `hooks` | `SafeHook`（自动熔断）、`ActiveHookStack`、`CrashGuard`、`FeatureQuarantineStore`、`BlackBoxFlightRecorder`、`BootGuard`、`MainThreadAnrWatchdog` |
| **开源库版本与类还原** | `libs` | 识别 43 个主流开源库（含 OkHttp / Retrofit / Coil / Ktor / Room / MMKV / Tink / gRPC / Hilt 等）版本与包名重定位，还原混淆类对应关系 |
| **AI Agent 自动化协作** | `mcp` · `--envelope` | 全部核心能力封装为标准 MCP 工具与 `MachineEnvelope` 机器信封，支持长任务进度上报与子进程隔离 |

---

## 15 个模块与分级总览

详细分级与兼容性承诺见 [docs/SUPPORT_TIERS.md](docs/SUPPORT_TIERS.md)。

| 分层 | 模块 | 核心职责 |
|---|---|---|
| **平台 BOM** | `bom` | `java-platform` 物料清单（`io.github.wzgrx.dexadapt:dexadapt-bom`），统一对齐全部 8 个公开库版本，零运行时依赖 |
| **核心与解析** | `core` | 查询模型（Kotlin DSL / YAML / JSON，含 `nativeSymbols`）、`SymbolResolver`（含 Warm-Start 与单会话分阶段）、`SafeCatching`、`AtomicFiles`、`BoundedStateFile`、目录指纹与审计引擎 |
| | `apk-lite` | 零 `apksig` 轻量 APK 解析：`BinaryXml`、`ArscTable`、`ApkSet`（Split APK）、共享 `Arm64InsnDecoder`、`Arm64AotSignatureScanner` 与 `ApkLiteInspector` |
| | `apk` | 完整 APK 档案（`api` 暴露 `apk-lite`）：`apksig` 签名校验、流式 ELF / PLT / 16KB 页对齐审计 / Demangler、AOB、`Arm64XrefScanner` 与 `FlutterSnapshotInspector` |
| | `dexlib` | dexlib2 全量索引与 `FORMAT = 5` 两段式流式缓存（支持 `loadMetadataOnly()` 元数据极速加载） |
| | `dexkit` | 手机端 DexKit 数据源、`DexKitCandidateLookup`、稳定 `DynamicDexIdentity`、`HostScanDispatcher` 与 `HostDexKitAdaptEngine` |
| | `dexkit-desktop` | 桌面端 DexKit JVM 封装与原生库加载器 |
| **运行时与防护** | `runtime` | `SymbolLinker`（多 `ClassLoader` 链与热叠加）、`HookCircuitBreaker`、`AdaptPolicy`、`SymbolTableValidator`、`UpgradeCoordinator`、`InstalledDexIdentityCache`、`DiagnosticSanitizer` / `DiagnosticSummary` |
| | `android-runtime` | Android 宿主适配层（仅依赖 `runtime` + `apk-lite`，零 `apksig` / 零 Hook 框架）：`StageChannel`、`DigestChannel`、`SafeNativeLibraryLoader`、`FileContractStore`、`RemoteFileTableChannel`、`AndroidHostAdapterCoordinator` |
| | `hooks` | 生产级 Hook 适配与防崩套件：`SafeHook`、`CrashGuard`、`FeatureQuarantineStore`、`JavaCrashBlackboxHandler`、`BootGuard`、`BlackBoxFlightRecorder`、`MainThreadAnrWatchdog`、`StealthHookInstaller`，专注现代 libxposed API 102（`compileOnly` + 内嵌 R8 规则） |
| **分析与生态工具** | `diff` | 升级差异分析：清单、代码、接口、字符串、混淆映射、Hook 风险（R8 合并类 / 去优化候选）与原生 ELF/Flutter 漂移 |
| | `synth` | 查询自动合成（`suggest`）与瓶颈导向自动修复（`repair`） |
| | `libs` | 基于官方 Maven 构件字符串指纹与 `BitSet` 的开源库识别引擎 |
| | `cli` | 统一命令行工具与标准输入输出 MCP 服务端 |
| | `jadx-plugin` | JADX 1.5+ 插件：右键类 / 方法 / 字段一键生成 YAML 或 Kotlin DSL 查询 |

---

## 在模块里接入

### 1. 添加依赖（支持 BOM、复合构建或本地 Maven）

**方式 A：Maven / 本地构件 + BOM（推荐，零手写 R8 规则）**

```kotlin
// settings.gradle.kts（如需源码复合构建，可追加 includeBuild("../dexadapt")）
dependencies {
    implementation(platform("io.github.wzgrx.dexadapt:dexadapt-bom:0.24.0"))
    implementation("io.github.wzgrx.dexadapt:dexadapt-core")
    implementation("io.github.wzgrx.dexadapt:dexadapt-runtime")
    implementation("io.github.wzgrx.dexadapt:dexadapt-android-runtime")
    implementation("io.github.wzgrx.dexadapt:dexadapt-hooks")
    implementation("io.github.wzgrx.dexadapt:dexadapt-dexkit")
}
```

> `dexadapt-hooks` 已在 JAR 内嵌 `META-INF/proguard/dexadapt-hooks.pro`，下游启用 R8 时无需额外编写可选框架 `-dontwarn` 规则。

### 2. Hook 框架适配示例（libxposed API 102）

`dexadapt-hooks` 自动按符号表绑定、缺失静默跳过、观察模式热衔接，并提供自动熔断与热替换：

```kotlin
val hooks = SymbolHooks(linker, contracts = { monitor }, circuitBreaker = breaker)
val handle = xposed.hook(hooks, MySymbols.bind) { chain -> chain.proceed() }
val safeHandle = xposed.hookSafe(hooks, MySymbols.bind) { call -> call.proceed() }
safeHandle?.replaceHookSafe(hooks, MySymbols.bind) { call -> call.proceed() }
```

### 3. 版本固定与引擎指纹（使用方规范）

- 使用方可在 `gradle/dexadapt.commit` 中锁定已发布的完整 40 位提交 SHA；
- 符号表缓存指纹直接调用 **`catalog.engineFingerprint()`**（内部自动混入 `DexAdaptEngine.engineStamp()` 与 `DexAdaptEngine.resolverDigest()`），无需再跨仓手动扫描源码文件计算哈希；
- 宿主升级协调、跨进程票据（`withPackageTicketsChecked` / `awaitTicket`）与恢复回执接入详见 [docs/UPGRADE_RUNTIME.md](docs/UPGRADE_RUNTIME.md)。

---

## 命令行、JADX 插件与 MCP

### 构建与常用命令

```bash
./gradlew :cli:installDist     # 生成 cli/build/install/dexadapt/bin/dexadapt
```

```bash
# 安装包档案、符号解析与单符号漏斗诊断
dexadapt inspect app.apk
dexadapt resolve --spec hooks.yaml --apk app.apk --channel cn
dexadapt diagnose --spec hooks.yaml --apk app.apk --id feat.a --json
dexadapt probe --spec hooks.yaml --apk new.apk --baseline old.yaml --id feat.a --envelope

# 升级对比、多版本矩阵、自动修复与一站式升级
dexadapt diff old.apk new.apk --spec hooks.yaml --out report/
dexadapt matrix --spec hooks.yaml --apk v1.apk --apk v2.apk --incremental --parity
dexadapt audit --spec hooks.yaml --apk v1.apk --apk v2.apk --critical antiDetect. --out audit/
dexadapt suggest --apk new.apk --target 'a.b.C#m(int)void' --other old.apk
dexadapt repair --spec hooks.yaml --old old.apk --new new.apk
dexadapt upgrade --spec hooks.yaml --old old.apk --new new.apk --verify-repairs --out up/

# 原生二进制探查、DEX 对齐、开源库识别与代码生成
dexadapt native-inspect app.apk --lib libapp.so --xref anchor --json
# 输入十六进制虚拟地址，可重复传参或用逗号分隔
dexadapt native-inspect libapp.so --func-entry 0x1014,0x1018 --branch-to 0x1010 --json
dexadapt align-dex dump.dex --out aligned.dex
dexadapt libs app.apk --out libs/
dexadapt codegen --spec hooks.yaml --package my.mod --out HostAccess.kt
dexadapt lint --spec hooks.yaml --apk app.apk
```

### JADX 插件（JADX 1.5+）

```bash
./gradlew :jadx-plugin:pluginJar
jadx plugins --install-jar jadx-plugin/build/libs/dexadapt-jadx-plugin.jar
```

在 JADX 中右键任意类、方法或字段 → 选择「DexAdapt：生成查询」，可导出 YAML 或 Kotlin DSL 并复制到剪贴板。

### 接入 AI 助手（MCP）

```bash
# Claude Code
claude mcp add dexadapt -- /path/to/dexadapt/cli/build/install/dexadapt/bin/dexadapt mcp
```

```toml
# Codex CLI (~/.codex/config.toml)
[mcp_servers.dexadapt]
command = "/path/to/dexadapt/cli/build/install/dexadapt/bin/dexadapt"
args = ["mcp"]
tool_timeout_sec = 900
```

```json
// Cursor / Gemini CLI / Cline
{ "mcpServers": { "dexadapt": { "command": "/path/to/dexadapt/cli/build/install/dexadapt/bin/dexadapt", "args": ["mcp"] } } }
```

可用 MCP 工具涵盖 `inspect`、`resolve`、`diagnose`、`native_inspect`、`probe`、`audit`、`matrix`、`diff`、`suggest`、`repair`、`upgrade`、`libs`、`decompile`、`lint`、`export`；AI 协作约定见 [AGENTS.md](AGENTS.md)。

---

## 文档导航

| 文档 | 内容 |
|---|---|
| [docs/DESIGN.md](docs/DESIGN.md) | 架构设计总纲、并发状态机、Warm-Start 规范与异常传播策略 |
| [docs/SPEC.md](docs/SPEC.md) | 查询语法手册（Kotlin DSL / YAML / JSON 与原生符号规格） |
| [docs/UPGRADE_RUNTIME.md](docs/UPGRADE_RUNTIME.md) | 宿主升级、四维身份校验、跨进程票据与热替换接入指南 |
| [docs/SUPPORT_TIERS.md](docs/SUPPORT_TIERS.md) | 15 模块分级支持矩阵与持久化格式兼容承诺 |
| [docs/TEST_SKIP_LEDGER.md](docs/TEST_SKIP_LEDGER.md) | 方法级环境跳过账本（与 `TestSkipLedgerTest` 双向强制核对） |
| [CHANGELOG.md](CHANGELOG.md) | 全部历史版本详细变更记录 |

---

## 开发与本地门禁

- **环境要求**：JDK 17+（推荐 JDK 21/25）；Android SDK 通过 `ANDROID_HOME` / `ANDROID_SDK_ROOT` 自动按 `(major, minor, extension)` 数值元组择优，也支持 `DEXADAPT_ANDROID_JAR` / `DEXADAPT_ANDROID_PLATFORM` 显式指定。
- **索引缓存**：默认缓存于 `~/.cache/dexadapt/index`（上限 64 条 / 4 GiB），可通过 `DEXADAPT_CACHE`、`DEXADAPT_CACHE_MAX_ENTRIES`、`DEXADAPT_CACHE_MAX_BYTES` 调整，或设 `DEXADAPT_CACHE=off` 关闭。
- **可选真实样本与原生库**：`DEXADAPT_SAMPLES` 指定本地 APK 样本目录；桌面 DexKit 原生库由 `scripts/build-dexkit-desktop.sh` 构建；开源库指纹库由 `scripts/build-libdb.sh` 生成。

```bash
# 全量编译、单测、Kotlin 2.5.0 原生 ABI 校验、本地 Maven 与 CLI/JADX 打包
./gradlew check checkKotlinAbi publishToMavenLocal :cli:installDist :jadx-plugin:pluginJar

# 独立外部消费者验证（隔离仓库 + BOM + GMM / POM-only + 真实 Android Release R8 正负向校验）
bash scripts/verify-maven-consumer.sh      # Linux / macOS
pwsh -NoProfile -ExecutionPolicy Bypass -File scripts/verify-maven-consumer.ps1   # Windows
```
