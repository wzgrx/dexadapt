# DexAdapt 模块支持分层与跨版本兼容承诺

本文档明确定义 DexAdapt 全部 **15 个 Gradle 模块**（含 9 个公开 Maven 制品：8 个核心公共库 + 1 个 `dexadapt-bom` 平台对齐制品）的三级支持边界、二进制 ABI 守卫范围、持久化格式四态兼容策略以及版本升级与弃用承诺，供下游 Android / Xposed / LSPosed 宿主模块与离线工具链消费方作为集成依据。

---

## 一、三级模块支持分层（全部 15 个模块）

### Tier 1：核心公共库与 BOM 平台（8 个 ABI 守卫库 + 1 个 BOM 平台）

Tier 1 模块面向下游工程以 Maven 坐标稳定发布，统一开启 Kotlin 2.5.0 原生 `abiValidation`（`check` 自动执行 `checkKotlinAbi`，基线位于各模块 `api/` 目录）。次版本（`0.x`）内严格遵守二进制向后兼容原则，禁止静默删除、改签或收窄公开 API。

| 模块 | Maven 坐标 | ABI 守卫 | 运行环境 | 核心职责与依赖红线 |
|---|---|---|---|---|
| `:core` | `io.github.wzgrx.dexadapt:dexadapt-core` | ✅ 已启用 | JVM 17 / Android | 查询 DSL、符号图、解析器、Spec v1–v4 编解码、`SymbolTable`、审计与代码生成（零 Android 依赖） |
| `:runtime` | `io.github.wzgrx.dexadapt:dexadapt-runtime` | ✅ 已启用 | JVM 17 / Android | 三层适配决策、共享表验签、熔断/契约观测、分阶段交付与宿主身份管理（零 Android 依赖） |
| `:android-runtime` | `io.github.wzgrx.dexadapt:dexadapt-android-runtime` | ✅ 已启用 | Android（需 `android.jar`） | Android 进程生命周期整合、前台自愈、远程文件存储与设备端适配胶水 |
| `:dexkit` | `io.github.wzgrx.dexadapt:dexadapt-dexkit` | ✅ 已启用 | Android / JVM 17 | 基于 DexKit 的设备端与桌面端 `SymbolSource` 后端实现 |
| `:dexlib` | `io.github.wzgrx.dexadapt:dexadapt-dexlib` | ✅ 已启用 | JVM 17（桌面/CI） | 基于 `smali-dexlib2` 的高精度内存索引与 `IndexCache` v5 两段式流式缓存 |
| `:apk-lite` | `io.github.wzgrx.dexadapt:dexadapt-apk-lite` | ✅ 已启用 | JVM 17 / Android | 轻量 APK 清单摘要、`ApkSet`、`BinaryXml`、`ArscTable`、共享 `Arm64InsnDecoder` 与 `Arm64AotSignatureScanner`；**硬约束：绝对不含 `com.android.tools.build:apksig`** |
| `:apk` | `io.github.wzgrx.dexadapt:dexadapt-apk` | ✅ 已启用 | JVM 17（桌面/CI） | 完整 APK 档案与签名校验（依赖 `:apk-lite` + `apksig`）、ELF64 / PLT / 16KB 页对齐审计 / ARM64 Xref / Flutter AOT 探查 |
| `:hooks` | `io.github.wzgrx.dexadapt:dexadapt-hooks` | ✅ 已启用 | Android（需 `android.jar`） | 现代 libxposed API 102 适配器与防崩护盾（`libxposed:api:102.0.0` 仅 `compileOnly`，内嵌 `META-INF/proguard/dexadapt-hooks.pro` R8 消费者规则） |
| `:bom` | `io.github.wzgrx.dexadapt:dexadapt-bom` | BOM 约束守卫 | JVM 17 / Android | `java-platform` 版本对齐 BOM，精确约束上述 8 个公开库版本且零运行时依赖 |

> 注：`:hooks` 与 `:android-runtime` 依赖编译期 Android SDK `android.jar`；在未安装 Android SDK 的纯桌面构建环境中自动跳过，其余 13 个模块完整构建。

### Tier 2：可选集成与分析库（4 个）

Tier 2 模块服务于离线回归、版本升级对比、自动合成与开源库识别等高级工作流。提供源码级与持久化格式级兼容保障，但内部算法与数据结构可随版本演进调整，未挂接硬性 JVM 二进制 ABI 锁。

| 模块 | Maven 坐标 | ABI 守卫 | 运行环境 | 核心职责 |
|---|---|---|---|---|
| `:dexkit-desktop` | `io.github.wzgrx.dexadapt:dexadapt-dexkit-desktop` | — | JVM 17（桌面/CI） | 桌面端 DexKit 本机库加载与双引擎一致性（`--parity`）复验支持 |
| `:diff` | `io.github.wzgrx.dexadapt:dexadapt-diff` | — | JVM 17（桌面/CI） | 跨版本包/清单/代码/混淆映射/原生库差异分析与 HTML/Markdown/ProGuard 报告生成 |
| `:synth` | `io.github.wzgrx.dexadapt:dexadapt-synth` | — | JVM 17（桌面/CI） | 自动化查询推荐（`Suggester`）与失效符号跨版本自修复（`Repair`） |
| `:libs` | `io.github.wzgrx.dexadapt:dexadapt-libs` | — | JVM 17（桌面/CI） | 开源库指纹库（`LibraryDb` FORMAT 2/3）构建与混淆库版本/类名识别（`LibraryScanner`） |

### Tier 3：离线工具与 IDE 插件（2 个）

Tier 3 模块以独立命令行分发包、MCP JSON-RPC 服务与 JADX 插件 JAR 形式交付，核心契约为 CLI 退出码、JSON / `MachineEnvelope` 契约、MCP `structuredContent` 线协议及 JADX 导出 YAML / Kotlin DSL 语义等价性。

| 模块 | 分发坐标 / 形态 | ABI 守卫 | 运行环境 | 核心职责 |
|---|---|---|---|---|
| `:cli` | `dexadapt-cli` / 离线分发包 + MCP 服务 | — | JVM 17（桌面/CI） | 全功能命令行工具（`inspect`/`resolve`/`diagnose`/`native-inspect`/`align-dex`/`probe`/`audit`/`matrix`/`diff`/`suggest`/`repair`/`upgrade`/`libs`/`lint`/`decompile`/`codegen`/`keygen`/`sign`/`import`/`export`/`mcp`） |
| `:jadx-plugin` | `dexadapt-jadx-plugin.jar` | — | JADX GUI 1.5+ | JADX 右键一键生成跨版本稳定查询（YAML 与 Kotlin DSL 实时切换 + Split-APK 合并提示） |

---

## 二、持久化格式四态兼容策略

所有跨进程、落盘或跨版本交换的持久化格式，均须通过自动化回归矩阵（`FormatCompatibilityMatrixTest`）验证以下**四态不变量**：

1. **旧数据可读（Readable）**：历史版本写出的合法文件可被当前版本无异常反序列化；
2. **语义有效（Semantically Valid）**：反序列化后缺省字段取确定性向后兼容默认值，不触发静默语义漂移；
3. **可用于当前运行（Runnable）**：加载结果可直接驱动当前解析器、扫描器或运行时逻辑完成业务计算；
4. **明确拒绝未知版本或错误魔数（Fail-Closed Rejection）**：遇到高于当前支持上限的未来版本、非法版本值或损坏魔数时立即显式拒绝（缓存类格式安全淘汰并从源文件重建，绝不静默误用）。

| 格式 | 当前版本 | 兼容读取范围 | 历史版本处理策略 | 未知高版本 / 损坏处理 |
|---|---|---|---|---|
| **Spec（YAML / JSON）** | `dexadapt: 4` | `v1`、`v2`、`v3`、`v4` | 按实际用到的最高原语自动回写最小版本（不强升老 Spec 版本） | `dexadapt > 4` 或非整数版本号立即抛错拒绝；`v1` 夹带 `method.variants` 显式拒绝 |
| **`SymbolTable` JSON** | 增量扩展（无破坏性改版） | v0.10+ 全历史 JSON | 缺失字段取默认空值；`isStagedPartial` 优先读 `staged`，缺省回退旧 `partial` | 忽略未知顶层扩展字段；未知条目 `kind` 单独隔离入 `missing`（R11），损坏 `guesses`/`collisions` 剔除；缺失必填主键抛 `SerializationException` |
| **`IndexCache`（`.dxi`）** | `FORMAT = 5`（两段式单遍流式） | 仅热读 `v5`（含 Section 1 轻量元数据模式） | 遇到旧 `v1`–`v4` 缓存文件不读取，冷解析重建 `v5` 后自动淘汰旧文件 | 魔数非 `DXAI`、版本非 `5`、分段链式 SHA-256 校验失败或变长整数越界时删除脏文件并回退重新解析（绝不吞噬 `VirtualMachineError`） |
| **`LibraryDb`（`.json` / `.json.gz`）** | `FORMAT = 3`（变长 BitSet + 类结构消歧） | `FORMAT 2`、`FORMAT 3` | 内置指纹库已升级为 43 项 `FORMAT 3`；继续只读兼容 `FORMAT 2` 64 位掩码 | `format` 不在 `{2, 3}` 时立即抛 `IllegalArgumentException` 拒绝 |
| **`MachineEnvelope` & MCP 线协议** | `schemaVersion = 1` | `v1` + 前向忽略未知增量键 | CLI 默认 `--json` 保持 100% 原格式，`--envelope` 可选包裹；MCP 保留全部既有 `structuredContent` 字段并附加 `envelope` 与稳定 `ErrorKind` | `schemaVersion` 不在 `1..1` 时立即抛 `IllegalArgumentException` 拒绝 |

---

## 三、版本升级与外部消费者验证承诺

1. **增量演进零破坏**：向 `SymbolTable`、`Spec`、`AuditReport`、`MachineEnvelope` 新增字段时必须提供向后兼容默认值；未启用新特性时不污染旧版哈希指纹（如 `Catalog.fingerprint()`、`SymbolTable.toJson()`）。
2. **弃用过渡窗口**：对已公布的公开 API 或线协议字段至少保留一个完整次版本的向后兼容别名与显式 `deprecated` 标注，再在后续版本移除（例如 v0.17 的 MCP 文件输出型工具旧字段 `outputDirectory` 与旧兼容重载均已在 v0.24.0 正式退役）。
3. **传递依赖红线、BOM 与真实 R8 消费验证**：每次发布前必须通过独立外部消费者工程验证全部 9 个正式发布制品（非复合构建直连源码）：
   - Windows PowerShell：`pwsh -File scripts/verify-maven-consumer.ps1`
   - Linux / macOS / Git Bash：`bash scripts/verify-maven-consumer.sh`
   - 脚本会将全部 9 个公开制品发布至隔离临时 Maven 仓库，分别以 **POM-only**（`mavenPom()` + `ignoreGradleMetadataRedirection()`）与 **Gradle Metadata**（`gradleMetadata()`）双路径独立验证 `apk`/`apk-lite`/`runtime`/`bom`，执行全套负向元数据自检，强制断言 `dexadapt-apk-lite` 与 `dexadapt-runtime` 的 POM / `.module` / 完整传递类路径零 `apksig`、`dexadapt-hooks` 零可选框架传递依赖，并在配备 Android SDK 环境中实跑开启 `isMinifyEnabled = true` 的真实 Android Release R8 消费者构建（零手写 `-dontwarn` 即通过，并附带负向缺失类校验）。
