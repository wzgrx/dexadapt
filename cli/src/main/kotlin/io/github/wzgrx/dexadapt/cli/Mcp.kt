package io.github.wzgrx.dexadapt.cli

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.PrintStream
import java.nio.file.Files
import java.util.concurrent.CancellationException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/**
 * `dexadapt mcp`：把命令行的各个命令作为 MCP 工具（标准输入输出上的 JSON-RPC，一行一条消息），
 * 让 Agent 直接调用：新版本来了 → inspect / diff 出报告 → repair 修查询 → resolve / matrix 验证。
 * 每个工具就是对应的命令行命令，参数一一对应；命令打印的内容作为结果返回，写了报告文件的再附上报告正文。
 */
object Mcp {
    private const val PROTOCOL = "2025-06-18"
    private val json = Json { ignoreUnknownKeys = true }
    private val prettyJson = Json { prettyPrint = true; prettyPrintIndent = "  " }

    private class InvalidParamsException(message: String) : IllegalArgumentException(message)

    private class Param(
        val name: String,
        val type: String,
        val description: String,
        val required: Boolean = false,
        val flag: String = name.replace('_', '-'),
    )

    private class Tool(
        val name: String,
        val description: String,
        val params: List<Param>,
        /** 位置参数（按顺序）。 */
        val positional: List<String> = emptyList(),
        /** 跑完后附上的报告文件（相对 out 目录）。 */
        val report: String? = null,
        val defaultOut: String? = null,
        /** `out` 参数是否为单个输出文件路径（而非目录）。 */
        val outputIsFile: Boolean = false,
        /** 是否支持原生 CLI `--envelope` 统一信封输出。 */
        val supportsEnvelope: Boolean = false,
    )

    private val TOOLS = listOf(
        Tool(
            "inspect", "安装包档案：版本、签名（是否被重签）、清单（权限、组件、链接）、dex、原生库。安装包可以是 .apk、拆分包目录、.apks / .xapk。",
            listOf(
                Param("apk", "string", "安装包路径", true),
                Param("json", "boolean", "输出结构化 JSON"),
            ),
            positional = listOf("apk"),
            supportsEnvelope = true,
        ),
        Tool(
            "resolve", "按 spec 解析一个安装包，得到符号表；列出解析不到的符号和原因。",
            listOf(
                Param("spec", "string", "spec 文件（YAML / JSON）", true), Param("apk", "string", "安装包路径", true),
                Param("build", "string", "构建标识（用这个构建的钉子和“没有”的标注）"),
                Param("channel", "string", "渠道标识（用于评估 ChannelScope 渠道适用矩阵）"),
                Param("engine", "string", "dexlib（默认）或 dexkit"),
                Param("out", "string", "符号表输出路径"),
            ),
            outputIsFile = true,
        ),
        Tool(
            "diagnose", "单符号过滤漏斗直查：输出指定符号（默认全部未命中/歧义符号）的逐谓词收敛轨迹、瓶颈谓词、近邻候选与歧义差分。",
            listOf(
                Param("spec", "string", "spec 文件（YAML / JSON）", true),
                Param("apk", "string", "安装包路径", true),
                Param("id", "array", "要诊断的符号 id（可多个；省略时诊断全部未命中/歧义符号）"),
                Param("build", "string", "构建标识"),
                Param("channel", "string", "渠道标识"),
                Param("engine", "string", "dexlib（默认）或 dexkit"),
                Param("json", "boolean", "输出结构化 JSON"),
            ),
            supportsEnvelope = true,
        ),
        Tool(
            "native_inspect", "原生层 ELF / PLT / Flutter / ARM64 Xref 深度探查：输出架构、节头、Build-ID、PLT 重定位、Flutter 引擎/Dart SDK 版本、AOB 偏移与 ARM64 字符串交叉引用。",
            listOf(
                Param("apk", "string", "安装包路径或单个 .so 文件路径", true),
                Param("lib", "string", "要探查的共享库文件名（如 libapp.so；传单 .so 文件时可省略）"),
                Param("abi", "string", "指定 ABI（默认优先 arm64-v8a）"),
                Param("pattern", "array", "AOB 掩码模式，格式 名称=FD 7B ?? A9（可多个）"),
                Param("xref", "array", "要扫描 ARM64 ADRP+ADD/LDR 交叉引用的特征字符串（可多个）"),
                Param("branch_to", "array", "查找 ARM64 B/BL 的目标虚拟地址（十六进制，可用逗号分隔）"),
                Param("func_entry", "array", "回溯 ARM64 函数入口的指令虚拟地址（十六进制，可用逗号分隔）"),
                Param("dart_pp_offset", "array", "要扫描 ARM64 X27(PP) 加载指令的 Dart ObjectPool 偏移（如 0x1230，可多个）"),
                Param("blutter_pp", "string", "Blutter 生成的 pp.txt 文件路径"),
                Param("blutter_query", "array", "在 pp.txt 中按关键词反查 ObjectPool 偏移的查询串（可多个）"),
                Param("json", "boolean", "输出结构化 JSON"),
            ),
            positional = listOf("apk"),
            supportsEnvelope = true,
        ),
        Tool(
            "align_dex", "运行态内存 Dump DEX 4 字节尾对齐与头部 file_size / SHA-1 / Adler-32 修复工具。",
            listOf(
                Param("input", "string", "输入 .dex 文件路径", true),
                Param("out", "string", "输出 .dex 文件路径（省略时原子覆盖原文件）"),
                Param("no_checksum", "boolean", "跳过 SHA-1 与 Adler-32 重算"),
                Param("trim_to_header", "boolean", "显式按 header.file_size 裁剪尾部（默认仅裁剪零填充或已验签脏尾）"),
                Param("json", "boolean", "输出结构化 JSON"),
            ),
            positional = listOf("input"),
            outputIsFile = true,
            supportsEnvelope = true,
        ),
        Tool(
            "probe", "只解析，不写适配表、不算余量。对照旧 spec，列出目标变化、直接失败及下游依赖失败。",
            listOf(
                Param("spec", "string", "spec 文件", true), Param("apk", "string", "安装包路径", true),
                Param("baseline", "string", "对照 spec（在同一个安装包上解析）"),
                Param("id", "array", "只查指定符号及其下游依赖"), Param("build", "string", "已核对的构建标识"),
                Param("channel", "string", "渠道标识"),
                Param("engine", "string", "dexlib 或 dexkit"), Param("json", "boolean", "输出 JSON"),
                Param("out", "string", "报告文件路径"),
            ),
            outputIsFile = true,
            supportsEnvelope = true,
        ),
        Tool(
            "audit", "离线多版本回归预检：输出四态守恒、碰撞统计、命中率、缺失漏斗、单点脆弱度/漂移/双引擎门禁与 Markdown/JSON 报告；未达门禁返回 3。",
            listOf(
                Param("spec", "string", "spec 文件", true), Param("apk", "array", "安装包路径（可多个）", true),
                Param("channel", "array", "安装包=渠道"), Param("critical", "array", "必须 100% 命中的关键域符号前缀"),
                Param("min_coverage", "string", "最低覆盖率百分比（默认 85）"),
                Param("max_shape_only", "string", "允许的最大纯形状单点依赖符号数"),
                Param("baseline", "string", "基线 audit-report.json 路径（用于覆盖率回退漂移门禁）"),
                Param("max_drift_pct", "string", "相对基线允许的最大覆盖率回退百分点（默认 5.0）"),
                Param("parity", "boolean", "同时校验 Dexlib 与 DexKit 双引擎一致性"),
                Param("allow_collisions", "boolean", "允许未声明碰撞"),
                Param("allow_native_miss", "boolean", "允许原生符号校验失败（不阻断门禁）"),
                Param("engine", "string", "dexlib（默认）或 dexkit"),
                Param("json", "boolean", "标准输出 JSON"), Param("out", "string", "输出目录"),
            ),
            report = "audit-report.md", defaultOut = "dexadapt-audit",
            supportsEnvelope = true,
        ),
        Tool(
            "matrix", "多个版本一起解析：符号表、余量（单点依赖的查询）、版本矩阵（漂移）；parity 时再用 DexKit 解析要求逐条一致。",
            listOf(
                Param("spec", "string", "spec 文件", true), Param("apk", "array", "安装包路径（多个）", true),
                Param("channel", "array", "安装包=渠道"), Param("parity", "boolean", "再用 DexKit 核对"), Param("parity_known_only", "boolean", "只对照已知构建"), Param("incremental", "boolean", "按符号和递归依赖复用余量，parity仍重新运行"), Param("out", "string", "输出目录"),
            ),
            report = "matrix.md", defaultOut = "dexadapt-matrix",
        ),
        Tool(
            "diff", "升级分析：包、签名、清单、原生库、开源库、代码、接口、字符串，旧类到新类的混淆映射；给了 spec 时列出模块每个符号的新位置、找不到的推测位置、方法体变化和 Hook 风险。比较慢（几分钟）。",
            listOf(
                Param("old", "string", "旧安装包", true), Param("new", "string", "新安装包", true), Param("spec", "string", "模块的 spec"),
                Param("old_build", "string", "旧版构建标识"), Param("new_build", "string", "新版构建标识"),
                Param("old_channel", "string", "旧版渠道标识"), Param("new_channel", "string", "新版渠道标识"),
                Param("out", "string", "输出目录"),
            ),
            positional = listOf("old", "new"), report = "report.md", defaultOut = "dexadapt-diff",
        ),
        Tool(
            "suggest", "给一个目标（类名、类#方法(参数)返回、类#字段）自动写查询，要求在 other 给的别的版本里也唯一命中；输出 YAML。",
            listOf(
                Param("apk", "string", "安装包", true), Param("target", "string", "目标", true),
                Param("other", "array", "别的版本的安装包"), Param("id", "string", "符号 id"),
            ),
        ),
        Tool(
            "repair", "新版找不到的符号：诊断哪个条件不满足，给出修好的查询（在新旧两版都验证过）；输出 YAML。",
            listOf(
                Param("spec", "string", "spec 文件", true), Param("old", "string", "旧安装包", true), Param("new", "string", "新安装包", true),
                Param("old_build", "string", "旧版构建标识"), Param("new_build", "string", "新版构建标识"),
                Param("old_channel", "string", "旧版渠道标识"), Param("new_channel", "string", "新版渠道标识"),
                Param("id", "array", "只修这些符号"), Param("apk", "array", "额外回归安装包"), Param("channel", "array", "安装包=渠道"),
                Param("json", "boolean", "输出结构化修复证据"), Param("out", "string", "候选补丁与报告目录"),
            ),
            report = "repair.md", defaultOut = "dexadapt-repair",
        ),
        Tool(
            "upgrade", "新版本一条龙：diff → matrix（旧版、新版和 apk 给的别的样本）→ repair，返回 summary.md（可当更新 spec 的 PR 说明）；详细报告在 out 目录。很慢（十分钟级）。",
            listOf(
                Param("spec", "string", "spec 文件", true), Param("old", "string", "旧安装包", true), Param("new", "string", "新安装包", true),
                Param("apk", "array", "别的样本安装包"), Param("channel", "array", "安装包=渠道"),
                Param("parity", "boolean", "矩阵逐项做DexKit复验"), Param("incremental", "boolean", "严格身份匹配后复用矩阵结果"),
                Param("verify_repairs", "boolean", "对生成的候选spec重新跑全版本矩阵，保留原spec"),
                Param("old_build", "string", "旧版构建标识"), Param("new_build", "string", "新版构建标识"),
                Param("old_channel", "string", "旧版渠道标识"), Param("new_channel", "string", "新版渠道标识"),
                Param("out", "string", "输出目录"),
            ),
            report = "summary.md", defaultOut = "dexadapt-upgrade",
        ),
        Tool(
            "libs", "认出打包的开源库（OkHttp、Retrofit、RxJava、Gson、协程……）：版本、混淆后的类对应库里的哪个类、包被改到哪里。",
            listOf(Param("apk", "string", "安装包", true), Param("db", "string", "指纹库（默认用内置的）"), Param("out", "string", "输出目录")),
            positional = listOf("apk"), report = "libs.md", defaultOut = "dexadapt-libs",
        ),
        Tool(
            "decompile", "用 jadx 反编译指定的类或整个包，返回 Java 源码（写 Hook、确认类的用途时看）。类名用安装包里的原始名字；整包很大时给 out 目录。",
            listOf(
                Param("apk", "string", "安装包", true), Param("class", "array", "类名（可多个）"), Param("package", "array", "包名前缀（可多个）"),
                Param("string", "array", "按方法里用到的字符串找类（包含即可）"),
                Param("calls", "array", "按调用了哪个方法找类（类#方法，包含即可）"),
                Param("out", "string", "输出目录（不给时直接返回源码）"), Param("limit", "string", "最多几个类（默认 200）"),
            ),
            positional = listOf("apk"),
        ),
        Tool(
            "lint", "检查 spec 的写法（引用、成环、只靠形状、按混淆名找、手机上要全量扫描的查询）；给了安装包再查同组重复命中、契约、解析不到。",
            listOf(
                Param("spec", "string", "spec 文件", true),
                Param("apk", "array", "安装包（可多个）"),
                Param("build", "string", "构建标识"),
                Param("channel", "string", "渠道标识"),
            ),
        ),
        Tool(
            "export", "spec 转换格式（YAML ⇄ JSON）。",
            listOf(Param("spec", "string", "输入 spec", true), Param("out", "string", "输出文件（.yaml / .json）", true)),
            outputIsFile = true,
        ),
    )

    /** 常驻客户端关闭输入时取消任务；批量嵌入调用可显式等待队列处理完毕。 */
    fun serve(input: java.io.InputStream = System.`in`, output: PrintStream = System.out, drainOnEof: Boolean = false) =
        serveSession(input, output, drainOnEof, ::runIsolated)

    private data class RunResult(val code: Int, val text: String, val truncated: Boolean = false)

    internal class Cancellation {
        private val cancelled = AtomicBoolean()
        private val process = AtomicReference<Process?>()
        val isCancelled: Boolean get() = cancelled.get()
        fun check() { if (isCancelled) throw CancellationException("任务已取消") }
        fun attach(value: Process) { process.set(value); if (isCancelled) stop(value) }
        fun detach(value: Process) { process.compareAndSet(value, null) }
        fun cancel() { if (cancelled.compareAndSet(false, true)) process.get()?.let(::stop) }
        private fun stop(value: Process) {
            Thread({
                try {
                    val children = value.toHandle().descendants().use { it.toList() }
                    children.forEach { it.destroy() }
                    value.destroy()
                    if (!value.waitFor(1, TimeUnit.SECONDS)) value.destroyForcibly()
                    children.filter { it.isAlive }.forEach { it.destroyForcibly() }
                } catch (e: VirtualMachineError) {
                    throw e
                } catch (e: CancellationException) {
                    throw e
                } catch (_: Exception) {
                    // 清理子进程树时的非致命错误忽略
                }
            }, "da-cancel").apply { isDaemon = true; start() }
        }
    }

    internal fun serveForTest(input: java.io.InputStream, output: PrintStream, runner: (List<String>, Cancellation, (Long) -> Unit) -> Pair<Int, String>) =
        serveSession(input, output, true) { argv, token, tick ->
            val (code, text) = runner(argv, token, tick)
            RunResult(code, text)
        }

    private fun serveSession(input: java.io.InputStream, output: PrintStream, drainOnEof: Boolean, runner: (List<String>, Cancellation, (Long) -> Unit) -> RunResult) {
        val jobs = ConcurrentHashMap<JsonElement, Cancellation>()
        val worker = Executors.newSingleThreadExecutor { task -> Thread(task, "da-mcp-job").apply { isDaemon = true } }
        val shutdown = Thread({ jobs.values.forEach { it.cancel() } }, "da-mcp-stop")
        Runtime.getRuntime().addShutdownHook(shutdown)
        try {
            val reader = input.bufferedReader(Charsets.UTF_8)
            while (true) {
                val line = reader.readLine() ?: break
                if (line.isBlank()) continue
                val parsed = try {
                    json.parseToJsonElement(line)
                } catch (e: CancellationException) {
                    throw e
                } catch (e: VirtualMachineError) {
                    throw e
                } catch (_: Exception) {
                    send(output, error(JsonNull, -32700, "无法解析的 JSON")); continue
                }
                val msg = parsed as? JsonObject ?: run {
                    send(output, error(JsonNull, -32600, "无效请求：JSON-RPC 消息必须为对象")); continue
                }
                val method = (msg["method"] as? JsonPrimitive)?.takeIf { it.isString }?.contentOrNull
                val rawParams = msg["params"]
                val params = when (rawParams) {
                    null, is JsonNull -> JsonObject(emptyMap())
                    is JsonObject -> rawParams
                    else -> {
                        val id = msg["id"]
                        if (id != null) send(output, error(id, -32602, "params 必须为对象"))
                        continue
                    }
                }
                if (method == "notifications/cancelled") {
                    params["requestId"]?.let { jobs[it]?.cancel() }; continue
                }
                val id = msg["id"] ?: continue
                if (method == null) {
                    send(output, error(id, -32600, "缺少合法的 method 字段")); continue
                }
                if (method == "tools/call") {
                    if (jobs.size >= 8) { send(output, error(id, -32001, "适配任务队列已满")); continue }
                    val token = Cancellation()
                    if (jobs.putIfAbsent(id, token) != null) { send(output, error(id, -32600, "请求编号重复")); continue }
                    worker.execute {
                        val reply = try {
                            token.check()
                            result(id, call(params, output, token, runner))
                        } catch (_: CancellationException) {
                            error(id, -32800, "任务已取消", ErrorKind.CANCELLED)
                        } catch (e: InvalidParamsException) {
                            error(id, -32602, e.message ?: "无效参数", ErrorKind.INVALID_ARGUMENT)
                        } catch (e: VirtualMachineError) {
                            throw e
                        } catch (e: Throwable) {
                            error(id, -32603, e.message ?: e.toString(), MachineEnvelope.classifyThrowable(e))
                        } finally {
                            jobs.remove(id, token)
                        }
                        send(output, reply)
                    }
                } else {
                    val reply = try {
                        when (method) {
                            "initialize" -> result(id, initialize(params))
                            "ping" -> result(id, JsonObject(emptyMap()))
                            "tools/list" -> result(id, buildJsonObject { put("tools", JsonArray(TOOLS.map(::describe))) })
                            else -> error(id, -32601, "不支持的方法 $method")
                        }
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: VirtualMachineError) {
                        throw e
                    } catch (e: Exception) {
                        error(id, -32603, e.message ?: e.toString())
                    }
                    send(output, reply)
                }
            }
        } finally {
            worker.shutdown()
            if (drainOnEof) {
                while (!worker.awaitTermination(1, TimeUnit.SECONDS)) { /* 嵌入调用等待实际句柄。 */ }
            } else {
                jobs.values.forEach { it.cancel() }
                worker.shutdownNow()
                worker.awaitTermination(3, TimeUnit.SECONDS)
            }
            try {
                Runtime.getRuntime().removeShutdownHook(shutdown)
            } catch (e: VirtualMachineError) {
                throw e
            } catch (e: CancellationException) {
                throw e
            } catch (_: IllegalStateException) {
                // JVM 正在关停，忽略移除失败
            } catch (_: SecurityException) {
                // 受限环境忽略
            }
        }
    }

    private fun initialize(params: JsonObject): JsonObject = buildJsonObject {
        val requested = (params["protocolVersion"] as? JsonPrimitive)?.takeIf { it.isString }?.contentOrNull
        put("protocolVersion", requested?.takeIf { it == PROTOCOL } ?: PROTOCOL)
        putJsonObject("capabilities") { putJsonObject("tools") {} }
        putJsonObject("serverInfo") {
            put("name", "dexadapt")
            put("version", Mcp::class.java.`package`?.implementationVersion ?: "dev")
        }
        put("instructions", "DexAdapt：LSPosed / Xposed 模块的版本适配工具。路径都是本机的绝对路径。diff、matrix 比较慢（几分钟），一次只跑一个。")
    }

    private fun describe(t: Tool): JsonObject = buildJsonObject {
        put("name", t.name)
        put("description", t.description)
        putJsonObject("outputSchema") {
            put("type", "object")
            putJsonObject("properties") {
                putJsonObject("tool") { put("type", "string") }
                putJsonObject("exitCode") { put("type", "integer") }
                putJsonObject("status") { put("type", "string") }
                putJsonObject("output") { put("type", "string") }
                putJsonObject("outputTruncated") { put("type", "boolean") }
                if (t.outputIsFile) {
                    putJsonObject("outputFile") {
                        put("type", "string")
                        put("description", "输出文件绝对路径")
                    }
                    putJsonObject("outputDirectory") {
                        put("type", "string")
                        put("deprecated", true)
                        put("description", "已弃用（兼容 v0.17.0）：与 outputFile 相同，文件输出型工具请改用 outputFile")
                    }
                } else {
                    putJsonObject("outputDirectory") { put("type", "string") }
                }
                putJsonObject("reportPath") { put("type", "string") }
                put("data", JsonObject(emptyMap()))
                putJsonObject("schemaVersion") { put("type", "integer") }
                putJsonObject("completed") { put("type", "boolean") }
                putJsonObject("supported") { put("type", "boolean") }
                putJsonObject("errorKind") { put("type", "string") }
                putJsonObject("partial") { put("type", "boolean") }
                putJsonObject("warnings") { put("type", "array") }
                putJsonObject("envelope") { put("type", "object") }
            }
            putJsonArray("required") { listOf("tool", "exitCode", "status", "output", "outputTruncated").forEach { add(JsonPrimitive(it)) } }
        }
        putJsonObject("inputSchema") {
            put("type", "object")
            putJsonObject("properties") {
                for (p in t.params) putJsonObject(p.name) {
                    put("type", p.type)
                    if (p.type == "array") putJsonObject("items") { put("type", "string") }
                    put("description", p.description)
                }
            }
            putJsonArray("required") { t.params.filter { it.required }.forEach { add(JsonPrimitive(it.name)) } }
        }
    }

    private fun requireStringValue(paramName: String, element: JsonElement): String {
        val prim = element as? JsonPrimitive
            ?: throw InvalidParamsException("参数 $paramName 必须为字符串")
        if (!prim.isString) throw InvalidParamsException("参数 $paramName 必须为字符串")
        val value = prim.content
        if (value.isBlank()) throw InvalidParamsException("参数 $paramName 不能为空")
        return value
    }

    /** 跑一个工具：拼成命令行参数，捕获它打印的内容（标准输出是 MCP 的通道，不能让命令直接写）。 */
    private fun call(params: JsonObject, channel: PrintStream, cancellation: Cancellation, runner: (List<String>, Cancellation, (Long) -> Unit) -> RunResult): JsonObject {
        val name = (params["name"] as? JsonPrimitive)?.takeIf { it.isString }?.contentOrNull
            ?: throw InvalidParamsException("缺少工具名")
        val tool = TOOLS.firstOrNull { it.name == name } ?: throw InvalidParamsException("没有工具 $name")
        val rawArgs = params["arguments"]
        val args = when (rawArgs) {
            null, is JsonNull -> JsonObject(emptyMap())
            is JsonObject -> rawArgs
            else -> throw InvalidParamsException("arguments 必须为对象")
        }
        val argv = ArrayList<String>()
        argv += tool.name.replace('_', '-')
        for (p in tool.positional) {
            val v = args[p] ?: throw InvalidParamsException("缺少参数 $p")
            argv += requireStringValue(p, v)
        }
        var out: String? = null
        for (p in tool.params) {
            if (p.name in tool.positional) continue
            val v = args[p.name]
            if (v == null || v is JsonNull) {
                if (p.required) throw InvalidParamsException("缺少参数 ${p.name}")
                continue
            }
            when (p.type) {
                "boolean" -> {
                    val boolVal = (v as? JsonPrimitive)?.takeIf { !it.isString }?.booleanOrNull
                        ?: throw InvalidParamsException("参数 ${p.name} 必须为布尔值")
                    if (boolVal) {
                        argv += "--${p.flag}"
                    }
                }
                "array" -> {
                    val arr = v as? JsonArray ?: throw InvalidParamsException("参数 ${p.name} 必须为字符串数组")
                    if (p.required && arr.isEmpty()) throw InvalidParamsException("参数 ${p.name} 不能为空数组")
                    arr.forEach { elem ->
                        argv += "--${p.flag}"
                        argv += requireStringValue(p.name, elem)
                    }
                }
                else -> {
                    val strVal = requireStringValue(p.name, v)
                    argv += "--${p.flag}"; argv += strVal
                    if (p.name == "out") out = strVal
                }
            }
        }
        if (out == null && tool.defaultOut != null) {
            val defaultPath = File(System.getProperty("java.io.tmpdir"), "${tool.defaultOut}-${System.currentTimeMillis()}").path
            out = defaultPath
            argv += "--out"; argv += defaultPath
        }
        val requestEnvelope = tool.supportsEnvelope
        if (requestEnvelope) {
            argv += "--envelope"
        }
        val expectedReport = tool.report?.let { r -> out?.let { File(it, r) } }
        var staleReportUnremoved = false
        val reportPreRunStamp = expectedReport?.takeIf { it.isFile }?.let { it.lastModified() to it.length() }
        if (tool.name == "audit" && expectedReport != null && expectedReport.isFile) {
            staleReportUnremoved = try {
                !Files.deleteIfExists(expectedReport.toPath())
            } catch (e: VirtualMachineError) {
                throw e
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                true
            }
        }

        val progressToken = (params["_meta"] as? JsonObject)?.get("progressToken")
        val run = runner(argv, cancellation) { seconds ->
            // 客户端给了进度令牌时，长任务（diff、matrix）每 10 秒报一次进度，免得客户端当它卡死超时
            if (progressToken != null) {
                send(
                    channel,
                    buildJsonObject {
                        put("jsonrpc", "2.0")
                        put("method", "notifications/progress")
                        putJsonObject("params") {
                            put("progressToken", progressToken)
                            put("progress", seconds)
                            put("message", "${tool.name} 运行中（$seconds 秒）")
                        }
                    },
                )
            }
        }
        cancellation.check()
        val code = run.code
        val captured = run.text
        val printed = captured.take(CAPTURE_LIMIT)
        val report = expectedReport?.takeIf { file ->
            file.isFile && (!staleReportUnremoved || (file.lastModified() to file.length()) != reportPreRunStamp)
        }
        val outputTruncated = run.truncated || captured.length > CAPTURE_LIMIT
        val trimmedPrinted = printed.trim()
        val cliEnvelope = if (requestEnvelope && !outputTruncated) {
            tryParseCliEnvelope(trimmedPrinted)
        } else {
            null
        }
        val parsedData: JsonElement?
        val envelope: MachineEnvelope
        val displayOutput: String
        if (cliEnvelope != null) {
            parsedData = cliEnvelope.result
            val mergedWarnings = if (outputTruncated) {
                cliEnvelope.warnings + EnvelopeWarning(WarningLevel.WARN, "OUTPUT_TRUNCATED", "标准输出超过上限已截断")
            } else {
                cliEnvelope.warnings
            }
            envelope = cliEnvelope.copy(
                partial = cliEnvelope.partial || outputTruncated,
                warnings = mergedWarnings,
            )
            displayOutput = cliEnvelope.result?.let { prettyJson.encodeToString(JsonElement.serializer(), it) }
                ?: cliEnvelope.warnings.firstOrNull { it.level == WarningLevel.ERROR }?.message
                ?: printed
        } else {
            parsedData = try {
                if (trimmedPrinted.startsWith('{') || trimmedPrinted.startsWith('[')) {
                    json.parseToJsonElement(trimmedPrinted)
                } else {
                    null
                }
            } catch (_: Exception) {
                null
            }
            val envelopeWarnings = buildList {
                if (outputTruncated) {
                    add(EnvelopeWarning(WarningLevel.WARN, "OUTPUT_TRUNCATED", "标准输出超过上限已截断"))
                }
                if (tool.name == "audit" && code == 3) {
                    addAll(extractAuditGateWarnings(printed, report))
                }
            }
            val envelopePartial = outputTruncated || inferPartialFromPayload(tool.name, code, parsedData)
            val envelopeErrorMessage = if (code != 0 && parsedData == null && !(code == 3 && outputTruncated)) {
                printed.trim().take(512).ifEmpty { null }
            } else {
                null
            }
            envelope = MachineEnvelope.fromExitCode(
                exitCode = code,
                result = parsedData,
                errorMessage = envelopeErrorMessage,
                partial = envelopePartial,
                warnings = envelopeWarnings,
            )
            displayOutput = printed
        }
        val text = buildString {
            append(displayOutput)
            if (report != null) {
                val body = readBoundedText(report, REPORT_LIMIT + 1)
                append("\n---\n").append(report.path).append("：\n\n")
                append(if (body.length > REPORT_LIMIT) body.take(REPORT_LIMIT) + "\n…（截断，完整内容见文件）" else body)
            }
        }
        val structured = buildJsonObject {
            put("tool", tool.name); put("exitCode", code); put("status", if (code == 0) "completed" else "failed")
            put("output", displayOutput); put("outputTruncated", outputTruncated)
            out?.let {
                val abs = File(it).absolutePath
                if (tool.outputIsFile) {
                    put("outputFile", abs)
                    // 过渡版本兼容 v0.17.0 线协议客户端：同步保留旧字段 outputDirectory（已在 schema 标记弃用）
                    put("outputDirectory", abs)
                } else {
                    put("outputDirectory", abs)
                }
            }
            report?.let { put("reportPath", it.absolutePath) }
            parsedData?.let { put("data", it) }
            // v0.19.0 统一机器可读契约字段（完全向后兼容既有结构化字段）
            put("schemaVersion", envelope.schemaVersion)
            put("completed", envelope.completed)
            put("supported", envelope.supported)
            put("errorKind", envelope.errorKind.name)
            put("partial", envelope.partial)
            put("warnings", envelope.warningsJsonArray())
            put("envelope", envelope.toJsonObject())
        }
        return buildJsonObject {
            putJsonArray("content") { add(buildJsonObject { put("type", "text"); put("text", text) }) }
            put("structuredContent", structured)
            put("isError", code != 0)
        }
    }

    /** 识别 CLI `--envelope` 输出的标准信封（仅当对象显式包含 `schemaVersion`、`completed`、`errorKind` 字段时解析）。 */
    private fun tryParseCliEnvelope(trimmed: String): MachineEnvelope? {
        if (!trimmed.startsWith('{')) return null
        return try {
            val obj = json.parseToJsonElement(trimmed) as? JsonObject ?: return null
            if (!obj.containsKey("schemaVersion") || !obj.containsKey("completed") || !obj.containsKey("errorKind")) {
                return null
            }
            MachineEnvelope.fromJson(trimmed)
        } catch (_: Exception) {
            null
        }
    }

    /** 兜底路径按与 CLI 一致的真实命中语义推断 `partial`（0 命中全败时严格为 `false`，仅部分命中时为 `true`）。 */
    private fun inferPartialFromPayload(toolName: String, exitCode: Int, payload: JsonElement?): Boolean {
        if (exitCode != 3 || payload == null) return false
        return when (toolName) {
            "diagnose" -> (payload as? JsonArray)?.any { item ->
                (item as? JsonObject)?.get("funnel")?.let { it as? JsonObject }
                    ?.get("status")?.jsonPrimitive?.contentOrNull == "resolved"
            } == true
            "probe" -> (payload as? JsonObject)?.get("symbols")?.let { it as? JsonArray }?.any { row ->
                (row as? JsonObject)?.get("current")?.let { it as? JsonObject }
                    ?.get("status")?.jsonPrimitive?.contentOrNull == "resolved"
            } == true
            "audit" -> (payload as? JsonObject)?.get("builds")?.let { it as? JsonArray }?.any { b ->
                ((b as? JsonObject)?.get("resolved")?.jsonPrimitive?.intOrNull ?: 0) > 0
            } == true
            else -> false
        }
    }

    /** 有界流式读取报告文本，防止异常超大报告绕过 [REPORT_LIMIT] 导致堆爆炸。 */
    private fun readBoundedText(file: File, maxChars: Int): String =
        file.bufferedReader(Charsets.UTF_8).use { reader ->
            val buffer = CharArray(maxChars)
            var count = 0
            while (count < buffer.size) {
                val n = reader.read(buffer, count, buffer.size - count)
                if (n < 0) break
                count += n
            }
            String(buffer, 0, count)
        }

    /** 从 `audit` 文本输出或本次生成的 `audit-report.md` 有界提取扩展门禁未通过告警，供非 `--envelope` / 截断兜底复用。 */
    private fun extractAuditGateWarnings(printed: String, reportFile: File?): List<EnvelopeWarning> {
        val source = when {
            "## 扩展门禁未通过项" in printed -> printed
            reportFile != null && reportFile.isFile -> try {
                readBoundedText(reportFile, REPORT_LIMIT)
            } catch (_: Exception) {
                ""
            }
            else -> ""
        }
        val markerIdx = source.indexOf("## 扩展门禁未通过项")
        if (markerIdx < 0) return emptyList()
        val lines = source.substring(markerIdx).lineSequence().drop(1)
        val out = ArrayList<EnvelopeWarning>()
        for (line in lines) {
            val trimmed = line.trim()
            if (trimmed.startsWith("## ")) break
            if (trimmed.startsWith("- ")) {
                val msg = trimmed.removePrefix("- ").trim()
                if (msg.isNotEmpty()) {
                    out += EnvelopeWarning(WarningLevel.ERROR, "AUDIT_GATE_FAILED", msg)
                }
            }
        }
        return out
    }

    private const val REPORT_LIMIT = 60_000
    private const val CAPTURE_LIMIT = 1_048_576

    /** 构造 Java `@argfile` 转义参数文本，彻底规避 Windows `CreateProcess` 32KB 命令行长度上限。 */
    internal fun formatClasspathArgfile(classpath: String): String {
        val escaped = buildString(classpath.length + 16) {
            append('"')
            for (ch in classpath) {
                when (ch) {
                    '\\' -> append("\\\\")
                    '"' -> append("\\\"")
                    '\r' -> append("\\r")
                    '\n' -> append("\\n")
                    else -> append(ch)
                }
            }
            append('"')
        }
        return "-cp\n$escaped\n"
    }

    /**
     * 在子进程里跑命令行（同一个 JVM 程序、同样的类路径和内存上限），拿回它打印的内容和退出码。
     * 通过临时 `@argfile` 传递 `-cp` 避免 Windows 下超长类路径触发 32KB 命令行溢出；
     * 进程自 `start()` 成功起即纳入 `try/finally` 完整生命周期保护并回传输出读取线程异常。
     */
    private fun runIsolated(argv: List<String>, cancellation: Cancellation, tick: (Long) -> Unit): RunResult {
        val javaBin = ProcessHandle.current().info().command().orElse("java")
        val classpath = System.getProperty("dexadapt.test.cliClasspath") ?: System.getProperty("java.class.path")
        val argFile = Files.createTempFile("da-cp-", ".argfile")
        var p: Process? = null
        var reader: Thread? = null
        try {
            Files.writeString(argFile, formatClasspathArgfile(classpath), Charsets.UTF_8)
            val cmd = listOf(
                javaBin, "-Xmx${Runtime.getRuntime().maxMemory() / 1048576}m",
                "-Dfile.encoding=UTF-8", "-Dsun.stdout.encoding=UTF-8", "-Dsun.stderr.encoding=UTF-8",
                "--enable-native-access=ALL-UNNAMED",
                "@${argFile.toAbsolutePath()}",
                "io.github.wzgrx.dexadapt.cli.MainKt",
            ) + argv
            val proc = ProcessBuilder(cmd).redirectError(ProcessBuilder.Redirect.INHERIT).start()
            p = proc
            cancellation.attach(proc)
            proc.outputStream.close()
            val out = ByteArrayOutputStream()
            val truncated = AtomicBoolean(false)
            val readerError = AtomicReference<Throwable?>(null)
            reader = Thread({
                try {
                    proc.inputStream.use { input ->
                        val buffer = ByteArray(8192)
                        while (true) {
                            val n = input.read(buffer); if (n < 0) break
                            val remaining = CAPTURE_LIMIT - out.size()
                            if (remaining > 0) out.write(buffer, 0, n.coerceAtMost(remaining))
                            if (n > remaining) truncated.set(true)
                        }
                    }
                } catch (e: VirtualMachineError) {
                    readerError.compareAndSet(null, e)
                    throw e
                } catch (t: Throwable) {
                    if (!cancellation.isCancelled) {
                        readerError.compareAndSet(null, t)
                    }
                }
            }, "da-mcp-out").apply { isDaemon = true; start() }

            val started = System.nanoTime()
            var nextTickSeconds = 10L
            while (!proc.waitFor(1, TimeUnit.SECONDS)) {
                cancellation.check()
                val seconds = (System.nanoTime() - started) / 1_000_000_000
                while (seconds >= nextTickSeconds) {
                    tick(seconds)
                    nextTickSeconds += 10L
                }
            }
            reader.join()
            cancellation.check()
            readerError.get()?.let { err ->
                if (err is VirtualMachineError) throw err
                throw java.io.IOException("读取 MCP 子进程输出失败：${err.message}", err)
            }
            val text = out.toString(Charsets.UTF_8).lines().filterNot { NATIVE_LOG.matches(it) }.joinToString("\n")
            return RunResult(proc.exitValue(), text, truncated.get())
        } finally {
            p?.let { proc ->
                if (proc.isAlive) cancellation.cancel()
                cancellation.detach(proc)
            }
            reader?.let { r ->
                if (r.isAlive) {
                    try {
                        r.join(1_000)
                    } catch (_: InterruptedException) {
                        Thread.currentThread().interrupt()
                    }
                }
            }
            try {
                Files.deleteIfExists(argFile)
            } catch (e: VirtualMachineError) {
                throw e
            } catch (_: Exception) {
                // 临时 argfile 清理失败不影响主结果
            }
        }
    }

    private val NATIVE_LOG = Regex("^[VDIWEF]/\\w+: .*")

    private fun result(id: JsonElement, result: JsonObject) = buildJsonObject {
        put("jsonrpc", "2.0"); put("id", id); put("result", result)
    }

    private fun error(
        id: JsonElement,
        code: Int,
        message: String,
        errorKind: ErrorKind = MachineEnvelope.classifyJsonRpcError(code, message),
    ) = buildJsonObject {
        val env = MachineEnvelope.failure(
            errorKind = errorKind,
            message = message,
            completed = false,
            supported = errorKind != ErrorKind.UNSUPPORTED_FORMAT,
        )
        put("jsonrpc", "2.0"); put("id", id)
        putJsonObject("error") {
            put("code", code)
            put("message", message)
            putJsonObject("data") {
                put("schemaVersion", env.schemaVersion)
                put("completed", env.completed)
                put("supported", env.supported)
                put("errorKind", env.errorKind.name)
                put("partial", env.partial)
                put("warnings", env.warningsJsonArray())
                put("envelope", env.toJsonObject())
            }
        }
    }

    private fun send(output: PrintStream, msg: JsonObject) {
        synchronized(output) { output.println(msg.toString()); output.flush() }
    }

    /** 测试用：参数表里的工具名。 */
    internal val toolNames: List<String> get() = TOOLS.map { it.name }
}
