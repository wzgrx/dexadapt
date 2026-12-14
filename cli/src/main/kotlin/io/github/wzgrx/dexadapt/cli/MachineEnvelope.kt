package io.github.wzgrx.dexadapt.cli

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import java.io.FileNotFoundException
import java.net.SocketTimeoutException
import java.nio.file.NoSuchFileException
import java.util.Locale
import java.util.concurrent.CancellationException
import java.util.concurrent.TimeoutException
import java.util.zip.ZipException

/**
 * 跨入口（CLI / MCP / 离线脚本）统一的稳定错误分类枚举。
 * 下游自动化流水线与 Agent 应基于该枚举值分支处理，而非脆弱地匹配自然语言文案。
 */
@Serializable
enum class ErrorKind {
    /** 执行成功，无错误。 */
    NONE,

    /** 命令行参数、MCP 入参或符号引用非法。 */
    INVALID_ARGUMENT,

    /** 指定的安装包、Spec、基线报告或原生库文件不存在。 */
    INPUT_NOT_FOUND,

    /** 不支持的协议、格式版本、DEX 魔数或文件类型。 */
    UNSUPPORTED_FORMAT,

    /** 符号解析失败、门禁未通过或双引擎一致性校验失败（常见于退出码 3）。 */
    RESOLUTION_FAILED,

    /** 任务被用户、客户端或信号取消。 */
    CANCELLED,

    /** 任务执行超过截止时间或外部超时。 */
    TIMEOUT,

    /** 未归类的内部异常或子进程非正常终止。 */
    INTERNAL_ERROR,
}

/** 结构化警告与诊断消息等级。 */
@Serializable
enum class WarningLevel {
    /** 提示性元信息。 */
    INFO,

    /** 非阻断性告警（如输出截断、部分降级）。 */
    WARN,

    /** 错误或门禁失败详情。 */
    ERROR,
}

/** 机器可读信封中的单条结构化告警或错误条目。 */
@Serializable
data class EnvelopeWarning(
    val level: WarningLevel,
    val code: String,
    val message: String,
)

/**
 * CLI 与 MCP 统一的机器可读输出契约信封（Schema v1）。
 * - [schemaVersion]：契约版本号，当前固定为 `1`；未知高版本反序列化时明确拒绝；
 * - [completed]：命令主流程是否正常执行完毕（例如解析门禁未通过返回退出码 3 时仍为 `true`，参数缺失/崩溃为 `false`）；
 * - [supported]：当前工具版本是否支持该输入格式与操作（[ErrorKind.UNSUPPORTED_FORMAT] 时为 `false`）；
 * - [errorKind]：稳定错误分类；
 * - [partial]：结果是否仅包含部分数据（如输出截断、部分符号命中且存在缺失）；
 * - [warnings]：结构化提示、警告或错误明细列表；
 * - [result]：承载具体命令的结构化 JSON 载荷（与 `--json` 原载荷一致）。
 */
@Serializable
data class MachineEnvelope(
    val schemaVersion: Int = SCHEMA_VERSION,
    val completed: Boolean,
    val supported: Boolean,
    val errorKind: ErrorKind = ErrorKind.NONE,
    val partial: Boolean = false,
    val warnings: List<EnvelopeWarning> = emptyList(),
    val result: JsonElement? = null,
) {
    /** 序列化为 JSON 字符串（默认带两空格缩进，始终写出默认字段以稳定消费端解析）。 */
    fun toJson(pretty: Boolean = true): String =
        (if (pretty) prettyJson else compactJson).encodeToString(serializer(), this)

    /** 转换为 [JsonObject]，用于嵌入 MCP `structuredContent.envelope`。 */
    fun toJsonObject(): JsonObject =
        compactJson.encodeToJsonElement(serializer(), this).jsonObject

    /** 将 [warnings] 列表序列化为 [JsonArray]。 */
    fun warningsJsonArray(): JsonArray =
        compactJson.encodeToJsonElement(
            kotlinx.serialization.builtins.ListSerializer(EnvelopeWarning.serializer()),
            warnings,
        ).jsonArray

    companion object {
        /** 当前支持的最高信封契约版本。 */
        const val SCHEMA_VERSION: Int = 1

        private val prettyJson = Json {
            prettyPrint = true
            prettyPrintIndent = "  "
            encodeDefaults = true
        }

        private val compactJson = Json {
            encodeDefaults = true
        }

        private val readerJson = Json {
            ignoreUnknownKeys = true
        }

        /** 构造成功信封。 */
        fun success(
            result: JsonElement? = null,
            partial: Boolean = false,
            warnings: List<EnvelopeWarning> = emptyList(),
        ): MachineEnvelope = MachineEnvelope(
            schemaVersion = SCHEMA_VERSION,
            completed = true,
            supported = true,
            errorKind = ErrorKind.NONE,
            partial = partial,
            warnings = warnings,
            result = result,
        )

        /** 按显式错误分类构造失败信封。 */
        fun failure(
            errorKind: ErrorKind,
            message: String? = null,
            result: JsonElement? = null,
            completed: Boolean = (errorKind == ErrorKind.RESOLUTION_FAILED),
            supported: Boolean = (errorKind != ErrorKind.UNSUPPORTED_FORMAT),
            partial: Boolean = false,
            warnings: List<EnvelopeWarning> = emptyList(),
        ): MachineEnvelope {
            val allWarnings = appendErrorWarningIfNeeded(warnings, errorKind, message)
            return MachineEnvelope(
                schemaVersion = SCHEMA_VERSION,
                completed = completed,
                supported = supported,
                errorKind = errorKind,
                partial = partial,
                warnings = allWarnings,
                result = result,
            )
        }

        /**
         * 基于进程退出码与可选错误文本构造统一信封：
         * - `0`：`NONE`，`completed = true`；
         * - `3`：`RESOLUTION_FAILED`，`completed = true`（解析/门禁完成但未达标）；
         * - `1`：`INVALID_ARGUMENT`，`completed = false`；
         * - `124`：`TIMEOUT`，`completed = false`；
         * - `130` / `143`：`CANCELLED`，`completed = false`；
         * - `2` 或其他非零码：结合错误文本细分，兜底为 `INTERNAL_ERROR`。
         */
        fun fromExitCode(
            exitCode: Int,
            result: JsonElement? = null,
            errorMessage: String? = null,
            partial: Boolean = false,
            warnings: List<EnvelopeWarning> = emptyList(),
        ): MachineEnvelope {
            if (exitCode == 0) {
                return success(result = result, partial = partial, warnings = warnings)
            }
            val kind = classifyExitCode(exitCode, errorMessage)
            val completed = (exitCode == 3)
            val supported = (kind != ErrorKind.UNSUPPORTED_FORMAT)
            return failure(
                errorKind = kind,
                message = errorMessage,
                result = result,
                completed = completed,
                supported = supported,
                partial = partial,
                warnings = warnings,
            )
        }

        /** 基于异常实例构造统一信封（绝不吞噬 [VirtualMachineError]）。 */
        fun fromThrowable(
            throwable: Throwable,
            warnings: List<EnvelopeWarning> = emptyList(),
        ): MachineEnvelope {
            if (throwable is VirtualMachineError) throw throwable
            val kind = classifyThrowable(throwable)
            val msg = throwable.message?.takeIf { it.isNotBlank() } ?: throwable.javaClass.simpleName
            return failure(
                errorKind = kind,
                message = msg,
                result = null,
                completed = false,
                supported = (kind != ErrorKind.UNSUPPORTED_FORMAT),
                partial = false,
                warnings = warnings,
            )
        }

        /** 根据退出码与可选错误文本归类稳定 [ErrorKind]。 */
        fun classifyExitCode(exitCode: Int, message: String? = null): ErrorKind = when (exitCode) {
            0 -> ErrorKind.NONE
            1 -> ErrorKind.INVALID_ARGUMENT
            3 -> ErrorKind.RESOLUTION_FAILED
            124 -> ErrorKind.TIMEOUT
            130, 143 -> ErrorKind.CANCELLED
            else -> classifyMessage(message) ?: ErrorKind.INTERNAL_ERROR
        }

        /** 根据异常类型与异常消息归类稳定 [ErrorKind]（优先按强类型异常归类，文本仅作兜底）。 */
        fun classifyThrowable(throwable: Throwable): ErrorKind = when (throwable) {
            is CancellationException -> ErrorKind.CANCELLED
            is TimeoutException, is SocketTimeoutException -> ErrorKind.TIMEOUT
            is NoSuchFileException, is FileNotFoundException -> ErrorKind.INPUT_NOT_FOUND
            is UnsupportedOperationException, is ZipException -> ErrorKind.UNSUPPORTED_FORMAT
            is IllegalArgumentException ->
                classifyMessage(throwable.message) ?: ErrorKind.INVALID_ARGUMENT
            is IllegalStateException ->
                classifyMessage(throwable.message) ?: ErrorKind.INTERNAL_ERROR
            else -> classifyMessage(throwable.message) ?: ErrorKind.INTERNAL_ERROR
        }

        /** 将 JSON-RPC 2.0 错误码映射为稳定 [ErrorKind]。 */
        fun classifyJsonRpcError(code: Int, message: String? = null): ErrorKind = when (code) {
            -32800 -> ErrorKind.CANCELLED
            -32601 -> ErrorKind.UNSUPPORTED_FORMAT
            -32700, -32600, -32602 -> ErrorKind.INVALID_ARGUMENT
            -32001 -> ErrorKind.TIMEOUT
            else -> classifyMessage(message) ?: ErrorKind.INTERNAL_ERROR
        }

        /** 从 JSON 文本反序列化信封，明确校验 [schemaVersion] 范围以拒绝未知不兼容版本。 */
        fun fromJson(text: String): MachineEnvelope {
            val env = readerJson.decodeFromString(serializer(), text)
            require(env.schemaVersion in 1..SCHEMA_VERSION) {
                "不支持的 MachineEnvelope 契约版本：${env.schemaVersion}（当前仅支持 1..$SCHEMA_VERSION）"
            }
            return env
        }

        private fun classifyMessage(message: String?): ErrorKind? {
            if (message.isNullOrBlank()) return null
            val lower = message.lowercase(Locale.ROOT)
            return when {
                "取消" in message || "cancelled" in lower || "canceled" in lower -> ErrorKind.CANCELLED
                "超时" in message || "timeout" in lower || "timed out" in lower -> ErrorKind.TIMEOUT
                "不存在" in message || "找不到文件" in message || "找不到安装包" in message ||
                    "not found" in lower || "no such file" in lower ->
                    ErrorKind.INPUT_NOT_FOUND
                "缺少 --" in message || "缺少参数" in message || "缺少安装包" in message ||
                    "缺少要签名" in message || "参数 --" in message || "布尔参数" in message ||
                    "用法：" in message || "不认识的命令" in message || "只能是" in message ||
                    "未知符号" in message || "至少给一个" in message || "不支持的引擎" in message ||
                    "重复的 --" in message || "无效的 --" in message || "无效的空选项" in message ->
                    ErrorKind.INVALID_ARGUMENT
                "不支持的格式" in message || "不支持的版本" in message || "不支持的协议" in message ||
                    "不支持的 dex" in lower || "不是支持的 dex" in lower || "暂不支持 dex" in lower ||
                    "不支持的 machineenvelope" in lower || "比这个 dexadapt 新" in lower ||
                    "unsupported format" in lower || "unsupported version" in lower ||
                    "unsupported dex" in lower || "invalid magic" in lower || "bad magic" in lower ||
                    "dex 041" in lower || "容器格式" in message || "不是 zip" in lower ||
                    "not a zip" in lower || "不支持" in message || "unsupported" in lower ->
                    ErrorKind.UNSUPPORTED_FORMAT
                "缺少" in message || "非法" in message || "无效" in message || "必须" in message ||
                    "参数" in message || "invalid argument" in lower ||
                    "missing required" in lower || "missing option" in lower ->
                    ErrorKind.INVALID_ARGUMENT
                else -> null
            }
        }

        private fun appendErrorWarningIfNeeded(
            warnings: List<EnvelopeWarning>,
            errorKind: ErrorKind,
            message: String?,
        ): List<EnvelopeWarning> {
            val trimmed = message?.trim()?.take(512).orEmpty()
            if (errorKind == ErrorKind.NONE || trimmed.isEmpty()) return warnings
            if (warnings.any { it.level == WarningLevel.ERROR && it.message == trimmed }) return warnings
            return warnings + EnvelopeWarning(WarningLevel.ERROR, errorKind.name, trimmed)
        }
    }
}

/**
 * 将命令输出的原始 JSON 载荷文本包裹为标准 [MachineEnvelope] JSON 字符串。
 * 若 [payloadJson] 为合法 JSON 则无损挂载至 `result`；若为空白则 `result` 为 `null`。
 */
fun wrapMachineEnvelope(
    payloadJson: String,
    exitCode: Int = 0,
    partial: Boolean = false,
    warnings: List<EnvelopeWarning> = emptyList(),
    errorMessage: String? = null,
): String {
    val trimmed = payloadJson.trim()
    val element = if (trimmed.isEmpty()) null else Json.parseToJsonElement(trimmed)
    return MachineEnvelope.fromExitCode(
        exitCode = exitCode,
        result = element,
        errorMessage = errorMessage,
        partial = partial,
        warnings = warnings,
    ).toJson(pretty = true)
}

/** 按是否启用 `--envelope` 决定输出原始 JSON（100% 兼容旧格式）或包裹后的 [MachineEnvelope]。 */
internal fun formatJsonOrEnvelope(
    payloadJson: String,
    useEnvelope: Boolean,
    exitCode: Int = 0,
    partial: Boolean = false,
    warnings: List<EnvelopeWarning> = emptyList(),
    errorMessage: String? = null,
): String = if (useEnvelope) {
    wrapMachineEnvelope(
        payloadJson = payloadJson,
        exitCode = exitCode,
        partial = partial,
        warnings = warnings,
        errorMessage = errorMessage,
    )
} else {
    payloadJson
}
