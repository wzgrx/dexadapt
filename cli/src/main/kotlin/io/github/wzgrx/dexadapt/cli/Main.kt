package io.github.wzgrx.dexadapt.cli

import io.github.wzgrx.dexadapt.AliasSymbol
import io.github.wzgrx.dexadapt.ClassSymbol
import io.github.wzgrx.dexadapt.FieldSymbol
import io.github.wzgrx.dexadapt.MethodSymbol
import io.github.wzgrx.dexadapt.Symbol
import io.github.wzgrx.dexadapt.SymbolTable
import io.github.wzgrx.dexadapt.isStagedPartial
import io.github.wzgrx.dexadapt.apk.ApkInfo
import io.github.wzgrx.dexadapt.apk.ApkInspector
import io.github.wzgrx.dexadapt.apk.ApkSet
import io.github.wzgrx.dexadapt.io.AtomicFiles
import io.github.wzgrx.dexadapt.matrix.Build
import io.github.wzgrx.dexadapt.matrix.Matrix
import io.github.wzgrx.dexadapt.resolve.Confidence
import io.github.wzgrx.dexadapt.resolve.MarginReport
import io.github.wzgrx.dexadapt.resolve.ResolutionFunnel
import io.github.wzgrx.dexadapt.resolve.SymbolMargin
import io.github.wzgrx.dexadapt.resolve.SymbolResolver
import io.github.wzgrx.dexadapt.resolve.forBuild
import io.github.wzgrx.dexadapt.spec.Spec
import kotlinx.serialization.Serializable
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonPrimitive
import java.io.File
import java.nio.ByteBuffer
import java.nio.file.Files
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.PosixFilePermissions
import java.util.EnumSet
import java.util.Locale
import java.util.concurrent.CancellationException
import kotlin.system.exitProcess

private const val USAGE = """dexadapt <命令> [参数]

  inspect <安装包> [--json] [--envelope]
      安装包档案：版本、签名（是否被重签）、清单、dex、原生库。安装包可以是 .apk、拆分包目录、.apks / .xapk。

  resolve --spec <spec.yaml> --apk <安装包> [--build <构建标识>] [--channel <渠道>] [--engine dexlib|dexkit] [--out <table.json>]
      按 spec 解析一个安装包，得到符号表。给了 --build / --channel 时用对应构建的钉子和渠道矩阵、以及“没有”的标注。

  diagnose --spec <spec.yaml> --apk <安装包> [--id <符号> ...] [--build <构建标识>] [--channel <渠道>] [--engine dexlib|dexkit] [--json] [--envelope]
      单符号过滤漏斗直查：输出指定符号（默认全部未命中/歧义符号）的逐谓词收敛轨迹、瓶颈谓词、近邻候选与歧义差分。

  native-inspect <安装包或.so> [--lib <lib名>] [--abi <abi>] [--pattern <名=AOB> ...] [--xref <字符串> ...] [--branch-to <hexVa,...>] [--func-entry <hexVa,...>] [--dart-pp-offset <0x...> ...] [--blutter-pp <pp.txt>] [--blutter-query <文本> ...] [--json] [--envelope]
      原生层深度探查：流式解析 ELF 架构/节头/Build-ID/PLT 重定位/C++ Demangle、Flutter 引擎版本、AOB 掩码偏移、ARM64 字符串交叉引用与 Dart X27(PP) 对象池扫描。

  align-dex <输入.dex> [--out <输出.dex>] [--no-checksum] [--trim-to-header] [--json] [--envelope]
      运行态内存 Dump DEX 4 字节尾对齐与头部 file_size / SHA-1 / Adler-32 校验和修复工具。

  probe --spec <spec.yaml> --apk <安装包> [--baseline <旧spec>] [--build <构建标识>] [--channel <渠道>]
      [--id <符号> ...] [--engine dexlib|dexkit] [--json] [--envelope] [--out <报告文件>]
      只解析；指定 --id 时也检查下游依赖。对照旧 spec，退化或目标变化返回 3。
  audit --spec <spec.yaml> --apk <安装包> [--apk ...] [--channel <安装包>=<渠道>] [--critical <前缀> ...] [--min-coverage <百分比>] [--max-shape-only <个数>] [--baseline <旧audit.json>] [--max-drift-pct <百分比>] [--parity] [--allow-collisions] [--allow-native-miss] [--engine dexlib|dexkit] [--json] [--envelope] [--out <目录>]
      离线多版本回归预检：四态守恒、碰撞统计、命中率、关键域 100% 门禁、单点脆弱度/漂移/双引擎/原生符号门禁、缺失过滤漏斗与 Flutter AOT 快照指纹，输出 audit-report.json / audit-report.md；未通过返回 3。

  matrix --spec <spec.yaml> --apk <安装包> [--apk ...] [--channel <安装包>=<渠道>] [--parity] [--parity-known-only] [--incremental] [--out <目录>]
      多个版本一起解析：每个版本的符号表、余量（单点依赖）、版本矩阵（漂移）；--parity 再用 DexKit 解析一遍、
      要求和 dexlib 逐条相同。输出 tables/<versionCode>.json、margin.json、matrix.md、manifest.json；--incremental 按符号复用余量，parity 始终新跑。--parity-known-only 跳过未知构建检查。

  diff <旧安装包> <新安装包> [--spec <spec.yaml>] [--old-build <标识>] [--new-build <标识>] [--old-channel <渠道>] [--new-channel <渠道>] [--out <目录>]
      升级分析：包、签名、清单、原生库、代码规模、没混淆的包和类、网络接口、字符串，以及混淆映射（旧类 → 新类）。
      给了 spec 时再列出模块的每个符号旧位置 → 新位置，新版找不到的按映射推测新位置。
      输出 report.md、report.json、mapping.txt（ProGuard 格式，jadx 打开新版时加载，混淆名显示成旧版的名字）。

  suggest --apk <安装包> --target <类名 | 类#方法(参数)返回 | 类#字段> [--other <安装包> ...] [--id <符号 id>]
      给一个目标自动写查询：挑出能让它唯一、最稳的特征组合（稀有字符串、源文件名、字段名、注解、稳定 API 调用、形状），
      要求在 --other 给的别的版本里也唯一命中。输出 YAML。

  repair --spec <spec.yaml> --old <旧安装包> --new <新安装包> [--old-build <标识>] [--new-build <标识>] [--old-channel <渠道>] [--new-channel <渠道>] [--id <符号 id> ...]
      可加 --apk / --channel 指定额外回归，--json 输出证据，--out 保存 candidate-spec.json。
      新版找不到的符号：诊断是哪个条件不满足，给出修好的查询（逐个放宽条件，或按混淆映射找到新位置重新生成），
      每条都在新旧两版验证过。不给 --id 时修全部找不到的。

  upgrade --spec <spec.yaml> --old <旧安装包> --new <新安装包> [--apk <别的样本> ...] [--old-build <标识>] [--new-build <标识>] [--old-channel <渠道>] [--new-channel <渠道>] [--out <目录>]
      可加 --verify-repairs 复验候选，--parity 做 DexKit 对照，--incremental 复用严格匹配的结果。
      新版本一条龙：diff → matrix（旧版、新版和别的样本）→ repair，写 diff/、matrix/、repair.md 和 summary.md
      （可以直接当更新 spec 的 PR 说明）。新版全部解析到时退出码 0，否则 3。很慢（diff 和 matrix 各几分钟），一次只跑一个。

  libs <安装包> [--db <指纹库>] [--out <目录>]
      认出打包的开源库（OkHttp、Retrofit、RxJava、Gson、协程……）：版本、混淆后的类对应库里的哪个类、包被改到了哪里。
      输出 libs.md、libs.json、libs-mapping.txt（jadx 加载后混淆的库类显示回原名）。默认用随 DexAdapt 发布的指纹库。

  libs-db --out <指纹库.json.gz> [--lib <group:artifact=显示名> ...] [--add-to <已有指纹库>]
      从 Maven 仓库下载开源库的各个版本，建指纹库。不给 --lib 时收录内置的常用库列表。

  lint --spec <spec.yaml> [--apk <安装包> ...] [--build <构建标识>] [--channel <渠道>]
      检查 spec 的写法：引用、成环、只靠形状、按混淆名找、手机上要全量扫描的查询、重复的查询；给了安装包再查
      两个符号命中同一个成员、契约对不上、解析不到。有错误时退出码 3。

  decompile <安装包> (--class <类名> ... | --package <包名前缀> ... | --string <字符串> ... | --calls <方法> ...) [--out <目录>] [--limit <个数>]
      用 jadx 反编译指定的类或整个包（加载一次安装包，批量输出 Java 源码；写 Hook、确认类的用途时看）。
      --string 按方法里用到的字符串找类（包含即可，例如一条日志、一个埋点名、一个配置键）；
      --calls 按调用了哪个方法找类（写成 类#方法，包含即可，例如 VideoCommentTimestampView#f）。
      不给 --out 时直接打印（只适合少量类）。类名用安装包里的原始名字。

  codegen --spec <spec.yaml> --package <包名> [--class <类名>] --out <输出.kt>
      生成类型化访问器（Kotlin）：access.<组>.<成员>(...)，代替按名字反射；找不到的符号抛 SymbolUnavailable。

  keygen --out <私钥文件>
      生成共享适配表的签名密钥（ECDSA P-256）：私钥写进文件（只有自己可读，不要提交），公钥打印出来放进模块。

  sign --key <私钥文件> <表.json> [...]
      给共享适配表签名，写出同名 .sig。表要先盖上共享表身份（generator=ci、catalog=模块的目录指纹）且不可为分阶段半成品。

  mcp
      作为 MCP 服务运行（标准输入输出），把上面的命令提供给 Agent 调用。

  import --from revanced|morphe|qauxiliary [--group <组名>] <源文件.kt> [...] --out <spec.yaml>
      别的生态的指纹（ReVanced / Morphe 的 fingerprint、QAuxiliary 的 DexKitTarget）转成 DexAdapt 查询；
      表达不了的条件列出来。转出来的查询要用 resolve 在真实 APK 上验证。

  export --spec <spec.yaml> --to revanced --out <输出.kt>
      方法符号导出成 ReVanced 的 fingerprint { }（表达不了的条件写成注释）。

  export --spec <输入> --out <输出.yaml|输出.json>
      spec 转换格式（YAML ⇄ JSON）。

  export --table <table.json> --nametable <输出.json>
      符号表导出成扁平的名字表（id → 位置），给按名字表工作的模块用。"""

fun main(args: Array<String>) {
    val argList = args.toList()
    val useEnvelope = hasEnvelopeFlag(argList)
    val code = try {
        run(argList)
    } catch (e: VirtualMachineError) {
        throw e
    } catch (e: CancellationException) {
        if (useEnvelope) {
            println(MachineEnvelope.fromThrowable(e).toJson(pretty = true))
            130
        } else {
            throw e
        }
    } catch (e: Throwable) {
        if (useEnvelope) {
            println(MachineEnvelope.fromThrowable(e).toJson(pretty = true))
        } else {
            System.err.println("错误：" + (e.message ?: e.toString()))
            if (System.getenv("DEXADAPT_DEBUG") != null) e.printStackTrace()
        }
        2
    }
    exitProcess(code)
}

/** 预扫描命令行参数是否启用 `--envelope`（支持 `--envelope`、`--envelope=true/1` 及后续 `--envelope=false/0` 覆写）。 */
internal fun hasEnvelopeFlag(args: List<String>): Boolean {
    var enabled = false
    for (arg in args) {
        when (arg.lowercase(Locale.ROOT)) {
            "--envelope", "--envelope=true", "--envelope=1" -> enabled = true
            "--envelope=false", "--envelope=0" -> enabled = false
        }
    }
    return enabled
}

/** 解析参数并执行；返回退出码（测试直接调用）。启用 `--envelope` 时任何参数/IO/格式/取消异常均向标准输出打印唯一合法 [MachineEnvelope]。 */
fun run(args: List<String>): Int = runWithDispatcher(args, ::dispatch)

internal fun runWithDispatcher(
    args: List<String>,
    dispatcher: (List<String>, Boolean) -> Int,
): Int {
    val useEnvelope = hasEnvelopeFlag(args)
    if (!useEnvelope) {
        return dispatcher(args, false)
    }
    return try {
        dispatcher(args, true)
    } catch (e: VirtualMachineError) {
        throw e
    } catch (e: CancellationException) {
        println(MachineEnvelope.fromThrowable(e).toJson(pretty = true))
        130
    } catch (e: Throwable) {
        println(MachineEnvelope.fromThrowable(e).toJson(pretty = true))
        2
    }
}

private fun dispatch(args: List<String>, useEnvelope: Boolean): Int {
    val cmd = args.firstOrNull() ?: run {
        if (useEnvelope) {
            println(MachineEnvelope.failure(ErrorKind.INVALID_ARGUMENT, message = "缺少子命令", completed = false).toJson(pretty = true))
        } else {
            println(USAGE)
        }
        return 1
    }
    val opts = Opts(args.drop(1))
    return when (cmd) {
        "inspect" -> inspect(opts)
        "resolve" -> resolve(opts)
        "diagnose" -> diagnose(opts)
        "native-inspect" -> NativeInspect.run(opts)
        "align-dex" -> alignDex(opts)
        "probe" -> probe(opts)
        "audit" -> audit(opts)
        "matrix" -> matrix(opts)
        "export" -> export(opts)
        "diff" -> diff(opts)
        "suggest" -> suggest(opts)
        "repair" -> repair(opts)
        "upgrade" -> upgrade(opts)
        "libs" -> libs(opts)
        "libs-db" -> libsDb(opts)
        "mcp" -> { Mcp.serve(); 0 }
        "codegen" -> codegen(opts)
        "lint" -> lint(opts)
        "decompile" -> decompile(opts)
        "keygen" -> keygen(opts)
        "import" -> importFingerprints(opts)
        "sign" -> sign(opts)
        "help", "-h", "--help" -> {
            if (useEnvelope) {
                println(
                    MachineEnvelope.success(
                        result = kotlinx.serialization.json.buildJsonObject {
                            put("command", kotlinx.serialization.json.JsonPrimitive("help"))
                            put("usage", kotlinx.serialization.json.JsonPrimitive(USAGE))
                        },
                    ).toJson(pretty = true),
                )
            } else {
                println(USAGE)
            }
            0
        }
        else -> {
            if (useEnvelope) {
                println(
                    MachineEnvelope.failure(
                        errorKind = ErrorKind.INVALID_ARGUMENT,
                        message = "不认识的命令 $cmd",
                        completed = false,
                    ).toJson(pretty = true),
                )
            } else {
                System.err.println("不认识的命令 $cmd\n\n$USAGE")
            }
            1
        }
    }
}

/**
 * `--key value`、`--key=value`、`--flag` 和位置参数；同名参数可以出现多次。
 * 严格区分布尔标志与取值参数：非布尔参数缺值或为空串时立即报错，绝不静默归入 flags（杜绝 `--out` 缺值退化原地覆写）。
 */
class Opts(args: List<String>) {
    val positional = ArrayList<String>()
    private val values = LinkedHashMap<String, MutableList<String>>()
    private val flags = HashSet<String>()

    init {
        var i = 0
        while (i < args.size) {
            val a = args[i]
            if (a.startsWith("--")) {
                val body = a.removePrefix("--")
                require(body.isNotEmpty()) { "无效的空选项 --" }
                val eq = body.indexOf('=')
                if (eq > 0) {
                    val key = body.substring(0, eq)
                    val value = body.substring(eq + 1)
                    if (key in BOOLEAN) {
                        when (value.lowercase(Locale.ROOT)) {
                            "true", "1" -> flags += key
                            "false", "0" -> flags.remove(key)
                            else -> error("布尔参数 --$key 取值非法：$value")
                        }
                    } else {
                        require(value.isNotEmpty()) { "参数 --$key 取值不能为空" }
                        values.getOrPut(key) { ArrayList() } += value
                    }
                    i++
                } else if (body in BOOLEAN) {
                    flags += body
                    i++
                } else if (i + 1 < args.size && !args[i + 1].startsWith("--")) {
                    val value = args[i + 1]
                    require(value.isNotEmpty()) { "参数 --$body 取值不能为空" }
                    values.getOrPut(body) { ArrayList() } += value
                    i += 2
                } else {
                    error("参数 --$body 缺少取值")
                }
            } else {
                positional += a
                i++
            }
        }
    }

    fun get(key: String): String? = values[key]?.lastOrNull()
    fun all(key: String): List<String> = values[key].orEmpty()
    fun need(key: String): String = get(key) ?: error("缺少 --$key")
    fun flag(key: String): Boolean = key in flags

    private companion object {
        val BOOLEAN = setOf(
            "json",
            "envelope",
            "parity",
            "incremental",
            "verify-repairs",
            "parity-known-only",
            "allow-collisions",
            "allow-native-miss",
            "no-checksum",
            "trim-to-header",
        )
    }
}

private val json = Json { prettyPrint = true; prettyPrintIndent = "  "; encodeDefaults = true }

private fun engine(opts: Opts) = when (opts.get("engine") ?: "dexlib") {
    "dexlib" -> Engine.DEXLIB
    "dexkit" -> Engine.DEXKIT
    else -> error("--engine 只能是 dexlib 或 dexkit")
}

private fun inspect(opts: Opts): Int {
    val path = File(opts.positional.firstOrNull() ?: error("缺少安装包路径"))
    val info = ApkInspector.inspect(ApkSet.open(path))
    val useEnvelope = opts.flag("envelope")
    if (opts.flag("json") || useEnvelope) {
        val payload = json.encodeToString(ApkInfo.serializer(), info)
        println(formatJsonOrEnvelope(payload, useEnvelope = useEnvelope, exitCode = 0))
    } else {
        println(Report.inspect(info))
    }
    return 0
}

private fun resolve(opts: Opts): Int {
    val spec = Spec.read(File(opts.need("spec")))
    val build = opts.get("build")
    val channel = opts.get("channel")
    Engines.open(File(opts.need("apk")), engine(opts)).use { o ->
        val started = System.currentTimeMillis()
        val table = SymbolResolver.forBuild(o.source, o.info.versionCode, build, channel)
            .table(spec.catalog)
            .copy(packageName = o.info.packageName)
        val seconds = (System.currentTimeMillis() - started) / 1000.0
        opts.get("out")?.let { AtomicFiles.writeText(File(it), table.toJson() + "\n") }
        val elapsed = String.format(Locale.US, "%.1f", seconds)
        println("${o.info.label}: ${table.entries.size} 个找到，${table.missing.size} 个缺失（$elapsed 秒）")
        table.missing.forEach { (id, why) -> println("  缺失 $id：$why") }
        return if (table.missing.isEmpty()) 0 else 3
    }
}

@Serializable
internal data class DiagnoseEntry(
    val symbolId: String,
    val resolved: String? = null,
    val missingReason: String? = null,
    val funnel: ResolutionFunnel,
)

private fun diagnose(opts: Opts): Int {
    val spec = Spec.read(File(opts.need("spec")))
    val build = opts.get("build")
    val channel = opts.get("channel")
    val wantedIds = opts.all("id")
    val byId = spec.catalog.symbols.associateBy { it.id }
    val multiIds = spec.catalog.multiSymbols.mapTo(HashSet()) { it.id }
    val unknown = wantedIds.filter { it !in byId && it !in multiIds }
    require(unknown.isEmpty()) { "未知符号：${unknown.joinToString()}" }
    Engines.open(File(opts.need("apk")), engine(opts)).use { o ->
        val resolver = SymbolResolver.forBuild(o.source, o.info.versionCode, build, channel)
        val table = resolver.table(spec.catalog)
        val diagSnap = resolver.diagnosticsSnapshot()
        val targets = if (wantedIds.isNotEmpty()) wantedIds else table.missing.keys.sorted()
        val entries = targets.map { id ->
            val resolved = table.entries[id]?.let { io.github.wzgrx.dexadapt.synth.Repair.text(it) }
                ?: table.multiEntries[id]?.joinToString(", ") { io.github.wzgrx.dexadapt.synth.Repair.text(it) }
            val reason = table.missing[id]
            val funnel = diagSnap[id] ?: table.diagnostics[id] ?: ResolutionFunnel(
                symbolId = id,
                status = when {
                    resolved != null -> "resolved"
                    id in table.notApplicable -> "not_applicable"
                    id in table.absent -> "absent"
                    else -> "no_match"
                },
                confidence = if (resolved != null) Confidence.ANCHORED else Confidence.UNRESOLVED,
                summary = resolved ?: reason ?: when {
                    id in table.notApplicable -> "not applicable in this channel/version"
                    id in table.absent -> SymbolResolver.ABSENT
                    else -> ""
                },
            )
            DiagnoseEntry(id, resolved, reason, funnel)
        }
        val hasUnresolved = entries.any { it.funnel.status !in setOf("resolved", "absent", "not_applicable") }
        val exitCode = if (hasUnresolved) 3 else 0
        val useEnvelope = opts.flag("envelope")
        if (opts.flag("json") || useEnvelope) {
            val payload = json.encodeToString(ListSerializer(DiagnoseEntry.serializer()), entries)
            val partial = hasUnresolved && entries.any { it.funnel.status == "resolved" }
            println(formatJsonOrEnvelope(payload, useEnvelope = useEnvelope, exitCode = exitCode, partial = partial))
        } else {
            println("${o.info.label} 诊断结果（${entries.size} 项）：")
            for (e in entries) {
                println("  [${e.funnel.status}] ${e.symbolId}: ${e.resolved ?: e.funnel.compactSummary().ifEmpty { e.missingReason.orEmpty() }}")
                e.funnel.bottleneckStage?.let { println("    瓶颈谓词：$it") }
                e.funnel.nearMisses.take(3).forEach { nm ->
                    println("    近邻：${nm.candidate}（失败：${nm.failedPredicates.joinToString()}）")
                }
                e.funnel.ambiguityDiffs.take(4).forEach { ad ->
                    println("    歧义：${ad.candidate}（区分特征：${ad.distinguishingFeatures.joinToString()}）")
                }
            }
        }
        return exitCode
    }
}

private fun alignDex(opts: Opts): Int {
    val input = File(opts.positional.firstOrNull() ?: opts.need("in"))
    val output = opts.get("out")?.let { p ->
        require(p.isNotBlank()) { "--out 路径不能为空" }
        File(p)
    } ?: input
    val recompute = !opts.flag("no-checksum")
    val trimToHeader = opts.flag("trim-to-header")
    val result = DexDumpAlign.alignFile(input, output, recomputeChecksums = recompute, trimToHeader = trimToHeader)
    val useEnvelope = opts.flag("envelope")
    if (opts.flag("json") || useEnvelope) {
        val payload = json.encodeToString(DexDumpAlign.AlignResult.serializer(), result)
        println(formatJsonOrEnvelope(payload, useEnvelope = useEnvelope, exitCode = 0))
    } else {
        println("DEX(${result.dexVersion}) 对齐完成：${result.originalSize} → ${result.alignedSize} 字节（补零 ${result.paddedBytes}，裁剪 ${result.trimmedBytes}，校验和更新=${result.checksumUpdated}）→ ${output.path}")
    }
    return 0
}

private fun matrix(opts: Opts): Int = runMatrix(opts).code

/** 一次 matrix 的结果（[upgrade] 汇总用）。 */
private class MatrixRun(val code: Int, val tables: Map<Build, SymbolTable>, val margins: Map<Build, List<SymbolMargin>>)

/** 构造纳入 ARSC 身份的矩阵构建代码身份，防止同包/同渠道/同 DEX 但不同 resources.arsc 的变体在内存集合与报告中互相覆盖。 */
internal fun matrixBuildCodeIdentity(dexIdentity: String, arscIdentity: String): String =
    if (arscIdentity.isEmpty()) dexIdentity else "$dexIdentity|arsc:$arscIdentity"

private fun runMatrix(opts: Opts): MatrixRun {
    val spec = Spec.read(File(opts.need("spec")))
    val apks = opts.all("apk").ifEmpty { error("至少给一个 --apk") }.map(::File).distinctBy(Engines::canonicalPathKey)
    val channels = Engines.parseChannelMap(opts.all("channel"))
    val out = File(opts.get("out") ?: "dexadapt-matrix").apply { val _ = mkdirs() }
    val tables = LinkedHashMap<Build, SymbolTable>()
    val margins = LinkedHashMap<Build, List<SymbolMargin>>()
    val variantKeys = LinkedHashMap<Build, String>()
    val parity = ArrayList<String>()
    val manifest = ArrayList<kotlinx.serialization.json.JsonObject>()
    val engineIdentity = MatrixCache.engine()
    val specIdentity = MatrixCache.hash(spec.toJson())
    val fingerprints = IncrementalMargins.fingerprints(spec)
    val publicSingleIds = spec.catalog.publicSymbols.mapTo(HashSet()) { it.id }
    val publicMultiIds = spec.catalog.multiSymbols.mapTo(HashSet()) { it.id }
    val cache = File(out, ".matrix-cache")
    val knownOnly = opts.flag("parity-known-only")
    require(!knownOnly || opts.flag("parity")) { "--parity-known-only 需要 --parity" }
    var failed = false
    for ((number, apk) in apks.withIndex()) {
        println("[${number + 1}/${apks.size}] 打开 ${apk.name}")
        val started = System.nanoTime()
        val input = Engines.identify(apk)
        val identified = System.nanoTime()
        val identity = input.identity
        val arscIdentity = input.arscIdentity
        val build = Engines.build(apk, input.info, channels).copy(
            packageName = input.info.packageName,
            codeIdentity = matrixBuildCodeIdentity(identity, arscIdentity),
        )
        val variantKey = IncrementalMargins.key("", build.packageName, build.id, identity, arscIdentity)
        val key = IncrementalMargins.key(engineIdentity, build.packageName, build.id, identity, arscIdentity)
        val previous = if (opts.flag("incremental")) IncrementalMargins.read(cache, key) else null
        val previousTable = previous?.let {
            try {
                SymbolTable.fromJson(it.table)
            } catch (e: CancellationException) {
                throw e
            } catch (e: VirtualMachineError) {
                throw e
            } catch (_: Exception) {
                null
            }?.takeIf { t ->
                val singleCovered = (t.entries.keys + t.absent + t.notApplicable).filterTo(HashSet()) { it in publicSingleIds }
                val multiCovered = (t.multiEntries.keys + t.absent + t.notApplicable).filterTo(HashSet()) { it in publicMultiIds }
                t.dexSha256 == identity &&
                    t.versionCode == build.versionCode &&
                    t.packageName == build.packageName &&
                    t.missing.isEmpty() &&
                    !t.isStagedPartial &&
                    t.entries.keys.all { it in publicSingleIds } &&
                    t.multiEntries.keys.all { it in publicMultiIds } &&
                    singleCovered == publicSingleIds &&
                    multiCovered == publicMultiIds
            }
        }
        val absent = spec.catalog.symbols
            .filter { SymbolResolver.isAbsentInBuild(it, build.id, build.channel, build.versionCode) }
            .mapTo(HashSet()) { it.id }
        val publicAbsent = absent.filterTo(HashSet()) { it in publicSingleIds }
        val expectedMarginIds = spec.catalog.publicSymbols.mapTo(HashSet()) { it.id }
        val cached = previousTable?.takeIf {
            previous.spec == specIdentity &&
                previous.fingerprints == fingerprints &&
                previous.rows.keys == expectedMarginIds &&
                previous.rows.all { (id, row) -> row.fingerprint == fingerprints[id] } &&
                (it.absent.toSet() + it.notApplicable.toSet()).filterTo(HashSet()) { id -> id in publicSingleIds } == publicAbsent
        }
        val verified = if (previousTable != null && spec.catalog.coupledGroups.isEmpty() && spec.catalog.jointGroups.isEmpty()) {
            IncrementalMargins.verifiedEntries(previousTable, previous.fingerprints, fingerprints, absent)
        } else {
            emptyMap()
        }
        val previousMargins = if (previousTable != null) previous.rows else emptyMap()
        var indexMs = 0L
        var resolveMs = 0L
        var marginMs = 0L
        var openedIndex = false
        val (table, result) = if (cached != null) {
            val rows = IncrementalMargins.collect(spec.catalog.publicSymbols, fingerprints, cached, previous.rows) {
                error("完整矩阵缓存的行指纹不一致")
            }
            cached to rows
        } else Engines.open(input, Engine.DEXLIB).use { o ->
            openedIndex = true
            val indexed = System.nanoTime()
            indexMs = (indexed - identified) / 1_000_000
            require(o.codeIdentity == identity) { "索引的完整 DEX 身份不一致" }
            val resolver = SymbolResolver.forBuild(o.source, o.info.versionCode, build.id, build.channel)
            val t = resolver.tableWithVerifiedEntries(spec.catalog, verified, onProgress = { done, total ->
                if (done % 100 == 0 || done == total) println("  ${build.id} 解析 $done/$total")
            }).copy(packageName = build.packageName)
            val resolved = System.nanoTime()
            resolveMs = (resolved - indexed) / 1_000_000
            println("  ${build.id} 计算查询余量")
            val rows = IncrementalMargins.collect(spec.catalog.publicSymbols, fingerprints, t, previousMargins, resolver::margin)
            marginMs = (System.nanoTime() - resolved) / 1_000_000
            t to rows
        }
        if (cached == null && table.missing.isEmpty()) {
            IncrementalMargins.write(cache, key, IncrementalMargins.Snapshot(specIdentity, table.toJson(), result.rows, fingerprints))
        }
        margins[build] = result.margins
        variantKeys[build] = variantKey
        val mode = when {
            cached != null -> "reused"
            verified.isNotEmpty() || result.reused > 0 -> "partial"
            else -> "fresh"
        }
        val tableKey = MatrixCache.hash("$specIdentity|$key")
        fun j(value: String) = kotlinx.serialization.json.JsonPrimitive(value)
        fun j(value: Number) = kotlinx.serialization.json.JsonPrimitive(value)
        manifest += kotlinx.serialization.json.JsonObject(
            mapOf(
                "build" to j(build.id), "package" to j(build.packageName), "versionCode" to j(build.versionCode),
                "codeIdentity" to j(identity), "arscIdentity" to j(arscIdentity), "mode" to j(mode), "variantKey" to j(variantKey),
                "tablePath" to j("tables/$tableKey.json"), "cacheKey" to j(key),
                "indexOpened" to kotlinx.serialization.json.JsonPrimitive(openedIndex),
                "identityMs" to j((identified - started) / 1_000_000), "indexMs" to j(indexMs),
                "resolveReused" to j(verified.size), "resolveComputed" to j((fingerprints.size - absent.size - verified.size).coerceAtLeast(0)),
                "resolveMs" to j(resolveMs), "marginMs" to j(marginMs), "marginReused" to j(result.reused),
                "marginComputed" to j(result.computed), "elapsedMs" to j((System.nanoTime() - started) / 1_000_000),
            ),
        )
        println("${build.label}（${build.id}）：${table.entries.size + table.multiEntries.size} 个找到，${table.missing.size} 个缺失，$mode；解析复用 ${verified.size}；余量重算 ${result.computed}，复用 ${result.reused}")
        tables[build] = table
        if (table.missing.isNotEmpty()) failed = true
        val row = manifest.last()
        val tablePath = row.getValue("tablePath").jsonPrimitive.content
        AtomicFiles.writeText(File(out, tablePath), table.toJson() + "\n")
        if (opts.flag("parity")) {
            Engines.open(input, Engine.DEXKIT).use { o ->
                val kit = SymbolResolver.forBuild(o.source, o.info.versionCode, build.id, build.channel).table(spec.catalog)
                val different = parityDiffs(table, kit)
                val sameDex = table.dexSha256 == kit.dexSha256
                parity += "${build.label}: " + when {
                    !sameDex -> "DexKit 完整 DEX 摘要不一致"
                    different.isNotEmpty() -> "DexKit 不一致 ${different.size} 个：${different.take(10).joinToString()}"
                    else -> "DexKit 一致（相同构建选择器，fresh）"
                }
                if (!sameDex || different.isNotEmpty()) failed = true
                // 保留原来的设备首次适配检查（不使用手工构建标识）；比对基于最终目标，已知缺失不参与。
                if (!knownOnly) {
                    val unknown = SymbolResolver.forBuild(o.source, o.info.versionCode, null, build.channel).table(spec.catalog)
                    val drift = (table.entries.keys.filter { table.entries[it] != unknown.entries[it] } +
                        table.multiEntries.keys.filter { table.multiEntries[it] != unknown.multiEntries[it] }).sorted()
                    if (drift.isNotEmpty()) {
                        parity += "${build.label}: DexKit 未知构建和内置表有 ${drift.size} 个差异：${drift.take(10).joinToString()}"
                        failed = true
                    }
                }
            }
        }
    }
    AtomicFiles.writeText(File(out, "manifest.json"), kotlinx.serialization.json.JsonArray(manifest).toString() + "\n")
    val uniqueCodes = tables.keys.groupBy { it.versionCode }.filterValues { it.size == 1 }
    for ((code, builds) in tables.keys.groupBy { it.versionCode }) {
        val legacy = File(out, "tables/$code.json")
        if (builds.size == 1) {
            AtomicFiles.writeText(legacy, tables.getValue(builds.single()).toJson() + "\n")
        } else if (legacy.isFile) {
            val backup = File(out, "legacy-conflicts/$code-${java.util.UUID.randomUUID()}.json")
            AtomicFiles.writeBytes(backup, legacy.readBytes(), fsync = true)
            val _ = Files.deleteIfExists(legacy.toPath())
        }
    }
    val marginReport = if (uniqueCodes.size == tables.size) {
        MarginReport.of(spec.catalog.fingerprint(), uniqueCodes.mapValues { (_, v) -> margins.getValue(v.single()) })
    } else {
        MarginReport.ofBuilds(spec.catalog.fingerprint(), margins)
    }
    AtomicFiles.writeText(File(out, "margin.json"), marginReport.toJson() + "\n")
    // 统一使用包含 DEX 与 ARSC 身份的 variantKey 作为变体级余量报告键，与 manifest.json 严格一一对应
    val byBuild = margins.entries.associate { (b, rows) ->
        val reportKey = variantKeys.getValue(b)
        reportKey to rows.map { row -> MatrixCache.Margin(row.id, row.drops.map { MatrixCache.Drop(it.constraint, it.count) }) }
    }
    AtomicFiles.writeText(
        File(out, "margin-by-build.json"),
        kotlinx.serialization.json.Json.encodeToString(
            kotlinx.serialization.builtins.MapSerializer(
                kotlinx.serialization.serializer<String>(),
                kotlinx.serialization.builtins.ListSerializer(MatrixCache.Margin.serializer()),
            ),
            byBuild,
        ) + "\n",
    )
    AtomicFiles.writeText(
        File(out, "matrix.md"),
        Matrix.renderByBuild(tables, margins, regenerate = "由 `dexadapt matrix` 生成；manifest.json 区分 fresh/reused 和完整构建身份。"),
    )
    AtomicFiles.writeText(File(out, "matrix.html"), Matrix.htmlByBuild(tables, margins))
    parity.forEach(::println)
    println("输出在 ${out.path}/（tables/、margin.json、matrix.md、matrix.html、manifest.json）")
    return MatrixRun(if (failed) 3 else 0, tables, margins)
}

private fun diff(opts: Opts): Int {
    runDiff(opts)
    return 0
}

private fun runDiff(opts: Opts): io.github.wzgrx.dexadapt.diff.DiffReport {
    val (oldPath, newPath) = opts.positional.takeIf { it.size >= 2 }?.let { File(it[0]) to File(it[1]) } ?: error("用法：dexadapt diff <旧安装包> <新安装包>")
    val out = File(opts.get("out") ?: "dexadapt-diff").apply { val _ = mkdirs() }
    val spec = opts.get("spec")?.let { Spec.read(File(it)) }
    val started = System.currentTimeMillis()
    Engines.open(oldPath, Engine.DEXLIB).use { a ->
        Engines.open(newPath, Engine.DEXLIB).use { b ->
            val ia = a.diffIndex()
            val ib = b.diffIndex()
            println("读入 ${a.info.label} 和 ${b.info.label}（${(System.currentTimeMillis() - started) / 1000} 秒），开始配对…")
            val mapping = io.github.wzgrx.dexadapt.diff.ClassMatcher(ia, ib).run()
            val symbols = spec?.let { s ->
                // 使用含 ARSC 资源映射的 a.source / b.source 与完整 Catalog，确保与 resolve/audit 一致
                val ta = SymbolResolver.forBuild(a.source, a.info.versionCode, opts.get("old-build"), opts.get("old-channel")).table(s.catalog)
                val tb = SymbolResolver.forBuild(b.source, b.info.versionCode, opts.get("new-build"), opts.get("new-channel")).table(s.catalog)
                io.github.wzgrx.dexadapt.diff.SymbolDiff.of(ta, tb, mapping, ia, ib)
            }
            val libraries = libraryDb(opts)?.let { db ->
                val scanner = io.github.wzgrx.dexadapt.libs.LibraryScanner(db)
                libraryDelta(scanner.scan(ia), scanner.scan(ib))
            } ?: io.github.wzgrx.dexadapt.diff.Delta()
            val report = io.github.wzgrx.dexadapt.diff.DiffReport(
                io.github.wzgrx.dexadapt.diff.PackageDiff.of(a.info, b.info), io.github.wzgrx.dexadapt.diff.CodeDiff.of(ia, ib, mapping), symbols, libraries,
                nativeSymbols = try {
                    io.github.wzgrx.dexadapt.diff.NativeDiff.of(a.set.files, b.set.files)
                } catch (e: CancellationException) {
                    throw e
                } catch (e: VirtualMachineError) {
                    throw e
                } catch (e: Exception) {
                    System.err.println("原生库比较失败：${e.message}")
                    io.github.wzgrx.dexadapt.diff.Delta()
                },
            )
            AtomicFiles.writeText(File(out, "report.md"), report.markdown())
            AtomicFiles.writeText(File(out, "report.html"), report.html())
            AtomicFiles.writeText(File(out, "report.json"), json.encodeToString(io.github.wzgrx.dexadapt.diff.DiffReport.serializer(), report) + "\n")
            AtomicFiles.writeText(File(out, "mapping.txt"), io.github.wzgrx.dexadapt.diff.MappingWriter.proguard(mapping))
            val m = report.code.mapping
            println("配上 ${m.matched}/${m.oldClasses} 个类、${m.methods} 对方法（${(System.currentTimeMillis() - started) / 1000} 秒）")
            symbols?.counts?.let { println("模块符号：" + it.entries.joinToString("，") { (k, v) -> "$k $v" }) }
            println("输出在 ${out.path}/（report.md、report.html、report.json、mapping.txt）")
            return report
        }
    }
}

private fun keygen(opts: Opts): Int {
    val out = File(opts.need("out"))
    require(!out.exists()) { "${out.path} 已经存在，不覆盖（丢了私钥就只能换公钥、发新版模块）" }
    val keys = io.github.wzgrx.dexadapt.TableSignature.generate()
    out.absoluteFile.parentFile?.mkdirs()
    writePrivateKeySecurely(out, (keys.privateKey + "\n").toByteArray(Charsets.UTF_8))
    println("私钥：${out.path}（只有自己可读，不要提交到仓库）")
    println("公钥：${keys.publicKey}")
    return 0
}

/** 原子以 `rw-------` 创建私钥文件消除 POSIX `0644` 竞态窗口，在非 POSIX（Windows）文件系统自动降级收紧权限。 */
internal fun writePrivateKeySecurely(out: File, bytes: ByteArray) {
    val path = out.toPath()
    val openOpts = EnumSet.of(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)
    val posixCreated = try {
        val attr = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"))
        Files.newByteChannel(path, openOpts, attr).use { ch ->
            val buf = ByteBuffer.wrap(bytes)
            while (buf.hasRemaining()) {
                val _ = ch.write(buf)
            }
        }
        true
    } catch (_: UnsupportedOperationException) {
        false
    }
    if (!posixCreated) {
        Files.newByteChannel(path, openOpts).use { ch ->
            val buf = ByteBuffer.wrap(bytes)
            while (buf.hasRemaining()) {
                val _ = ch.write(buf)
            }
        }
        val _ = out.setReadable(false, false)
        val _ = out.setReadable(true, true)
        val _ = out.setWritable(false, false)
        val _ = out.setWritable(true, true)
    }
}

private fun sign(opts: Opts): Int {
    val key = File(opts.need("key")).readText(Charsets.UTF_8).trim()
    val tables = opts.positional.ifEmpty { error("缺少要签名的表") }.map(::File)
    for (t in tables) {
        val raw = t.readBytes()
        val table = SymbolTable.fromJson(raw.toString(Charsets.UTF_8))
        require(table.generator == io.github.wzgrx.dexadapt.runtime.SharedTables.GENERATOR && table.catalog.isNotEmpty()) {
            "${t.path} 没有盖共享表身份（generator=ci、catalog）"
        }
        require(!table.isStagedPartial) {
            "${t.path} 是分阶段半成品符号表（staged partial），严禁作为共享表签名发布"
        }
        require(table.missing.isEmpty()) {
            "${t.path} 仍含 ${table.missing.size} 个缺失符号，拒绝签名发布"
        }
        AtomicFiles.writeText(File(t.path + ".sig"), io.github.wzgrx.dexadapt.TableSignature.sign(raw, key))
        println("${t.path}.sig")
    }
    return 0
}

/** 将类名转为防路径穿越、兼容 Windows 非法字符的安全相对 `.java` 文件路径。 */
internal fun safeDecompileTarget(outDir: File, rawClassName: String): File {
    val canonicalOut = outDir.canonicalFile
    val segments = rawClassName.split('.').mapIndexed { idx, seg ->
        val cleaned = seg.trim()
            .replace(Regex("[\\\\/:*?\"<>|\\p{Cntrl}]"), "_")
        when {
            cleaned.isEmpty() || cleaned == "." || cleaned == ".." -> "_seg_$idx"
            else -> cleaned
        }
    }.ifEmpty { listOf("_unnamed") }
    val rel = segments.dropLast(1).fold(canonicalOut) { acc, dir -> File(acc, dir) }
    val target = File(rel, segments.last() + ".java").canonicalFile
    val rootPrefix = canonicalOut.path.trimEnd(File.separatorChar) + File.separatorChar
    require(target.path.startsWith(rootPrefix)) {
        "检测到非法反编译输出路径穿越：$rawClassName -> ${target.path}"
    }
    return target
}

private fun decompile(opts: Opts): Int {
    val apk = File(opts.positional.firstOrNull() ?: error("缺少安装包路径"))
    val packages = opts.all("package")
    val strings = opts.all("string")
    val callTargets = opts.all("calls")
    // 按字符串、按调用找：用索引（有记录时几秒）找出方法里用到它的类
    val index by lazy { io.github.wzgrx.dexadapt.dexlib.DexIndex.load(apk) }
    fun report(label: String, owners: Set<String>) =
        System.err.println("$label：${owners.size} 个类" + if (owners.isNotEmpty()) "（${owners.take(8).joinToString()}${if (owners.size > 8) " …" else ""}）" else "")
    val byString = strings.flatMap { s ->
        index.methodsByString.entries.asSequence().filter { (k, _) -> s in k }.flatMap { (_, ms) -> ms.asSequence() }.map { it.owner }.toSortedSet()
            .also { report("“$s”", it) }
    } + callTargets.flatMap { c ->
        index.classes.values.asSequence().filter { cls -> cls.methods.any { m -> m.calls.any { c in it } } }.map { it.name }.toSortedSet()
            .also { report("调用 $c", it) }
    }
    val classes = opts.all("class") + byString
    require(classes.isNotEmpty() || packages.isNotEmpty()) { "至少给一个 --class、--package 或能找到类的 --string" }
    val limit = opts.get("limit")?.let { raw ->
        raw.toIntOrNull()?.takeIf { it > 0 } ?: error("--limit 必须是正整数，收到：$raw")
    } ?: 200
    val out = opts.get("out")?.let { File(it).apply { val _ = mkdirs() } }
    val args = jadx.api.JadxArgs().apply {
        inputFiles.add(apk)
        isSkipResources = true
        isShowInconsistentCode = true
        threadsCount = Runtime.getRuntime().availableProcessors().coerceAtMost(8)
    }
    val started = System.currentTimeMillis()
    jadx.api.JadxDecompiler(args).use { jadx ->
        jadx.load()
        // 原始名字（不受 jadx 改名影响）→ 类；内部类跟着外部类一起输出
        val byRaw = jadx.classesWithInners.associateBy { it.rawName }
        val picked = LinkedHashSet<jadx.api.JavaClass>()
        for (c in classes) picked += byRaw[c]?.let { it.topParentClass } ?: run { System.err.println("找不到类 $c"); continue }
        for (p in packages) jadx.classes.filter { it.rawName.startsWith("$p.") }.forEach { picked += it }
        if (picked.size > limit) System.err.println("匹配到 ${picked.size} 个类，只输出前 $limit 个（--limit 调整）")
        val chosen = picked.take(limit)
        System.err.println("加载 ${(System.currentTimeMillis() - started) / 1000} 秒，反编译 ${chosen.size} 个类…")
        for (c in chosen) {
            val code = try {
                c.code
            } catch (e: CancellationException) {
                throw e
            } catch (e: VirtualMachineError) {
                throw e
            } catch (e: Exception) {
                "// 反编译失败：${e.message}"
            }
            if (out == null) {
                println("// ===== ${c.rawName} =====")
                println(code)
            } else {
                val target = safeDecompileTarget(out, c.rawName)
                AtomicFiles.writeText(target, code)
            }
        }
        if (out != null) println("${chosen.size} 个类 → ${out.path}（${(System.currentTimeMillis() - started) / 1000} 秒）")
    }
    return 0
}

private fun lint(opts: Opts): Int {
    val spec = Spec.read(File(opts.need("spec")))
    val build = opts.get("build")
    val channelArgs = opts.all("channel")
    val explicitChannelMap = Engines.parseChannelMap(channelArgs.filter { '=' in it })
    val globalChannel = channelArgs.lastOrNull { '=' !in it }
    val issues = ArrayList(io.github.wzgrx.dexadapt.spec.SpecLint.check(spec.catalog))
    for (apk in opts.all("apk")) {
        val apkFile = File(apk)
        val ch = explicitChannelMap[Engines.canonicalPathKey(apkFile)] ?: globalChannel
        Engines.open(apkFile, Engine.DEXLIB).use { o ->
            val table = SymbolResolver.forBuild(o.source, o.info.versionCode, build, ch).table(spec.catalog)
            issues += io.github.wzgrx.dexadapt.spec.SpecLint.check(spec.catalog, table, o.source, o.info.label)
        }
    }
    val byLevel = issues.groupBy { it.level }
    for (level in io.github.wzgrx.dexadapt.spec.SpecLint.Level.entries) byLevel[level].orEmpty().sortedBy { it.id }.forEach { println(it) }
    println("${spec.catalog.symbols.size} 个符号：错误 ${byLevel[io.github.wzgrx.dexadapt.spec.SpecLint.Level.ERROR]?.size ?: 0}，警告 ${byLevel[io.github.wzgrx.dexadapt.spec.SpecLint.Level.WARNING]?.size ?: 0}，提示 ${byLevel[io.github.wzgrx.dexadapt.spec.SpecLint.Level.HINT]?.size ?: 0}")
    return if (byLevel.containsKey(io.github.wzgrx.dexadapt.spec.SpecLint.Level.ERROR)) 3 else 0
}

private fun codegen(opts: Opts): Int {
    val spec = Spec.read(File(opts.need("spec")))
    val options = io.github.wzgrx.dexadapt.codegen.Accessors.Options(opts.need("package"), opts.get("class") ?: "HostAccess")
    val out = File(opts.need("out"))
    AtomicFiles.writeText(out, io.github.wzgrx.dexadapt.codegen.Accessors.kotlin(spec.catalog, options))
    println("${spec.catalog.symbols.size} 个符号 → ${out.path}")
    return 0
}

private fun libraryDb(opts: Opts): io.github.wzgrx.dexadapt.libs.LibraryDb? =
    opts.get("db")?.let { io.github.wzgrx.dexadapt.libs.LibraryDb.read(File(it)) } ?: io.github.wzgrx.dexadapt.libs.LibraryDb.bundled()

/** 两个版本认出的库比一比：新增、去掉、版本变了。 */
private fun libraryDelta(old: List<io.github.wzgrx.dexadapt.libs.LibraryScanner.Detection>, new: List<io.github.wzgrx.dexadapt.libs.LibraryScanner.Detection>): io.github.wzgrx.dexadapt.diff.Delta {
    val o = old.associateBy { it.id }
    val n = new.associateBy { it.id }
    return io.github.wzgrx.dexadapt.diff.Delta(
        added = (n.keys - o.keys).sorted().map { "${n.getValue(it).name} ${n.getValue(it).versionText}" },
        removed = (o.keys - n.keys).sorted().map { "${o.getValue(it).name} ${o.getValue(it).versionText}" },
        changed = (o.keys intersect n.keys).sorted().filter { o.getValue(it).versions != n.getValue(it).versions }
            .map { "${n.getValue(it).name}：${o.getValue(it).versionText} → ${n.getValue(it).versionText}" },
    )
}

private fun libs(opts: Opts): Int {
    val path = File(opts.positional.firstOrNull() ?: error("缺少安装包路径"))
    val db = libraryDb(opts) ?: error("没有指纹库：用 --db 指定，或先用 libs-db 建一个")
    val out = File(opts.get("out") ?: "dexadapt-libs").apply { val _ = mkdirs() }
    Engines.openMetadataOnly(path).use { o ->
        val index = o.diffIndex()
        val found = io.github.wzgrx.dexadapt.libs.LibraryScanner(db).scan(index)
        AtomicFiles.writeText(File(out, "libs.md"), io.github.wzgrx.dexadapt.libs.LibraryReport.markdown(o.info.label, found))
        AtomicFiles.writeText(
            File(out, "libs.json"),
            json.encodeToString(kotlinx.serialization.builtins.ListSerializer(io.github.wzgrx.dexadapt.libs.LibraryScanner.Detection.serializer()), found) + "\n",
        )
        AtomicFiles.writeText(File(out, "libs-mapping.txt"), io.github.wzgrx.dexadapt.libs.LibraryReport.proguard(found))
        found.forEach { d -> println("${d.name} ${d.versionText}（可信度${d.confidence}，${d.hits}/${d.total} 个特征字符串，配上 ${d.classes.size} 个类，${d.classes.size - d.namesKept} 个改了名）") }
        println("输出在 ${out.path}/（libs.md、libs.json、libs-mapping.txt）")
    }
    return 0
}

private fun libsDb(opts: Opts): Int {
    val out = File(opts.need("out"))
    val entries = opts.all("lib").map { spec ->
        val parts = spec.split('=', limit = 2)
        val coords = parts[0]
        val name = parts.getOrElse(1) { coords.substringAfter(':') }
        val (g, a) = coords.split(':').takeIf { it.size == 2 } ?: error("--lib 要写成 group:artifact=显示名")
        io.github.wzgrx.dexadapt.libs.KnownLibraries.Entry(g, a, name)
    }.ifEmpty { io.github.wzgrx.dexadapt.libs.KnownLibraries.ALL }
    val built = io.github.wzgrx.dexadapt.libs.KnownLibraries.build(io.github.wzgrx.dexadapt.libs.Maven(), entries) { println(it) }
    val base = opts.get("add-to")?.let { io.github.wzgrx.dexadapt.libs.LibraryDb.read(File(it)) }
    val db = base?.let { b -> built.libraries.fold(b) { acc, l -> acc.with(l) } } ?: built
    out.absoluteFile.parentFile?.mkdirs()
    db.write(out)
    println("${db.libraries.size} 个库，写到 ${out.path}（${out.length() / 1024} KB）")
    return 0
}

/** `类名`、`类#方法(参数)返回`、`类#字段`（字段类型从安装包里读）。 */
private fun target(text: String, source: io.github.wzgrx.dexadapt.resolve.SymbolSource): io.github.wzgrx.dexadapt.Resolved {
    if ('#' !in text) return io.github.wzgrx.dexadapt.Resolved.Class(text)
    val owner = text.substringBefore('#')
    val rest = text.substringAfter('#')
    if ('(' in rest) {
        val name = rest.substringBefore('(')
        val params = rest.substringAfter('(').substringBefore(')').split(',').map { it.trim() }.filter { it.isNotEmpty() }
        val ret = rest.substringAfterLast(')').ifEmpty {
            source.classByName(owner)?.methods?.firstOrNull { it.name == name && it.params == params }?.returns ?: error("$text 不在安装包里")
        }
        return io.github.wzgrx.dexadapt.Resolved.Method(owner, name, params, ret)
    }
    val f = source.classByName(owner)?.fields?.firstOrNull { it.name == rest } ?: error("$text 不在安装包里")
    return io.github.wzgrx.dexadapt.Resolved.Field(owner, f.name, f.type)
}

private fun suggest(opts: Opts): Int {
    Engines.open(File(opts.need("apk")), Engine.DEXLIB).use { main ->
        val others = opts.all("other").map { Engines.open(File(it), Engine.DEXLIB) }
        try {
            val t = target(opts.need("target"), main.source)
            val s = io.github.wzgrx.dexadapt.synth.Suggester(main.source, others.map { it.source }).suggest(t, opts.get("id") ?: "suggested")
            println("# ${s.why}")
            if (s.query == null) return 3
            print(Spec(null, io.github.wzgrx.dexadapt.Catalog(s.extra + listOfNotNull(s.query))).toYaml())
            return 0
        } finally {
            others.forEach { it.close() }
        }
    }
}

private fun repairJson(r: RepairRun): kotlinx.serialization.json.JsonObject = kotlinx.serialization.json.JsonObject(
    mapOf(
        "broken" to kotlinx.serialization.json.JsonPrimitive(r.broken),
        "fixed" to kotlinx.serialization.json.JsonPrimitive(r.fixed),
        "fixes" to kotlinx.serialization.json.JsonArray(r.fixes.map { json.encodeToJsonElement(io.github.wzgrx.dexadapt.synth.Repair.Fix.serializer(), it) }),
    ),
)

private fun repair(opts: Opts): Int {
    val r = runRepair(opts)
    opts.get("out")?.let { path ->
        val out = File(path).apply { val _ = mkdirs() }
        AtomicFiles.writeText(File(out, "repair.json"), repairJson(r).toString() + "\n")
        AtomicFiles.writeText(File(out, "repair.md"), r.text)
        AtomicFiles.writeText(File(out, "candidate-spec.json"), r.candidate.toJson() + "\n")
    }
    if (opts.flag("json")) println(repairJson(r)) else print(r.text)
    return r.code
}

private class RepairRun(
    val code: Int,
    val text: String,
    val broken: Int,
    val fixed: Int,
    val fixes: List<io.github.wzgrx.dexadapt.synth.Repair.Fix>,
    val candidate: Spec,
)

private fun runRepair(opts: Opts): RepairRun {
    val result = runPairRepair(opts)
    if (result.code != 0) return result
    val original = Spec.read(File(opts.need("spec")))
    val pairPaths = setOf(Engines.canonicalPathKey(File(opts.need("old"))), Engines.canonicalPathKey(File(opts.need("new"))))
    val paths = opts.all("apk").map(::File).distinctBy(Engines::canonicalPathKey).filter { Engines.canonicalPathKey(it) !in pairPaths }
    val channels = Engines.parseChannelMap(opts.all("channel"))
    val checked = ArrayList<String>()
    for (path in paths) {
        // 旧/新版索引已离开作用域；逐包验证，不同时把多份大型索引留在堆里。
        Engines.open(path, Engine.DEXLIB).use { o ->
            val build = Engines.build(path, o.info, channels)
            val before = SymbolResolver.forBuild(o.source, o.info.versionCode, build.id, build.channel).table(original.catalog)
            val after = SymbolResolver.forBuild(o.source, o.info.versionCode, build.id, build.channel).table(result.candidate.catalog)
            val changed = before.entries.keys.filter { before.entries[it] != after.entries[it] } +
                before.multiEntries.keys.filter { before.multiEntries[it] != after.multiEntries[it] }
            if (before.missing.isNotEmpty() || after.missing.isNotEmpty() || changed.isNotEmpty()) {
                val detail = "额外回归 ${build.id} 未通过：旧缺失${before.missing.size}，新缺失${after.missing.size}，原目标改变${changed.size}"
                return RepairRun(3, result.text + "\n$detail\n", result.broken, 0, result.fixes.map { it.copy(yaml = null, candidate = null, extra = emptyList(), action = "额外回归失败，不应用候选") }, original)
            }
            checked += build.id
            if (!opts.flag("json")) println("额外回归 ${build.id}：${after.entries.size + after.multiEntries.size} 个目标保持一致")
        }
    }
    return RepairRun(result.code, result.text, result.broken, result.fixed, result.fixes.map { it.copy(checkedBuilds = (it.checkedBuilds + checked).distinct()) }, result.candidate)
}

private fun runPairRepair(opts: Opts): RepairRun {
    val spec = Spec.read(File(opts.need("spec")))
    val wanted = opts.all("id").toSet()
    val knownSingleIds = spec.catalog.symbols.mapTo(HashSet()) { it.id }
    val unknown = wanted.filter { it !in knownSingleIds }
    require(unknown.isEmpty()) { "repair 指定了未知或非单目标符号：${unknown.joinToString()}" }

    val oldBuild = opts.get("old-build")
    val newBuild = opts.get("new-build")
    val oldChannel = opts.get("old-channel")
    val newChannel = opts.get("new-channel")
    val text = StringBuilder()
    Engines.open(File(opts.need("old")), Engine.DEXLIB).use { a ->
        Engines.open(File(opts.need("new")), Engine.DEXLIB).use { b ->
            val samples = emptyList<io.github.wzgrx.dexadapt.synth.Repair.Sample>()
            val tb = SymbolResolver.forBuild(b.source, b.info.versionCode, newBuild, newChannel).table(spec.catalog)
            val brokenSingle = spec.catalog.symbols.filter { it.id in tb.missing && (wanted.isEmpty() || it.id in wanted) }
            // 全量修复模式下同步纳入多目标符号缺失，防止仅 multiSymbols 缺失时误报全部成功
            val brokenMulti = if (wanted.isEmpty()) spec.catalog.multiSymbols.filter { it.id in tb.missing } else emptyList()
            val totalBroken = brokenSingle.size + brokenMulti.size
            if (totalBroken == 0) {
                val msg = if (wanted.isEmpty()) "新版里 spec 的符号都能解析，不用修\n" else "指定的符号在新版中均已解析，不用修\n"
                return RepairRun(0, msg, 0, 0, emptyList(), spec)
            }
            if (brokenSingle.isEmpty()) {
                val multiFixes = brokenMulti.map { ms ->
                    val reason = tb.missing[ms.id] ?: "多目标符号解析缺失"
                    text.appendLine("## ${ms.id}\n诊断：$reason\n处理：多目标符号暂不支持自动修复，需人工核查\n")
                    io.github.wzgrx.dexadapt.synth.Repair.Fix(ms.id, reason, "多目标符号暂不支持自动修复，需人工核查", null, null)
                }
                text.appendLine("找不到 ${brokenMulti.size} 个多目标符号，暂不支持自动修复，请人工核查。")
                return RepairRun(3, text.toString(), totalBroken, 0, multiFixes, spec)
            }
            val mapping = io.github.wzgrx.dexadapt.diff.ClassMatcher(a.diffIndex(), b.diffIndex()).run()
            val ta = SymbolResolver.forBuild(a.source, a.info.versionCode, oldBuild, oldChannel).table(spec.catalog)
            val diff = io.github.wzgrx.dexadapt.diff.SymbolDiff.of(ta, tb, mapping)
            val fixes = ArrayList<io.github.wzgrx.dexadapt.synth.Repair.Fix>()
            var candidate = spec
            for ((index, original) in brokenSingle.withIndex()) {
                if (!opts.flag("json")) println("修复 [${index + 1}/${brokenSingle.size}] ${original.id}（额外回归 ${samples.size} 个构建）")
                val symbol = candidate.catalog.symbols.single { it.id == original.id }
                val restored = SymbolResolver.forBuild(b.source, b.info.versionCode, newBuild, newChannel).resolve(symbol).getOrNull()
                if (restored != null) {
                    fixes += io.github.wzgrx.dexadapt.synth.Repair.Fix(original.id, "依赖修复后恢复", "无需修改本符号", io.github.wzgrx.dexadapt.synth.Repair.text(restored), null)
                    continue
                }
                val repair = io.github.wzgrx.dexadapt.synth.Repair(
                    a.source, b.source, a.info.versionCode, b.info.versionCode,
                    oldBuild, newBuild, samples, candidate.catalog,
                )
                val guessText = diff.rows.firstOrNull { it.id == symbol.id }?.guess
                val guess = guessText?.takeIf { '?' !in it }?.let { g ->
                    try {
                        target(g, b.source)
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: VirtualMachineError) {
                        throw e
                    } catch (_: Exception) {
                        null
                    }
                }
                val fix = repair.repair(symbol, guess)
                fixes += fix
                text.appendLine("## ${symbol.id}\n诊断：${fix.diagnosis}\n处理：${fix.action}" + (fix.newLocation?.let { "\n新位置：$it" } ?: ""))
                fix.candidate?.let { replacement -> candidate = candidate.withSymbols(fix.extra + replacement) }
                fix.yaml?.let { text.appendLine(it) }
                text.appendLine()
            }
            val oldAfter = SymbolResolver.forBuild(a.source, a.info.versionCode, oldBuild, oldChannel).table(candidate.catalog)
            val newAfter = SymbolResolver.forBuild(b.source, b.info.versionCode, newBuild, newChannel).table(candidate.catalog)
            val displacedOld = ta.entries.keys.filter { ta.entries[it] != oldAfter.entries[it] } +
                ta.multiEntries.keys.filter { ta.multiEntries[it] != oldAfter.multiEntries[it] }
            val displacedNew = tb.entries.keys.filter { tb.entries[it] != newAfter.entries[it] } +
                tb.multiEntries.keys.filter { tb.multiEntries[it] != newAfter.multiEntries[it] }
            if (displacedOld.isNotEmpty() || displacedNew.isNotEmpty()) {
                text.appendLine("候选改变了原有健康目标（旧版${displacedOld.size}、新版${displacedNew.size}），不应用。")
                return RepairRun(3, text.toString(), totalBroken, 0, fixes.map { it.copy(yaml = null, candidate = null, extra = emptyList(), action = "健康目标发生变化，不应用候选") }, spec)
            }
            // 以最终复验表 newAfter 为准统计单目标与多目标的真实修复数量，并核对新增依赖未缺失（DA-2 P1-18）
            val brokenIds = brokenSingle.mapTo(HashSet()) { it.id } + brokenMulti.mapTo(HashSet()) { it.id }
            val unresolvedSingle = brokenSingle.filter { it.id !in newAfter.entries }
            val unresolvedMulti = ArrayList<io.github.wzgrx.dexadapt.MultiSymbol>()
            for (ms in brokenMulti) {
                if (ms.id in newAfter.multiEntries) {
                    val restoredFix = io.github.wzgrx.dexadapt.synth.Repair.Fix(ms.id, "依赖修复后恢复", "多目标符号随依赖修复自动恢复，无需修改", null, null)
                    fixes += restoredFix
                    text.appendLine("## ${ms.id}\n诊断：${restoredFix.diagnosis}\n处理：${restoredFix.action}\n")
                } else {
                    unresolvedMulti += ms
                    val reason = newAfter.missing[ms.id] ?: tb.missing[ms.id] ?: "多目标符号解析缺失"
                    val unresolvedFix = io.github.wzgrx.dexadapt.synth.Repair.Fix(ms.id, reason, "多目标符号暂不支持自动修复，需人工核查", null, null)
                    fixes += unresolvedFix
                    text.appendLine("## ${ms.id}\n诊断：$reason\n处理：${unresolvedFix.action}\n")
                }
            }
            val newlyMissing = newAfter.missing.keys.filter { it !in tb.missing && it !in brokenIds }
            val totalUnresolved = unresolvedSingle.size + unresolvedMulti.size
            val finalFixed = totalBroken - totalUnresolved
            if (newlyMissing.isNotEmpty()) {
                text.appendLine("候选引入了新的缺失符号（${newlyMissing.joinToString()}），不应用。")
                return RepairRun(3, text.toString(), totalBroken, 0, fixes.map { it.copy(yaml = null, candidate = null, extra = emptyList(), action = "引入新增缺失符号，不应用候选") }, spec)
            }
            text.appendLine("找不到 $totalBroken 个（单目标 ${brokenSingle.size}，多目标 ${brokenMulti.size}），最终复验恢复 $finalFixed 个；候选需经完整 matrix/parity 复验。")
            return RepairRun(if (totalUnresolved == 0) 0 else 3, text.toString(), totalBroken, finalFixed, fixes, candidate)
        }
    }
}

/**
 * 新版本一条龙（设计 10.7）：diff 出升级报告 → matrix 在旧版、新版（和 --apk 给的别的样本）上解析，出余量和矩阵 →
 * 新版找不到的跑 repair → 写 summary.md（可以直接当更新 spec 的 PR 说明）。新版全部解析到时退出码 0，否则 3。
 */
private fun upgrade(opts: Opts): Int {
    val spec = opts.need("spec")
    val old = opts.need("old")
    val new = opts.need("new")
    val out = File(opts.get("out") ?: "dexadapt-upgrade").apply { val _ = mkdirs() }
    fun pass(vararg keys: String) = keys.flatMap { k -> opts.all(k).flatMap { listOf("--$k", it) } }
    println("== 1/3 升级分析")
    val report = runDiff(Opts(listOf(old, new, "--spec", spec) + pass("old-build", "new-build", "old-channel", "new-channel", "db") + listOf("--out", File(out, "diff").path)))
    println("== 2/3 版本矩阵")
    val apks = (listOf(old, new) + opts.all("apk")).distinctBy { Engines.canonicalPathKey(File(it)) }
    // 矩阵按渠道_版本号认构建：优先尊重显式 --old-channel/--new-channel，再从 --old-build/--new-build 推导
    val derived = listOf(
        Triple(old, opts.get("old-channel"), opts.get("old-build")),
        Triple(new, opts.get("new-channel"), opts.get("new-build")),
    ).mapNotNull { (apk, ch, b) ->
        val resolvedChannel = ch ?: b?.takeIf { '_' in it }?.substringBeforeLast('_')?.lowercase(Locale.ROOT)
        resolvedChannel?.let { "$apk=$it" }
    }
    val channels = (derived + opts.all("channel")).flatMap { listOf("--channel", it) }
    val matrixFlags = listOf("parity", "incremental").filter(opts::flag).map { "--$it" }
    var m = runMatrix(Opts(listOf("--spec", spec) + apks.flatMap { listOf("--apk", it) } + channels + matrixFlags + listOf("--out", File(out, "matrix").path)))
    println("== 3/3 修复")
    val r = runRepair(Opts(listOf("--spec", spec, "--old", old, "--new", new) + pass("old-build", "new-build", "old-channel", "new-channel") + opts.all("apk").flatMap { listOf("--apk", it) } + channels))
    AtomicFiles.writeText(File(out, "repair.json"), repairJson(r).toString() + "\n")
    val candidate = File(out, "candidate-spec.json")
    AtomicFiles.writeText(candidate, r.candidate.toJson() + "\n")
    if (opts.flag("verify-repairs") && r.code == 0 && r.broken > 0) {
        println("== 4/4 候选补丁全版本复验（原 spec 保持不变）")
        m = runMatrix(Opts(listOf("--spec", candidate.path) + apks.flatMap { listOf("--apk", it) } + channels + matrixFlags + listOf("--out", File(out, "verified-matrix").path)))
    }
    AtomicFiles.writeText(File(out, "repair.md"), r.text)
    print(r.text)
    val summary = buildString {
        appendLine("# 适配 ${Report.mdCell(report.pkg.new)}（从 ${Report.mdCell(report.pkg.old)} 升级）")
        appendLine()
        appendLine("由 `dexadapt upgrade` 生成。详细报告：`diff/report.html`、`matrix/matrix.html`、`repair.md`。")
        appendLine()
        report.symbols?.counts?.let { c ->
            appendLine("## 模块符号")
            appendLine()
            appendLine(c.entries.sortedBy { it.key.ordinal }.joinToString("，") { (k, v) -> "$k $v" })
            appendLine()
        }
        appendLine("## 各版本解析")
        appendLine()
        appendLine("| 版本 | versionCode | 解析到 | 缺失 | 单点依赖 | 其中仅靠形状 |")
        appendLine("|---|---|---|---|---|---|")
        for ((b, t) in m.tables) {
            val sp = m.margins[b].orEmpty().filter { it.singlePoint }
            appendLine("| ${Report.mdCell(b.label)} | ${b.versionCode} | ${t.entries.size + t.multiEntries.size} | ${t.missing.size} | ${sp.size} | ${sp.count { it.shapeOnly }} |")
        }
        appendLine()
        appendLine("## 修复")
        appendLine()
        appendLine(if (r.broken == 0) "新版里全部符号都能解析。" else "新版找不到 ${r.broken} 个，给出修复 ${r.fixed} 个（见 `repair.md`，每条经指定构建及额外回归样本验证；合进 Kotlin/spec 目录前再跑一次 `lint` 和 `matrix`）。")
    }
    AtomicFiles.writeText(File(out, "summary.md"), summary)
    println("汇总：${File(out, "summary.md").path}")
    return if ((r.broken == 0 || opts.flag("verify-repairs") && r.code == 0) && m.code == 0) 0 else 3
}

private fun renameImportedSymbol(symbol: Symbol, newId: String): Symbol = when (symbol) {
    is ClassSymbol -> ClassSymbol(newId, symbol.query)
    is MethodSymbol -> MethodSymbol(newId, symbol.query)
    is FieldSymbol -> FieldSymbol(newId, symbol.query)
    is AliasSymbol -> AliasSymbol(newId, symbol.target)
}

private fun importFingerprints(opts: Opts): Int {
    val format = when (opts.need("from")) {
        "revanced" -> io.github.wzgrx.dexadapt.spec.Fingerprints.Format.REVANCED
        "morphe" -> io.github.wzgrx.dexadapt.spec.Fingerprints.Format.MORPHE
        "qauxiliary" -> io.github.wzgrx.dexadapt.spec.Fingerprints.Format.QAUXILIARY
        else -> error("--from 只能是 revanced、morphe、qauxiliary")
    }
    val files = opts.positional.ifEmpty { error("缺少源文件") }.map(::File)
    val group = opts.get("group") ?: "imported"
    val usedIds = HashSet<String>()
    val symbols = ArrayList<Symbol>()
    val notes = ArrayList<String>()
    for (file in files) {
        val res = io.github.wzgrx.dexadapt.spec.Fingerprints.import(file.readText(Charsets.UTF_8), format, group)
        notes += res.notes
        for (sym in res.symbols) {
            var candidateId = sym.id
            if (!usedIds.add(candidateId)) {
                var suffix = 2
                while (!usedIds.add("${sym.id}_$suffix")) suffix++
                candidateId = "${sym.id}_$suffix"
                notes += "${file.name} 中的符号 ${sym.id} 与先前文件重名，已自动重命名为 $candidateId"
                symbols += renameImportedSymbol(sym, candidateId)
            } else {
                symbols += sym
            }
        }
    }
    val out = File(opts.need("out"))
    val spec = Spec(null, io.github.wzgrx.dexadapt.Catalog(symbols))
    AtomicFiles.writeText(out, if (out.name.endsWith(".json")) spec.toJson() + "\n" else spec.toYaml())
    println("${symbols.size} 个指纹 → ${out.path}")
    notes.forEach { println("  注意：$it") }
    return 0
}

private fun export(opts: Opts): Int {
    if (opts.get("to") == "revanced") {
        val spec = Spec.read(File(opts.need("spec")))
        val methods = spec.catalog.symbols.filterIsInstance<MethodSymbol>()
        AtomicFiles.writeText(File(opts.need("out")), io.github.wzgrx.dexadapt.spec.Fingerprints.toRevanced(methods))
        println("${methods.size} 个方法符号 → ${opts.need("out")}")
        return 0
    }
    opts.get("table")?.let { t ->
        val table = SymbolTable.fromJson(File(t).readText(Charsets.UTF_8))
        AtomicFiles.writeText(File(opts.need("nametable")), json.encodeToString(NameTable.serializer(), NameTable.of(table)) + "\n")
        return 0
    }
    val spec = Spec.read(File(opts.need("spec")))
    val out = File(opts.need("out"))
    AtomicFiles.writeText(out, if (out.name.endsWith(".json")) spec.toJson() + "\n" else spec.toYaml())
    println("${spec.catalog.symbols.size} 个符号 → ${out.path}")
    return 0
}
