package io.github.wzgrx.dexadapt.cli

import io.github.wzgrx.dexadapt.apk.ApkInfo
import io.github.wzgrx.dexadapt.apk.ApkInspector
import io.github.wzgrx.dexadapt.apk.ApkSet
import io.github.wzgrx.dexadapt.apk.ArscTable
import io.github.wzgrx.dexadapt.apk.withArsc
import io.github.wzgrx.dexadapt.dexkit.DesktopDexKit
import io.github.wzgrx.dexadapt.dexkit.DexKitSource
import io.github.wzgrx.dexadapt.dexlib.DexIndex
import io.github.wzgrx.dexadapt.matrix.Build
import io.github.wzgrx.dexadapt.resolve.DexDigest
import io.github.wzgrx.dexadapt.resolve.MultiSource
import io.github.wzgrx.dexadapt.resolve.SymbolSource
import org.luckypray.dexkit.DexKitBridge
import java.io.Closeable
import java.io.File
import java.util.concurrent.CancellationException

/** 解析引擎：电脑上的全量索引（dexlib2），或和手机上同一套的 DexKit。 */
enum class Engine { DEXLIB, DEXKIT }

/** 打开的一个安装包：档案、数据源，用完关掉（DexKit 持有原生资源）。 */
class Opened(val set: ApkSet, val info: ApkInfo, val source: SymbolSource, private val closer: () -> Unit, val indices: List<DexIndex> = emptyList()) : Closeable {
    override fun close() = closer()
    val codeIdentity: String get() = source.dexSha256
    fun diffIndex(): DexIndex = (source as? DexIndex)
        ?: if (indices.size == 1) indices.single() else DexIndex.combine(indices, codeIdentity)
}

object Engines {
    internal class Input(val set: ApkSet, val info: ApkInfo, val code: List<Pair<File, String>>) {
        val identity = DexDigest.combine(code.map { it.second })
    }

    internal fun identify(path: File): Input {
        val set = ApkSet.open(path)
        val info = ApkInspector.inspect(set)
        val code = set.files.filter(DexDigest::hasCode).map { it to DexDigest.of(it) }
        return Input(set, info, code)
    }

    fun open(path: File, engine: Engine): Opened = open(identify(path), engine)

    /** 仅加载 DEX 元数据与字符串段（跳过 v5 索引缓存中的方法体段），服务 `libs` 等轻量命令大幅降低内存与耗时。 */
    fun openMetadataOnly(path: File): Opened {
        val input = identify(path)
        val sources = input.code.map { (file, digest) -> DexIndex.loadMetadataOnlyWithIdentity(file, digest) }
        return Opened(input.set, input.info, combineSource(sources), {}, sources)
    }

    internal fun open(input: Input, engine: Engine): Opened {
        val (set, info, withCode) = input.let { Triple(it.set, it.info, it.code) }
        val arsc = try {
            ArscTable.fromApkSet(set)
        } catch (e: CancellationException) {
            throw e
        } catch (e: VirtualMachineError) {
            throw e
        } catch (_: Exception) {
            null
        }
        return when (engine) {
            Engine.DEXLIB -> {
                val sources = withCode.map { (file, digest) -> DexIndex.loadWithIdentity(file, digest) }
                val base = combineSource(sources)
                val effective = if (arsc != null) base.withArsc(arsc) else base
                Opened(set, info, effective, {}, sources)
            }
            Engine.DEXKIT -> {
                DesktopDexKit.load()
                val bridges = ArrayList<DexKitBridge>()
                try {
                    val sources = withCode.map { (file, digest) ->
                        val bridge = DexKitBridge.create(file.path).also(bridges::add)
                        DexKitSource(bridge, digest)
                    }
                    val base = combineSource(sources)
                    val effective = if (arsc != null) base.withArsc(arsc) else base
                    Opened(set, info, effective, { bridges.forEach { try { it.close() } catch (_: Throwable) {} } })
                } catch (error: Throwable) {
                    bridges.forEach { try { it.close() } catch (_: Throwable) {} }
                    throw error
                }
            }
        }
    }

    /** 桌面完整拆包身份由 [MultiSource] 自动聚合所有带代码 split 的复合摘要。 */
    private fun combineSource(sources: List<SymbolSource>): SymbolSource {
        require(sources.isNotEmpty()) { "安装包没有代码" }
        if (sources.size == 1) return sources.single()
        return MultiSource(sources)
    }

    /**
     * 安装包对应的构建：渠道按签名文件猜（带 Google Play 签名文件或 source stamp 的算 `play`，否则 `default`），
     * 可以用 [channels]（文件路径 → 渠道名）指定。构建标识是 `<渠道>_<versionCode>`。
     */
    fun build(path: File, info: ApkInfo, channels: Map<String, String>): Build {
        val channel = channels[path.path] ?: channels[path.absolutePath] ?: if (info.fromPlay) "play" else "default"
        return Build("${channel.uppercase()}_${info.versionCode}", channel, info.versionCode, info.versionName)
    }
}
