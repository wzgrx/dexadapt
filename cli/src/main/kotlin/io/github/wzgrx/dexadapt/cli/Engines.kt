package io.github.wzgrx.dexadapt.cli

import io.github.wzgrx.dexadapt.Hex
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
import java.security.MessageDigest
import java.util.Locale
import java.util.concurrent.CancellationException
import java.util.zip.ZipFile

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

        /** 安装包内所有 `resources.arsc` 的稳定内容摘要（用于增量矩阵缓存感知资源 ID 变化，无资源表时为空串）。 */
        val arscIdentity: String by lazy { computeArscIdentity(set) }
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
                    Opened(set, info, effective, { closeBridges(bridges, primary = null) })
                } catch (error: Throwable) {
                    closeBridges(bridges, primary = error)
                    throw error
                }
            }
        }
    }

    private fun closeBridges(bridges: List<DexKitBridge>, primary: Throwable?) {
        var deferredCancel: CancellationException? = null
        for (bridge in bridges) {
            try {
                bridge.close()
            } catch (e: VirtualMachineError) {
                throw e
            } catch (e: CancellationException) {
                if (primary != null) {
                    primary.addSuppressed(e)
                } else if (deferredCancel == null) {
                    deferredCancel = e
                } else {
                    deferredCancel.addSuppressed(e)
                }
            } catch (e: Exception) {
                primary?.addSuppressed(e)
            }
        }
        if (primary == null && deferredCancel != null) {
            throw deferredCancel
        }
    }

    private fun computeArscIdentity(set: ApkSet): String {
        val digest = MessageDigest.getInstance("SHA-256")
        var found = false
        val buf = ByteArray(16 * 1024)
        for (apk in set.files.sortedBy { it.name }) {
            try {
                ZipFile(apk).use { zip ->
                    val entry = zip.getEntry("resources.arsc") ?: return@use
                    found = true
                    digest.update(apk.name.toByteArray(Charsets.UTF_8))
                    digest.update(0)
                    zip.getInputStream(entry).use { input ->
                        while (true) {
                            val n = input.read(buf)
                            if (n < 0) break
                            digest.update(buf, 0, n)
                        }
                    }
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: VirtualMachineError) {
                throw e
            } catch (_: Exception) {
                // 非法或不可读 ZIP 不阻断主流程
            }
        }
        return if (found) Hex.of(digest.digest()) else ""
    }

    /** 桌面完整拆包身份由 [MultiSource] 自动聚合所有带代码 split 的复合摘要。 */
    private fun combineSource(sources: List<SymbolSource>): SymbolSource {
        require(sources.isNotEmpty()) { "安装包没有代码" }
        if (sources.size == 1) return sources.single()
        return MultiSource(sources)
    }

    /** 统一将文件路径规范化为跨平台可比较的稳定路径键（消除 Windows 相对路径/分隔符差异）。 */
    internal fun canonicalPathKey(file: File): String = try {
        file.canonicalPath
    } catch (e: CancellationException) {
        throw e
    } catch (e: VirtualMachineError) {
        throw e
    } catch (_: Exception) {
        file.absoluteFile.normalize().path
    }

    /** 解析并验证 `--channel <路径>=<渠道>` 列表，同时保留规范化路径键以兼容 Windows/相对路径。 */
    internal fun parseChannelMap(raw: List<String>): Map<String, String> {
        val out = LinkedHashMap<String, String>()
        for (item in raw) {
            val idx = item.lastIndexOf('=')
            require(idx > 0 && idx < item.lastIndex) {
                "无效的 --channel 参数（应为 <安装包路径>=<渠道名>）：$item"
            }
            val pathPart = item.substring(0, idx).trim()
            val channelPart = item.substring(idx + 1).trim()
            require(pathPart.isNotEmpty() && channelPart.isNotEmpty()) {
                "无效的 --channel 参数（路径与渠道名均不能为空）：$item"
            }
            out[canonicalPathKey(File(pathPart))] = channelPart
        }
        return out
    }

    /**
     * 安装包对应的构建：渠道按签名文件猜（带 Google Play 签名文件或 source stamp 的算 `play`，否则 `default`），
     * 可以用 [channels]（文件路径 → 渠道名）指定。构建标识是 `<渠道>_<versionCode>`。
     */
    fun build(path: File, info: ApkInfo, channels: Map<String, String>): Build {
        val canon = canonicalPathKey(path)
        val channel = channels[canon]
            ?: channels[path.path]
            ?: channels[path.absolutePath]
            ?: channels.entries.firstOrNull { (k, _) -> canonicalPathKey(File(k)) == canon }?.value
            ?: if (info.fromPlay) "play" else "default"
        return Build("${channel.uppercase(Locale.ROOT)}_${info.versionCode}", channel, info.versionCode, info.versionName)
    }
}
