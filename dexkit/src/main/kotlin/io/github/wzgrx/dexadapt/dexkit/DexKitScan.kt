package io.github.wzgrx.dexadapt.dexkit

import io.github.wzgrx.dexadapt.resolve.DexDigest
import io.github.wzgrx.dexadapt.resolve.MultiSource
import io.github.wzgrx.dexadapt.resolve.SymbolSource
import org.luckypray.dexkit.DexKitBridge
import java.io.Closeable
import java.io.File
import java.util.concurrent.atomic.AtomicBoolean

/**
 * 用 DexKit 打开一个宿主安装包（base.apk 加带代码的拆分包），合成一个数据源：每个带代码 APK 一个桥，类以 base 为准
 * （和类加载器一样）；纯资源 / Native ABI split（不含 `classes*.dex`）自动跳过，绝不传给 `DexKitBridge.create`。
 *
 * v0.17.0 改进：
 *  - 自动应用 [DexKitConfig]（`setThreadNum`、`setMaxConcurrentQueries`、`initFullCache`、有界类缓存）；
 *  - 新增 `preverifiedDigest` 与 [withVerifiedDigest]，彻底消除多 Split 场景重复扫描计算 `DexDigest.of(code)`；
 *  - [ofClassLoader] 集成 [DynamicDexIdentity]，彻底告别非法字面量 `"classloader"` 假身份。
 */
class DexKitScan private constructor(
    private val bridges: ArrayList<DexKitBridge>,
    dexSha256: String,
    warn: (String, Throwable) -> Unit,
    config: DexKitConfig,
) : Closeable {
    private val closed = AtomicBoolean(false)
    val source: SymbolSource

    private data class Input(val apks: List<File>, val digest: String)

    private constructor(
        input: Input,
        warn: (String, Throwable) -> Unit,
        config: DexKitConfig,
    ) : this(open(input.apks, config), input.digest, warn, config)

    constructor(
        apks: List<File>,
        dexSha256: String,
        warn: (String, Throwable) -> Unit = { _, _ -> },
    ) : this(prepareInput(apks, dexSha256, preverifiedDigest = false), warn, DexKitConfig())

    constructor(
        apks: List<File>,
        dexSha256: String,
        config: DexKitConfig,
        preverifiedDigest: Boolean = false,
        warn: (String, Throwable) -> Unit = { _, _ -> },
    ) : this(prepareInput(apks, dexSha256, preverifiedDigest), warn, config)

    init {
        source = try {
            val sources = bridges.mapIndexed { i, b -> DexKitSource(b, if (i == 0) dexSha256 else "", warn, config) }
            if (sources.size == 1) sources[0] else MultiSource(sources, explicitDexSha256 = dexSha256)
        } catch (t: Throwable) {
            close()
            throw t
        }
    }

    override fun close() {
        if (!closed.compareAndSet(false, true)) return
        val snapshot = synchronized(bridges) {
            val copy = ArrayList(bridges)
            bridges.clear()
            copy
        }
        snapshot.forEach {
            try {
                it.close()
            } catch (_: Exception) {
            }
        }
    }

    companion object {
        /** 过滤掉无 DEX 的纯资源/ABI 拆分包。 */
        internal fun filterCodeApks(apks: List<File>): List<File> {
            require(apks.isNotEmpty()) { "no apk" }
            val code = apks.filter(DexDigest::hasCode)
            require(code.isNotEmpty()) { "安装包没有DEX代码" }
            return code
        }

        internal fun resolveDigest(code: List<File>, dexSha256: String, preverifiedDigest: Boolean): String {
            if (code.size <= 1) return dexSha256
            // 当调用方已提供经过核验的 64 位复合 SHA-256 时，跳过重复全量扫描 ZIP。
            if (preverifiedDigest && DynamicDexIdentity.isValidSha256(dexSha256)) return dexSha256
            return DexDigest.of(code)
        }

        private fun prepareInput(apks: List<File>, dexSha256: String, preverifiedDigest: Boolean): Input {
            val code = filterCodeApks(apks)
            val digest = resolveDigest(code, dexSha256, preverifiedDigest)
            return Input(code, digest)
        }

        /** 调用方已通过 `InstalledDexIdentityCache` 或离线校验算过完整复合摘要时直接复用，零重复扫盘。 */
        fun withVerifiedDigest(
            apks: List<File>,
            dexSha256: String,
            config: DexKitConfig = DexKitConfig(),
            warn: (String, Throwable) -> Unit = { _, _ -> },
        ): DexKitScan {
            require(DynamicDexIdentity.isValidSha256(dexSha256)) { "dexSha256 必须是合法 64 位小写 SHA-256：$dexSha256" }
            return DexKitScan(prepareInput(apks, dexSha256, preverifiedDigest = true), warn, config)
        }

        /** 运行时严格适配入口：按实际文件验证完整 DEX，不接受未经核验的调用方摘要。 */
        fun verified(
            apks: List<File>,
            expectedDexSha256: String,
            warn: (String, Throwable) -> Unit = { _, _ -> },
            config: DexKitConfig = DexKitConfig(),
        ): DexKitScan {
            val code = filterCodeApks(apks)
            val actual = DexDigest.of(code)
            require(actual == expectedDexSha256) { "DexKit 打开的 APK 与预期 DEX 身份不符" }
            return DexKitScan(Input(code, actual), warn, config)
        }

        /** 兼容旧 3 参签名。 */
        fun verified(
            apks: List<File>,
            expectedDexSha256: String,
            warn: (String, Throwable) -> Unit = { _, _ -> },
        ): DexKitScan = verified(apks, expectedDexSha256, warn, DexKitConfig())

        /** 安装快照提供完整摘要；打开前后均重查，避免将旧桥标记为新安装。 */
        fun installed(
            apks: List<File>,
            expectedDexSha256: String,
            currentDigest: () -> String?,
            config: DexKitConfig = DexKitConfig(),
        ): DexKitScan {
            require(currentDigest() == expectedDexSha256) { "打开 DexKit 前安装身份已变化" }
            val scan = DexKitScan(Input(filterCodeApks(apks), expectedDexSha256), { _, _ -> }, config)
            try {
                require(currentDigest() == expectedDexSha256) { "打开 DexKit 时安装身份已变化" }
                return scan
            } catch (e: Throwable) {
                scan.close()
                throw e
            }
        }

        /** 兼容旧 3 参签名。 */
        fun installed(apks: List<File>, expectedDexSha256: String, currentDigest: () -> String?): DexKitScan =
            installed(apks, expectedDexSha256, currentDigest, DexKitConfig())

        private fun open(apks: List<File>, config: DexKitConfig): ArrayList<DexKitBridge> {
            require(apks.isNotEmpty()) { "no apk" }
            val out = ArrayList<DexKitBridge>()
            try {
                apks.forEach { file ->
                    val bridge = DexKitBridge.create(file.path)
                    out += bridge
                    config.applyTo(bridge)
                }
            } catch (e: Throwable) {
                out.forEach {
                    try {
                        it.close()
                    } catch (_: Exception) {
                    }
                }
                throw e
            }
            return out
        }

        /**
         * 加固 / 动态加载（设计 10.10）：在宿主进程里从运行中的 [loader] 读取代码，
         * 并由 [DynamicDexIdentity] 计算符合 64 位小写 SHA-256 规范的确定性身份（兼容 `HostCodeIdentity`）。
         */
        fun ofClassLoader(
            loader: ClassLoader,
            useMemoryDexFile: Boolean = true,
            warn: (String, Throwable) -> Unit = { _, _ -> },
            config: DexKitConfig = DexKitConfig(),
            identityProvider: (ClassLoader, DexKitBridge) -> String = { l, b -> DynamicDexIdentity.ofClassLoader(l, b) },
        ): DexKitScan {
            val bridge = DexKitBridge.create(loader, useMemoryDexFile)
            try {
                config.applyTo(bridge)
                val digest = identityProvider(loader, bridge)
                require(DynamicDexIdentity.isValidSha256(digest)) { "动态 DEX 身份必须是合法 64 位小写 SHA-256：$digest" }
                return DexKitScan(arrayListOf(bridge), digest, warn, config)
            } catch (e: Throwable) {
                try {
                    bridge.close()
                } catch (_: Exception) {
                }
                throw e
            }
        }

        /** 兼容旧 3 参签名。 */
        fun ofClassLoader(
            loader: ClassLoader,
            useMemoryDexFile: Boolean = true,
            warn: (String, Throwable) -> Unit = { _, _ -> },
        ): DexKitScan = ofClassLoader(loader, useMemoryDexFile, warn, DexKitConfig())

        /** 导出的 dex 字节（例如脱壳工具从内存里导出的），按顺序；摘要按字节算，和 [DexDigest] 同一种拼法。 */
        fun ofDexBytes(
            dexes: List<ByteArray>,
            warn: (String, Throwable) -> Unit = { _, _ -> },
            config: DexKitConfig = DexKitConfig(),
        ): DexKitScan {
            require(dexes.isNotEmpty()) { "no dex" }
            val sha = DynamicDexIdentity.ofDexBytes(dexes)
            val bridge = DexKitBridge.create(dexes.toTypedArray())
            return try {
                config.applyTo(bridge)
                DexKitScan(arrayListOf(bridge), sha, warn, config)
            } catch (e: Throwable) {
                try {
                    bridge.close()
                } catch (_: Exception) {
                }
                throw e
            }
        }

        /** 兼容旧 2 参签名。 */
        fun ofDexBytes(
            dexes: List<ByteArray>,
            warn: (String, Throwable) -> Unit = { _, _ -> },
        ): DexKitScan = ofDexBytes(dexes, warn, DexKitConfig())
    }
}
