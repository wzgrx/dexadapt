package io.github.wzgrx.dexadapt.dexkit

import io.github.wzgrx.dexadapt.resolve.MultiSource
import io.github.wzgrx.dexadapt.resolve.SymbolSource
import org.luckypray.dexkit.DexKitBridge
import org.luckypray.dexkit.DexKitCacheBridge
import java.io.File
import java.util.concurrent.CancellationException
import java.util.concurrent.ConcurrentHashMap

/**
 * DexKit 2.3 的 DexKitCacheBridge（实验性 API，只在这里用，API 变了只改这一个文件）：同一个安装包的桥在几次扫描之间复用，
 * 空闲一段时间后由 DexKit 自己释放，不用每次重新打开几百 MB 的 dex。
 *
 * v0.17.0 改进：
 *  - 自动应用 [DexKitConfig]（`setThreadNum`、`setMaxConcurrentQueries`、`initFullCache`）；
 *  - 支持 `preverifiedDigest` 跳过多 Split 重复计算全量 `DexDigest.of(code)`；
 *  - 通过 [configureCache] 开放外部可插拔持久化 `DexKitCacheBridge.Cache`（文件/MMKV 等）；
 *  - 缓存键纳入合法内容摘要，消除路径/大小/时间相同但内容替换的误复用。
 */
@OptIn(org.luckypray.dexkit.annotations.DexKitExperimentalApi::class)
object RecyclableScan {
    private val bridges = ConcurrentHashMap<String, DexKitCacheBridge.RecyclableBridge>()

    @Volatile
    private var ready: Boolean? = null

    @Volatile
    private var customCache: DexKitCacheBridge.Cache? = null

    /** 桥空闲多久后释放（毫秒）。 */
    var idleMillis: Long = 60_000
        set(value) {
            field = value
            try {
                DexKitCacheBridge.idleTimeoutMillis = value
            } catch (_: Exception) {
            }
        }

    /**
     * 注入外部持久化 [DexKitCacheBridge.Cache] 实现（需在首次调用 [run] 前设置）。
     * 若 `DexKitCacheBridge` 尚未初始化，首次 [run] 将直接使用该缓存；若已初始化则仅保存引用以备后续重置。
     */
    @Synchronized
    fun configureCache(cache: DexKitCacheBridge.Cache) {
        customCache = cache
        if (ready == null) {
            val _ = init { _, _ -> }
        }
    }

    /** 兼容旧 5 参签名：用 [apks]（base 在前，自动跳过无 DEX 拆分包）的数据源跑 [block]。 */
    fun <T> run(
        tag: String,
        apks: List<File>,
        dexSha256: String,
        warn: (String, Throwable) -> Unit = { _, _ -> },
        block: (SymbolSource) -> T,
    ): T = run(
        tag = tag,
        apks = apks,
        dexSha256 = dexSha256,
        config = DexKitConfig(),
        preverifiedDigest = false,
        warn = warn,
        block = block,
    )

    /** 用 [apks]（自动跳过无 DEX 拆分包）的数据源跑 [block]，支持 [DexKitConfig] 与免重算 `preverifiedDigest`；[block] 异常原样抛出。 */
    fun <T> run(
        tag: String,
        apks: List<File>,
        dexSha256: String,
        config: DexKitConfig,
        preverifiedDigest: Boolean = false,
        warn: (String, Throwable) -> Unit = { _, _ -> },
        block: (SymbolSource) -> T,
    ): T {
        val codeApks = DexKitScan.filterCodeApks(apks)
        val completeDigest = DexKitScan.resolveDigest(codeApks, dexSha256, preverifiedDigest)
        val recyclable = if (init(warn)) {
            try {
                codeApks.map { bridgeFor(tag, it, completeDigest) }
            } catch (e: CancellationException) {
                throw e
            } catch (e: VirtualMachineError) {
                throw e
            } catch (e: Exception) {
                warn("DexKitCacheBridge unavailable, falling back", e)
                null
            }
        } else {
            null
        }
        if (recyclable == null) {
            return DexKitScan(codeApks, completeDigest, config, preverifiedDigest = true, warn = warn).use { block(it.source) }
        }
        // 嵌套 withBridge：每个带代码 APK 的桥在 block 期间都不会被回收
        val opened = ArrayList<DexKitBridge>()
        var hasValue = false
        var value: T? = null
        var failure: Throwable? = null
        fun open(i: Int) {
            if (i == recyclable.size) {
                val sources = opened.mapIndexed { k, b -> DexKitSource(b, if (k == 0) completeDigest else "", warn, config) }
                try {
                    value = block(if (sources.size == 1) sources[0] else MultiSource(sources, explicitDexSha256 = completeDigest))
                    hasValue = true
                } catch (e: Throwable) {
                    failure = e
                }
                return
            }
            recyclable[i].withBridge { b: DexKitBridge ->
                config.applyTo(b)
                opened += b
                open(i + 1)
            }
        }
        open(0)
        failure?.let { throw it }
        check(hasValue) { "DexKitCacheBridge did not run the scan" }
        @Suppress("UNCHECKED_CAST")
        return value as T
    }

    /** 释放全部桥（例如宿主升级后旧安装包的桥用不上了）。 */
    fun releaseAll() {
        bridges.values.forEach {
            try {
                it.destroy()
            } catch (_: Exception) {
            }
        }
        bridges.clear()
    }

    internal fun cacheKeyFor(apk: File, digest: String): String {
        val digestPart = if (DynamicDexIdentity.isValidSha256(digest)) digest.take(16) else ""
        return if (digestPart.isEmpty()) "${apk.path}:${apk.length()}:${apk.lastModified()}"
        else "${apk.path}:${apk.length()}:${apk.lastModified()}:$digestPart"
    }

    private fun bridgeFor(tag: String, apk: File, digest: String): DexKitCacheBridge.RecyclableBridge {
        val key = cacheKeyFor(apk, digest)
        bridges[key]?.takeIf { !it.isRetired() }?.let { return it }
        // 同一路径换了文件（宿主升级）：旧的不用了
        bridges.keys.filter { it.startsWith(apk.path + ":") && it != key }.forEach { k ->
            bridges.remove(k)?.let {
                try {
                    it.destroy()
                } catch (_: Exception) {
                }
            }
        }
        return DexKitCacheBridge.create(tag, apk.path).also { bridges[key] = it }
    }

    @Synchronized
    private fun init(warn: (String, Throwable) -> Unit): Boolean {
        ready?.let { return it }
        val initialized = try {
            DexKitCacheBridge.init(customCache ?: MemoryCache())
            DexKitCacheBridge.idleTimeoutMillis = idleMillis
            true
        } catch (e: IllegalStateException) {
            // 同一进程里的其他代码已经初始化过也能正常复用
            if (e.message?.contains("only be called once") == true) {
                true
            } else {
                warn("DexKitCacheBridge.init failed", e)
                false
            }
        } catch (e: Exception) {
            warn("DexKitCacheBridge.init failed", e)
            false
        }
        ready = initialized
        return initialized
    }

    @OptIn(org.luckypray.dexkit.annotations.DexKitExperimentalApi::class)
    private class MemoryCache : DexKitCacheBridge.Cache {
        private val strings = ConcurrentHashMap<String, String>()
        private val lists = ConcurrentHashMap<String, List<String>>()
        override fun getString(key: String, default: String?): String? = strings[key] ?: default
        override fun putString(key: String, value: String) { strings[key] = value }
        override fun getStringList(key: String, default: List<String>?): List<String>? = lists[key] ?: default
        override fun putStringList(key: String, value: List<String>) { lists[key] = value }
        override fun remove(key: String) {
            val _ = strings.remove(key)
            val _ = lists.remove(key)
        }
        override fun getAllKeys(): Collection<String> = strings.keys + lists.keys
        override fun clearAll() {
            strings.clear()
            lists.clear()
        }
    }
}
