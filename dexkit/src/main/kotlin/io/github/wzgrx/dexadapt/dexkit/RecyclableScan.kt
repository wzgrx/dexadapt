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
    /** 纯 JVM 可测的桥租约池：统一管理活跃租约计数、退役延迟释放与获取异常时的租约回滚。 */
    internal class BridgeLeasePool<B : Any>(
        private val create: (tag: String, path: String) -> B,
        private val isRetired: (B) -> Boolean,
        private val destroy: (B) -> Unit,
    ) {
        internal class ManagedBridge<B : Any>(val bridge: B) {
            var activeCount: Int = 0
            var retired: Boolean = false
        }

        private val bridgeLock = Any()
        private val bridges = HashMap<String, ManagedBridge<B>>()

        fun acquire(tag: String, apks: List<File>, digest: String): List<ManagedBridge<B>> {
            val acquired = ArrayList<ManagedBridge<B>>(apks.size)
            val staleToDestroy = ArrayList<B>()
            var handedOff = false
            try {
                synchronized(bridgeLock) {
                    for (apk in apks) {
                        val managed = getOrCreateLocked(tag, apk, digest, staleToDestroy)
                        managed.activeCount++
                        acquired += managed
                    }
                }
                // 在向调用方交付租约之前清理过期旧桥：若此处抛出 CancellationException 等异常，
                // 必经 catch 路径释放本次已获取的 activeCount 租约，绝不泄漏。
                val pendingStale = staleToDestroy.toList()
                staleToDestroy.clear()
                destroyQuietly(pendingStale)
                handedOff = true
                return acquired
            } catch (t: Throwable) {
                if (!handedOff) {
                    try {
                        release(acquired)
                    } catch (releaseErr: Throwable) {
                        t.addSuppressed(releaseErr)
                    }
                }
                if (staleToDestroy.isNotEmpty()) {
                    try {
                        destroyQuietly(staleToDestroy)
                    } catch (destroyErr: Throwable) {
                        t.addSuppressed(destroyErr)
                    }
                }
                throw t
            }
        }

        fun release(leased: List<ManagedBridge<B>>) {
            if (leased.isEmpty()) return
            val toDestroy = ArrayList<B>()
            synchronized(bridgeLock) {
                for (managed in leased) {
                    managed.activeCount = (managed.activeCount - 1).coerceAtLeast(0)
                    if (managed.retired && managed.activeCount == 0) {
                        toDestroy += managed.bridge
                    }
                }
            }
            destroyQuietly(toDestroy)
        }

        fun releaseAll() {
            val toDestroy = ArrayList<B>()
            synchronized(bridgeLock) {
                for (managed in bridges.values) {
                    managed.retired = true
                    if (managed.activeCount == 0) {
                        toDestroy += managed.bridge
                    }
                }
                bridges.clear()
            }
            destroyQuietly(toDestroy)
        }

        internal fun activeCountFor(apk: File, digest: String): Int =
            synchronized(bridgeLock) { bridges[cacheKeyFor(apk, digest)]?.activeCount ?: 0 }

        private fun getOrCreateLocked(
            tag: String,
            apk: File,
            digest: String,
            staleToDestroy: MutableList<B>,
        ): ManagedBridge<B> {
            val key = cacheKeyFor(apk, digest)
            val existing = bridges[key]
            if (existing != null && !existing.retired && !isRetired(existing.bridge)) {
                return existing
            }
            if (existing != null) {
                val _ = bridges.remove(key)
                existing.retired = true
                if (existing.activeCount == 0) staleToDestroy += existing.bridge
            }
            // 同一路径换了文件（宿主升级）：旧的标记退役并在无活跃租约时销毁
            val prefix = apk.path + ":"
            val staleKeys = bridges.keys.filter { it.startsWith(prefix) && it != key }
            for (k in staleKeys) {
                val removed = bridges.remove(k) ?: continue
                removed.retired = true
                if (removed.activeCount == 0) staleToDestroy += removed.bridge
            }
            val created = ManagedBridge(create(tag, apk.path))
            bridges[key] = created
            return created
        }

        private fun destroyQuietly(list: List<B>) {
            var deferredCancel: CancellationException? = null
            for (bridge in list) {
                try {
                    destroy(bridge)
                } catch (e: VirtualMachineError) {
                    throw e
                } catch (e: CancellationException) {
                    if (deferredCancel == null) deferredCancel = e else deferredCancel.addSuppressed(e)
                } catch (_: Exception) {
                }
            }
            if (deferredCancel != null) throw deferredCancel
        }
    }

    private val leasePool = BridgeLeasePool(
        create = { tag, path -> DexKitCacheBridge.create(tag, path) },
        isRetired = { it.isRetired() },
        destroy = { it.destroy() },
    )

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
            } catch (e: CancellationException) {
                throw e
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
        val leased = if (init(warn)) {
            try {
                acquireBridges(tag, codeApks, completeDigest)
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
        if (leased == null) {
            return DexKitScan(codeApks, completeDigest, config, preverifiedDigest = true, warn = warn).use { block(it.source) }
        }
        try {
            // 嵌套 withBridge：每个带代码 APK 的桥在 block 期间都不会被回收
            val opened = ArrayList<DexKitBridge>()
            var hasValue = false
            var value: T? = null
            var failure: Throwable? = null
            fun open(i: Int) {
                if (i == leased.size) {
                    val sources = opened.mapIndexed { k, b -> DexKitSource(b, if (k == 0) completeDigest else "", warn, config) }
                    try {
                        value = block(if (sources.size == 1) sources[0] else MultiSource(sources, explicitDexSha256 = completeDigest))
                        hasValue = true
                    } catch (e: Throwable) {
                        failure = e
                    }
                    return
                }
                leased[i].bridge.withBridge { b: DexKitBridge ->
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
        } finally {
            releaseLeases(leased)
        }
    }

    /** 释放全部桥（例如宿主升级后旧安装包的桥用不上了）；对仍在执行中的桥延迟至租约退出时安全销毁。 */
    fun releaseAll() = leasePool.releaseAll()

    internal fun cacheKeyFor(apk: File, digest: String): String {
        val digestPart = if (DynamicDexIdentity.isValidSha256(digest)) digest.take(16) else ""
        return if (digestPart.isEmpty()) "${apk.path}:${apk.length()}:${apk.lastModified()}"
        else "${apk.path}:${apk.length()}:${apk.lastModified()}:$digestPart"
    }

    private fun acquireBridges(tag: String, apks: List<File>, digest: String): List<BridgeLeasePool.ManagedBridge<DexKitCacheBridge.RecyclableBridge>> =
        leasePool.acquire(tag, apks, digest)

    private fun releaseLeases(leased: List<BridgeLeasePool.ManagedBridge<DexKitCacheBridge.RecyclableBridge>>) =
        leasePool.release(leased)

    @Synchronized
    private fun init(warn: (String, Throwable) -> Unit): Boolean {
        ready?.let { return it }
        val initialized = try {
            DexKitCacheBridge.init(customCache ?: MemoryCache())
            DexKitCacheBridge.idleTimeoutMillis = idleMillis
            true
        } catch (e: CancellationException) {
            throw e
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
