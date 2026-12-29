package io.github.wzgrx.dexadapt.runtime

import java.util.concurrent.CancellationException
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicBoolean

/**
 * 轻量、只读的动态 DEX / 热修复（Tinker、Robust、插件化 `DexClassLoader`/`InMemoryDexClassLoader`）观测器：
 * - 不修改宿主任何类加载行为，仅低开销记录动态代码接入事件与计数；
 * - 帮助模块明确区分“静态基线 APK DEX”与“运行期动态热补丁/插件 DEX”，并在需要时触发诊断告警或安全降级。
 */
class DynamicDexObserver(
    private val maxRecentEvents: Int = 64,
    private val clockMs: () -> Long = System::currentTimeMillis,
) {
    init {
        require(maxRecentEvents >= 1) { "maxRecentEvents 必须 >= 1" }
    }

    /** 动态 DEX 来源分类。 */
    enum class DynamicDexKind {
        /** 文件型 `DexClassLoader` / `PathClassLoader` 外部 DEX/APK/JAR。 */
        FILE_DEX,
        /** 内存型 `InMemoryDexClassLoader`。 */
        MEMORY_DEX,
        /** 热修复补丁（Tinker / Robust / QFix 等）。 */
        HOTFIX_PATCH,
        /** 业务插件或动态特性拆分包。 */
        PLUGIN_SPLIT,
        /** 其他未知动态加载来源。 */
        UNKNOWN,
    }

    /** 单条动态 DEX 观测事件。 */
    data class DynamicDexEvent(
        val kind: DynamicDexKind,
        val source: String,
        val loaderClass: String,
        val tag: String = "",
        val timestampMs: Long,
    )

    /** 观测器只读快照。 */
    data class Snapshot(
        val totalCount: Int,
        val countByKind: Map<DynamicDexKind, Int>,
        val recentEvents: List<DynamicDexEvent>,
        val active: Boolean,
    )

    fun interface Listener {
        fun onObserved(event: DynamicDexEvent)
    }

    private class Registration(val listener: Listener)

    private val lock = Any()
    private val counts = LinkedHashMap<DynamicDexKind, Int>()
    private val ring = ArrayDeque<DynamicDexEvent>(maxRecentEvents)
    private var total = 0
    private val listeners = CopyOnWriteArrayList<Registration>()

    /** 当前是否已观测到动态 DEX 或热修复补丁介入。 */
    val hasDynamicDex: Boolean
        get() = synchronized(lock) { total > 0 }

    /** 是否已观测到热修复补丁（[DynamicDexKind.HOTFIX_PATCH]）介入。 */
    val hasHotfixPatch: Boolean
        get() = synchronized(lock) { (counts[DynamicDexKind.HOTFIX_PATCH] ?: 0) > 0 }

    /** 注册观测回调；返回的句柄幂等关闭，重复关闭旧句柄绝不误删同一监听器的其他注册。 */
    fun addListener(listener: Listener): AutoCloseable {
        val reg = Registration(listener)
        val _ = listeners.add(reg)
        val closed = AtomicBoolean(false)
        return AutoCloseable {
            if (closed.compareAndSet(false, true)) {
                val _ = listeners.remove(reg)
            }
        }
    }

    /** 记录一条动态 DEX 观测事件并通知监听者。 */
    fun recordLoad(
        kind: DynamicDexKind,
        source: String,
        loaderClass: String,
        tag: String = "",
    ): DynamicDexEvent {
        val event = DynamicDexEvent(
            kind = kind,
            source = source.take(512),
            loaderClass = loaderClass.take(256),
            tag = tag.take(128),
            timestampMs = clockMs(),
        )
        synchronized(lock) {
            total++
            counts[kind] = (counts[kind] ?: 0) + 1
            if (ring.size >= maxRecentEvents) {
                val _ = ring.removeFirst()
            }
            ring.addLast(event)
        }
        for (reg in listeners) {
            try {
                reg.listener.onObserved(event)
            } catch (e: InterruptedException) {
                Thread.currentThread().interrupt()
                throw e
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                // 只读观测回调异常不影响宿主
            } catch (_: LinkageError) {
            }
        }
        return event
    }

    /** 只读检查一个 [ClassLoader] 的类型名称与描述并按启发式归类记录。 */
    fun observeClassLoader(loader: ClassLoader, source: String = "", tag: String = ""): DynamicDexEvent {
        val clsName = loader.javaClass.name
        val desc = source.ifBlank {
            try {
                loader.toString()
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                clsName
            }
        }
        val kind = classify(clsName, desc, tag)
        return recordLoad(kind = kind, source = desc, loaderClass = clsName, tag = tag)
    }

    /** 导出只读快照（用于诊断报告与契约告警）。 */
    fun snapshot(): Snapshot = synchronized(lock) {
        Snapshot(
            totalCount = total,
            countByKind = counts.toMap(),
            recentEvents = ring.toList(),
            active = total > 0,
        )
    }

    /** 清空计数与环形缓存。 */
    fun reset() {
        synchronized(lock) {
            total = 0
            counts.clear()
            ring.clear()
        }
    }

    companion object {
        /** 根据加载器类名、来源描述与标签推断动态 DEX 类别。 */
        fun classify(loaderClass: String, source: String = "", tag: String = ""): DynamicDexKind {
            val lowerClass = loaderClass.lowercase()
            val lowerSource = source.lowercase()
            val lowerTag = tag.lowercase()
            return when {
                "inmemorydex" in lowerClass -> DynamicDexKind.MEMORY_DEX
                "tinker" in lowerClass || "tinker" in lowerSource || "tinker" in lowerTag ||
                    "robust" in lowerClass || "robust" in lowerTag ||
                    "qfix" in lowerTag || "hotfix" in lowerTag || "patch" in lowerTag -> DynamicDexKind.HOTFIX_PATCH
                "plugin" in lowerClass || "plugin" in lowerTag || "feature" in lowerTag -> DynamicDexKind.PLUGIN_SPLIT
                "dexclassloader" in lowerClass || "pathclassloader" in lowerClass || "basedexclassloader" in lowerClass ->
                    DynamicDexKind.FILE_DEX
                else -> DynamicDexKind.UNKNOWN
            }
        }
    }
}
