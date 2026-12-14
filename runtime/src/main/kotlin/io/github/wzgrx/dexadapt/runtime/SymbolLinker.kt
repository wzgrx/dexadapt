package io.github.wzgrx.dexadapt.runtime

import io.github.wzgrx.dexadapt.AliasSymbol
import io.github.wzgrx.dexadapt.ClassSymbol
import io.github.wzgrx.dexadapt.FieldSymbol
import io.github.wzgrx.dexadapt.MethodSymbol
import io.github.wzgrx.dexadapt.Resolved
import io.github.wzgrx.dexadapt.Symbol
import io.github.wzgrx.dexadapt.SymbolTable
import io.github.wzgrx.dexadapt.isStagedPartial
import java.lang.reflect.Constructor
import java.lang.reflect.Executable
import java.lang.reflect.Field
import java.lang.reflect.Method
import java.lang.reflect.Modifier
import java.util.concurrent.CancellationException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/**
 * 某个符号在当前宿主上用不了（没适配、没找到、签名对不上）。[absent] 为 true 时是这个版本本来就没有（[SymbolTable.absent]），
 * 不是适配失败：界面上应显示“这个版本没有”，不该报错。
 */
class SymbolUnavailable(val symbolId: String, reason: String, val absent: Boolean = false) : Exception("$symbolId: $reason")

/**
 * 宿主进程里把符号表变成反射对象：按表里的位置用宿主的 ClassLoader（及热挂载的补丁/插件 ClassLoader 链）加载，
 * 核对返回值 / 字段类型，结果缓存。不扫描 dex；表里缺的、加载不到的符号只让用到它的地方失败（[SymbolUnavailable]），其余照常。
 *
 * 表和按它查出来的结果放在一起、整体替换：本机适配在宿主运行中完成时 [replace] 成新表（热适配），
 * 正在用旧表查找的线程不会把旧结果写进新缓存。
 *
 * v0.17.0 增强：
 * - 多 `ClassLoader` 优先级链（[attachClassLoader]）：支持 Tinker 热修复补丁高优先级前置、插件低优先级后置；
 * - 热叠加动态 DEX 符号表（[mergeOverlay] / [removeOverlay] / [mergeOverlayWithTransaction]），与 [BindingTransaction] 协同增量重绑；
 * - 补齐 [AliasSymbol] 的 `clazz`/`method`/`field` 与 `*OrNull` 重载、`clazzOrNull`/`fieldOrNull`、`$id` 类型名解析回调（[resolveTypeName]）
 *   以及内置线程局部 [MissRecorder]（[recordMisses]），免除下游手写 `ThreadLocal`。
 */
class SymbolLinker(
    table: SymbolTable?,
    private val loader: ClassLoader,
    /** 没有表时的说明（给界面看），例如“此版本未适配”。 */
    private val unsupported: String = "此版本未适配",
    private val log: (String) -> Unit = {},
    /**
     * 哪些符号可以用推测的位置（[SymbolTable.guesses]）。默认都不用；用的话必须保证这些点在观察模式下验证过才真正起作用
     * （例如只允许有契约的方法符号，Hook 由 ContractMonitor 把关）。
     */
    private val useGuess: (String) -> Boolean = { false },
) {
    /** 线程局部可选符号缺失记录器，便于功能安装阶段自动采集落空的符号 ID 并在换表时精准重装。 */
    class MissRecorder {
        private val missed = LinkedHashSet<String>()

        fun record(symbolId: String) {
            val _ = missed.add(symbolId)
        }

        fun snapshot(): Set<String> = missed.toSet()
    }

    /** 一次 [recordMisses] 调用的结果与期间记录到的缺失符号 ID 集合。 */
    data class MissCapture<T>(val value: T, val missedIds: Set<String>)

    private class LoaderEntry(
        val id: Long,
        val loader: ClassLoader,
        val tag: String,
        val priority: Int,
    )

    private class State(
        @Volatile var table: SymbolTable?,
        val loaders: List<LoaderEntry>,
        val cache: ConcurrentHashMap<String, Result<Any>> = ConcurrentHashMap(),
        val ids: ConcurrentHashMap<Any, String> = ConcurrentHashMap(),
    ) {
        val absent: Set<String> = table?.absent?.toHashSet().orEmpty()
    }

    private val loaderSeq = AtomicLong(1L)
    private val primaryEntry = LoaderEntry(0L, loader, "primary", 0)
    private var loaderChain: List<LoaderEntry> = listOf(primaryEntry)
    private val extraLoaders = ArrayList<LoaderEntry>()

    private var baseTable: SymbolTable? = table
    private val overlays = LinkedHashMap<String, SymbolTable>()

    @Volatile
    private var state = State(table, loaderChain)
    private val pinned = ThreadLocal<State?>()
    private val reads = ThreadLocal<MutableSet<String>?>()
    private val missRecorder = ThreadLocal<MissRecorder?>()

    data class ReadSet<T>(val value: T, val ids: Set<String>)

    /** 一次 Hook 里的多次读取绑定同一份表；进行中的旧调用不会读到新旧混合数据。 */
    fun <T> withSnapshot(block: () -> T): T {
        val previous = pinned.get()
        pinned.set(state)
        return try {
            block()
        } finally {
            if (previous == null) pinned.remove() else pinned.set(previous)
        }
    }

    /** 安装必须读当前全局表，不能继承触发换表的旧 Hook 快照。 */
    fun <T> captureReads(block: () -> T): ReadSet<T> {
        val previous = reads.get()
        val previousPin = pinned.get()
        val ids = LinkedHashSet<String>()
        reads.set(ids)
        pinned.set(state)
        return try {
            ReadSet(block(), ids.toSet())
        } finally {
            previous?.addAll(ids)
            if (previous == null) reads.remove() else reads.set(previous)
            if (previousPin == null) pinned.remove() else pinned.set(previousPin)
        }
    }

    /**
     * 在当前线程作用域内开启内置 [MissRecorder]，自动采集期间查找失败（抛出 [SymbolUnavailable] 或 `*OrNull` 返回 null）
     * 的符号 ID；支持嵌套调用，子作用域记录的缺失会自动汇入外层记录器。
     */
    fun <T> recordMisses(block: () -> T): MissCapture<T> {
        val previous = missRecorder.get()
        val current = MissRecorder()
        missRecorder.set(current)
        return try {
            MissCapture(block(), current.snapshot())
        } finally {
            val captured = current.snapshot()
            if (previous != null) {
                captured.forEach(previous::record)
                missRecorder.set(previous)
            } else {
                missRecorder.remove()
            }
        }
    }

    /** 获取当前线程激活的 [MissRecorder]（未开启时返回 null）。 */
    fun currentMissRecorder(): MissRecorder? = missRecorder.get()

    val table: SymbolTable? get() = (pinned.get() ?: state).table
    val supported: Boolean get() = table != null

    /**
     * 热挂载额外的 [ClassLoader]（如 Tinker 补丁 loader 设正优先级 `priority > 0` 前置于宿主主 loader；
     * 插件 / Feature Split loader 设负优先级 `priority < 0` 后置于主 loader）。
     * 返回 [AutoCloseable] 句柄，关闭后自动卸载并刷新当前反射缓存。
     */
    fun attachClassLoader(loader: ClassLoader, tag: String = "", priority: Int = 0): AutoCloseable {
        val entry = LoaderEntry(loaderSeq.getAndIncrement(), loader, tag, priority)
        synchronized(this) {
            val _ = extraLoaders.add(entry)
            rebuildLoaderChainLocked()
            // 挂载新 ClassLoader 后连同不可变加载器链一起发布新快照，确保同一次反射解析不混用不同加载器世代
            state = State(state.table, loaderChain)
        }
        val closed = AtomicBoolean(false)
        return AutoCloseable {
            if (closed.compareAndSet(false, true)) {
                synchronized(this) {
                    val _ = extraLoaders.removeIf { it.id == entry.id }
                    rebuildLoaderChainLocked()
                    state = State(state.table, loaderChain)
                }
            }
        }
    }

    /** 返回当前已挂载的扩展 ClassLoader 标签列表（按实际查找优先级排序，不含主 loader）。 */
    @Synchronized
    fun attachedClassLoaderTags(): List<String> = loaderChain.filter { it.id != 0L }.map { it.tag }

    private fun rebuildLoaderChainLocked() {
        val combined = ArrayList<LoaderEntry>(extraLoaders.size + 1)
        combined.add(primaryEntry)
        combined.addAll(extraLoaders)
        combined.sortWith(compareByDescending<LoaderEntry> { it.priority }.thenBy { it.id })
        loaderChain = combined.toList()
    }

    /** 换成新表（热适配）：连同按旧表查过的结果一起换掉。 */
    @Synchronized
    fun replace(newTable: SymbolTable?) {
        replace(newTable, preserveOverlays = false)
    }

    /** 换成新基础表；当 [preserveOverlays] 为 true 时在基础表上重新叠加既有动态 Overlay。 */
    @Synchronized
    fun replace(newTable: SymbolTable?, preserveOverlays: Boolean) {
        baseTable = newTable
        if (!preserveOverlays) {
            overlays.clear()
            state = State(newTable, loaderChain)
        } else {
            state = State(composeEffectiveTableLocked(), loaderChain)
        }
    }

    /**
     * 以叠加层（Overlay）方式热合并动态 DEX / 热修复补丁符号表 [overlay]，并标记为 [tag]；
     * 不会破坏基础 APK 主符号表，返回合并后的当前生效符号表。
     */
    @Synchronized
    fun mergeOverlay(overlay: SymbolTable, tag: String): SymbolTable {
        require(tag.isNotBlank()) { "overlay tag 不能为空" }
        overlays[tag] = overlay
        val merged = requireNotNull(composeEffectiveTableLocked()) { "合并 Overlay 后符号表为空" }
        state = State(merged, loaderChain)
        return merged
    }

    /** 移除名为 [tag] 的叠加层并返回更新后的生效表。 */
    @Synchronized
    fun removeOverlay(tag: String): SymbolTable? {
        if (overlays.remove(tag) == null) return state.table
        val effective = composeEffectiveTableLocked()
        state = State(effective, loaderChain)
        return effective
    }

    /** 返回当前已挂载的全部叠加层标签。 */
    @Synchronized
    fun activeOverlays(): Set<String> = overlays.keys.toSet()

    /**
     * 结合 [BindingTransaction] 执行叠加层热合并与增量重绑：仅卸载并重装目标发生变化的受影响功能节点；
     * 若新绑定安装失败则自动回滚叠加层与旧表。
     */
    fun mergeOverlayWithTransaction(
        overlay: SymbolTable,
        tag: String,
        nodes: List<BindingTransaction.Node>,
        pause: (Boolean) -> Unit = {},
    ): BindingTransaction.Result {
        require(tag.isNotBlank()) { "overlay tag 不能为空" }
        val (previousEffective, previousOverlay, candidate) = synchronized(this) {
            val prevEffective = state.table
            val prevOverlay = overlays[tag]
            overlays[tag] = overlay
            val merged = requireNotNull(composeEffectiveTableLocked()) { "合并 Overlay 后符号表为空" }
            // 先恢复原状，交由 BindingTransaction 的 replace 回调原子切换或回滚
            if (prevOverlay == null) {
                val _ = overlays.remove(tag)
            } else {
                overlays[tag] = prevOverlay
            }
            Triple(prevEffective, prevOverlay, merged)
        }
        return BindingTransaction.apply(
            old = previousEffective,
            next = candidate,
            nodes = nodes,
            replace = { targetTable ->
                synchronized(this) {
                    if (targetTable === candidate) {
                        overlays[tag] = overlay
                        state = State(candidate, loaderChain)
                    } else {
                        if (previousOverlay == null) {
                            val _ = overlays.remove(tag)
                        } else {
                            overlays[tag] = previousOverlay
                        }
                        state = State(targetTable, loaderChain)
                    }
                }
            },
            pause = pause,
        )
    }

    private fun composeEffectiveTableLocked(): SymbolTable? {
        val base = baseTable
        if (overlays.isEmpty()) return base
        val anchor = base ?: overlays.values.first()
        val entries = LinkedHashMap<String, Resolved>(anchor.entries)
        val missing = LinkedHashMap<String, String>(anchor.missing)
        val absent = LinkedHashSet<String>(anchor.absent)
        val notApplicable = LinkedHashSet<String>(anchor.notApplicable)
        val guesses = LinkedHashMap<String, SymbolTable.Guessed>(anchor.guesses)
        val multiEntries = LinkedHashMap<String, List<Resolved>>(anchor.multiEntries)
        val dexProofs = LinkedHashMap<String, io.github.wzgrx.dexadapt.DexProof>(anchor.dexProofs)
        val scores = LinkedHashMap<String, Double>(anchor.confidenceScores)
        val deoptCallers = LinkedHashMap<String, List<String>>(anchor.deoptimizeCallers)

        val iter = if (base == null) overlays.values.drop(1) else overlays.values
        for (layer in iter) {
            for ((id, resolved) in layer.entries) {
                entries[id] = resolved
                val _ = missing.remove(id)
                val _ = absent.remove(id)
                val _ = notApplicable.remove(id)
            }
            for ((id, reason) in layer.missing) {
                if (id !in entries) missing[id] = reason
            }
            for (id in layer.absent) {
                if (id !in entries) {
                    absent += id
                }
            }
            for (id in layer.notApplicable) {
                if (id !in entries && id !in multiEntries) {
                    notApplicable += id
                }
            }
            guesses.putAll(layer.guesses)
            for ((id, list) in layer.multiEntries) {
                multiEntries[id] = list
                val _ = missing.remove(id)
                val _ = absent.remove(id)
                val _ = notApplicable.remove(id)
            }
            dexProofs.putAll(layer.dexProofs)
            scores.putAll(layer.confidenceScores)
            deoptCallers.putAll(layer.deoptimizeCallers)
        }
        return anchor.copy(
            entries = entries,
            missing = missing,
            absent = absent.toList(),
            notApplicable = notApplicable.toSet(),
            guesses = guesses,
            multiEntries = multiEntries,
            dexProofs = dexProofs,
            confidenceScores = scores,
            deoptimizeCallers = deoptCallers,
        )
    }

    /** 只允许同一内容的交付元数据更新；身份、目录和目标变化必须走正常替换；Overlay 生效期间同步更新锚点避免重组回退。 */
    @Synchronized
    fun updateDelivery(expected: SymbolTable, delivered: SymbolTable): Boolean {
        val old = state
        if (old.table !== expected || expected.versionCode != delivered.versionCode ||
            expected.packageName != delivered.packageName || expected.dexSha256 != delivered.dexSha256 ||
            expected.isStagedPartial != delivered.isStagedPartial || expected.entries != delivered.entries ||
            expected.multiEntries != delivered.multiEntries ||
            expected.missing != delivered.missing || expected.absent != delivered.absent || expected.guesses != delivered.guesses ||
            expected.catalog.isNotEmpty() && expected.catalog != delivered.catalog
        ) return false
        syncAnchorMetadataLocked { anchor ->
            anchor.copy(
                catalog = delivered.catalog,
                generator = delivered.generator,
                generatedAt = delivered.generatedAt,
                module = delivered.module,
                apk = delivered.apk,
                seconds = delivered.seconds,
                reason = delivered.reason,
                recoveryToken = delivered.recoveryToken,
            )
        }
        old.table = delivered
        return true
    }

    /** 只改当前表的交付令牌；解析对象和进行中的读取快照保持有效，Overlay 重组时保留最新令牌。 */
    @Synchronized
    fun updateRecoveryToken(expected: SymbolTable, token: String): Boolean {
        val old = state
        if (old.table !== expected) return false
        val updated = expected.copy(recoveryToken = token)
        syncAnchorMetadataLocked { anchor -> anchor.copy(recoveryToken = token) }
        old.table = updated
        return true
    }

    private fun syncAnchorMetadataLocked(transform: (SymbolTable) -> SymbolTable) {
        val base = baseTable
        if (base != null) {
            baseTable = transform(base)
        } else if (overlays.isNotEmpty()) {
            val firstKey = overlays.keys.first()
            overlays[firstKey]?.let { overlays[firstKey] = transform(it) }
        }
    }

    fun clazz(symbol: ClassSymbol): Class<*> = lookup(symbol) { r: Resolved.Class, chain -> load(r.name, chain) } as Class<*>

    /** 支持指向类符号的 [AliasSymbol]。 */
    fun clazz(symbol: AliasSymbol): Class<*> {
        val target = symbol.canonicalTarget()
            ?: throw SymbolUnavailable(symbol.id, "cyclic alias").also { missRecorder.get()?.record(symbol.id) }
        if (target !is ClassSymbol) {
            missRecorder.get()?.record(symbol.id)
            throw SymbolUnavailable(symbol.id, "alias target ${target.id} is not a class")
        }
        return lookupAlias(symbol, target) { r: Resolved.Class, chain -> load(r.name, chain) } as Class<*>
    }

    fun method(symbol: MethodSymbol): Executable = lookup(symbol) { r: Resolved.Method, chain -> buildExecutable(r, chain) } as Executable

    /** 支持指向方法符号的 [AliasSymbol]。 */
    fun method(symbol: AliasSymbol): Executable {
        val target = symbol.canonicalTarget()
            ?: throw SymbolUnavailable(symbol.id, "cyclic alias").also { missRecorder.get()?.record(symbol.id) }
        if (target !is MethodSymbol) {
            missRecorder.get()?.record(symbol.id)
            throw SymbolUnavailable(symbol.id, "alias target ${target.id} is not a method")
        }
        return lookupAlias(symbol, target) { r: Resolved.Method, chain -> buildExecutable(r, chain) } as Executable
    }

    fun field(symbol: FieldSymbol): Field = lookup(symbol) { r: Resolved.Field, chain -> buildField(r, chain) } as Field

    /** 支持指向字段符号的 [AliasSymbol]。 */
    fun field(symbol: AliasSymbol): Field {
        val target = symbol.canonicalTarget()
            ?: throw SymbolUnavailable(symbol.id, "cyclic alias").also { missRecorder.get()?.record(symbol.id) }
        if (target !is FieldSymbol) {
            missRecorder.get()?.record(symbol.id)
            throw SymbolUnavailable(symbol.id, "alias target ${target.id} is not a field")
        }
        return lookupAlias(symbol, target) { r: Resolved.Field, chain -> buildField(r, chain) } as Field
    }

    private fun buildExecutable(r: Resolved.Method, chain: List<LoaderEntry>): Executable {
        val owner = load(r.owner, chain)
        val params = r.params.map { load(it, chain) }.toTypedArray()
        return if (r.isConstructor) {
            owner.getDeclaredConstructor(*params)
        } else {
            owner.getDeclaredMethod(r.name, *params).also { m ->
                check(m.returnType == load(r.returns, chain)) { "return type changed: ${m.returnType.name}" }
            }
        }.apply { isAccessible = true }
    }

    private fun buildField(r: Resolved.Field, chain: List<LoaderEntry>): Field =
        load(r.owner, chain).getDeclaredField(r.name).apply { isAccessible = true }.also { f ->
            check(f.type == load(r.type, chain)) { "field type changed: ${f.type.name}" }
        }

    /**
     * 多签名访问器：先以当前表链接一次，再按实际 JVM 签名验证和调用。
     * 精确验证基本类型的装箱类型，不做数值转换；只解包实际宿主调用抛出的异常。
     */
    fun invokeChecked(symbol: MethodSymbol, receiver: Any?, args: Array<out Any?>): Any? =
        invokeExecutableChecked(symbol.id, method(symbol), receiver, args)

    /** 面向指向方法的 [AliasSymbol] 的多签名检查调用。 */
    fun invokeChecked(symbol: AliasSymbol, receiver: Any?, args: Array<out Any?>): Any? =
        invokeExecutableChecked(symbol.id, method(symbol), receiver, args)

    private fun invokeExecutableChecked(symbolId: String, target: Executable, receiver: Any?, args: Array<out Any?>): Any? {
        val params = target.parameterTypes
        fun requireArgument(ok: Boolean, reason: () -> String) {
            require(ok) {
                val name = if (target is Constructor<*>) "<init>" else target.name
                val descriptor = target.declaringClass.name + "#" + name +
                    params.joinToString(prefix = "(", postfix = ")") { it.typeName }
                "$symbolId → $descriptor：${reason()}"
            }
        }
        val staticOrConstructor = target is Constructor<*> || Modifier.isStatic(target.modifiers)
        requireArgument(if (staticOrConstructor) receiver == null else target.declaringClass.isInstance(receiver)) {
            if (staticOrConstructor) "接收者应为 null" else "接收者应为 ${target.declaringClass.name}"
        }
        requireArgument(params.size == args.size) { "需要 ${params.size} 个参数，收到 ${args.size} 个" }
        for (i in params.indices) {
            val type = params[i]
            val arg = args[i]
            val compatible = if (arg == null) !type.isPrimitive else (BOXED[type] ?: type).isInstance(arg)
            requireArgument(compatible) { "参数 ${i + 1} 需要 ${type.typeName}，收到 ${arg?.javaClass?.name ?: "null"}" }
        }
        return try {
            when (target) {
                is Constructor<*> -> target.newInstance(*args)
                is Method -> target.invoke(receiver, *args)
            }
        } catch (e: java.lang.reflect.InvocationTargetException) {
            throw e.targetException
        }
    }

    /** [symbol] 是这个版本本来就没有的（[SymbolTable.absent]），不是没适配上；别名自动穿透核对目标符号。 */
    fun absent(symbol: Symbol): Boolean {
        val s = pinned.get() ?: state
        if (symbol.id in s.absent) return true
        if (symbol is AliasSymbol) {
            val targetId = symbol.canonicalTarget()?.id ?: return false
            if (symbol.id !in s.table?.entries.orEmpty() && targetId in s.absent) return true
        }
        return false
    }

    fun clazzOrNull(symbol: ClassSymbol): Class<*>? = safeOrNull { clazz(symbol) }
    fun clazzOrNull(symbol: AliasSymbol): Class<*>? = safeOrNull { clazz(symbol) }

    fun methodOrNull(symbol: MethodSymbol): Executable? = safeOrNull { method(symbol) }
    fun methodOrNull(symbol: AliasSymbol): Executable? = safeOrNull { method(symbol) }

    fun fieldOrNull(symbol: FieldSymbol): Field? = safeOrNull { field(symbol) }
    fun fieldOrNull(symbol: AliasSymbol): Field? = safeOrNull { field(symbol) }

    /**
     * 面向 [ContractMonitor] 的 `$id` 与普通 JVM 类型名统一解析回调：
     * - 传入 `"$feed.item"` 或 `"$feed.item[]"` 时从当前快照符号表解析对应的 [Class]；
     * - 传入普通 JVM 类型名（如 `"java.lang.String"`、`"int[]"`）时经多 `ClassLoader` 链加载；
     * - 解析失败返回 null（绝不吞噬 VM 错误或取消异常）。
     */
    fun resolveTypeName(spec: String): Class<*>? {
        if (spec.isBlank()) return null
        if (spec.startsWith("$")) {
            var base = spec.removePrefix("$")
            var dims = 0
            while (base.endsWith("[]")) {
                dims++
                base = base.removeSuffix("[]")
            }
            val baseClass = resolveClassById(base) ?: return null
            var cur: Class<*> = baseClass
            repeat(dims) {
                cur = java.lang.reflect.Array.newInstance(cur, 0).javaClass
            }
            return cur
        }
        val s = pinned.get() ?: state
        return safeOrNull { load(spec, s.loaders) }
    }

    /** 按符号 ID 直接从当前快照表中解析类对象（支持 `Resolved.Class`）；找不到返回 null。 */
    fun resolveClassById(symbolId: String): Class<*>? {
        reads.get()?.add(symbolId)
        val s = pinned.get() ?: state
        val t = s.table ?: return null
        val entry = t.entries[symbolId] as? Resolved.Class
            ?: (t.guesses[symbolId]?.takeIf { useGuess(symbolId) }?.at as? Resolved.Class)
            ?: return null
        return safeOrNull { load(entry.name, s.loaders) }
    }

    /** [member]（[clazz]、[method]、[field] 查出来的对象）是哪个符号；不是按表查出来的返回 null。 */
    fun idOf(member: Any): String? = (pinned.get() ?: state).ids[member]

    fun available(symbol: Symbol): Boolean = safeOrNull {
        when (symbol) {
            is ClassSymbol -> clazz(symbol)
            is MethodSymbol -> method(symbol)
            is FieldSymbol -> field(symbol)
            is AliasSymbol -> {
                val target = symbol.canonicalTarget() ?: throw SymbolUnavailable(symbol.id, "cyclic alias")
                when (target) {
                    is ClassSymbol -> clazz(symbol)
                    is MethodSymbol -> method(symbol)
                    is FieldSymbol -> field(symbol)
                    is AliasSymbol -> error("unreachable")
                }
            }
        }
    } != null

    /** [symbol] 用不了的原因；能用时为 null。 */
    fun problem(symbol: Symbol): String? {
        val s = pinned.get() ?: state
        return if (available(symbol)) null else s.cache[symbol.id]?.exceptionOrNull()?.message
            ?: s.table?.missing?.get(symbol.id) ?: unsupported
    }

    private inline fun <T> safeOrNull(block: () -> T): T? = try {
        block()
    } catch (e: CancellationException) {
        throw e
    } catch (e: VirtualMachineError) {
        throw e
    } catch (_: Exception) {
        null
    } catch (_: LinkageError) {
        null
    }

    @Suppress("UNCHECKED_CAST")
    private fun <R : Resolved> lookup(symbol: Symbol, build: (R, List<LoaderEntry>) -> Any): Any {
        reads.get()?.add(symbol.id)
        val s = pinned.get() ?: state // 整个查找只用这一份表、加载器链与缓存
        val result = s.cache.getOrPut(symbol.id) {
            resolveAndCache(symbol.id, fallbackId = null, s = s, build = build)
        }
        if (result.isFailure) {
            missRecorder.get()?.record(symbol.id)
        }
        return result.getOrThrow()
    }

    @Suppress("UNCHECKED_CAST")
    private fun <R : Resolved> lookupAlias(alias: AliasSymbol, target: Symbol, build: (R, List<LoaderEntry>) -> Any): Any {
        reads.get()?.let {
            it.add(alias.id)
            it.add(target.id)
        }
        val s = pinned.get() ?: state
        val result = s.cache.getOrPut(alias.id) {
            resolveAndCache(alias.id, fallbackId = target.id, s = s, build = build)
        }
        if (result.isFailure) {
            missRecorder.get()?.record(alias.id)
        }
        return result.getOrThrow()
    }

    @Suppress("UNCHECKED_CAST")
    private fun <R : Resolved> resolveAndCache(
        symbolId: String,
        fallbackId: String?,
        s: State,
        build: (R, List<LoaderEntry>) -> Any,
    ): Result<Any> = try {
        val t = s.table ?: throw SymbolUnavailable(symbolId, unsupported)
        if (symbolId in s.absent || (fallbackId != null && symbolId !in t.entries && fallbackId in s.absent)) {
            throw SymbolUnavailable(symbolId, "这个版本没有", absent = true)
        }
        val entry = t.entries[symbolId]
            ?: fallbackId?.let { t.entries[it] }
            ?: t.guesses[symbolId]?.takeIf { useGuess(symbolId) }?.at?.also {
                log("symbol $symbolId uses a guessed location: ${t.guesses[symbolId]?.how}")
            }
            ?: fallbackId?.let { fid ->
                t.guesses[fid]?.takeIf { useGuess(symbolId) || useGuess(fid) }?.at?.also {
                    log("symbol $symbolId uses a guessed location: ${t.guesses[fid]?.how}")
                }
            }
            ?: throw SymbolUnavailable(
                symbolId,
                (t.missing[symbolId] ?: fallbackId?.let { t.missing[it] })?.let { "未找到（$it）" } ?: "符号表中没有",
            )
        val built = build(entry as R, s.loaders)
        s.ids[built] = symbolId
        Result.success(built)
    } catch (e: CancellationException) {
        throw e
    } catch (e: VirtualMachineError) {
        throw e
    } catch (e: Exception) {
        log("symbol $symbolId unavailable: ${e.message}")
        Result.failure(e)
    } catch (e: LinkageError) {
        log("symbol $symbolId unavailable: ${e.message}")
        Result.failure(e)
    }

    /**
     * 按方法签名（`owner#name(p1,p2)ret`）沿当前快照多 `ClassLoader` 优先级链解析对应的 `Method` 或 `Constructor`；
     * 解析失败返回 null（供 ART 15–17 `deoptimizeCallers` 等运行时辅助能力复用）。
     */
    fun resolveExecutableOrNull(signature: String): Executable? {
        val hash = signature.indexOf('#')
        val open = signature.indexOf('(', hash + 1)
        val close = signature.indexOf(')', open + 1)
        if (hash <= 0 || open <= hash + 1 || close < open) return null
        val ownerName = signature.substring(0, hash)
        val methodName = signature.substring(hash + 1, open)
        if (methodName == "<clinit>") return null
        val paramsPart = signature.substring(open + 1, close)
        val paramNames = if (paramsPart.isEmpty()) emptyList() else paramsPart.split(',')
        val retName = signature.substring(close + 1)
        val chain = (pinned.get() ?: state).loaders
        return try {
            val owner = load(ownerName, chain)
            val paramClasses = paramNames.map { load(it, chain) }.toTypedArray()
            if (methodName == "<init>") {
                owner.getDeclaredConstructor(*paramClasses)
            } else {
                val m = owner.getDeclaredMethod(methodName, *paramClasses)
                if (retName.isNotEmpty() && m.returnType != load(retName, chain)) return null
                m
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: VirtualMachineError) {
            throw e
        } catch (_: Throwable) {
            null
        }
    }

    private fun load(name: String, chain: List<LoaderEntry>): Class<*> {
        PRIMITIVES[name]?.let { return it }
        if (name.endsWith("[]")) return java.lang.reflect.Array.newInstance(load(name.removeSuffix("[]"), chain), 0).javaClass
        var lastError: Throwable? = null
        for (entry in chain) {
            try {
                return Class.forName(name, false, entry.loader)
            } catch (e: ClassNotFoundException) {
                lastError = e
            } catch (e: NoClassDefFoundError) {
                lastError = e
            }
        }
        if (lastError != null) throw lastError
        throw ClassNotFoundException(name)
    }

    private companion object {
        val BOXED = mapOf(
            Boolean::class.javaPrimitiveType to Boolean::class.javaObjectType,
            Byte::class.javaPrimitiveType to Byte::class.javaObjectType,
            Short::class.javaPrimitiveType to Short::class.javaObjectType,
            Char::class.javaPrimitiveType to Char::class.javaObjectType,
            Int::class.javaPrimitiveType to Int::class.javaObjectType,
            Long::class.javaPrimitiveType to Long::class.javaObjectType,
            Float::class.javaPrimitiveType to Float::class.javaObjectType,
            Double::class.javaPrimitiveType to Double::class.javaObjectType,
        )

        val PRIMITIVES = mapOf(
            "void" to Void.TYPE, "boolean" to java.lang.Boolean.TYPE, "byte" to java.lang.Byte.TYPE,
            "short" to java.lang.Short.TYPE, "char" to Character.TYPE, "int" to Integer.TYPE,
            "long" to java.lang.Long.TYPE, "float" to java.lang.Float.TYPE, "double" to java.lang.Double.TYPE,
        )
    }
}
