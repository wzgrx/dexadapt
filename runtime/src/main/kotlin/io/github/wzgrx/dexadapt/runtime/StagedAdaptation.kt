package io.github.wzgrx.dexadapt.runtime

import io.github.wzgrx.dexadapt.Catalog
import io.github.wzgrx.dexadapt.ScanTiming
import io.github.wzgrx.dexadapt.Symbol
import io.github.wzgrx.dexadapt.SymbolTable
import io.github.wzgrx.dexadapt.resolve.SymbolGraph
import io.github.wzgrx.dexadapt.resolve.SymbolResolver
import io.github.wzgrx.dexadapt.resolve.SymbolSource
import io.github.wzgrx.dexadapt.resolve.forBuild

/** 分阶段规划与解析共用一个源；已启用、可热安装功能及其传递依赖（含耦合组与联合组闭包）先解析。 */
object StagedAdaptation {
    /**
     * 基于完整 [Catalog] 规划分阶段解析列表：对 [priority] 中的符号求关于依赖图（[SymbolGraph.dependencies]）、
     * 耦合原子组（[Catalog.coupledGroups]）与联合求解组（[Catalog.jointGroups]）的传递闭包作为第一阶段，
     * 避免阶段 1 因耦合组或联合组被撕裂而误触发回滚或求解失败。
     */
    fun plan(catalog: Catalog, priority: Set<String>): List<List<Symbol>> {
        val problems = catalog.problems()
        require(problems.isEmpty()) { problems.joinToString("\n") }
        val byId = catalog.symbols.associateBy { it.id }
        val multiById = catalog.multiSymbols.associateBy { it.id }
        val coupledIndex = HashMap<String, MutableList<List<String>>>()
        for (cg in catalog.coupledGroups) {
            for (memberId in cg.symbolIds) {
                coupledIndex.getOrPut(memberId) { ArrayList() } += cg.symbolIds
            }
        }
        val jointIndex = HashMap<String, MutableList<List<String>>>()
        for (jg in catalog.jointGroups) {
            val memberIds = jg.members.map { it.id }
            for (memberId in memberIds) {
                jointIndex.getOrPut(memberId) { ArrayList() } += memberIds
            }
        }

        val closure = LinkedHashSet<String>()
        val queue = ArrayDeque<String>()
        fun enqueue(id: String) {
            if (id in byId) {
                if (closure.add(id)) queue.addLast(id)
            } else {
                val ms = requireNotNull(multiById[id]) { "功能引用了未知符号：$id" }
                for ((_, dep) in SymbolGraph.dependencies(ms)) {
                    val depId = requireNotNull(dep).id
                    if (closure.add(depId)) queue.addLast(depId)
                }
            }
        }
        for (id in priority) enqueue(id)
        while (queue.isNotEmpty()) {
            val curId = queue.removeFirst()
            val sym = byId[curId] ?: continue
            for ((_, dep) in SymbolGraph.dependencies(sym)) {
                val depId = requireNotNull(dep).id
                if (depId in byId && closure.add(depId)) queue.addLast(depId)
            }
            for (groupIds in coupledIndex[curId].orEmpty()) {
                for (peerId in groupIds) {
                    if (peerId in byId && closure.add(peerId)) queue.addLast(peerId)
                }
            }
            for (groupIds in jointIndex[curId].orEmpty()) {
                for (peerId in groupIds) {
                    if (peerId in byId && closure.add(peerId)) queue.addLast(peerId)
                }
            }
        }

        val first = catalog.symbols.filter { it.id in closure }
        val remaining = catalog.symbols.filter { it.id !in closure }
        return listOf(first, remaining).filter { it.isNotEmpty() }
    }

    /**
     * 基于完整 [Catalog] 以符号 ID 集合规划分阶段批次（DA20-10）：
     * 统一纳入普通单目标符号、多命中符号（[Catalog.multiSymbols]）、前置依赖、耦合原子组与联合求解组闭包。
     */
    fun planIds(
        catalog: Catalog,
        priorityIds: Set<String>,
    ): List<Set<String>> {
        val problems = catalog.problems()
        require(problems.isEmpty()) { problems.joinToString("\n") }
        val allIds = LinkedHashSet<String>(catalog.symbols.size + catalog.multiSymbols.size)
        val byId = HashMap<String, Symbol>(catalog.symbols.size)
        for (s in catalog.symbols) {
            allIds.add(s.id)
            byId[s.id] = s
        }
        val multiById = HashMap<String, io.github.wzgrx.dexadapt.MultiSymbol>(catalog.multiSymbols.size)
        for (ms in catalog.multiSymbols) {
            allIds.add(ms.id)
            multiById[ms.id] = ms
        }
        if (allIds.isEmpty()) return emptyList()
        if (priorityIds.isEmpty()) return listOf(allIds)

        val coupledIndex = HashMap<String, MutableList<List<String>>>()
        for (cg in catalog.coupledGroups) {
            for (memberId in cg.symbolIds) {
                coupledIndex.getOrPut(memberId) { ArrayList() } += cg.symbolIds
            }
        }
        val jointIndex = HashMap<String, MutableList<List<String>>>()
        for (jg in catalog.jointGroups) {
            val memberIds = jg.members.map { it.id }
            for (memberId in memberIds) {
                jointIndex.getOrPut(memberId) { ArrayList() } += memberIds
            }
        }

        val closure = LinkedHashSet<String>()
        val queue = ArrayDeque<String>()
        fun enqueue(id: String) {
            require(id in allIds) { "功能引用了未知符号：$id" }
            if (closure.add(id)) queue.addLast(id)
        }
        for (id in priorityIds) enqueue(id)
        while (queue.isNotEmpty()) {
            val curId = queue.removeFirst()
            val sym = byId[curId]
            if (sym != null) {
                for ((_, dep) in SymbolGraph.dependencies(sym)) {
                    val depId = requireNotNull(dep).id
                    if (depId in allIds && closure.add(depId)) queue.addLast(depId)
                }
            } else {
                val ms = multiById[curId]
                if (ms != null) {
                    for ((_, dep) in SymbolGraph.dependencies(ms)) {
                        val depId = requireNotNull(dep).id
                        if (depId in allIds && closure.add(depId)) queue.addLast(depId)
                    }
                }
            }
            for (groupIds in coupledIndex[curId].orEmpty()) {
                for (peerId in groupIds) {
                    if (peerId in allIds && closure.add(peerId)) queue.addLast(peerId)
                }
            }
            for (groupIds in jointIndex[curId].orEmpty()) {
                for (peerId in groupIds) {
                    if (peerId in allIds && closure.add(peerId)) queue.addLast(peerId)
                }
            }
        }

        val first = allIds.filterTo(LinkedHashSet()) { it in closure }
        val rest = allIds.filterTo(LinkedHashSet()) { it !in closure }
        return listOf(first, rest).filter { it.isNotEmpty() }
    }

    /** 面向纯单目标符号列表的既有分阶段入口（100% 向后兼容）。 */
    fun scan(
        request: UpgradeCoordinator.Request,
        source: SymbolSource,
        symbols: List<Symbol>,
        checkpoint: UpgradeCoordinator.Checkpoint,
        onPartial: (SymbolTable) -> Unit,
        verifiedBuild: String? = null,
        timing: ScanTiming = ScanTiming.NONE,
        finish: (SymbolResolver, SymbolTable) -> SymbolTable = { _, table -> table },
    ): SymbolTable {
        require(source.dexSha256 == request.identity.dexSha256) { "解析数据源不匹配已核验的完整 DEX" }
        val problems = SymbolGraph.problems(symbols)
        require(problems.isEmpty()) { problems.joinToString("\n") }
        val byId = symbols.associateBy { it.id }
        require(byId.size == symbols.size)
        val priority = LinkedHashSet<String>()
        fun add(id: String) {
            val s = requireNotNull(byId[id]) { "功能引用了未知符号：$id" }
            if (priority.add(id)) SymbolGraph.dependencies(s).forEach { (_, dep) -> add(requireNotNull(dep).id) }
        }
        require(request.enabled.all { f -> f.symbols.all(byId::containsKey) }) { "已启用功能引用了未知符号" }
        for (feature in request.enabled.filterNot { it.startupOnly }) feature.symbols.forEach(::add)
        val first = symbols.filter { it.id in priority }
        val remaining = symbols.filter { it.id !in priority }
        val stages = listOf(first, remaining).filter { it.isNotEmpty() }
        fun stamp(table: SymbolTable) = table.copy(packageName = request.identity.packageName, catalog = request.catalog, generator = "dexkit")
        checkpoint.check()
        val resolver = SymbolResolver.forBuild(source, request.identity.versionCode, verifiedBuild).withTiming(timing)
        return stamp(finish(resolver, resolver.tableInStages(stages, { table ->
            checkpoint.check()
            onPartial(stamp(table))
        }) { _, _ -> checkpoint.check() }))
    }

    /**
     * 面向完整 [Catalog] 的分阶段适配入口：自动保留耦合原子组、联合求解子图、多命中符号与渠道矩阵，
     * 通过 [plan] 计算阶段 1 闭包防止跨阶段撕裂，并支持自定义 [generator] 与 [channel]。
     */
    fun run(
        request: UpgradeCoordinator.Request,
        source: SymbolSource,
        catalog: Catalog,
        checkpoint: UpgradeCoordinator.Checkpoint,
        onPartial: (SymbolTable) -> Unit,
        verifiedBuild: String? = null,
        channel: String? = null,
        timing: ScanTiming = ScanTiming.NONE,
        generator: String = "dexkit",
        finish: (SymbolResolver, SymbolTable) -> SymbolTable = { _, table -> table },
    ): SymbolTable {
        require(source.dexSha256 == request.identity.dexSha256) { "解析数据源不匹配已核验的完整 DEX" }
        val knownIds = catalog.symbols.mapTo(HashSet()) { it.id } + catalog.multiSymbols.map { it.id }
        require(request.enabled.all { f -> f.symbols.all(knownIds::contains) }) { "已启用功能引用了未知符号" }
        val hotPriority = LinkedHashSet<String>()
        for (feature in request.enabled.filterNot { it.startupOnly }) {
            hotPriority.addAll(feature.symbols)
        }
        val stages = plan(catalog, hotPriority)
        fun stamp(table: SymbolTable) = table.copy(
            packageName = request.identity.packageName,
            catalog = request.catalog,
            generator = generator,
        )
        checkpoint.check()
        val resolver = SymbolResolver.forBuild(source, request.identity.versionCode, verifiedBuild, channel)
            .withTiming(timing)
            .withCoupledGroups(catalog.coupledGroups)
            .withMultiSymbols(catalog.multiSymbols)
            .withJointGroups(catalog.jointGroups)
        return stamp(
            finish(
                resolver,
                resolver.tableInStages(
                    stages = stages,
                    onStage = { table ->
                        checkpoint.check()
                        onPartial(stamp(table))
                    },
                ) { _, _ -> checkpoint.check() },
            ),
        )
    }
}
