package io.github.wzgrx.dexadapt.runtime

import io.github.wzgrx.dexadapt.SymbolTable
import java.util.concurrent.CancellationException

/** 仅描述安装绑定，不包含模块UI；调用方在自己的串行调度中执行。 */
object BindingTransaction {
    /** 事务执行终态：成功提交、干净回滚至旧态、或回滚失败（受影响功能保持停用/暂停）。 */
    enum class Status { APPLIED, ROLLED_BACK, ROLLBACK_FAILED }

    interface Node {
        val id: String
        val installed: Boolean
        val startupOnly: Boolean
        val dependsOn: Set<String>
        val symbols: Set<String>
        fun uninstall()
        /** true也包括按设置关闭或确认不支持后的干净停用；只有安装异常才返回false。 */
        fun install(): Boolean
        fun requireRestart()
    }

    data class Result(val applied: Boolean, val rebound: Set<String> = emptySet(), val restart: Set<String> = emptySet(), val failed: List<String> = emptyList()) {
        // 由事务回滚真实结果直接驱动（不改变数据类主构造器与 JVM ABI）
        internal var rollbackFailedDirect: Boolean = false

        /** 回滚过程是否失败（新节点卸载失败、旧表恢复失败或旧节点重装失败），此时受影响功能保持暂停停用态。 */
        val rollbackFailed: Boolean
            get() = !applied && (rollbackFailedDirect || failed.any(::isRollbackFailureEntry))

        /** 结构化事务终态，便于调用方精准区分干净回滚与回滚失败。 */
        val status: Status
            get() = when {
                applied -> Status.APPLIED
                rollbackFailed -> Status.ROLLBACK_FAILED
                else -> Status.ROLLED_BACK
            }
    }

    internal fun isRollbackFailureEntry(entry: String): Boolean =
        entry.startsWith("uninstall:") ||
            entry.startsWith("restore-table:") ||
            entry.startsWith("restore:") ||
            entry.startsWith("rollback-failed:")

    /** 计算新旧符号表之间的语义变化集合：独立比较正式条目、推测条目、多命中条目、缺席与不适用状态。 */
    fun changed(old: SymbolTable?, next: SymbolTable): Set<String> {
        val ids = LinkedHashSet<String>()
        if (old != null) {
            ids.addAll(old.entries.keys)
            ids.addAll(old.guesses.keys)
            ids.addAll(old.multiEntries.keys)
            ids.addAll(old.absent)
            ids.addAll(old.notApplicable)
        }
        ids.addAll(next.entries.keys)
        ids.addAll(next.guesses.keys)
        ids.addAll(next.multiEntries.keys)
        ids.addAll(next.absent)
        ids.addAll(next.notApplicable)
        val oldAbsent = old?.absent.orEmpty().toHashSet()
        val nextAbsent = next.absent.toHashSet()
        val oldNotApp = old?.notApplicable.orEmpty()
        val nextNotApp = next.notApplicable
        return ids.filterTo(LinkedHashSet()) { id ->
            old?.entries?.get(id) != next.entries[id] ||
                old?.guesses?.get(id) != next.guesses[id] ||
                old?.multiEntries?.get(id) != next.multiEntries[id] ||
                (id in oldAbsent) != (id in nextAbsent) ||
                (id in oldNotApp) != (id in nextNotApp)
        }
    }

    /** 在活动宿主消费阶段表前验证实际代码；跨安装的旧表必须重新绑定到新进程。 */
    fun applyVerified(
        identity: HostCodeIdentity,
        catalog: String,
        old: SymbolTable?,
        next: SymbolTable,
        nodes: List<Node>,
        replace: (SymbolTable?) -> Unit,
        pause: (Boolean) -> Unit,
    ): Result {
        require(identity.matches(next) && next.catalog == catalog) { "热替换的 DEX 或目录身份不匹配" }
        require(old == null || identity.matches(old)) { "旧表不属于正在运行的宿主" }
        return apply(old, next, nodes, replace, pause)
    }

    fun apply(old: SymbolTable?, next: SymbolTable, nodes: List<Node>, replace: (SymbolTable?) -> Unit, pause: (Boolean) -> Unit): Result {
        require(old == null || old.versionCode == next.versionCode) { "热替换不能跨宿主版本" }
        require(old == null || old.packageName.isEmpty() || next.packageName.isEmpty() || old.packageName == next.packageName) { "热替换不能跨宿主包名" }
        val byId = nodes.associateBy { it.id }
        require(byId.size == nodes.size) { "功能编号重复" }
        val ordered = ArrayList<Node>()
        val visiting = HashSet<String>()
        val visited = HashSet<String>()
        fun visit(node: Node) {
            if (node.id in visited) return
            require(visiting.add(node.id)) { "功能依赖成环：${node.id}" }
            node.dependsOn.forEach { byId[it]?.let(::visit) }
            val _ = visiting.remove(node.id)
            visited += node.id
            ordered += node
        }
        nodes.forEach(::visit)
        val live = ordered.filter { it.installed }
        val differences = changed(old, next)
        val affected = live.filterTo(LinkedHashSet()) { n -> n.symbols.any { it in differences } }.mapTo(LinkedHashSet()) { it.id }
        fun expand(ids: MutableSet<String>) {
            do {
                val before = ids.size
                live.filter { n -> n.dependsOn.any { it in ids } }.forEach { ids += it.id }
            } while (ids.size != before)
        }
        expand(affected)
        val restart = live.filter { it.id in affected && it.startupOnly }.mapTo(LinkedHashSet()) { it.id }
        expand(restart)
        val hot = live.filter { it.id in affected && it.id !in restart }
        val failed = ArrayList<String>()
        val uninstalledOld = ArrayList<Node>(hot.size)
        val installedNew = ArrayList<Node>(hot.size)
        var paused = false
        var tableReplaceAttempted = false
        var rollbackBroken = false
        var ambiguousSideEffect = false
        // 默认保持暂停，仅在确认完整提交或彻底干净回滚后才允许在 finally 放行
        var resumeOnExit = false

        fun rollbackAfterFailure(primary: Throwable?): Throwable? {
            var deferredControl: Throwable? = null
            var deferredFatal: Throwable? = null
            var interruptedDuringRollback = false

            fun recordControlError(err: Throwable) {
                if (primary != null) {
                    RollbackFailures.addSuppressedSafe(primary, err)
                } else if (deferredControl == null) {
                    deferredControl = err
                } else {
                    RollbackFailures.addSuppressedSafe(deferredControl, err)
                }
            }

            fun recordFatalError(err: Throwable) {
                if (primary != null) {
                    RollbackFailures.addSuppressedSafe(primary, err)
                } else if (deferredFatal == null) {
                    deferredFatal = err
                } else {
                    RollbackFailures.addSuppressedSafe(deferredFatal, err)
                }
            }

            // 1. 逆序卸载本次新表下实际已经安装过的节点：遇取消/中断/单节点异常不中止剩余清理
            for (node in installedNew.asReversed()) {
                try {
                    node.uninstall()
                } catch (vm: VirtualMachineError) {
                    rollbackBroken = true
                    if (primary != null) RollbackFailures.addSuppressedSafe(vm, primary)
                    throw vm
                } catch (ie: InterruptedException) {
                    rollbackBroken = true
                    interruptedDuringRollback = true
                    Thread.currentThread().interrupt()
                    failed += "uninstall:${node.id}:${ie.javaClass.simpleName}"
                    recordControlError(ie)
                } catch (ce: CancellationException) {
                    rollbackBroken = true
                    failed += "uninstall:${node.id}:${ce.javaClass.simpleName}"
                    recordControlError(ce)
                } catch (e: Exception) {
                    rollbackBroken = true
                    failed += "uninstall:${node.id}:${e.javaClass.simpleName}"
                    if (primary != null) RollbackFailures.addSuppressedSafe(primary, e)
                } catch (t: Throwable) {
                    rollbackBroken = true
                    failed += "uninstall:${node.id}:${t.javaClass.simpleName}"
                    recordFatalError(t)
                }
            }

            // 2. 只要尝试过切表即恢复旧表，确保旧表在可能发生部分副作用时回到确定旧态
            var oldTableActive = !tableReplaceAttempted
            if (tableReplaceAttempted) {
                try {
                    replace(old)
                    oldTableActive = true
                } catch (vm: VirtualMachineError) {
                    rollbackBroken = true
                    if (primary != null) RollbackFailures.addSuppressedSafe(vm, primary)
                    throw vm
                } catch (ie: InterruptedException) {
                    rollbackBroken = true
                    oldTableActive = false
                    interruptedDuringRollback = true
                    Thread.currentThread().interrupt()
                    failed += "restore-table:${ie.javaClass.simpleName}"
                    recordControlError(ie)
                } catch (ce: CancellationException) {
                    rollbackBroken = true
                    oldTableActive = false
                    failed += "restore-table:${ce.javaClass.simpleName}"
                    recordControlError(ce)
                } catch (e: Exception) {
                    rollbackBroken = true
                    oldTableActive = false
                    failed += "restore-table:${e.javaClass.simpleName}"
                    if (primary != null) RollbackFailures.addSuppressedSafe(primary, e)
                } catch (t: Throwable) {
                    rollbackBroken = true
                    oldTableActive = false
                    failed += "restore-table:${t.javaClass.simpleName}"
                    recordFatalError(t)
                }
            }

            // 3. 只有旧表确认恢复且新节点已全部干净卸载时，才按原顺序重装曾被卸载的旧节点；
            //    单个旧节点重装遇取消/中断/异常时继续尝试其余独立旧节点，但保持 rollbackBroken=true 禁止自动恢复运行。
            val canRestoreOldNodes = oldTableActive && !rollbackBroken
            if (canRestoreOldNodes) {
                for (node in uninstalledOld.asReversed()) {
                    var restoreError: Throwable? = null
                    val ok = try {
                        node.install()
                    } catch (vm: VirtualMachineError) {
                        rollbackBroken = true
                        if (primary != null) RollbackFailures.addSuppressedSafe(vm, primary)
                        throw vm
                    } catch (ie: InterruptedException) {
                        interruptedDuringRollback = true
                        Thread.currentThread().interrupt()
                        restoreError = ie
                        recordControlError(ie)
                        false
                    } catch (ce: CancellationException) {
                        restoreError = ce
                        recordControlError(ce)
                        false
                    } catch (e: Exception) {
                        restoreError = e
                        if (primary != null) RollbackFailures.addSuppressedSafe(primary, e)
                        false
                    } catch (t: Throwable) {
                        restoreError = t
                        recordFatalError(t)
                        false
                    }
                    if (!ok) {
                        rollbackBroken = true
                        failed += if (restoreError != null) {
                            "restore:${node.id}:${restoreError.javaClass.simpleName}"
                        } else {
                            "restore:${node.id}"
                        }
                    }
                }
            } else if (!oldTableActive) {
                rollbackBroken = true
                failed += "rollback-failed:old-table-unrestored"
            }

            if (ambiguousSideEffect) {
                rollbackBroken = true
            }
            if (rollbackBroken && failed.none(::isRollbackFailureEntry)) {
                failed += "rollback-failed:incomplete"
            }
            if (interruptedDuringRollback) {
                Thread.currentThread().interrupt()
            }
            return deferredFatal ?: deferredControl
        }

        var exitingThrowable: Throwable? = null
        try {
            pause(true)
            paused = true
            var activePhase = "UNINSTALLING_OLD"
            try {
                for (node in hot.asReversed()) {
                    try {
                        node.uninstall()
                        uninstalledOld += node
                    } catch (t: Throwable) {
                        // 卸载旧节点期间抛错可能已产生部分副作用，禁止自动恢复运行
                        ambiguousSideEffect = true
                        failed += "uninstall:${node.id}:${t.javaClass.simpleName}"
                        throw t
                    }
                }
                activePhase = "REPLACING_TABLE"
                tableReplaceAttempted = true
                replace(next)
                activePhase = "INSTALLING_NEW"
                for (node in hot) {
                    if (!node.install()) {
                        failed += node.id
                        error("新绑定安装失败")
                    }
                    installedNew += node
                }
            } catch (vm: VirtualMachineError) {
                // 严重 VM 错误立即走紧急终止路径，保持暂停态
                exitingThrowable = vm
                throw vm
            } catch (ie: InterruptedException) {
                Thread.currentThread().interrupt()
                exitingThrowable = ie
                val rollbackExtra = rollbackAfterFailure(primary = ie)
                if (rollbackExtra is VirtualMachineError) {
                    exitingThrowable = rollbackExtra
                    throw rollbackExtra
                }
                if (!rollbackBroken) {
                    resumeOnExit = true
                }
                Thread.currentThread().interrupt()
                throw ie
            } catch (ce: CancellationException) {
                exitingThrowable = ce
                val rollbackExtra = rollbackAfterFailure(primary = ce)
                if (rollbackExtra is VirtualMachineError) {
                    exitingThrowable = rollbackExtra
                    throw rollbackExtra
                }
                if (!rollbackBroken) {
                    resumeOnExit = true
                }
                throw ce
            } catch (e: Exception) {
                if (failed.isEmpty()) failed += "binding:$activePhase:${e.javaClass.simpleName}"
                val rollbackExtra = rollbackAfterFailure(primary = null)
                if (!rollbackBroken && rollbackExtra == null) {
                    resumeOnExit = true
                }
                if (rollbackExtra != null) {
                    RollbackFailures.addSuppressedSafe(rollbackExtra, e)
                    exitingThrowable = rollbackExtra
                    throw rollbackExtra
                }
                return Result(false, failed = failed).apply {
                    rollbackFailedDirect = rollbackBroken
                }
            } catch (t: Throwable) {
                // LinkageError 等非 VM 错误：先执行完整清理回滚，再原样传播原异常
                if (failed.isEmpty()) failed += "binding:$activePhase:${t.javaClass.simpleName}"
                exitingThrowable = t
                val rollbackExtra = rollbackAfterFailure(primary = t)
                if (rollbackExtra is VirtualMachineError) {
                    exitingThrowable = rollbackExtra
                    throw rollbackExtra
                }
                if (!rollbackBroken) {
                    resumeOnExit = true
                }
                throw t
            }
            live.filter { it.id in restart }.forEach { node ->
                try {
                    node.requireRestart()
                } catch (vm: VirtualMachineError) {
                    exitingThrowable = vm
                    throw vm
                } catch (ie: InterruptedException) {
                    Thread.currentThread().interrupt()
                    exitingThrowable = ie
                    throw ie
                } catch (t: Throwable) {
                    exitingThrowable = t
                    throw t
                }
            }
            resumeOnExit = true
            return Result(true, hot.mapTo(LinkedHashSet()) { it.id }, restart)
        } catch (t: Throwable) {
            if (exitingThrowable == null) {
                exitingThrowable = t
            }
            throw t
        } finally {
            if (paused && resumeOnExit) {
                try {
                    pause(false)
                } catch (vm: VirtualMachineError) {
                    throw vm
                } catch (resumeErr: Throwable) {
                    val primary = exitingThrowable
                    if (primary != null) {
                        RollbackFailures.addSuppressedSafe(primary, resumeErr)
                    } else {
                        throw resumeErr
                    }
                }
            }
        }
    }
}
