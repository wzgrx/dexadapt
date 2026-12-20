package io.github.wzgrx.dexadapt.android

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.Build
import io.github.wzgrx.dexadapt.common.catchingNonFatalOrNull
import io.github.wzgrx.dexadapt.common.runDiagnosticCallback
import io.github.wzgrx.dexadapt.runtime.AutoAdaptCoordinator
import java.io.Closeable
import java.util.concurrent.CancellationException
import java.util.concurrent.Executor
import java.util.concurrent.atomic.AtomicBoolean

/**
 * 模块进程级宿主应用升级后台静默预适配监听器（`ACTION_PACKAGE_REPLACED` / `ACTION_PACKAGE_ADDED` / `ACTION_PACKAGE_REMOVED`）：
 * - 当模块进程存活且宿主应用在后台安装或升级完成时，按单飞策略立即触发预适配或投递持久化后台任务，并在系统广播回调中自动通过 `goAsync()` 维持异步窗口直至 `adaptTarget` 返回；
 * - API 33+ 强制使用 `Context.RECEIVER_NOT_EXPORTED`，仅接收系统受保护 `package:` 广播，杜绝第三方伪造广播；
 * - 支持动态包名断言 [acceptPackage]（覆盖固定包名与运行期发现的马甲换包宿主）以及多包名合并到同一 `targetKey`（[resolveTargetKey]）；
 * - 自动过滤升级过程中的中间态 `ACTION_PACKAGE_ADDED(EXTRA_REPLACING=true)` 与 `ACTION_PACKAGE_REMOVED(EXTRA_REPLACING=true)` 广播；
 * - 若模块进程此前处于停止态，结合 [start] 传入的 `startupTargets` 在下次启动时自动执行补偿巡检。
 */
class PackageUpgradePreAdapter internal constructor(
    private val coordinator: AutoAdaptCoordinator,
    private val acceptPackage: (packageName: String) -> Boolean,
    private val resolveTargetKey: (packageName: String) -> String,
    private val onPackageInvalidate: (packageName: String) -> Unit,
    private val onPackageRemoved: (packageName: String) -> Unit,
    private val adaptTarget: (targetKey: String, triggerPackage: String?, reason: String) -> Unit,
    private val registrar: ReceiverRegistrar,
    private val ownsCoordinator: Boolean = false,
) : Closeable {
    private class SettlementToken(private val callback: () -> Unit) {
        private val done = AtomicBoolean(false)

        fun finish() {
            if (done.compareAndSet(false, true)) {
                runDiagnosticCallback(callback)
            }
        }
    }

    internal fun interface ReceiverRegistrar {
        fun register(
            onEvent: (action: String?, packageName: String?, replacing: Boolean, onSettled: () -> Unit) -> Boolean,
        ): Closeable
    }

    @JvmOverloads
    constructor(
        context: Context,
        coordinator: AutoAdaptCoordinator,
        acceptPackage: (packageName: String) -> Boolean,
        resolveTargetKey: (packageName: String) -> String = { it },
        onPackageInvalidate: (packageName: String) -> Unit = {},
        onPackageRemoved: (packageName: String) -> Unit = {},
        adaptTarget: (targetKey: String, triggerPackage: String?, reason: String) -> Unit,
    ) : this(
        coordinator = coordinator,
        acceptPackage = acceptPackage,
        resolveTargetKey = resolveTargetKey,
        onPackageInvalidate = onPackageInvalidate,
        onPackageRemoved = onPackageRemoved,
        adaptTarget = adaptTarget,
        registrar = androidRegistrar(context),
    )

    @JvmOverloads
    constructor(
        context: Context,
        executor: Executor,
        packages: Set<String>,
        onPackageInvalidate: (packageName: String) -> Unit = {},
        onPackageRemoved: (packageName: String) -> Unit = {},
        onFailure: (targetKey: String, error: Throwable) -> Unit = { _, _ -> },
        adaptTarget: (targetKey: String, triggerPackage: String?, reason: String) -> Unit,
    ) : this(
        coordinator = AutoAdaptCoordinator(executor, onFailure),
        acceptPackage = { pkg -> pkg in packages },
        resolveTargetKey = { it },
        onPackageInvalidate = onPackageInvalidate,
        onPackageRemoved = onPackageRemoved,
        adaptTarget = adaptTarget,
        registrar = androidRegistrar(context),
        ownsCoordinator = true,
    )

    private val lock = Any()
    private var registration: Closeable? = null
    private var closed = false
    private val unstartedSettlements = LinkedHashSet<SettlementToken>()

    val isRegistered: Boolean
        get() = synchronized(lock) { registration != null && !closed }

    /**
     * 幂等注册系统包变更广播接收器；可选立即投递 [startupTargets] 执行冷启动静默补偿巡检。
     */
    @JvmOverloads
    fun start(
        startupTargets: Iterable<String> = emptyList(),
        startupReason: String = "模块启动自动预适配巡检",
    ): Boolean {
        val newlyRegistered = synchronized(lock) {
            if (closed) return false
            if (registration != null) {
                false
            } else {
                registration = registrar.register(::dispatchBroadcastInternal)
                true
            }
        }
        for (targetKey in startupTargets) {
            if (targetKey.isNotBlank()) {
                val _ = triggerTarget(targetKey, triggerPackage = null, reason = startupReason)
            }
        }
        return newlyRegistered
    }

    /** 供系统广播回调与单元测试直接驱动包变更事件。 */
    fun onBroadcastReceived(action: String?, packageName: String?, replacing: Boolean): Boolean =
        dispatchBroadcastInternal(action, packageName, replacing, onSettled = {})

    private fun dispatchBroadcastInternal(
        action: String?,
        packageName: String?,
        replacing: Boolean,
        onSettled: () -> Unit,
    ): Boolean {
        val pkg = packageName?.takeIf { it.isNotBlank() } ?: return false
        if (synchronized(lock) { closed }) return false
        if (action == ACTION_REMOVED && !replacing) {
            if (!safeAcceptPackage(pkg)) return false
            runDiagnosticCallback { onPackageInvalidate(pkg) }
            runDiagnosticCallback { onPackageRemoved(pkg) }
            onSettled()
            return true
        }
        if (!shouldHandleBroadcast(action, pkg, replacing)) return false
        if (!safeAcceptPackage(pkg)) return false
        runDiagnosticCallback { onPackageInvalidate(pkg) }
        val targetKey = safeResolveTargetKey(pkg)
        val reason = if (action == ACTION_REPLACED) {
            "宿主应用升级自动预适配($pkg)"
        } else {
            "宿主应用新装自动预适配($pkg)"
        }
        return triggerTargetInternal(targetKey, triggerPackage = pkg, reason = reason, onSettled = onSettled)
    }

    private fun safeAcceptPackage(pkg: String): Boolean = try {
        acceptPackage(pkg)
    } catch (ce: CancellationException) {
        throw ce
    } catch (ie: InterruptedException) {
        Thread.currentThread().interrupt()
        throw ie
    } catch (err: Error) {
        throw err
    } catch (_: Exception) {
        false
    }

    private fun safeResolveTargetKey(pkg: String): String = try {
        resolveTargetKey(pkg).takeIf { it.isNotBlank() } ?: pkg
    } catch (ce: CancellationException) {
        throw ce
    } catch (ie: InterruptedException) {
        Thread.currentThread().interrupt()
        throw ie
    } catch (err: Error) {
        throw err
    } catch (_: Exception) {
        pkg
    }

    /** 主动将指定目标投递到单飞后台预适配队列。 */
    @JvmOverloads
    fun triggerTarget(
        targetKey: String,
        triggerPackage: String? = null,
        reason: String = "后台自动预适配",
    ): Boolean = triggerTargetInternal(targetKey, triggerPackage, reason, onSettled = {})

    private fun triggerTargetInternal(
        targetKey: String,
        triggerPackage: String?,
        reason: String,
        onSettled: () -> Unit,
    ): Boolean {
        if (targetKey.isBlank()) return false
        val token = SettlementToken(onSettled)
        synchronized(lock) {
            if (closed) return false
            unstartedSettlements.add(token)
        }
        return coordinator.submit(
            targetKey = targetKey,
            onSettled = {
                synchronized(lock) {
                    val _ = unstartedSettlements.remove(token)
                }
                token.finish()
            },
        ) {
            val shouldRun = synchronized(lock) {
                val _ = unstartedSettlements.remove(token)
                !closed
            }
            if (shouldRun) {
                adaptTarget(targetKey, triggerPackage, reason)
            } else {
                token.finish()
            }
        }
    }

    override fun close() {
        val toClose: Closeable?
        val pendingToSettle: List<SettlementToken>
        synchronized(lock) {
            closed = true
            toClose = registration
            registration = null
            pendingToSettle = unstartedSettlements.toList()
            unstartedSettlements.clear()
        }
        var primary: Throwable? = null
        if (toClose != null) {
            try {
                toClose.close()
            } catch (ce: CancellationException) {
                primary = ce
            } catch (err: Error) {
                primary = err
            } catch (_: IllegalArgumentException) {
                // 已提前注销
            } catch (_: RuntimeException) {
                // 忽略上下文销毁等非致命异常
            }
        }
        if (ownsCoordinator) {
            try {
                coordinator.close()
            } catch (t: Throwable) {
                if (primary == null) {
                    primary = t
                } else if (primary !== t) {
                    primary.addSuppressed(t)
                }
            }
        }
        for (token in pendingToSettle) {
            try {
                token.finish()
            } catch (t: Throwable) {
                if (primary == null) {
                    primary = t
                } else if (primary !== t) {
                    primary.addSuppressed(t)
                }
            }
        }
        if (primary != null) {
            throw primary
        }
    }

    companion object {
        internal const val ACTION_ADDED = "android.intent.action.PACKAGE_ADDED"
        internal const val ACTION_REPLACED = "android.intent.action.PACKAGE_REPLACED"
        internal const val ACTION_REMOVED = "android.intent.action.PACKAGE_REMOVED"

        @Suppress("DEPRECATION")
        private fun androidRegistrar(context: Context): ReceiverRegistrar {
            val appContext = catchingNonFatalOrNull { context.applicationContext } ?: context
            return ReceiverRegistrar { onEvent ->
                val created = object : BroadcastReceiver() {
                    override fun onReceive(ctx: Context?, intent: Intent?) {
                        val pending = catchingNonFatalOrNull { goAsync() }
                        val finished = AtomicBoolean(false)
                        val finishOnce: () -> Unit = {
                            if (pending != null && finished.compareAndSet(false, true)) {
                                catchingNonFatalOrNull { pending.finish() }
                            }
                        }
                        var asyncDispatched = false
                        try {
                            asyncDispatched = onEvent(
                                intent?.action,
                                intent?.data?.schemeSpecificPart,
                                intent?.getBooleanExtra(Intent.EXTRA_REPLACING, false) == true,
                                finishOnce,
                            )
                        } finally {
                            if (!asyncDispatched) {
                                finishOnce()
                            }
                        }
                    }
                }
                val filter = IntentFilter().apply {
                    addAction(Intent.ACTION_PACKAGE_REPLACED)
                    addAction(Intent.ACTION_PACKAGE_ADDED)
                    addAction(Intent.ACTION_PACKAGE_REMOVED)
                    addDataScheme("package")
                }
                if (Build.VERSION.SDK_INT >= 33) {
                    appContext.registerReceiver(created, filter, Context.RECEIVER_NOT_EXPORTED)
                } else {
                    appContext.registerReceiver(created, filter)
                }
                Closeable { appContext.unregisterReceiver(created) }
            }
        }

        /** 纯逻辑广播过滤：升级时跳过 `PACKAGE_ADDED(EXTRA_REPLACING=true)`，只在最终 `PACKAGE_REPLACED` 或全新安装时触发。 */
        fun shouldHandleBroadcast(action: String?, packageName: String?, replacing: Boolean): Boolean {
            if (packageName.isNullOrBlank()) return false
            return when (action) {
                ACTION_REPLACED -> true
                ACTION_ADDED -> !replacing
                else -> false
            }
        }
    }
}
