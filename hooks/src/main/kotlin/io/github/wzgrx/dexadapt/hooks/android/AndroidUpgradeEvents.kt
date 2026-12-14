package io.github.wzgrx.dexadapt.hooks.android

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.os.Build
import io.github.wzgrx.dexadapt.runtime.HostCodeIdentity
import io.github.wzgrx.dexadapt.runtime.UpgradeCoordinator
import java.io.Closeable
import java.io.File
import java.util.concurrent.CancellationException

/**
 * Android 事件适配器。回调只投递持久任务，不读 APK；Worker 或宿主桥接的后台线程调用协调器。
 * 宿主包的可见性（queries）与 WorkManager 的任务存储属于使用方。
 */
class AndroidUpgradeEvents(
    context: Context,
    packages: Set<String>,
    private val enqueue: (String, UpgradeCoordinator.Trigger) -> Unit,
) : Closeable {
    private val app: Context = context.applicationContext ?: context
    private val hosts = packages.toSet()
    private fun newReceiver(): BroadcastReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            lifecycle.onPackageBroadcast(
                action = intent.action,
                pkg = intent.data?.schemeSpecificPart,
                replacing = intent.getBooleanExtra(Intent.EXTRA_REPLACING, false),
            )
        }
    }

    @Suppress("DEPRECATION")
    private val lifecycle = LifecycleController.withHandle(
        hosts = hosts,
        register = {
            val receiver = newReceiver()
            val filter = IntentFilter().apply {
                addAction(Intent.ACTION_PACKAGE_ADDED)
                addAction(Intent.ACTION_PACKAGE_REPLACED)
                addAction(Intent.ACTION_PACKAGE_REMOVED)
                addDataScheme("package")
            }
            // Android 13–16 系统保护广播（PACKAGE_*）始终可投递至 RECEIVER_NOT_EXPORTED，杜绝第三方应用伪造广播
            if (Build.VERSION.SDK_INT >= 33) {
                app.registerReceiver(receiver, filter, Context.RECEIVER_NOT_EXPORTED)
            } else {
                app.registerReceiver(receiver, filter)
            }
            receiver
        },
        unregister = { receiver -> app.unregisterReceiver(receiver) },
        enqueue = enqueue,
    )

    /** 注册宿主包变更广播并投递启动任务；锁外回调 [enqueue] 消除死锁，初始投递失败按代次精确回滚本次注册。 */
    fun start() = lifecycle.start()

    fun hostOpened(packageName: String) = lifecycle.hostOpened(packageName)

    override fun close() = lifecycle.close()

    /** 纯 JVM 可测的生命周期状态控制器：单调注册代次串行化注册/解绑、锁外回调 [enqueue] 消除死锁、失败回滚不误解绑新实例。 */
    internal class LifecycleController private constructor(
        private val hosts: Set<String>,
        private val registerHandle: () -> Any,
        private val unregisterHandle: (Any) -> Unit,
        private val enqueue: (String, UpgradeCoordinator.Trigger) -> Unit,
    ) {
        private class Registration(val generation: Long, val handle: Any)

        internal constructor(
            hosts: Set<String>,
            register: () -> Unit,
            unregister: () -> Unit,
            enqueue: (String, UpgradeCoordinator.Trigger) -> Unit,
        ) : this(
            hosts = hosts,
            registerHandle = {
                register()
                Any()
            },
            unregisterHandle = { unregister() },
            enqueue = enqueue,
        )

        internal companion object {
            fun <H : Any> withHandle(
                hosts: Set<String>,
                register: () -> H,
                unregister: (H) -> Unit,
                enqueue: (String, UpgradeCoordinator.Trigger) -> Unit,
            ): LifecycleController = LifecycleController(
                hosts = hosts,
                registerHandle = { register() },
                unregisterHandle = { handle ->
                    @Suppress("UNCHECKED_CAST")
                    unregister(handle as H)
                },
                enqueue = enqueue,
            )
        }

        private val lock = Any()
        private var nextGeneration: Long = 0L
        private var active: Registration? = null

        internal val isRegistered: Boolean get() = synchronized(lock) { active != null }
        internal val activeGeneration: Long get() = synchronized(lock) { active?.generation ?: 0L }

        fun start() {
            val registration = synchronized(lock) {
                if (active != null) {
                    null
                } else {
                    val handle = registerHandle()
                    val created = Registration(++nextGeneration, handle)
                    active = created
                    created
                }
            } ?: return
            try {
                // 业务 enqueue 在锁外执行，避免回调重入 close()/start() 触发死锁
                hosts.forEach { enqueue(it, UpgradeCoordinator.Trigger.MODULE_STARTED) }
            } catch (t: Throwable) {
                // 仅核对当次注册代次一致时才撤销并解绑对应实例，绝不误解绑并发重新 start() 注册的新实例
                synchronized(lock) {
                    val current = active
                    if (current != null && current.generation == registration.generation) {
                        active = null
                        unregisterQuietly(current.handle)
                    }
                }
                throw t
            }
        }

        fun onPackageBroadcast(action: String?, pkg: String?, replacing: Boolean) {
            if (pkg == null || !shouldNotifyPackageEvent(action, pkg, replacing, hosts)) return
            try {
                enqueue(pkg, UpgradeCoordinator.Trigger.HOST_PACKAGE_CHANGED)
            } catch (e: CancellationException) {
                throw e
            } catch (e: VirtualMachineError) {
                throw e
            } catch (_: Exception) {
                // 广播主线程隔离非致命投递异常，避免击穿宿主或模块进程
            }
        }

        fun hostOpened(packageName: String) {
            require(packageName in hosts)
            enqueue(packageName, UpgradeCoordinator.Trigger.HOST_FIRST_OPEN)
        }

        fun close() {
            // 注册与解绑受同一状态锁串行保护，杜绝 close() 与后续 start() 交错导致新接收器被旧解绑误撤销
            synchronized(lock) {
                val current = active ?: return
                active = null
                unregisterQuietly(current.handle)
            }
        }

        private fun unregisterQuietly(handle: Any) {
            try {
                unregisterHandle(handle)
            } catch (e: CancellationException) {
                throw e
            } catch (e: VirtualMachineError) {
                throw e
            } catch (_: IllegalArgumentException) {
                // 接收器已提前解绑
            } catch (_: RuntimeException) {
                // 忽略上下文销毁等非致命异常
            }
        }
    }

    companion object {
        data class Installed(val versionCode: Long, val apks: List<File>)

        internal const val ACTION_ADDED = "android.intent.action.PACKAGE_ADDED"
        internal const val ACTION_REPLACED = "android.intent.action.PACKAGE_REPLACED"
        internal const val ACTION_REMOVED = "android.intent.action.PACKAGE_REMOVED"

        /** 纯逻辑包广播过滤：安装/卸载/替换事件中跳过升级过程中的中间 `EXTRA_REPLACING` 广播，仅对目标宿主生效。 */
        internal fun shouldNotifyPackageEvent(action: String?, pkg: String?, replacing: Boolean, hosts: Set<String>): Boolean {
            if (pkg == null || pkg !in hosts) return false
            return when (action) {
                ACTION_REMOVED -> !replacing
                ACTION_ADDED -> !replacing
                ACTION_REPLACED -> true
                else -> false
            }
        }

        /** 在后台读：检查摘要计算期间安装记录有没有变化；找不到、无权限或换包时不给出可选表身份。 */
        @Suppress("DEPRECATION")
        fun installedIdentity(context: Context, packageName: String): HostCodeIdentity? {
            fun snapshot(): Pair<Installed, Long>? {
                val info = try {
                    context.packageManager.getPackageInfo(packageName, 0)
                } catch (e: CancellationException) {
                    throw e
                } catch (e: VirtualMachineError) {
                    throw e
                } catch (_: PackageManager.NameNotFoundException) {
                    return null
                } catch (_: SecurityException) {
                    return null
                } catch (_: RuntimeException) {
                    return null
                }
                val application = info.applicationInfo ?: return null
                val baseSourceDir = application.sourceDir?.takeIf { it.isNotBlank() } ?: return null
                val version = if (Build.VERSION.SDK_INT >= 28) info.longVersionCode else info.versionCode.toLong()
                val splitPaths = application.splitSourceDirs.orEmpty().filter { !it.isNullOrBlank() }
                val paths = listOf(baseSourceDir) + splitPaths
                return Installed(version, paths.map(::File)) to info.lastUpdateTime
            }
            val before = snapshot() ?: return null
            val identity = try {
                HostCodeIdentity.of(packageName, before.first.versionCode, before.first.apks)
            } catch (e: CancellationException) {
                throw e
            } catch (e: VirtualMachineError) {
                throw e
            } catch (_: java.io.IOException) {
                return null
            } catch (_: SecurityException) {
                return null
            }
            return identity.takeIf { before == snapshot() }
        }
    }
}
