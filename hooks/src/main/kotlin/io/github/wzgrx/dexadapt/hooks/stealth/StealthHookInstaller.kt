package io.github.wzgrx.dexadapt.hooks.stealth

import android.accessibilityservice.AccessibilityServiceInfo
import android.content.ComponentName
import android.content.ContentResolver
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.content.pm.ResolveInfo
import android.hardware.Sensor
import android.hardware.SensorManager
import android.provider.Settings
import android.view.accessibility.AccessibilityManager
import io.github.wzgrx.dexadapt.common.catchingNonFatalOrNull
import io.github.wzgrx.dexadapt.common.runDiagnosticCallback
import io.github.wzgrx.dexadapt.hooks.SafeHook
import io.github.wzgrx.dexadapt.runtime.stealth.AdSdkSensorClassifier
import io.github.wzgrx.dexadapt.runtime.stealth.EnvironmentConcealmentPolicy
import io.github.wzgrx.dexadapt.runtime.stealth.PackageConcealmentPolicy
import io.github.wzgrx.dexadapt.runtime.stealth.StackTraceSanitizer
import java.lang.reflect.InvocationTargetException
import java.lang.reflect.Method
import java.lang.reflect.Modifier
import java.util.Locale
import java.util.concurrent.CancellationException

private typealias HookRegistration = (Method, (StealthHookInstaller.HookInvocation) -> Any?) -> Unit

/**
 * 面向宿主进程的轻量反检测与摇一摇广告传感器拦截挂载器（框架无关，通过调用方注入钩子原语挂载）：
 * - 调用方传入自身的受控钩子安装函数（如 `FeatureScope::hook` 或 `SafeHook`），保持与模块既有熔断器、证据账本和开关热读 100% 统一；
 * - **全链路最外层重入守卫**：在读取任何动态 `Policy` 回调之前先进入线程局部守卫，即便动态策略内部触发了 `Settings`、调用栈或传感器查询，也绝不会递归栈溢出；
 * - 定向无障碍包名隐藏与总开关状态保持严格自洽，不影响正常辅助功能（如 TalkBack）向宿主提供合法状态。
 */
object StealthHookInstaller {
    /** 框架无关的钩子调用上下文抽象。 */
    interface HookInvocation {
        val thisObject: Any?
        val args: List<Any?>
        fun proceed(): Any?
    }

    /** 支持替换入参继续调用原方法的扩展钩子上下文（如 libxposed `Chain.proceed(newArgs)` / Xposed `param.args[i] = ...`）。 */
    interface ArgumentRewritingHookInvocation : HookInvocation {
        fun proceedWithArgs(args: Array<out Any?>): Any?
    }

    /** 挂载策略配置（全部回调均支持运行期动态热读设置；保持既有 10 参主构造器 100% 二进制兼容）。 */
    class Policy(
        val sanitizer: StackTraceSanitizer,
        val sanitizeStackTraces: () -> Boolean = { false },
        val hideAccessibility: () -> Boolean = { false },
        val hideDeveloperAndAdb: () -> Boolean = { false },
        val blockAdShakeSensors: () -> Boolean = { false },
        val strictBlockAllMotionSensors: () -> Boolean = { false },
        val extraAdSensorPrefixes: Set<String> = emptySet(),
        val exemptSensorPrefixes: Set<String> = emptySet(),
        val hiddenAccessibilityPackages: Set<String> = emptySet(),
        val onEvent: (kind: String) -> Unit = {},
    ) {
        var hidePackages: () -> Boolean = { false }
            private set

        var hostClassLoader: ClassLoader? = null
            private set

        var hostPackageName: String = "android"
            private set

        internal var packageConcealmentConfigured: Boolean = false
            private set

        /**
         * 附加 `ApplicationPackageManager` 模块与 Root/Hook 环境包可见性隐藏策略（返回带附加配置的新 [Policy] 副本）。
         */
        @JvmOverloads
        fun withPackageConcealment(
            hidePackages: () -> Boolean,
            hostClassLoader: ClassLoader? = null,
            hostPackageName: String = "android",
        ): Policy = Policy(
            sanitizer = sanitizer,
            sanitizeStackTraces = sanitizeStackTraces,
            hideAccessibility = hideAccessibility,
            hideDeveloperAndAdb = hideDeveloperAndAdb,
            blockAdShakeSensors = blockAdShakeSensors,
            strictBlockAllMotionSensors = strictBlockAllMotionSensors,
            extraAdSensorPrefixes = extraAdSensorPrefixes,
            exemptSensorPrefixes = exemptSensorPrefixes,
            hiddenAccessibilityPackages = hiddenAccessibilityPackages,
            onEvent = onEvent,
        ).also { copy ->
            copy.hidePackages = hidePackages
            copy.hostClassLoader = hostClassLoader
            copy.hostPackageName = hostPackageName
            copy.packageConcealmentConfigured = true
        }
    }

    private inline fun <T> nonReentrant(
        guard: ThreadLocal<Boolean>,
        fallback: () -> T,
        block: () -> T,
    ): T {
        if (guard.get() == true) return fallback()
        guard.set(true)
        return try {
            block()
        } finally {
            guard.remove()
        }
    }

    internal inline fun <T> catchingReflectiveOrNull(block: () -> T): T? = try {
        block()
    } catch (ite: InvocationTargetException) {
        when (val cause = ite.targetException ?: ite) {
            is CancellationException -> throw cause
            is InterruptedException -> {
                Thread.currentThread().interrupt()
                throw cause
            }
            is Error -> throw cause
            else -> null
        }
    } catch (ce: CancellationException) {
        throw ce
    } catch (ie: InterruptedException) {
        Thread.currentThread().interrupt()
        throw ie
    } catch (err: Error) {
        throw err
    } catch (_: Exception) {
        null
    }

    private fun filterAccessibilityList(
        rawList: List<*>,
        normalizedHiddenPkgs: Set<String>,
    ): List<*> = rawList.filterNot { item ->
        val info = item as? AccessibilityServiceInfo
        val pkg = info?.id?.substringBefore('/')?.trim()?.lowercase(Locale.ROOT)
            ?: info?.resolveInfo?.serviceInfo?.packageName?.trim()?.lowercase(Locale.ROOT)
        pkg != null && pkg in normalizedHiddenPkgs
    }

    /**
     * 按 [policy] 挂载全部已解析的系统边界钩子，返回成功挂载的方法数量。
     */
    fun install(
        policy: Policy,
        hookMethod: (target: Method, handler: (HookInvocation) -> Any?) -> Unit,
    ): Int = countInstalled(hookMethod) { register -> forEachHook(policy, register) }

    /**
     * 按安装顺序返回可关闭的句柄。安装异常时仅逆序回滚本批次，虚拟机错误按 [SafeHook.InstallRecorder] 契约直接传播。
     * 传入 [recorder] 时由它统一卸载，避免再手动关闭同一批句柄。
     */
    fun installAllHandles(
        policy: Policy,
        recorder: SafeHook.InstallRecorder = SafeHook.InstallRecorder(),
        hookMethod: (target: Method, handler: (HookInvocation) -> Any?) -> AutoCloseable,
    ): List<AutoCloseable> = recorder.installIsolated {
        val handles = ArrayList<AutoCloseable>()
        forEachHook(policy) { target, handler ->
            val handle = hookMethod(target, handler)
            record(handle)
            handles += handle
        }
        handles
    }

    /** 旧计数入口按单项隔离普通安装失败，其余目标仍继续尝试。 */
    private fun countInstalled(hookMethod: HookRegistration, enumerate: (HookRegistration) -> Unit): Int {
        var count = 0
        enumerate { method, handler ->
            if (catchingNonFatalOrNull { hookMethod(method, handler) } != null) count++
        }
        return count
    }

    private fun forEachHook(policy: Policy, hookMethod: HookRegistration) {
        val inGuard = ThreadLocal<Boolean>()
        val normalizedHiddenA11yPkgs = policy.hiddenAccessibilityPackages
            .map { it.trim().lowercase(Locale.ROOT) }
            .filter { it.isNotEmpty() }
            .toSet()

        fun tryHook(method: Method?, handler: (HookInvocation) -> Any?) {
            if (method == null || Modifier.isAbstract(method.modifiers)) return
            hookMethod(method, handler)
        }

        // 1. Throwable.getStackTrace / Thread.getStackTrace 调用栈框架与模块帧清洗（最外层进入 nonReentrant）
        tryHook(catchingNonFatalOrNull { Throwable::class.java.getDeclaredMethod("getStackTrace") }) { call ->
            nonReentrant(inGuard, { call.proceed() }) {
                val raw = call.proceed()
                if (raw !is Array<*> || !policy.sanitizeStackTraces()) return@nonReentrant raw
                @Suppress("UNCHECKED_CAST")
                val frames = raw as? Array<StackTraceElement> ?: return@nonReentrant raw
                val cleaned = policy.sanitizer.sanitizeStackTrace(frames)
                if (cleaned !== frames) {
                    runDiagnosticCallback { policy.onEvent("stack_trace") }
                }
                cleaned
            }
        }

        tryHook(catchingNonFatalOrNull { Thread::class.java.getDeclaredMethod("getStackTrace") }) { call ->
            nonReentrant(inGuard, { call.proceed() }) {
                val raw = call.proceed()
                if (raw !is Array<*> || !policy.sanitizeStackTraces()) return@nonReentrant raw
                @Suppress("UNCHECKED_CAST")
                val frames = raw as? Array<StackTraceElement> ?: return@nonReentrant raw
                val cleaned = policy.sanitizer.sanitizeStackTrace(frames)
                if (cleaned !== frames) {
                    runDiagnosticCallback { policy.onEvent("thread_stack_trace") }
                }
                cleaned
            }
        }

        // 2. SensorManager.registerListener 摇一摇 / 扭一扭广告传感器精准拦截（预编译分桶零分配匹配）
        val compiledSensorPolicy = AdSdkSensorClassifier.CompiledPolicy(
            extraAdPrefixes = policy.extraAdSensorPrefixes,
            exemptPrefixes = policy.exemptSensorPrefixes,
        )
        val sensorMethods = catchingNonFatalOrNull {
            SensorManager::class.java.declaredMethods.filter { m ->
                m.name == "registerListener" &&
                    m.returnType == java.lang.Boolean.TYPE &&
                    !Modifier.isStatic(m.modifiers) &&
                    m.parameterTypes.any { it == Sensor::class.java }
            }
        }.orEmpty()
        for (m in sensorMethods) {
            val sensorIdx = m.parameterTypes.indexOfFirst { it == Sensor::class.java }
            tryHook(m) { call ->
                nonReentrant(inGuard, { call.proceed() }) {
                    if (!policy.blockAdShakeSensors()) return@nonReentrant call.proceed()
                    val sensor = call.args.getOrNull(sensorIdx) as? Sensor ?: return@nonReentrant call.proceed()
                    if (!AdSdkSensorClassifier.isMotionSensor(sensor.type)) return@nonReentrant call.proceed()
                    val listenerName = call.args.firstOrNull()?.javaClass?.name
                    val frames = Thread.currentThread().stackTrace
                    val blocked = compiledSensorPolicy.shouldBlock(
                        sensorType = sensor.type,
                        callerFrames = frames,
                        listenerClassName = listenerName,
                        strictBlockAllMotion = policy.strictBlockAllMotionSensors(),
                    )
                    if (blocked) {
                        runDiagnosticCallback { policy.onEvent("shake_sensor:${sensor.type}") }
                        false
                    } else {
                        call.proceed()
                    }
                }
            }
        }

        // 3. AccessibilityManager 无障碍状态与启用服务列表隐藏（定向隐藏时仅在过滤后无剩余服务才将 isEnabled 伪装为 false）
        val getEnabledListMethod = catchingNonFatalOrNull {
            AccessibilityManager::class.java.getDeclaredMethod("getEnabledAccessibilityServiceList", Integer.TYPE)
        }
        tryHook(catchingNonFatalOrNull { AccessibilityManager::class.java.getDeclaredMethod("isEnabled") }) { call ->
            nonReentrant(inGuard, { call.proceed() }) {
                if (!policy.hideAccessibility()) return@nonReentrant call.proceed()
                if (normalizedHiddenA11yPkgs.isEmpty()) {
                    runDiagnosticCallback { policy.onEvent("a11y:isEnabled") }
                    false
                } else {
                    val realEnabled = call.proceed() as? Boolean ?: return@nonReentrant false
                    if (!realEnabled) return@nonReentrant false
                    val mgr = call.thisObject
                    val remaining = catchingReflectiveOrNull {
                        val raw = if (mgr != null && getEnabledListMethod != null) {
                            getEnabledListMethod.invoke(mgr, AccessibilityServiceInfo.FEEDBACK_ALL_MASK) as? List<*>
                        } else {
                            null
                        }
                        raw?.let { filterAccessibilityList(it, normalizedHiddenA11yPkgs) }
                    }
                    if (remaining != null && remaining.isEmpty()) {
                        runDiagnosticCallback { policy.onEvent("a11y:isEnabled_filtered_empty") }
                        false
                    } else {
                        realEnabled
                    }
                }
            }
        }
        tryHook(catchingNonFatalOrNull { AccessibilityManager::class.java.getDeclaredMethod("isTouchExplorationEnabled") }) { call ->
            nonReentrant(inGuard, { call.proceed() }) {
                if (!policy.hideAccessibility() || normalizedHiddenA11yPkgs.isNotEmpty()) return@nonReentrant call.proceed()
                runDiagnosticCallback { policy.onEvent("a11y:isTouchExplorationEnabled") }
                false
            }
        }
        tryHook(getEnabledListMethod) { call ->
            nonReentrant(inGuard, { call.proceed() }) {
                if (!policy.hideAccessibility()) return@nonReentrant call.proceed()
                if (normalizedHiddenA11yPkgs.isEmpty()) {
                    runDiagnosticCallback { policy.onEvent("a11y:enabled_list") }
                    emptyList<Any>()
                } else {
                    val rawList = call.proceed() as? List<*> ?: return@nonReentrant emptyList<Any>()
                    val filtered = filterAccessibilityList(rawList, normalizedHiddenA11yPkgs)
                    if (filtered.size != rawList.size) {
                        runDiagnosticCallback { policy.onEvent("a11y:enabled_list_filtered") }
                    }
                    filtered
                }
            }
        }

        // 4. Settings.Secure / Settings.Global 无障碍与开发者/ADB 调试开关隐藏
        for (settingsCls in listOf(Settings.Secure::class.java, Settings.Global::class.java)) {
            val getStrMethod = catchingNonFatalOrNull {
                settingsCls.getDeclaredMethod("getString", ContentResolver::class.java, String::class.java)
            }
            tryHook(getStrMethod) { call ->
                nonReentrant(inGuard, { call.proceed() }) {
                    val hideDev = policy.hideDeveloperAndAdb()
                    val hideA11y = policy.hideAccessibility()
                    if (!hideDev && !hideA11y) return@nonReentrant call.proceed()
                    val key = call.args.getOrNull(1) as? String ?: return@nonReentrant call.proceed()
                    val needOriginal = hideA11y &&
                        key == EnvironmentConcealmentPolicy.KEY_ENABLED_ACCESSIBILITY_SERVICES &&
                        normalizedHiddenA11yPkgs.isNotEmpty()
                    val orig = if (needOriginal) call.proceed() as? String else null
                    val rawEnabledServices = if (hideA11y &&
                        key == EnvironmentConcealmentPolicy.KEY_ACCESSIBILITY_ENABLED &&
                        normalizedHiddenA11yPkgs.isNotEmpty()
                    ) {
                        catchingNonFatalOrNull {
                            Settings.Secure.getString(
                                call.args.getOrNull(0) as? ContentResolver,
                                EnvironmentConcealmentPolicy.KEY_ENABLED_ACCESSIBILITY_SERVICES,
                            )
                        }
                    } else {
                        null
                    }
                    val spoofed = EnvironmentConcealmentPolicy.spoofSettingsString(
                        key = key,
                        original = orig,
                        hideDeveloperAndAdb = hideDev,
                        hideAccessibility = hideA11y,
                        hiddenAccessibilityPackages = normalizedHiddenA11yPkgs,
                        remainingEnabledServicesRaw = rawEnabledServices,
                    )
                    if (spoofed != null) {
                        runDiagnosticCallback { policy.onEvent("settings_str:$key") }
                        spoofed
                    } else if (needOriginal) {
                        orig
                    } else {
                        call.proceed()
                    }
                }
            }

            for (intMethod in listOf(
                catchingNonFatalOrNull {
                    settingsCls.getDeclaredMethod("getInt", ContentResolver::class.java, String::class.java)
                },
                catchingNonFatalOrNull {
                    settingsCls.getDeclaredMethod("getInt", ContentResolver::class.java, String::class.java, Integer.TYPE)
                },
            )) {
                tryHook(intMethod) { call ->
                    nonReentrant(inGuard, { call.proceed() }) {
                        val hideDev = policy.hideDeveloperAndAdb()
                        val hideA11y = policy.hideAccessibility()
                        if (!hideDev && !hideA11y) return@nonReentrant call.proceed()
                        val key = call.args.getOrNull(1) as? String ?: return@nonReentrant call.proceed()
                        val rawEnabledServices = if (hideA11y &&
                            key == EnvironmentConcealmentPolicy.KEY_ACCESSIBILITY_ENABLED &&
                            normalizedHiddenA11yPkgs.isNotEmpty()
                        ) {
                            catchingNonFatalOrNull {
                                Settings.Secure.getString(
                                    call.args.getOrNull(0) as? ContentResolver,
                                    EnvironmentConcealmentPolicy.KEY_ENABLED_ACCESSIBILITY_SERVICES,
                                )
                            }
                        } else {
                            null
                        }
                        val spoofed = EnvironmentConcealmentPolicy.spoofSettingsInt(
                            key = key,
                            hideDeveloperAndAdb = hideDev,
                            hideAccessibility = hideA11y,
                            hiddenAccessibilityPackages = normalizedHiddenA11yPkgs,
                            remainingEnabledServicesRaw = rawEnabledServices,
                        )
                        if (spoofed != null) {
                            runDiagnosticCallback { policy.onEvent("settings_int:$key") }
                            spoofed
                        } else {
                            call.proceed()
                        }
                    }
                }
            }
        }

        if (policy.packageConcealmentConfigured) {
            forEachPackageManagerHook(
                inGuard = inGuard,
                sanitizer = policy.sanitizer,
                hidePackages = policy.hidePackages,
                hostClassLoader = policy.hostClassLoader,
                hostPackageName = policy.hostPackageName,
                onEvent = policy.onEvent,
                hookMethod = hookMethod,
            )
        }
    }

    /**
     * 独立挂载 `android.app.ApplicationPackageManager` 包可见性与 `Intent` 查询隐藏护盾（兼容 Android 8–16）：
     * - 单包/组件查询优先通过 [ArgumentRewritingHookInvocation.proceedWithArgs] 将首参替换为宿主子空间哨兵包名，
     *   由系统原生抛出带真实调用栈的 `NameNotFoundException`；
     * - 列表查询在未命中敏感包时零分配原样返回引用。
     */
    @JvmOverloads
    fun installPackageManagerShield(
        sanitizer: StackTraceSanitizer,
        hidePackages: () -> Boolean,
        hostClassLoader: ClassLoader? = null,
        hostPackageName: String = "android",
        targetClassOverride: Class<*>? = null,
        onEvent: (kind: String) -> Unit = {},
        hookMethod: (target: Method, handler: (HookInvocation) -> Any?) -> Unit,
    ): Int = countInstalled(hookMethod) { register ->
        forEachPackageManagerHook(
            inGuard = ThreadLocal(),
            sanitizer = sanitizer,
            hidePackages = hidePackages,
            hostClassLoader = hostClassLoader,
            hostPackageName = hostPackageName,
            targetClassOverride = targetClassOverride,
            onEvent = onEvent,
            hookMethod = register,
        )
    }

    private fun forEachPackageManagerHook(
        inGuard: ThreadLocal<Boolean>,
        sanitizer: StackTraceSanitizer,
        hidePackages: () -> Boolean,
        hostClassLoader: ClassLoader?,
        hostPackageName: String,
        targetClassOverride: Class<*>? = null,
        onEvent: (kind: String) -> Unit,
        hookMethod: HookRegistration,
    ) {
        val apmClass = targetClassOverride
            ?: catchingNonFatalOrNull { Class.forName("android.app.ApplicationPackageManager", false, hostClassLoader) }
            ?: catchingNonFatalOrNull { Class.forName("android.app.ApplicationPackageManager") }
            ?: return

        val sentinelPkg = PackageConcealmentPolicy.sentinelPackageFor(hostPackageName)

        fun tryHookApm(method: Method, handler: (HookInvocation) -> Any?) {
            if (Modifier.isAbstract(method.modifiers)) return
            hookMethod(method, handler)
        }

        val methods = catchingNonFatalOrNull { apmClass.declaredMethods.toList() }.orEmpty()

        val stringLookupNames = setOf(
            "getPackageInfo",
            "getPackageInfoAsUser",
            "getApplicationInfo",
            "getApplicationInfoAsUser",
            "getPackageGids",
            "getPackageUid",
            "getPackageUidAsUser",
            "getInstallerPackageName",
            "getInstallSourceInfo",
        )
        for (m in methods.filter { it.name in stringLookupNames && it.parameterTypes.firstOrNull() == String::class.java }) {
            tryHookApm(m) { call ->
                nonReentrant(inGuard, { call.proceed() }) {
                    if (!hidePackages()) return@nonReentrant call.proceed()
                    val pkg = call.args.firstOrNull() as? String ?: return@nonReentrant call.proceed()
                    if (!PackageConcealmentPolicy.shouldConcealPackage(sanitizer, pkg, sentinelPkg)) {
                        return@nonReentrant call.proceed()
                    }
                    runDiagnosticCallback { onEvent("pm_lookup:${m.name}") }
                    if (call is ArgumentRewritingHookInvocation) {
                        val rewritten = Array<Any?>(call.args.size) { idx -> if (idx == 0) sentinelPkg else call.args[idx] }
                        call.proceedWithArgs(rewritten)
                    } else if (m.name == "getInstallerPackageName") {
                        null
                    } else {
                        throw PackageManager.NameNotFoundException(pkg)
                    }
                }
            }
        }

        val componentLookupNames = setOf("getActivityInfo", "getServiceInfo", "getReceiverInfo", "getProviderInfo")
        for (m in methods.filter { it.name in componentLookupNames && it.parameterTypes.firstOrNull() == ComponentName::class.java }) {
            tryHookApm(m) { call ->
                nonReentrant(inGuard, { call.proceed() }) {
                    if (!hidePackages()) return@nonReentrant call.proceed()
                    val comp = call.args.firstOrNull() as? ComponentName ?: return@nonReentrant call.proceed()
                    if (!PackageConcealmentPolicy.shouldConcealPackage(sanitizer, comp.packageName, sentinelPkg)) {
                        return@nonReentrant call.proceed()
                    }
                    runDiagnosticCallback { onEvent("pm_component:${m.name}") }
                    if (call is ArgumentRewritingHookInvocation) {
                        val rewrittenComp = ComponentName(sentinelPkg, comp.className)
                        val rewritten = Array<Any?>(call.args.size) { idx -> if (idx == 0) rewrittenComp else call.args[idx] }
                        call.proceedWithArgs(rewritten)
                    } else {
                        throw PackageManager.NameNotFoundException(comp.flattenToString())
                    }
                }
            }
        }

        val launchIntentNames = setOf("getLaunchIntentForPackage", "getLeanbackLaunchIntentForPackage")
        for (m in methods.filter { it.name in launchIntentNames && it.parameterTypes.firstOrNull() == String::class.java }) {
            tryHookApm(m) { call ->
                nonReentrant(inGuard, { call.proceed() }) {
                    if (!hidePackages()) return@nonReentrant call.proceed()
                    val pkg = call.args.firstOrNull() as? String ?: return@nonReentrant call.proceed()
                    if (!PackageConcealmentPolicy.shouldConcealPackage(sanitizer, pkg, sentinelPkg)) {
                        return@nonReentrant call.proceed()
                    }
                    runDiagnosticCallback { onEvent("pm_launch:${m.name}") }
                    null
                }
            }
        }

        val installedPkgNames = setOf("getInstalledPackages", "getInstalledPackagesAsUser")
        for (m in methods.filter { it.name in installedPkgNames }) {
            tryHookApm(m) { call ->
                nonReentrant(inGuard, { call.proceed() }) {
                    val raw = call.proceed()
                    if (!hidePackages() || raw !is List<*>) return@nonReentrant raw
                    val filtered = PackageConcealmentPolicy.filterList(raw, sanitizer) { (it as? PackageInfo)?.packageName }
                    if (filtered !== raw) {
                        runDiagnosticCallback { onEvent("pm_list:${m.name}") }
                    }
                    filtered
                }
            }
        }

        val installedAppNames = setOf("getInstalledApplications", "getInstalledApplicationsAsUser")
        for (m in methods.filter { it.name in installedAppNames }) {
            tryHookApm(m) { call ->
                nonReentrant(inGuard, { call.proceed() }) {
                    val raw = call.proceed()
                    if (!hidePackages() || raw !is List<*>) return@nonReentrant raw
                    val filtered = PackageConcealmentPolicy.filterList(raw, sanitizer) { (it as? ApplicationInfo)?.packageName }
                    if (filtered !== raw) {
                        runDiagnosticCallback { onEvent("pm_list:${m.name}") }
                    }
                    filtered
                }
            }
        }

        val queryIntentNames = setOf(
            "queryIntentActivities",
            "queryIntentActivitiesAsUser",
            "queryIntentServices",
            "queryIntentServicesAsUser",
            "queryBroadcastReceivers",
            "queryBroadcastReceiversAsUser",
            "queryIntentContentProviders",
            "queryIntentContentProvidersAsUser",
            "queryIntentActivityOptions",
        )
        for (m in methods.filter { it.name in queryIntentNames }) {
            val intentIdx = m.parameterTypes.indexOfFirst { it == Intent::class.java }
            tryHookApm(m) { call ->
                nonReentrant(inGuard, { call.proceed() }) {
                    if (!hidePackages()) return@nonReentrant call.proceed()
                    val intent = if (intentIdx >= 0) call.args.getOrNull(intentIdx) as? Intent else null
                    if (intent != null && PackageConcealmentPolicy.shouldConcealIntent(
                            sanitizer = sanitizer,
                            intentPackage = intent.`package`,
                            componentPackage = intent.component?.packageName,
                            sentinelPackage = sentinelPkg,
                        )
                    ) {
                        runDiagnosticCallback { onEvent("pm_query_shortcircuit:${m.name}") }
                        return@nonReentrant emptyList<ResolveInfo>()
                    }
                    val raw = call.proceed()
                    if (raw !is List<*>) return@nonReentrant raw
                    val filtered = PackageConcealmentPolicy.filterList(raw, sanitizer) { item ->
                        resolveInfoPackage(item as? ResolveInfo)
                    }
                    if (filtered !== raw) {
                        runDiagnosticCallback { onEvent("pm_query_filtered:${m.name}") }
                    }
                    filtered
                }
            }
        }

        val resolveSingleNames = setOf(
            "resolveActivity",
            "resolveActivityAsUser",
            "resolveService",
            "resolveServiceAsUser",
        )
        for (m in methods.filter { it.name in resolveSingleNames && it.parameterTypes.firstOrNull() == Intent::class.java }) {
            tryHookApm(m) { call ->
                nonReentrant(inGuard, { call.proceed() }) {
                    if (!hidePackages()) return@nonReentrant call.proceed()
                    val intent = call.args.firstOrNull() as? Intent
                    if (intent != null && PackageConcealmentPolicy.shouldConcealIntent(
                            sanitizer = sanitizer,
                            intentPackage = intent.`package`,
                            componentPackage = intent.component?.packageName,
                            sentinelPackage = sentinelPkg,
                        )
                    ) {
                        runDiagnosticCallback { onEvent("pm_resolve_shortcircuit:${m.name}") }
                        return@nonReentrant null
                    }
                    val raw = call.proceed()
                    val pkg = resolveInfoPackage(raw as? ResolveInfo)
                    if (PackageConcealmentPolicy.shouldConcealPackage(sanitizer, pkg, sentinelPkg)) {
                        runDiagnosticCallback { onEvent("pm_resolve_hidden:${m.name}") }
                        null
                    } else {
                        raw
                    }
                }
            }
        }

        val resolveProviderNames = setOf("resolveContentProvider", "resolveContentProviderAsUser")
        for (m in methods.filter { it.name in resolveProviderNames && it.parameterTypes.firstOrNull() == String::class.java }) {
            tryHookApm(m) { call ->
                nonReentrant(inGuard, { call.proceed() }) {
                    val raw = call.proceed()
                    if (!hidePackages()) return@nonReentrant raw
                    val providerPkg = (raw as? android.content.pm.ProviderInfo)?.packageName
                    if (PackageConcealmentPolicy.shouldConcealPackage(sanitizer, providerPkg, sentinelPkg)) {
                        runDiagnosticCallback { onEvent("pm_provider_hidden:${m.name}") }
                        null
                    } else {
                        raw
                    }
                }
            }
        }

        for (m in methods.filter {
            it.name == "checkPermission" &&
                it.parameterTypes.size == 2 &&
                it.parameterTypes[0] == String::class.java &&
                it.parameterTypes[1] == String::class.java
        }) {
            tryHookApm(m) { call ->
                nonReentrant(inGuard, { call.proceed() }) {
                    if (!hidePackages()) return@nonReentrant call.proceed()
                    val pkg = call.args.getOrNull(1) as? String
                    if (PackageConcealmentPolicy.shouldConcealPackage(sanitizer, pkg, sentinelPkg)) {
                        runDiagnosticCallback { onEvent("pm_check_permission") }
                        PackageManager.PERMISSION_DENIED
                    } else {
                        call.proceed()
                    }
                }
            }
        }
    }

    private fun resolveInfoPackage(info: ResolveInfo?): String? =
        info?.activityInfo?.packageName
            ?: info?.serviceInfo?.packageName
            ?: info?.providerInfo?.packageName
}
