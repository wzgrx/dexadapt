package io.github.wzgrx.dexadapt.runtime.stealth

import java.util.Locale

/**
 * 常见 Root / Hook / 调试 / 检测器环境敏感包名集合（纯 JVM，供各宿主模块按需复用）。
 */
object BuiltinStealthPackages {
    val DEFAULT: Set<String> = setOf(
        "com.topjohnwu.magisk",
        "me.weishu.kernelsu",
        "me.weishu.kernelsu.pr",
        "com.rifsxd.ksunext",
        "com.sukisu.nova",
        "com.sukisu.nova.pr",
        "com.sukisu.ultra",
        "me.bmax.apatch",
        "org.lsposed.manager",
        "org.lsposed.daemon",
        "org.meowcat.edxposed.manager",
        "io.github.jingmatrix.vector",
        "org.matrix.vector",
        "moe.shizuku.privileged.api",
        "moe.shizuku.redirectstorage",
        "io.github.a13e300.ksuwebui",
        "com.tsng.hidemyapplist",
        "com.google.android.hmal",
        "com.omarea.vtools",
        "io.github.vvb2060.nativedetector",
        "io.github.vvb2060.magiskdetector",
        "io.github.huskydg.memorydetector",
        "icu.nullptr.applistdetector",
        "com.tsng.applistdetector",
        "com.byxiaorun.detector",
        "io.github.a13e300.dsf_detector",
        "com.junge.algorithmAidePro",
    )
}

/**
 * 高性能零正则调用栈、类名、包名与 `/proc` 映射脱敏器：
 * - 热路径采用 128 槽 ASCII 首字符分桶匹配，无正则表达式开销；
 * - 严格豁免系统命名空间（`android.*`、`java.*`、`kotlin.*` 等）以及调用方指定的宿主自身包名前缀，绝不误伤宿主正常业务栈；
 * - 覆盖 Xposed / LSPosed / Vector 跳板帧（`LSPHooker_*`、`EdHooker_*`）、DexKit / DexAdapt / ClearKit 及自定义模块命名空间。
 */
class StackTraceSanitizer @JvmOverloads constructor(
    modulePrefixes: Set<String> = emptySet(),
    protectedHostPrefixes: Set<String> = emptySet(),
    extraHiddenPackages: Set<String> = emptySet(),
    moduleArtifactPaths: Set<String> = emptySet(),
) {
    private val protectedRoots: List<String> = (DEFAULT_PROTECTED_PREFIXES + protectedHostPrefixes)
        .map { it.trim().trimEnd('.') }
        .filter { it.isNotEmpty() }
        .distinct()

    private val protectedBuckets: Array<List<String>> = buildAsciiBuckets(protectedRoots)

    private val classRoots: List<String> = (DEFAULT_FRAMEWORK_CLASS_PREFIXES + modulePrefixes)
        .map { it.trim().trimEnd('.') }
        .filter { it.isNotEmpty() && !matchesPrefixBucket(it, protectedBuckets) }
        .distinct()

    private val classBuckets: Array<List<String>> = buildAsciiBuckets(classRoots)

    private val hiddenPackages: Set<String> = buildSet {
        addAll(BuiltinStealthPackages.DEFAULT)
        addAll(modulePrefixes.map { it.trim().trimEnd('.') }.filter { it.isNotEmpty() })
        addAll(extraHiddenPackages.map { it.trim() }.filter { it.isNotEmpty() })
    }.filterNot { matchesPrefixBucket(it, protectedBuckets) }.toSet()

    private val artifactPaths: List<String> = moduleArtifactPaths
        .map { it.trim() }
        .filter { it.isNotEmpty() }
        .distinct()

    /** 判断类名是否属于 Hook 框架、模块运行时或动态跳板类。 */
    fun shouldHideClass(className: String?): Boolean {
        if (className.isNullOrEmpty()) return false
        if (matchesPrefixBucket(className, protectedBuckets)) return false
        if (isHookTrampolineClass(className)) return true
        return matchesPrefixBucket(className, classBuckets)
    }

    /** 判断应用包名是否属于模块自身或敏感 Root/Hook 环境包。 */
    fun shouldHidePackage(packageName: String?): Boolean {
        if (packageName.isNullOrEmpty()) return false
        if (matchesPrefixBucket(packageName, protectedBuckets)) return false
        if (packageName in hiddenPackages) return true
        return matchesPrefixBucket(packageName, classBuckets)
    }

    /** 判断文件路径或 `/proc/self/maps` 行是否暴露模块 APK、原生库或 Root/Hook 目录。 */
    fun shouldHidePath(pathOrLine: String?): Boolean {
        if (pathOrLine.isNullOrEmpty()) return false
        for (artifact in artifactPaths) {
            if (pathOrLine.contains(artifact)) return true
        }
        val lower = pathOrLine.lowercase(Locale.ROOT)
        for (marker in PATH_MARKERS) {
            if (lower.contains(marker)) return true
        }
        for (root in classRoots) {
            if (pathOrLine.contains(root)) return true
        }
        return false
    }

    /**
     * 清洗 `Throwable.getStackTrace` / `Thread.getStackTrace` 数组：
     * 若未命中任何需隐藏帧则直接原样返回输入数组（零额外分配）。
     */
    fun sanitizeStackTrace(frames: Array<StackTraceElement>): Array<StackTraceElement> {
        var firstHidden = -1
        for (i in frames.indices) {
            if (shouldHideClass(frames[i].className)) {
                firstHidden = i
                break
            }
        }
        if (firstHidden < 0) return frames
        val kept = ArrayList<StackTraceElement>(frames.size - 1)
        for (i in 0 until firstHidden) {
            kept.add(frames[i])
        }
        for (i in (firstHidden + 1) until frames.size) {
            val el = frames[i]
            if (!shouldHideClass(el.className)) {
                kept.add(el)
            }
        }
        return kept.toTypedArray()
    }

    /** 清洗栈帧列表；无隐藏项时原样返回原列表引用。 */
    fun sanitizeStackFrameList(frames: List<StackTraceElement>): List<StackTraceElement> {
        var firstHidden = -1
        for (i in frames.indices) {
            if (shouldHideClass(frames[i].className)) {
                firstHidden = i
                break
            }
        }
        if (firstHidden < 0) return frames
        val kept = ArrayList<StackTraceElement>(frames.size - 1)
        for (i in 0 until firstHidden) kept.add(frames[i])
        for (i in (firstHidden + 1) until frames.size) {
            val el = frames[i]
            if (!shouldHideClass(el.className)) kept.add(el)
        }
        return kept
    }

    /** 逐行过滤 `/proc/self/maps` 或 `/proc/mounts` 文本中的敏感条目。 */
    fun sanitizeProcLines(rawText: String): String {
        if (rawText.isEmpty() || !shouldHidePath(rawText)) return rawText
        val sb = StringBuilder(rawText.length)
        var start = 0
        var first = true
        while (start <= rawText.length) {
            val nl = rawText.indexOf('\n', start)
            val end = if (nl < 0) rawText.length else nl
            val line = rawText.substring(start, end)
            if (!shouldHidePath(line)) {
                if (!first) sb.append('\n')
                sb.append(line)
                first = false
            }
            if (nl < 0) break
            start = nl + 1
        }
        return sb.toString()
    }

    companion object {
        private val NAMESPACE_BOUNDARIES = charArrayOf('.', '$', ':', '/')

        private val DEFAULT_PROTECTED_PREFIXES = listOf(
            "android",
            "androidx",
            "com.android",
            "com.google.android",
            "dalvik",
            "java",
            "javax",
            "jdk",
            "kotlin",
            "kotlinx",
            "libcore",
            "org.json",
            "sun",
        )

        private val DEFAULT_FRAMEWORK_CLASS_PREFIXES = listOf(
            "de.robv.android.xposed",
            "io.github.libxposed",
            "org.lsposed",
            "org.meowcat.edxposed",
            "org.luckypray.dexkit",
            "io.github.wzgrx.dexadapt",
            "io.github.wzgrx.clearkit",
            "io.github.wzgrx.weclear",
            "io.github.wzgrx.omniclear",
            "io.github.wzgrx.biliclear",
            "com.skyhand.redbookhelper",
            "com.highcapable.yukihookapi",
            "com.highcapable.kavaref",
            "com.github.kyuubiran.ezxhelper",
        )

        private val PATH_MARKERS = arrayOf(
            "/data/adb/lspd",
            "/data/adb/modules",
            "/data/adb/ksu",
            "/data/adb/ap",
            "/data/adb/magisk",
            "/data/adb/tricky_store",
            "xposedbridge.jar",
            "liblspd.so",
            "liblsplant.so",
            "libdexkit.so",
            "libzygisk.so",
            "libshamiko.so",
            "frida-agent",
            "gum-js-loop",
        )

        internal fun isHookTrampolineClass(name: String): Boolean =
            name.startsWith("LSPHooker_") ||
                name.startsWith("EdHooker_") ||
                name.contains(".LSPHooker_") ||
                name.contains("\$LSPHooker_") ||
                name.contains(".EdHooker_") ||
                name.contains("\$EdHooker_")

        internal fun buildAsciiBuckets(prefixes: List<String>): Array<List<String>> =
            Array(128) { code ->
                prefixes.filter { it.isNotEmpty() && it[0].code == code }
            }

        internal fun matchesPrefixBucket(value: String, buckets: Array<List<String>>): Boolean {
            if (value.isEmpty()) return false
            val first = value[0].code
            if (first !in 0 until buckets.size) return false
            val candidates = buckets[first]
            for (i in candidates.indices) {
                val root = candidates[i]
                if (value == root) return true
                if (value.length > root.length && value.startsWith(root)) {
                    val boundary = value[root.length]
                    if (boundary in NAMESPACE_BOUNDARIES) return true
                }
            }
            return false
        }
    }
}

/**
 * 摇一摇 / 扭一扭广告运动传感器注册识别器（纯 JVM，零 Android 依赖）：
 * - 精准识别被开屏/信息流摇一摇与扭一扭广告滥用的加速度计、陀螺仪、线性加速度、旋转矢量与重力传感器；
 * - 内置 2026 主流商业广告 SDK（穿山甲/GroMore、优量汇/GDT/AMS/TME、快手、百度、Tanx、倍孜、章鱼、京东、TopOn、SigMob、Mintegral、厂商联盟及主流宿主内置广告包）调用栈前缀分桶；
 * - 支持 `exemptPrefixes` 豁免相机、地图导航、视频播放器重力旋转与计步业务，确保正常功能不受影响。
 */
object AdSdkSensorClassifier {
    const val TYPE_ACCELEROMETER: Int = 1
    const val TYPE_MAGNETIC_FIELD: Int = 2
    @Suppress("DEPRECATION")
    const val TYPE_ORIENTATION: Int = 3
    const val TYPE_GYROSCOPE: Int = 4
    const val TYPE_GRAVITY: Int = 9
    const val TYPE_LINEAR_ACCELERATION: Int = 10
    const val TYPE_ROTATION_VECTOR: Int = 11
    const val TYPE_GAME_ROTATION_VECTOR: Int = 15
    const val TYPE_GYROSCOPE_UNCALIBRATED: Int = 16
    const val TYPE_ACCELEROMETER_UNCALIBRATED: Int = 35

    /** 摇一摇 / 扭一扭广告使用的全部运动与姿态传感器类型编号集合（不含光线、距离、气压、计步器）。 */
    val MOTION_SENSOR_TYPES: Set<Int> = setOf(
        TYPE_ACCELEROMETER,
        TYPE_ORIENTATION,
        TYPE_GYROSCOPE,
        TYPE_GRAVITY,
        TYPE_LINEAR_ACCELERATION,
        TYPE_ROTATION_VECTOR,
        TYPE_GAME_ROTATION_VECTOR,
        TYPE_GYROSCOPE_UNCALIBRATED,
        TYPE_ACCELEROMETER_UNCALIBRATED,
    )

    /** 内置主流第三方及宿主商业广告 SDK 包名前缀。 */
    val BUILTIN_AD_SDK_PREFIXES: List<String> = listOf(
        "com.bytedance.sdk.openadsdk",
        "com.bytedance.msdk",
        "com.bytedance.ads",
        "com.ss.android.ad.splash",
        "com.pgl.ssdk",
        "com.qq.e.comm",
        "com.qq.e.ads",
        "com.tencent.ams",
        "com.tencent.tgpa",
        "com.tencent.adcore",
        "com.tencentmusic.ad",
        "com.kwad.sdk",
        "com.kwad.components",
        "com.baidu.mobads",
        "com.alimm.tanx",
        "com.beizi.ad",
        "com.beizi.fusion",
        "com.octopus.ad",
        "com.jd.ad.sdk",
        "com.anythink.core",
        "com.anythink.splashad",
        "com.anythink.nativead",
        "com.tradplus.ads",
        "com.sigmob.sdk",
        "com.mbridge.msdk",
        "com.meishu.sdk",
        "com.huawei.hms.ads",
        "com.hihonor.adsdk",
        "com.heytap.msp.mobad",
        "com.opos.ads",
        "com.vivo.mobilead",
        "com.miui.zeus.mimo",
        "com.sina.weibo.ad",
        "com.weibo.mobileads",
        "com.zhihu.adx",
        "com.zhihu.android.ad",
        "com.zhihu.android.commercial",
        "com.xingin.ad",
        "com.xingin.commercial",
        "com.bilibili.ad",
        "tv.danmaku.bili.ui.splash.ad",
        "cn.kuwo.mod.mobilead",
        "com.hupu.ad",
        "com.douban.ad",
        "com.sohu.inputmethod.ad",
    )

    private val builtinAdBuckets: Array<List<String>> =
        StackTraceSanitizer.buildAsciiBuckets(BUILTIN_AD_SDK_PREFIXES)

    private val SHAKE_CLASS_KEYWORDS: List<String> = listOf(
        "shakesensor",
        "shakead",
        "adshake",
        "splashshake",
        "twistsensor",
        "twistad",
        "adtwist",
        "wrigglesensor",
    )

    fun isMotionSensor(sensorType: Int): Boolean = sensorType in MOTION_SENSOR_TYPES

    fun isAdClassName(
        className: String?,
        extraAdPrefixes: Set<String> = emptySet(),
        exemptPrefixes: Set<String> = emptySet(),
    ): Boolean {
        if (className.isNullOrEmpty()) return false
        if (exemptPrefixes.any { it.isNotEmpty() && hasNamespacePrefix(className, it) }) return false
        if (StackTraceSanitizer.matchesPrefixBucket(className, builtinAdBuckets)) return true
        if (extraAdPrefixes.any { it.isNotEmpty() && hasNamespacePrefix(className, it) }) return true
        val lower = className.lowercase(Locale.ROOT)
        return SHAKE_CLASS_KEYWORDS.any { lower.contains(it) }
    }

    /**
     * 判断某次 `SensorManager.registerListener` 是否应被拦截：
     * - 非运动类传感器恒放行（`false`）；
     * - 若监听器或任意调用栈帧命中 `exemptPrefixes`（如播放器屏幕方向监听 ` OrientationEventListener` 豁免项），优先放行；
     * - 若 [strictBlockAllMotion] 为真，直接拦截该运动传感器；
     * - 否则当监听器类名或调用栈命中任一内置/扩展广告 SDK 前缀或摇一摇广告特征类名时返回 `true`。
     */
    @JvmOverloads
    fun shouldBlockRegistration(
        sensorType: Int,
        callerFrames: Array<StackTraceElement>,
        listenerClassName: String? = null,
        strictBlockAllMotion: Boolean = false,
        extraAdPrefixes: Set<String> = emptySet(),
        exemptPrefixes: Set<String> = emptySet(),
    ): Boolean {
        if (!isMotionSensor(sensorType)) return false
        if (!listenerClassName.isNullOrEmpty() && exemptPrefixes.any { it.isNotEmpty() && hasNamespacePrefix(listenerClassName, it) }) {
            return false
        }
        var sawAd = !strictBlockAllMotion && isAdClassName(listenerClassName, extraAdPrefixes, emptySet())
        for (frame in callerFrames) {
            val cn = frame.className
            if (exemptPrefixes.any { it.isNotEmpty() && hasNamespacePrefix(cn, it) }) {
                return false
            }
            if (!strictBlockAllMotion && !sawAd && isAdClassName(cn, extraAdPrefixes, emptySet())) {
                sawAd = true
            }
        }
        return strictBlockAllMotion || sawAd
    }

    @JvmOverloads
    fun shouldBlockRegistration(
        sensorType: Int,
        callerClassNames: Iterable<String>,
        listenerClassName: String? = null,
        strictBlockAllMotion: Boolean = false,
        extraAdPrefixes: Set<String> = emptySet(),
        exemptPrefixes: Set<String> = emptySet(),
    ): Boolean {
        if (!isMotionSensor(sensorType)) return false
        if (!listenerClassName.isNullOrEmpty() && exemptPrefixes.any { it.isNotEmpty() && hasNamespacePrefix(listenerClassName, it) }) {
            return false
        }
        var sawAd = !strictBlockAllMotion && isAdClassName(listenerClassName, extraAdPrefixes, emptySet())
        for (cn in callerClassNames) {
            if (exemptPrefixes.any { it.isNotEmpty() && hasNamespacePrefix(cn, it) }) {
                return false
            }
            if (!strictBlockAllMotion && !sawAd && isAdClassName(cn, extraAdPrefixes, emptySet())) {
                sawAd = true
            }
        }
        return strictBlockAllMotion || sawAd
    }

    private fun hasNamespacePrefix(className: String, prefix: String): Boolean {
        val clean = prefix.trim().trimEnd('.')
        if (clean.isEmpty()) return false
        if (className == clean) return true
        return className.length > clean.length &&
            className.startsWith(clean) &&
            (className[clean.length] == '.' || className[clean.length] == '$')
    }
}

/**
 * 系统无障碍状态与开发者/USB 调试开关隐藏纯策略层（纯 JVM 可测）：
 * - 对宿主风控探针隐藏 `accessibility_enabled`、`touch_exploration_enabled`、`enabled_accessibility_services`；
 * - 对宿主风控探针隐藏 `adb_enabled`、`development_settings_enabled`、`adb_wifi_enabled`。
 */
object EnvironmentConcealmentPolicy {
    const val KEY_ACCESSIBILITY_ENABLED = "accessibility_enabled"
    const val KEY_TOUCH_EXPLORATION_ENABLED = "touch_exploration_enabled"
    const val KEY_ENABLED_ACCESSIBILITY_SERVICES = "enabled_accessibility_services"

    const val KEY_ADB_ENABLED = "adb_enabled"
    const val KEY_ADB_WIFI_ENABLED = "adb_wifi_enabled"
    const val KEY_DEVELOPMENT_SETTINGS_ENABLED = "development_settings_enabled"

    private val DEV_ZERO_KEYS = setOf(
        KEY_ADB_ENABLED,
        KEY_ADB_WIFI_ENABLED,
        KEY_DEVELOPMENT_SETTINGS_ENABLED,
    )

    private val A11Y_ZERO_KEYS = setOf(
        KEY_ACCESSIBILITY_ENABLED,
        KEY_TOUCH_EXPLORATION_ENABLED,
    )

    private fun normalizeHiddenPackages(packages: Set<String>): Set<String> =
        packages.map { it.trim().lowercase(Locale.ROOT) }.filter { it.isNotEmpty() }.toSet()

    private fun filterEnabledServicesRaw(raw: String?, normalizedHidden: Set<String>): String {
        if (raw.isNullOrEmpty()) return ""
        return raw.split(':')
            .filter { entry ->
                val pkg = entry.substringBefore('/').trim().lowercase(Locale.ROOT)
                pkg.isNotEmpty() && pkg !in normalizedHidden
            }
            .joinToString(":")
    }

    /** 若命中需隐藏的 `Settings.Secure` / `Settings.Global` 字符串键则返回伪装字符串，否则返回 `null`。 */
    @JvmOverloads
    fun spoofSettingsString(
        key: String?,
        original: String?,
        hideDeveloperAndAdb: Boolean,
        hideAccessibility: Boolean,
        hiddenAccessibilityPackages: Set<String> = emptySet(),
        remainingEnabledServicesRaw: String? = null,
    ): String? {
        if (key.isNullOrEmpty()) return null
        if (hideDeveloperAndAdb && key in DEV_ZERO_KEYS) return "0"
        if (hideAccessibility) {
            val normalizedHidden = normalizeHiddenPackages(hiddenAccessibilityPackages)
            if (key == KEY_ENABLED_ACCESSIBILITY_SERVICES) {
                if (normalizedHidden.isEmpty()) return ""
                return filterEnabledServicesRaw(original, normalizedHidden)
            }
            if (key == KEY_TOUCH_EXPLORATION_ENABLED) {
                return if (normalizedHidden.isEmpty()) "0" else null
            }
            if (key == KEY_ACCESSIBILITY_ENABLED) {
                if (normalizedHidden.isEmpty()) return "0"
                // 按定向包名过滤时，仅当过滤后已无任何剩余启用服务时才将总开关伪装为 "0"，保持前后接口自洽
                return if (remainingEnabledServicesRaw != null && filterEnabledServicesRaw(remainingEnabledServicesRaw, normalizedHidden).isEmpty()) "0" else null
            }
        }
        return null
    }

    /** 若命中需隐藏的 `Settings.Secure` / `Settings.Global` 整型键则返回 `0`，否则返回 `null`。 */
    @JvmOverloads
    fun spoofSettingsInt(
        key: String?,
        hideDeveloperAndAdb: Boolean,
        hideAccessibility: Boolean,
        hiddenAccessibilityPackages: Set<String> = emptySet(),
        remainingEnabledServicesRaw: String? = null,
    ): Int? {
        if (key.isNullOrEmpty()) return null
        if (hideDeveloperAndAdb && key in DEV_ZERO_KEYS) return 0
        if (hideAccessibility) {
            val normalizedHidden = normalizeHiddenPackages(hiddenAccessibilityPackages)
            if (key == KEY_TOUCH_EXPLORATION_ENABLED) {
                return if (normalizedHidden.isEmpty()) 0 else null
            }
            if (key == KEY_ACCESSIBILITY_ENABLED) {
                if (normalizedHidden.isEmpty()) return 0
                return if (remainingEnabledServicesRaw != null && filterEnabledServicesRaw(remainingEnabledServicesRaw, normalizedHidden).isEmpty()) 0 else null
            }
        }
        return null
    }
}
