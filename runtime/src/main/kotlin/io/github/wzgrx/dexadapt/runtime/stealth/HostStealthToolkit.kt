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
        "io.github.huskydg.magisk",
        "org.lsposed.lspatch",
        "icu.nullptr.hidemyapplist",
        "io.github.vvb2060.keyattestation",
        "com.zhenxi.hunter",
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
    private val hostProtectedRoots: List<String> = protectedHostPrefixes
        .map { it.trim().trimEnd('.') }
        .filter { it.isNotEmpty() }
        .distinct()

    private val hostProtectedBuckets: Array<List<String>> = buildAsciiBuckets(hostProtectedRoots)

    private val protectedRoots: List<String> = (DEFAULT_PROTECTED_PREFIXES + hostProtectedRoots)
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
        for (pkg in BuiltinStealthPackages.DEFAULT) {
            if (pkg !in CORE_UNHIDEABLE_PACKAGES && !matchesPrefixBucket(pkg, hostProtectedBuckets)) {
                add(pkg)
            }
        }
        for (raw in extraHiddenPackages) {
            val pkg = raw.trim()
            if (pkg.isNotEmpty() && pkg !in CORE_UNHIDEABLE_PACKAGES && !matchesPrefixBucket(pkg, hostProtectedBuckets)) {
                add(pkg)
            }
        }
        for (raw in modulePrefixes) {
            val pkg = raw.trim().trimEnd('.')
            if (pkg.isNotEmpty() && pkg !in CORE_UNHIDEABLE_PACKAGES && !matchesPrefixBucket(pkg, protectedBuckets)) {
                add(pkg)
            }
        }
    }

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
        if (packageName in CORE_UNHIDEABLE_PACKAGES) return false
        if (matchesPrefixBucket(packageName, hostProtectedBuckets)) return false
        if (packageName in hiddenPackages) return true
        if (matchesPrefixBucket(packageName, protectedBuckets)) return false
        return matchesPrefixBucket(packageName, classBuckets)
    }

    /** 判断文件路径或 `/proc/self/maps` 行是否暴露模块 APK、原生库或 Root/Hook 目录。 */
    fun shouldHidePath(pathOrLine: String?): Boolean {
        if (pathOrLine.isNullOrEmpty()) return false
        return shouldHidePathRange(pathOrLine, 0, pathOrLine.length)
    }

    private fun shouldHidePathRange(text: String, start: Int, end: Int): Boolean {
        if (start >= end) return false
        for (artifact in artifactPaths) {
            if (containsRange(text, artifact, start, end)) return true
        }
        for (marker in PATH_MARKERS) {
            if (containsIgnoreCaseAscii(text, marker, start, end)) return true
        }
        for (root in classRoots) {
            if (containsRange(text, root, start, end)) return true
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

    /** 逐行过滤 `/proc/self/maps` 或 `/proc/mounts` 文本中的敏感条目（无匹配时零分配原样返回引用）。 */
    fun sanitizeProcLines(rawText: String): String {
        if (rawText.isEmpty()) return rawText
        var sb: StringBuilder? = null
        var start = 0
        var keptAny = false
        while (start <= rawText.length) {
            val nl = rawText.indexOf('\n', start)
            val end = if (nl < 0) rawText.length else nl
            val hide = shouldHidePathRange(rawText, start, end)
            if (hide) {
                if (sb == null) {
                    sb = StringBuilder(rawText.length)
                    if (start > 0) {
                        // 之前保留的前缀末尾带有一个 '\n'，去掉末尾换行以便后续按 keptAny 统一拼接
                        val prefixEnd = if (rawText[start - 1] == '\n') start - 1 else start
                        sb.append(rawText, 0, prefixEnd)
                        keptAny = true
                    }
                }
            } else if (sb != null) {
                if (keptAny) sb.append('\n')
                sb.append(rawText, start, end)
                keptAny = true
            }
            if (nl < 0) break
            start = nl + 1
        }
        return sb?.toString() ?: rawText
    }

    companion object {
        private val NAMESPACE_BOUNDARIES = charArrayOf('.', '$', ':', '/')

        private val CORE_UNHIDEABLE_PACKAGES = setOf(
            "android",
            "com.android.systemui",
            "com.android.settings",
            "com.android.phone",
            "com.android.shell",
            "com.android.vending",
            "com.google.android.gms",
            "com.google.android.gsf",
            "com.google.android.webview",
        )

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

        internal fun containsRange(haystack: String, needle: String, startIndex: Int, endIndex: Int): Boolean {
            val nLen = needle.length
            if (nLen == 0) return true
            if (endIndex - startIndex < nLen) return false
            val idx = haystack.indexOf(needle, startIndex)
            return idx >= 0 && idx + nLen <= endIndex
        }

        /** 零分配 ASCII 大小写无关子串查找（[needleLowerAscii] 须为全小写 ASCII）。 */
        internal fun containsIgnoreCaseAscii(
            haystack: String,
            needleLowerAscii: String,
            startIndex: Int = 0,
            endIndex: Int = haystack.length,
        ): Boolean {
            val nLen = needleLowerAscii.length
            if (nLen == 0) return true
            val limit = endIndex - nLen
            if (startIndex > limit) return false
            val firstLower = needleLowerAscii[0].code
            val firstUpper = if (firstLower in 'a'.code..'z'.code) firstLower - 32 else firstLower
            var i = startIndex
            while (i <= limit) {
                val ch0 = haystack[i].code
                if (ch0 == firstLower || ch0 == firstUpper) {
                    var j = 1
                    while (j < nLen) {
                        val hc = haystack[i + j].code
                        val hl = if (hc in 'A'.code..'Z'.code) hc + 32 else hc
                        if (hl != needleLowerAscii[j].code) break
                        j++
                    }
                    if (j == nLen) return true
                }
                i++
            }
            return false
        }
    }
}

/**
 * 宿主 `PackageManager` 包可见性与 `Intent` 查询隐藏纯策略层（纯 JVM 可测）：
 * - 提供无特征的宿主子空间哨兵包名（`<hostPackage>.__concealed_pkg__`），让 `ApplicationPackageManager` 原生抛出
 *   带真实系统调用栈的 `NameNotFoundException`；
 * - 对列表型查询在零命中时直接原样返回原列表引用（零分配）。
 */
object PackageConcealmentPolicy {
    const val DEFAULT_SENTINEL_SUFFIX: String = ".__concealed_pkg__"

    fun sentinelPackageFor(hostPackageName: String? = null): String {
        val clean = hostPackageName?.trim()?.trimEnd('.').orEmpty()
        return if (clean.isEmpty()) "android$DEFAULT_SENTINEL_SUFFIX" else "$clean$DEFAULT_SENTINEL_SUFFIX"
    }

    @JvmOverloads
    fun shouldConcealPackage(
        sanitizer: StackTraceSanitizer,
        packageName: String?,
        sentinelPackage: String? = null,
    ): Boolean {
        val normalized = packageName?.trim().orEmpty()
        if (normalized.isEmpty()) return false
        if (normalized.endsWith(DEFAULT_SENTINEL_SUFFIX)) return false
        if (!sentinelPackage.isNullOrEmpty() && normalized == sentinelPackage) return false
        return sanitizer.shouldHidePackage(normalized)
    }

    @JvmOverloads
    fun shouldConcealIntent(
        sanitizer: StackTraceSanitizer,
        intentPackage: String?,
        componentPackage: String?,
        sentinelPackage: String? = null,
    ): Boolean =
        shouldConcealPackage(sanitizer, intentPackage, sentinelPackage) ||
            shouldConcealPackage(sanitizer, componentPackage, sentinelPackage)

    fun <T> filterList(
        items: List<T>,
        sanitizer: StackTraceSanitizer,
        packageOf: (T) -> String?,
    ): List<T> {
        var firstHidden = -1
        for (i in items.indices) {
            if (shouldConcealPackage(sanitizer, packageOf(items[i]))) {
                firstHidden = i
                break
            }
        }
        if (firstHidden < 0) return items
        val kept = ArrayList<T>(items.size - 1)
        for (i in 0 until firstHidden) kept.add(items[i])
        for (i in (firstHidden + 1) until items.size) {
            val item = items[i]
            if (!shouldConcealPackage(sanitizer, packageOf(item))) {
                kept.add(item)
            }
        }
        return kept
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
        // 2026 国内聚合与摇一摇 SDK 补充
        "com.adscope.amps",
        "com.adscope.asnp",
        "xyz.adscope.amps",
        "xyz.adscope.ad",
        "com.windmill.sdk",
        "com.tobid.sdk",
        "com.advance.sdk",
        "com.gromore.sdk",
        "com.hubcloud.adhubsdk",
        "com.iflytek.voiceads",
        "com.youdao.sdk.ydads",
        "com.ximalaya.ting.android.adsdk",
        "cn.admobiletop.adsuyi",
        "com.agg.sdk",
        // Google Play / 全球主流商业广告与聚合 SDK
        "com.google.android.gms.ads",
        "com.google.ads.mediation",
        "com.applovin",
        "com.unity3d.ads",
        "com.unity3d.services.ads",
        "com.ironsource.mediationsdk",
        "com.unity3d.ironsourceads",
        "com.facebook.ads",
        "com.vungle.ads",
        "com.liftoff.monetize",
        "com.inmobi",
        "com.chartboost.sdk",
        "com.fyber.inneractive",
        "com.digitalturbine.ignite",
        "com.moloco.sdk",
        "com.pangle.global",
        "sg.bigo.ads",
        "com.bigossp.ads",
        "com.yandex.mobile.ads",
        "io.bidmachine",
        "com.smaato.sdk",
        "net.pubnative.lite.sdk",
        "com.amazon.device.ads",
        "com.aps.sdk",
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
        "shakeview",
        "twistview",
    )

    /**
     * 预编译分桶策略（避免每次 `SensorManager.registerListener` 热路径重复归一化前缀与分配小写字符串）。
     */
    class CompiledPolicy @JvmOverloads constructor(
        extraAdPrefixes: Set<String> = emptySet(),
        exemptPrefixes: Set<String> = emptySet(),
    ) {
        private val hasExempt: Boolean
        private val exemptBuckets: Array<List<String>>
        private val adBuckets: Array<List<String>>

        init {
            val cleanExempt = exemptPrefixes.map { it.trim().trimEnd('.') }.filter { it.isNotEmpty() }.distinct()
            hasExempt = cleanExempt.isNotEmpty()
            exemptBuckets = StackTraceSanitizer.buildAsciiBuckets(cleanExempt)
            val cleanAd = (BUILTIN_AD_SDK_PREFIXES + extraAdPrefixes.map { it.trim().trimEnd('.') }.filter { it.isNotEmpty() }).distinct()
            adBuckets = StackTraceSanitizer.buildAsciiBuckets(cleanAd)
        }

        fun isExemptClass(className: String?): Boolean =
            hasExempt && !className.isNullOrEmpty() && StackTraceSanitizer.matchesPrefixBucket(className, exemptBuckets)

        fun isAdClass(className: String?): Boolean {
            if (className.isNullOrEmpty()) return false
            if (isExemptClass(className)) return false
            if (StackTraceSanitizer.matchesPrefixBucket(className, adBuckets)) return true
            for (i in SHAKE_CLASS_KEYWORDS.indices) {
                if (StackTraceSanitizer.containsIgnoreCaseAscii(className, SHAKE_CLASS_KEYWORDS[i])) return true
            }
            return false
        }

        @JvmOverloads
        fun shouldBlock(
            sensorType: Int,
            callerFrames: Array<StackTraceElement>,
            listenerClassName: String? = null,
            strictBlockAllMotion: Boolean = false,
        ): Boolean {
            if (!isMotionSensor(sensorType)) return false
            if (isExemptClass(listenerClassName)) return false
            var sawAd = !strictBlockAllMotion && isAdClass(listenerClassName)
            for (frame in callerFrames) {
                val cn = frame.className
                if (isExemptClass(cn)) return false
                if (!strictBlockAllMotion && !sawAd && !isFastRuntimeFrame(cn) && isAdClass(cn)) {
                    sawAd = true
                }
            }
            return strictBlockAllMotion || sawAd
        }

        @JvmOverloads
        fun shouldBlock(
            sensorType: Int,
            callerClassNames: Iterable<String>,
            listenerClassName: String? = null,
            strictBlockAllMotion: Boolean = false,
        ): Boolean {
            if (!isMotionSensor(sensorType)) return false
            if (isExemptClass(listenerClassName)) return false
            var sawAd = !strictBlockAllMotion && isAdClass(listenerClassName)
            for (cn in callerClassNames) {
                if (isExemptClass(cn)) return false
                if (!strictBlockAllMotion && !sawAd && !isFastRuntimeFrame(cn) && isAdClass(cn)) {
                    sawAd = true
                }
            }
            return strictBlockAllMotion || sawAd
        }
    }

    private fun isFastRuntimeFrame(cn: String): Boolean =
        cn.startsWith("java.") ||
            cn.startsWith("kotlin.") ||
            cn.startsWith("dalvik.") ||
            cn.startsWith("android.hardware.") ||
            cn.startsWith("android.os.") ||
            cn.startsWith("android.app.")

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
        for (i in SHAKE_CLASS_KEYWORDS.indices) {
            if (StackTraceSanitizer.containsIgnoreCaseAscii(className, SHAKE_CLASS_KEYWORDS[i])) return true
        }
        return false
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
