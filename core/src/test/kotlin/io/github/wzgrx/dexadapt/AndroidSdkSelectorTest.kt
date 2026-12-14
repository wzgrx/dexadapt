package io.github.wzgrx.dexadapt

import io.github.wzgrx.dexadapt.buildlogic.AndroidSdkSelector
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.junit.runners.Parameterized
import java.io.File

/**
 * DA-05 参数化单测：直接调用 `build-logic` 生产实现 [AndroidSdkSelector.parsePlatformVersion]，
 * 验证主版本/次版本/扩展版本解析、非法目录名及整数溢出拒绝（彻底消除测试镜像漂移）。
 */
@RunWith(Parameterized::class)
class AndroidPlatformVersionParseParameterizedTest(
    private val dirName: String,
    private val expectedMajor: Int?,
    private val expectedMinor: Int?,
    private val expectedExt: Int?,
) {
    @Test
    fun `解析平台目录名元组`() {
        val parsed = AndroidSdkSelector.parsePlatformVersion(dirName)
        if (expectedMajor == null) {
            assertNull("期望非法或溢出目录名 $dirName 返回 null", parsed)
        } else {
            assertNotNull("期望合法目录名 $dirName 解析成功", parsed)
            assertEquals(expectedMajor, parsed?.major)
            assertEquals(expectedMinor, parsed?.minor)
            assertEquals(expectedExt, parsed?.extension)
        }
    }

    companion object {
        @JvmStatic
        @Parameterized.Parameters(name = "{0} -> ({1},{2},{3})")
        fun cases(): Collection<Array<Any?>> = listOf(
            arrayOf("android-35", 35, 0, 0),
            arrayOf("android-36", 36, 0, 0),
            arrayOf("android-36-ext9", 36, 0, 9),
            arrayOf("android-36-ext15", 36, 0, 15),
            arrayOf("android-37.0", 37, 0, 0),
            arrayOf("android-37.2", 37, 2, 0),
            arrayOf("android-37.10", 37, 10, 0),
            arrayOf("android-36.1-ext12", 36, 1, 12),
            arrayOf("android-9", 9, 0, 0),
            arrayOf("android-VanillaIceCream", null, null, null),
            arrayOf("android-", null, null, null),
            arrayOf("android-36foo", null, null, null),
            arrayOf("android-36-ext", null, null, null),
            arrayOf("android-36.abc", null, null, null),
            arrayOf("platform-36", null, null, null),
            arrayOf("", null, null, null),
            // P2-08：各数值分量溢出 Int 时必须拒绝（返回 null），绝不静默归零
            arrayOf("android-99999999999", null, null, null),
            arrayOf("android-36.99999999999", null, null, null),
            arrayOf("android-36-ext99999999999", null, null, null),
            arrayOf("android-36.1-ext99999999999", null, null, null),
        )
    }
}

/**
 * DA-05 确定性选择与覆盖策略单测：直接调用 `settings.gradle.kts` 复用的生产实现 [AndroidSdkSelector]。
 */
class AndroidSdkSelectorTest {
    @get:Rule
    val temp = TemporaryFolder()

    private fun createPlatform(sdk: File, dirName: String): File {
        val dir = File(File(sdk, "platforms"), dirName)
        val _ = dir.mkdirs()
        val jar = File(dir, "android.jar")
        jar.writeBytes(byteArrayOf(0x50, 0x4B, 0x05, 0x06))
        return jar
    }

    @Test
    fun `按完整版本元组数值降序选择而非字典序`() {
        val sdk = temp.newFolder("sdk")
        createPlatform(sdk, "android-9")
        createPlatform(sdk, "android-35")
        createPlatform(sdk, "android-36")
        createPlatform(sdk, "android-36-ext9")
        createPlatform(sdk, "android-36-ext15")
        createPlatform(sdk, "android-37.0")
        createPlatform(sdk, "android-37.2")
        val highest = createPlatform(sdk, "android-37.10")
        createPlatform(sdk, "android-VanillaIceCream")

        val selected = AndroidSdkSelector.resolve(emptyMap(), listOf("env:ANDROID_HOME" to sdk))
        assertNotNull(selected)
        assertEquals("android-37.10", selected?.platformId)
        assertEquals(highest.canonicalPath, selected?.jar?.canonicalPath)
    }

    @Test
    fun `同主版本优先比较扩展版本数值而非字符串字典序`() {
        val sdk = temp.newFolder("sdk-ext")
        createPlatform(sdk, "android-36")
        createPlatform(sdk, "android-36-ext9")
        val ext15 = createPlatform(sdk, "android-36-ext15")

        val selected = AndroidSdkSelector.resolve(emptyMap(), listOf("env:ANDROID_HOME" to sdk))
        assertEquals("android-36-ext15", selected?.platformId)
        assertEquals(ext15.canonicalPath, selected?.jar?.canonicalPath)
    }

    @Test
    fun `显式 DEXADAPT_ANDROID_JAR 与 DEXADAPT_ANDROID_PLATFORM 覆盖与关闭模式`() {
        val sdk = temp.newFolder("sdk-override")
        val jar35 = createPlatform(sdk, "android-35")
        createPlatform(sdk, "android-37.2")

        val byPlatform = AndroidSdkSelector.resolve(
            env = mapOf("DEXADAPT_ANDROID_PLATFORM" to "35"),
            sdkRoots = listOf("env:ANDROID_HOME" to sdk),
        )
        assertEquals("android-35", byPlatform?.platformId)
        assertEquals(jar35.canonicalPath, byPlatform?.jar?.canonicalPath)

        val byJar = AndroidSdkSelector.resolve(
            env = mapOf("DEXADAPT_ANDROID_JAR" to jar35.absolutePath),
            sdkRoots = listOf("env:ANDROID_HOME" to sdk),
        )
        assertEquals("android-35", byJar?.platformId)
        assertEquals("env:DEXADAPT_ANDROID_JAR", byJar?.source)

        val disabledByJar = AndroidSdkSelector.resolve(
            env = mapOf("DEXADAPT_ANDROID_JAR" to "none"),
            sdkRoots = listOf("env:ANDROID_HOME" to sdk),
        )
        assertNull(disabledByJar)

        val disabledByPlatform = AndroidSdkSelector.resolve(
            env = mapOf("DEXADAPT_ANDROID_PLATFORM" to "off"),
            sdkRoots = listOf("env:ANDROID_HOME" to sdk),
        )
        assertNull(disabledByPlatform)
    }

    @Test
    fun `显式指定不存在的平台或 JAR 立即抛出 SelectionException 不静默回退`() {
        val sdk = temp.newFolder("sdk-missing")
        createPlatform(sdk, "android-35")
        assertThrows(AndroidSdkSelector.SelectionException::class.java) {
            AndroidSdkSelector.resolve(
                env = mapOf("DEXADAPT_ANDROID_PLATFORM" to "android-99"),
                sdkRoots = listOf("env:ANDROID_HOME" to sdk),
            )
        }
        assertThrows(AndroidSdkSelector.SelectionException::class.java) {
            AndroidSdkSelector.resolve(
                env = mapOf("DEXADAPT_ANDROID_JAR" to File(temp.root, "missing.jar").absolutePath),
                sdkRoots = listOf("env:ANDROID_HOME" to sdk),
            )
        }
    }

    @Test
    fun `数值溢出平台目录不会被预览兜底误选中且合法预览平台仍可兜底`() {
        val overflowSdk = temp.newFolder("sdk-overflow-only")
        createPlatform(overflowSdk, "android-99999999999")
        assertNull(
            "数值溢出目录不得被预览兜底选中",
            AndroidSdkSelector.resolve(emptyMap(), listOf("env:ANDROID_HOME" to overflowSdk)),
        )

        val previewSdk = temp.newFolder("sdk-preview-only")
        val previewJar = createPlatform(previewSdk, "android-VanillaIceCream")
        val selected = AndroidSdkSelector.resolve(emptyMap(), listOf("env:ANDROID_HOME" to previewSdk))
        assertNotNull(selected)
        assertEquals("android-VanillaIceCream", selected?.platformId)
        assertEquals(previewJar.canonicalPath, selected?.jar?.canonicalPath)
    }

    @Test
    fun `candidateSdkRoots 按优先级组装环境变量与用户目录并由 settings_gradle_kts 直接委托`() {
        val fakeHome = temp.newFolder("fake-home")
        val sdk1 = temp.newFolder("sdk1")
        val sdk2 = temp.newFolder("sdk2")
        val roots = AndroidSdkSelector.candidateSdkRoots(
            env = mapOf(
                "ANDROID_HOME" to sdk1.absolutePath,
                "ANDROID_SDK_ROOT" to sdk2.absolutePath,
            ),
            userHome = fakeHome.absolutePath,
        )
        assertEquals("env:ANDROID_HOME", roots[0].first)
        assertEquals(sdk1.canonicalPath, roots[0].second.canonicalPath)
        assertEquals("env:ANDROID_SDK_ROOT", roots[1].first)
        assertEquals(sdk2.canonicalPath, roots[1].second.canonicalPath)

        // 确认根目录 settings.gradle.kts 直接委托给 build-logic 生产插件，不再维护复制代码
        val rootDir = generateSequence(File(System.getProperty("user.dir"))) { it.parentFile }
            .firstOrNull { File(it, "settings.gradle.kts").isFile }
        assertNotNull("应定位到仓库根目录 settings.gradle.kts", rootDir)
        val content = File(checkNotNull(rootDir), "settings.gradle.kts").readText(Charsets.UTF_8)
        assertTrue(content.contains("includeBuild(\"build-logic\")"))
        assertTrue(content.contains("AndroidSdkSettingsPlugin.resolveForGradle()"))
    }
}
