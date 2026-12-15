package io.github.wzgrx.dexadapt.hooks

import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class ConsumerProguardRulesTest {
    private val resourcePath = "META-INF/proguard/dexadapt-hooks.pro"

    private fun readRulesLines(): List<String> {
        val loader = javaClass.classLoader ?: ClassLoader.getSystemClassLoader()
        val stream = loader.getResourceAsStream(resourcePath)
        assertNotNull("dexadapt-hooks 必须内嵌消费者 R8 规则：$resourcePath", stream)
        return checkNotNull(stream).bufferedReader(Charsets.UTF_8).use { reader ->
            reader.readLines()
                .map { it.trim() }
                .filter { it.isNotEmpty() && !it.startsWith("#") }
        }
    }

    @Test
    fun consumerRules_coverAllFiveOptionalHookFrameworks() {
        val lines = readRulesLines()
        val expected = listOf(
            "-dontwarn de.robv.android.xposed.**",
            "-dontwarn io.github.libxposed.api.**",
            "-dontwarn com.highcapable.yukihookapi.**",
            "-dontwarn com.highcapable.kavaref.**",
            "-dontwarn com.github.kyuubiran.ezxhelper.**",
        )
        for (rule in expected) {
            assertTrue("缺少必需的 R8 消费规则：$rule（实际：$lines）", rule in lines)
        }
        assertTrue("消费者规则仅应包含明确登记的五组可选框架规则", lines.size == expected.size)
    }

    @Test
    fun consumerRules_forbidOverbroadSuppressionsAndKeepAll() {
        val lines = readRulesLines()
        val forbidden = listOf(
            "-ignorewarnings",
            "-dontwarn **",
            "-dontwarn android.**",
            "-dontwarn java.**",
            "-keep class io.github.wzgrx.dexadapt.** { *; }",
        )
        for (bad in forbidden) {
            assertFalse("禁止过宽的 R8 规则：$bad", lines.any { it.equals(bad, ignoreCase = true) })
        }
        assertFalse("禁止任何 -keep 规则阻断未使用适配器裁剪", lines.any { it.startsWith("-keep") })
    }

    @Test
    fun hooksMainSources_onlyImportCoveredOptionalFrameworks() {
        val rules = readRulesLines()
        val coveredPrefixes = rules.mapNotNull { line ->
            if (line.startsWith("-dontwarn ") && line.endsWith(".**")) {
                line.removePrefix("-dontwarn ").removeSuffix("**")
            } else {
                null
            }
        }
        val mainDir = File("src/main/kotlin").takeIf { it.isDirectory }
            ?: File("hooks/src/main/kotlin")
        assertTrue("找不到 hooks 主源码目录：${mainDir.absolutePath}", mainDir.isDirectory)
        val allowedStandardPrefixes = listOf(
            "io.github.wzgrx.dexadapt.",
            "android.",
            "java.",
            "javax.",
            "kotlin.",
            "kotlinx.",
            "org.json.",
        )
        val importRegex = Regex("""^\s*import\s+([A-Za-z0-9_.]+)""")
        val uncovered = ArrayList<String>()
        mainDir.walkTopDown().filter { it.isFile && it.extension == "kt" }.forEach { file ->
            file.readLines(Charsets.UTF_8).forEach { line ->
                val match = importRegex.find(line) ?: return@forEach
                val pkg = match.groupValues[1]
                val ok = allowedStandardPrefixes.any { pkg.startsWith(it) } ||
                    coveredPrefixes.any { pkg.startsWith(it) }
                if (!ok) {
                    uncovered.add("${file.name}: $pkg")
                }
            }
        }
        assertTrue("发现未被消费者 R8 规则覆盖的外部可选框架引用：$uncovered", uncovered.isEmpty())
    }
}
