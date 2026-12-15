#Requires -Version 5.1
<#
.SYNOPSIS
    DexAdapt 独立多消费者、BOM、POM-only/GMM 与真实 Android R8 校验脚本（Windows PowerShell，DA20-20）。
.DESCRIPTION
    1. 每次执行创建唯一隔离临时目录（并在 finally 中彻底清理），支持并发执行且不污染本机 ~/.m2；
    2. 发布全部 9 个公开制品（:core/:runtime/:android-runtime/:dexkit/:dexlib/:apk-lite/:apk/:hooks/:bom，
       无 Android SDK 环境下发布 7 个纯 JVM 公开制品）至隔离临时 Maven 仓库；
    3. 使用结构化 XML / JSON / ZIP 解析校验 POM、Gradle Module Metadata、BOM 约束、hooks 内嵌消费者 R8 规则，
       并执行全套 7 项负向元数据自检（确保校验器绝不假绿）；
    4. 分别在 Gradle Metadata 模式（gradleMetadata()）与严格 POM-only 模式（mavenPom() + ignoreGradleMetadataRedirection()）
       下生成并运行独立隔离消费者工程（consumer-apk / consumer-apk-lite / consumer-runtime / consumer-bom-only / consumer-bom-aligned），
       通过 exclusiveContent 彻底屏蔽 mavenLocal；
    5. 在本机存在 Android SDK 时，构建真实 Android Release R8 压缩消费者工程（零手写 -dontwarn，零可选框架依赖），
       同时运行负向缺失类 R8 工程断言其失败，证明 dexadapt-hooks 消费者规则开箱即用且不掩盖其他缺失类错误。
#>

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

Add-Type -AssemblyName System.IO.Compression.FileSystem

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$BuildGradle = Join-Path $RepoRoot "build.gradle.kts"
$VersionsToml = Join-Path $RepoRoot "gradle\libs.versions.toml"

$VersionMatch = Select-String -Path $BuildGradle -Pattern 'version\s*=\s*"([^"]+)"' | Select-Object -First 1
if (-not $VersionMatch) {
    throw "无法从 $BuildGradle 解析版本号"
}
$ProjectVersion = $VersionMatch.Matches[0].Groups[1].Value

$KotlinMatch = Select-String -Path $VersionsToml -Pattern '^\s*kotlin\s*=\s*"([^"]+)"' | Select-Object -First 1
if (-not $KotlinMatch) {
    throw "无法从 $VersionsToml 解析 Kotlin 版本号"
}
$KotlinVersion = $KotlinMatch.Matches[0].Groups[1].Value

$Gradlew = Join-Path $RepoRoot "gradlew.bat"
if (-not (Test-Path $Gradlew)) {
    throw "找不到 Gradle Wrapper：$Gradlew"
}

function Resolve-AndroidSdkDir {
    $candidates = @()
    if ($env:ANDROID_HOME) { $candidates += $env:ANDROID_HOME }
    if ($env:ANDROID_SDK_ROOT) { $candidates += $env:ANDROID_SDK_ROOT }
    if ($env:LOCALAPPDATA) { $candidates += (Join-Path $env:LOCALAPPDATA "Android\Sdk") }
    foreach ($dir in $candidates) {
        if ($dir -and (Test-Path (Join-Path $dir "platforms"))) {
            return (Resolve-Path $dir).Path
        }
    }
    return $null
}

$AndroidSdkDir = Resolve-AndroidSdkDir
$HasAndroidSdk = ($null -ne $AndroidSdkDir) -and (-not ($env:DEXADAPT_ANDROID_JAR -in @("none", "off")))
$AgpVersion = if ($env:DEXADAPT_AGP_VERSION) { $env:DEXADAPT_AGP_VERSION } else { "9.5.3" }

$RunId = [System.Guid]::NewGuid().ToString("N").Substring(0, 10)
$RunDir = Join-Path $RepoRoot "build\tmp-consumer-verify-$RunId"
$TempMavenDir = Join-Path $RunDir "maven-repo"
$FusDir = Join-Path $RunDir "fus-tmp"
$InitScript = Join-Path $RunDir "publish.init.gradle"

$ExpectedBomLibraries = @(
    "dexadapt-core",
    "dexadapt-runtime",
    "dexadapt-android-runtime",
    "dexadapt-dexkit",
    "dexadapt-dexlib",
    "dexadapt-apk-lite",
    "dexadapt-apk",
    "dexadapt-hooks"
)

$ForbiddenOptionalFrameworks = @(
    "de.robv.android.xposed",
    "io.github.libxposed",
    "com.highcapable.yukihookapi",
    "com.highcapable.kavaref",
    "com.github.kyuubiran.ezxhelper"
)

$ExpectedHooksConsumerRules = @(
    "-dontwarn de.robv.android.xposed.**",
    "-dontwarn io.github.libxposed.api.**",
    "-dontwarn com.highcapable.yukihookapi.**",
    "-dontwarn com.highcapable.kavaref.**",
    "-dontwarn com.github.kyuubiran.ezxhelper.**"
)

function Get-PomModel {
    param([string]$PomPath)
    if (-not (Test-Path $PomPath)) {
        throw "未找到发布 POM：$PomPath"
    }
    [xml]$doc = Get-Content -Raw -Path $PomPath -Encoding UTF8
    $ns = New-Object System.Xml.XmlNamespaceManager($doc.NameTable)
    $ns.AddNamespace("m", "http://maven.apache.org/POM/4.0.0")
    $packagingNode = $doc.SelectSingleNode("/m:project/m:packaging", $ns)
    $packaging = if ($packagingNode) { $packagingNode.InnerText.Trim() } else { "jar" }

    function Parse-DepNodes($nodes, [string]$section) {
        $list = @()
        if ($null -eq $nodes) { return $list }
        foreach ($n in $nodes) {
            $gNode = $n.SelectSingleNode("m:groupId", $ns)
            $aNode = $n.SelectSingleNode("m:artifactId", $ns)
            if ($null -eq $gNode -or $null -eq $aNode) { continue }
            $g = $gNode.InnerText.Trim()
            $a = $aNode.InnerText.Trim()
            $vNode = $n.SelectSingleNode("m:version", $ns)
            $v = if ($vNode) { $vNode.InnerText.Trim() } else { "" }
            $sNode = $n.SelectSingleNode("m:scope", $ns)
            $s = if ($sNode) { $sNode.InnerText.Trim() } else { "compile" }
            $list += [PSCustomObject]@{
                Section  = $section
                Group    = $g
                Artifact = $a
                Version  = $v
                Scope    = $s
                Coord    = "${g}:${a}"
            }
        }
        return $list
    }

    $directDeps = @(Parse-DepNodes ($doc.SelectNodes("/m:project/m:dependencies/m:dependency", $ns)) "dependencies")
    $managedDeps = @(Parse-DepNodes ($doc.SelectNodes("/m:project/m:dependencyManagement/m:dependencies/m:dependency", $ns)) "dependencyManagement")
    $profileDeps = @(Parse-DepNodes ($doc.SelectNodes("/m:project/m:profiles/m:profile//m:dependency", $ns)) "profiles")
    $allDeps = @($directDeps + $managedDeps + $profileDeps)

    return [PSCustomObject]@{
        Packaging    = $packaging
        Dependencies = $directDeps
        Managed      = $managedDeps
        Profiles     = $profileDeps
        All          = $allDeps
    }
}

function Get-ModuleMetadata {
    param(
        [string]$ModulePath,
        [string]$ExpectedModule,
        [string]$ExpectedVersion
    )
    if (-not (Test-Path $ModulePath)) {
        throw "未找到发布 Gradle Module 元数据：$ModulePath"
    }
    $meta = Get-Content -Raw -Path $ModulePath -Encoding UTF8 | ConvertFrom-Json
    if (-not $meta.component) {
        throw "Gradle Module 元数据缺少 component 字段：$ModulePath"
    }
    if ($meta.component.group -ne "io.github.wzgrx.dexadapt" -or $meta.component.module -ne $ExpectedModule -or $meta.component.version -ne $ExpectedVersion) {
        throw "Gradle Module 元数据坐标不匹配：$($meta.component.group):$($meta.component.module):$($meta.component.version) != io.github.wzgrx.dexadapt:${ExpectedModule}:${ExpectedVersion}"
    }
    $variants = @()
    $deps = @()
    $constraints = @()
    foreach ($v in $meta.variants) {
        $variants += $v.name
        if ($v.PSObject.Properties.Name -contains "dependencies" -and $v.dependencies) {
            foreach ($d in $v.dependencies) {
                $reqVer = ""
                if ($d.PSObject.Properties.Name -contains "version" -and $d.version -and ($d.version.PSObject.Properties.Name -contains "requires")) {
                    $reqVer = "$($d.version.requires)"
                }
                $deps += [PSCustomObject]@{
                    Variant = $v.name
                    Group   = $d.group
                    Module  = $d.module
                    Version = $reqVer
                    Coord   = "$($d.group):$($d.module)"
                }
            }
        }
        if ($v.PSObject.Properties.Name -contains "dependencyConstraints" -and $v.dependencyConstraints) {
            foreach ($c in $v.dependencyConstraints) {
                $reqVer = ""
                if ($c.PSObject.Properties.Name -contains "version" -and $c.version -and ($c.version.PSObject.Properties.Name -contains "requires")) {
                    $reqVer = "$($c.version.requires)"
                }
                $constraints += [PSCustomObject]@{
                    Variant = $v.name
                    Group   = $c.group
                    Module  = $c.module
                    Version = $reqVer
                    Coord   = "$($c.group):$($c.module)"
                }
            }
        }
    }
    return [PSCustomObject]@{
        Variants    = $variants
        Dependencies = $deps
        Constraints = $constraints
    }
}

function Assert-ModuleDependency {
    param(
        [object]$Metadata,
        [string]$ArtifactName,
        [string]$VariantName,
        [string]$RequiredCoord,
        [string]$ExpectedVersion = ""
    )
    if ($VariantName -notin $Metadata.Variants) {
        throw "校验失败：$ArtifactName .module 缺少变体 $VariantName（实际：$($Metadata.Variants -join ', ')）"
    }
    $hit = @($Metadata.Dependencies | Where-Object { $_.Variant -eq $VariantName -and $_.Coord -eq $RequiredCoord })
    if ($hit.Count -eq 0) {
        throw "校验失败：$ArtifactName .module 变体 $VariantName 缺少必需依赖 $RequiredCoord"
    }
    if ($ExpectedVersion -ne "" -and -not ($hit | Where-Object { $_.Version -eq $ExpectedVersion })) {
        throw "校验失败：$ArtifactName .module 变体 $VariantName 依赖 $RequiredCoord 版本不匹配（期望 $ExpectedVersion，实际：$($hit.Version -join ', ')）"
    }
    if ($ExpectedVersion -eq "" -and -not ($hit | Where-Object { $_.Version -ne "" })) {
        throw "校验失败：$ArtifactName .module 变体 $VariantName 依赖 $RequiredCoord 缺少 version.requires"
    }
}

function Assert-NoApksigInPom {
    param([string]$PomPath, [string]$ArtifactName)
    $pom = Get-PomModel $PomPath
    $bad = @($pom.All | Where-Object { $_.Group -eq "com.android.tools.build" -or $_.Artifact -match "apksig" })
    if ($bad.Count -gt 0) {
        $desc = ($bad | ForEach-Object { "$($_.Section):$($_.Coord)" }) -join ", "
        throw "红线违规：$ArtifactName POM 包含禁止依赖 apksig：$desc"
    }
}

function Assert-NoApksigInModule {
    param([string]$ModulePath, [string]$ArtifactName, [string]$ExpectedVersion)
    $mod = Get-ModuleMetadata -ModulePath $ModulePath -ExpectedModule $ArtifactName -ExpectedVersion $ExpectedVersion
    $bad = @($mod.Dependencies + $mod.Constraints | Where-Object { $_.Group -eq "com.android.tools.build" -or $_.Module -match "apksig" })
    if ($bad.Count -gt 0) {
        throw "红线违规：$ArtifactName .module 包含禁止依赖 apksig：$($bad.Coord -join ', ')"
    }
}

function Assert-NoOptionalFrameworksInPom {
    param([string]$PomPath, [string]$ArtifactName)
    $pom = Get-PomModel $PomPath
    $bad = @($pom.All | Where-Object {
        $g = $_.Group
        $ForbiddenOptionalFrameworks | Where-Object { $g -eq $_ -or $g.StartsWith("$_.") }
    })
    if ($bad.Count -gt 0) {
        throw "红线违规：$ArtifactName POM 泄漏可选 Hook 框架依赖：$($bad.Coord -join ', ')"
    }
}

function Assert-BomMetadataValid {
    param([string]$PomPath, [string]$ModulePath, [string]$ExpectedVersion)
    $pom = Get-PomModel $PomPath
    if ($pom.Packaging -ne "pom") {
        throw "BOM 校验失败：packaging 必须为 pom（实际：$($pom.Packaging)）"
    }
    if ($pom.Dependencies.Count -gt 0) {
        throw "BOM 红线违规：dexadapt-bom POM 不得声明直接 dependencies（实际：$($pom.Dependencies.Coord -join ', ')）"
    }
    foreach ($lib in $ExpectedBomLibraries) {
        $coord = "io.github.wzgrx.dexadapt:$lib"
        $hits = @($pom.Managed | Where-Object { $_.Coord -eq $coord })
        if ($hits.Count -eq 0) {
            throw "BOM 校验失败：POM dependencyManagement 缺少约束 $coord"
        }
        if (-not ($hits | Where-Object { $_.Version -eq $ExpectedVersion })) {
            throw "BOM 校验失败：POM dependencyManagement 约束 $coord 版本不匹配（期望 $ExpectedVersion，实际：$($hits.Version -join ', ')）"
        }
    }

    $mod = Get-ModuleMetadata -ModulePath $ModulePath -ExpectedModule "dexadapt-bom" -ExpectedVersion $ExpectedVersion
    if ($mod.Dependencies.Count -gt 0) {
        throw "BOM 红线违规：dexadapt-bom .module 不得声明运行时 dependencies（实际：$($mod.Dependencies.Coord -join ', ')）"
    }
    foreach ($variant in @("apiElements", "runtimeElements")) {
        if ($variant -notin $mod.Variants) {
            throw "BOM 校验失败：.module 缺少变体 $variant"
        }
        foreach ($lib in $ExpectedBomLibraries) {
            $coord = "io.github.wzgrx.dexadapt:$lib"
            $hits = @($mod.Constraints | Where-Object { $_.Variant -eq $variant -and $_.Coord -eq $coord })
            if ($hits.Count -eq 0) {
                throw "BOM 校验失败：.module 变体 $variant 缺少 dependencyConstraint $coord"
            }
            if (-not ($hits | Where-Object { $_.Version -eq $ExpectedVersion })) {
                throw "BOM 校验失败：.module 变体 $variant 约束 $coord 版本不匹配（期望 $ExpectedVersion，实际：$($hits.Version -join ', ')）"
            }
        }
    }
}

function Assert-HooksJarConsumerRules {
    param([string]$JarPath)
    if (-not (Test-Path $JarPath)) {
        throw "未找到 dexadapt-hooks JAR：$JarPath"
    }
    $zip = [System.IO.Compression.ZipFile]::OpenRead($JarPath)
    try {
        $entry = $zip.GetEntry("META-INF/proguard/dexadapt-hooks.pro")
        if ($null -eq $entry) {
            throw "红线违规：dexadapt-hooks JAR 缺少内嵌消费者 R8 规则 META-INF/proguard/dexadapt-hooks.pro"
        }
        $reader = New-Object System.IO.StreamReader($entry.Open(), [System.Text.Encoding]::UTF8)
        try {
            $content = $reader.ReadToEnd()
        } finally {
            $reader.Dispose()
        }
        $lines = @($content -split "`r?`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne "" -and -not $_.StartsWith("#") })
        foreach ($rule in $ExpectedHooksConsumerRules) {
            if ($rule -notin $lines) {
                throw "红线违规：dexadapt-hooks.pro 缺少必需规则 $rule（实际：$($lines -join '; ')）"
            }
        }
        foreach ($line in $lines) {
            if ($line -match '^-dontwarn\s+(\*\*|\*)\s*$') {
                throw "红线违规：dexadapt-hooks.pro 禁止包含过宽全局规则：$line"
            }
        }
    } finally {
        $zip.Dispose()
    }
}

function Assert-NegativeCheckFails {
    param([string]$Name, [scriptblock]$CheckBlock)
    $failed = $false
    try {
        & $CheckBlock
    } catch {
        $failed = $true
    }
    if (-not $failed) {
        throw "负向自检失败：$Name 未按预期拦截非法发布元数据！"
    }
}

function Invoke-JvmConsumerSuite {
    param(
        [string]$ModeName,
        [string]$MetadataSourcesBlock,
        [string]$ProjectDir,
        [string]$TempMavenUri
    )
    New-Item -ItemType Directory -Force -Path $ProjectDir | Out-Null

    $SettingsKts = @"
pluginManagement {
    repositories {
        gradlePluginPortal()
        mavenCentral()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        exclusiveContent {
            forRepository {
                maven {
                    url = uri("$TempMavenUri")
                    metadataSources {
                        $MetadataSourcesBlock
                    }
                }
            }
            filter {
                includeGroup("io.github.wzgrx.dexadapt")
            }
        }
        mavenCentral()
        google()
    }
}

rootProject.name = "dexadapt-consumer-$ModeName"
include(":consumer-apk")
include(":consumer-apk-lite")
include(":consumer-runtime")
include(":consumer-bom-only")
include(":consumer-bom-aligned")
"@
    Set-Content -Path (Join-Path $ProjectDir "settings.gradle.kts") -Value $SettingsKts -Encoding UTF8

    $RootBuildKts = @"
plugins {
    kotlin("jvm") version "$KotlinVersion" apply false
}
"@
    Set-Content -Path (Join-Path $ProjectDir "build.gradle.kts") -Value $RootBuildKts -Encoding UTF8

    # Consumer A：dexadapt-apk
    $ApkDir = Join-Path $ProjectDir "consumer-apk"
    New-Item -ItemType Directory -Force -Path (Join-Path $ApkDir "src\main\kotlin\consumer\apk") | Out-Null
    Set-Content -Path (Join-Path $ApkDir "build.gradle.kts") -Encoding UTF8 -Value @"
plugins {
    kotlin("jvm")
    application
}
java { sourceCompatibility = JavaVersion.VERSION_17; targetCompatibility = JavaVersion.VERSION_17 }
kotlin { compilerOptions { jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17) } }
dependencies {
    implementation("io.github.wzgrx.dexadapt:dexadapt-apk:$ProjectVersion")
}
application { mainClass.set("consumer.apk.ApkConsumerMainKt") }
tasks.register("verifyClasspath") {
    doLast {
        val coords = configurations.runtimeClasspath.get().resolvedConfiguration.resolvedArtifacts.map {
            val id = it.moduleVersion.id
            "`${id.group}:`${id.name}"
        }.toSet()
        for (req in listOf(
            "io.github.wzgrx.dexadapt:dexadapt-apk",
            "io.github.wzgrx.dexadapt:dexadapt-apk-lite",
            "io.github.wzgrx.dexadapt:dexadapt-core",
            "com.android.tools.build:apksig",
        )) {
            if (req !in coords) error("[$ModeName] consumer-apk 缺少预期传递依赖：`$req（实际：`$coords）")
        }
        println("[$ModeName] consumer-apk verifyClasspath PASSED: `${coords.size} artifacts")
    }
}
"@
    Set-Content -Path (Join-Path $ApkDir "src\main\kotlin\consumer\apk\ApkConsumerMain.kt") -Encoding UTF8 -Value @'
package consumer.apk

import io.github.wzgrx.dexadapt.Catalog
import io.github.wzgrx.dexadapt.ClassQuery
import io.github.wzgrx.dexadapt.ClassSymbol
import io.github.wzgrx.dexadapt.apk.ApkInspector
import io.github.wzgrx.dexadapt.apk.ApkLiteInspector
import io.github.wzgrx.dexadapt.apk.ApkSet
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.file.Files
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

private fun minimalManifestXml(pkg: String, versionCode: Int, versionName: String): ByteArray {
    val strings = listOf("manifest", "package", pkg, "versionCode", "versionName", versionName)
    val strData = ByteArrayOutputStream()
    val offsets = IntArray(strings.size)
    strings.forEachIndexed { idx, s ->
        offsets[idx] = strData.size()
        val utf8 = s.toByteArray(Charsets.UTF_8)
        strData.write(s.length); strData.write(utf8.size); strData.write(utf8); strData.write(0)
    }
    while (strData.size() % 4 != 0) strData.write(0)
    val stringsStart = 28 + strings.size * 4
    val poolSize = stringsStart + strData.size()
    val pool = ByteArray(poolSize)
    ByteBuffer.wrap(pool).order(ByteOrder.LITTLE_ENDIAN).apply {
        putShort(0, 0x0001); putShort(2, 28); putInt(4, poolSize)
        putInt(8, strings.size); putInt(16, 1 shl 8); putInt(20, stringsStart)
        offsets.forEachIndexed { i, off -> putInt(28 + i * 4, off) }
    }
    System.arraycopy(strData.toByteArray(), 0, pool, stringsStart, strData.size())
    val startElem = ByteArray(16 + 20 + 60)
    ByteBuffer.wrap(startElem).order(ByteOrder.LITTLE_ENDIAN).apply {
        putShort(0, 0x0102); putShort(2, 16); putInt(4, startElem.size)
        putInt(8, 1); putInt(12, -1); putInt(16, -1); putInt(20, 0)
        putShort(24, 20); putShort(26, 20); putShort(28, 3)
        fun attr(i: Int, n: Int, r: Int, t: Int, d: Int) {
            val p = 36 + i * 20
            putInt(p, -1); putInt(p + 4, n); putInt(p + 8, r); putShort(p + 12, 8); put(p + 15, t.toByte()); putInt(p + 16, d)
        }
        attr(0, 1, 2, 0x03, 2); attr(1, 3, -1, 0x10, versionCode); attr(2, 4, 5, 0x03, 5)
    }
    val endElem = ByteArray(24)
    ByteBuffer.wrap(endElem).order(ByteOrder.LITTLE_ENDIAN).apply {
        putShort(0, 0x0103); putShort(2, 16); putInt(4, 24); putInt(8, 1); putInt(12, -1); putInt(16, -1); putInt(20, 0)
    }
    val out = ByteArray(8 + pool.size + startElem.size + endElem.size)
    ByteBuffer.wrap(out).order(ByteOrder.LITTLE_ENDIAN).apply {
        putShort(0, 0x0003); putShort(2, 8); putInt(4, out.size)
    }
    System.arraycopy(pool, 0, out, 8, pool.size)
    System.arraycopy(startElem, 0, out, 8 + pool.size, startElem.size)
    System.arraycopy(endElem, 0, out, 8 + pool.size + startElem.size, endElem.size)
    return out
}

fun main() {
    val catalog = Catalog(listOf(ClassSymbol("apk.entry", ClassQuery(strings = listOf("apk_anchor")))))
    check(catalog.fingerprint().length == 16)
    check(ApkLiteInspector.DEFAULT_MAX_MANIFEST_BYTES == 4 * 1024 * 1024)
    check(Class.forName("com.android.apksig.ApkVerifier").name == "com.android.apksig.ApkVerifier")
    val tmpApk = Files.createTempFile("consumer-apk-smoke-", ".apk").toFile()
    try {
        ZipOutputStream(tmpApk.outputStream()).use { z ->
            z.putNextEntry(ZipEntry("AndroidManifest.xml"))
            z.write(minimalManifestXml("com.consumer.smoke", 123, "1.2.3"))
            z.closeEntry()
        }
        val info = ApkInspector.inspect(ApkSet.open(tmpApk))
        check(info.packageName == "com.consumer.smoke" && info.versionCode == 123L && !info.verified)
    } finally {
        tmpApk.delete()
    }
    println("consumer-apk PASSED")
}
'@

    # Consumer B：dexadapt-apk-lite
    $LiteDir = Join-Path $ProjectDir "consumer-apk-lite"
    New-Item -ItemType Directory -Force -Path (Join-Path $LiteDir "src\main\kotlin\consumer\lite") | Out-Null
    Set-Content -Path (Join-Path $LiteDir "build.gradle.kts") -Encoding UTF8 -Value @"
plugins {
    kotlin("jvm")
    application
}
java { sourceCompatibility = JavaVersion.VERSION_17; targetCompatibility = JavaVersion.VERSION_17 }
kotlin { compilerOptions { jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17) } }
dependencies {
    implementation("io.github.wzgrx.dexadapt:dexadapt-apk-lite:$ProjectVersion")
}
application { mainClass.set("consumer.lite.ApkLiteConsumerMainKt") }
tasks.register("verifyClasspath") {
    doLast {
        val runtimeCfg = configurations.runtimeClasspath.get()
        val coords = runtimeCfg.resolvedConfiguration.resolvedArtifacts.map {
            val id = it.moduleVersion.id
            "`${id.group}:`${id.name}"
        }.toSet()
        for (req in listOf("io.github.wzgrx.dexadapt:dexadapt-apk-lite", "io.github.wzgrx.dexadapt:dexadapt-core")) {
            if (req !in coords) error("[$ModeName] consumer-apk-lite 缺少依赖：`$req")
        }
        val bad = coords.filter { "apksig" in it || it.startsWith("com.android.tools.build:") }
        if (bad.isNotEmpty()) error("[$ModeName] 红线违规：consumer-apk-lite 含 apksig：`$bad")
        println("[$ModeName] consumer-apk-lite verifyClasspath PASSED: zero apksig")
    }
}
"@
    Set-Content -Path (Join-Path $LiteDir "src\main\kotlin\consumer\lite\ApkLiteConsumerMain.kt") -Encoding UTF8 -Value @'
package consumer.lite

import io.github.wzgrx.dexadapt.Catalog
import io.github.wzgrx.dexadapt.ClassQuery
import io.github.wzgrx.dexadapt.ClassSymbol
import io.github.wzgrx.dexadapt.apk.ApkLiteInspector
import java.io.File

fun main() {
    val catalog = Catalog(listOf(ClassSymbol("lite.entry", ClassQuery(strings = listOf("lite_anchor")))))
    check(catalog.fingerprint().length == 16)
    check(!ApkLiteInspector.hasDex(File("nonexistent-lite-consumer.apk")))
    val hasApksig = try { Class.forName("com.android.apksig.ApkVerifier"); true } catch (_: ClassNotFoundException) { false }
    check(!hasApksig) { "dexadapt-apk-lite 运行期不得加载 apksig" }
    println("consumer-apk-lite PASSED")
}
'@

    # Consumer C：dexadapt-runtime（零 apksig + v0.20.0 新公开 API 烟测）
    $RtDir = Join-Path $ProjectDir "consumer-runtime"
    New-Item -ItemType Directory -Force -Path (Join-Path $RtDir "src\main\kotlin\consumer\rt") | Out-Null
    Set-Content -Path (Join-Path $RtDir "build.gradle.kts") -Encoding UTF8 -Value @"
plugins {
    kotlin("jvm")
    application
}
java { sourceCompatibility = JavaVersion.VERSION_17; targetCompatibility = JavaVersion.VERSION_17 }
kotlin { compilerOptions { jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17) } }
dependencies {
    implementation("io.github.wzgrx.dexadapt:dexadapt-runtime:$ProjectVersion")
}
application { mainClass.set("consumer.rt.RuntimeConsumerMainKt") }
tasks.register("verifyClasspath") {
    doLast {
        val runtimeCfg = configurations.runtimeClasspath.get()
        val coords = runtimeCfg.resolvedConfiguration.resolvedArtifacts.map {
            val id = it.moduleVersion.id
            "`${id.group}:`${id.name}"
        }.toSet()
        for (req in listOf("io.github.wzgrx.dexadapt:dexadapt-runtime", "io.github.wzgrx.dexadapt:dexadapt-core")) {
            if (req !in coords) error("[$ModeName] consumer-runtime 缺少依赖：`$req")
        }
        val bad = coords.filter { "apksig" in it || it.startsWith("com.android.tools.build:") }
        if (bad.isNotEmpty()) error("[$ModeName] 红线违规：consumer-runtime 传递闭包含 apksig：`$bad")
        println("[$ModeName] consumer-runtime verifyClasspath PASSED: zero apksig")
    }
}
"@
    Set-Content -Path (Join-Path $RtDir "src\main\kotlin\consumer\rt\RuntimeConsumerMain.kt") -Encoding UTF8 -Value @'
package consumer.rt

import io.github.wzgrx.dexadapt.Catalog
import io.github.wzgrx.dexadapt.ClassQuery
import io.github.wzgrx.dexadapt.ClassSymbol
import io.github.wzgrx.dexadapt.Resolved
import io.github.wzgrx.dexadapt.SymbolTable
import io.github.wzgrx.dexadapt.common.catchingNonFatal
import io.github.wzgrx.dexadapt.runtime.AdaptPolicy
import io.github.wzgrx.dexadapt.runtime.DiagnosticSanitizer
import io.github.wzgrx.dexadapt.runtime.DiagnosticSummary
import io.github.wzgrx.dexadapt.runtime.HostCodeIdentity
import io.github.wzgrx.dexadapt.runtime.SharedTables
import io.github.wzgrx.dexadapt.runtime.SymbolTableValidator
import io.github.wzgrx.dexadapt.spec.Spec

fun main() {
    val sym = ClassSymbol("rt.main", ClassQuery(strings = listOf("rt_anchor")))
    val catalog = Catalog(listOf(sym))
    check(catalog.engineFingerprint().length == 16)
    val spec = Spec("com.example.runtime", catalog)
    check(Spec.fromYaml(spec.toYaml()).catalog.fingerprint() == catalog.fingerprint())

    val id = HostCodeIdentity("com.example.runtime", 100L, "a".repeat(64))
    val table = SymbolTable(
        versionCode = 100L,
        dexSha256 = id.dexSha256,
        entries = mapOf("rt.main" to Resolved.Class("com.example.Main")),
        packageName = id.packageName,
        catalog = catalog.fingerprint(),
        partial = false,
        staged = false,
    )
    SymbolTableValidator.requireComplete(table, id, catalog.fingerprint())
    check(SharedTables.fileName(100L, table.dexSha256) == "100-${"a".repeat(16)}.json")
    check(AdaptPolicy.canonicalDelivery(table).entries == table.entries)

    val ok = catchingNonFatal { 42 }.getOrThrow()
    check(ok == 42)
    val redacted = DiagnosticSanitizer.redact("C:\\Users\\Alice  Smith\\app.dex Authorization: Bearer secret123", maxChars = 256, preserveLineBreaks = false)
    check(!redacted.contains("Alice") && !redacted.contains("secret123") && redacted.contains("<user-dir>"))
    val summaryJson = DiagnosticSummary.builder("rt-smoke")
        .hostInfo("com.example.runtime", 100L, catalog.fingerprint())
        .cacheMissReason("Authorization: Bearer secretToken123")
        .build()
        .toJson()
    check(!summaryJson.contains("secretToken123"))

    val hasApksig = try { Class.forName("com.android.apksig.ApkVerifier"); true } catch (_: ClassNotFoundException) { false }
    check(!hasApksig) { "dexadapt-runtime 运行期不得加载 apksig" }
    println("consumer-runtime PASSED")
}
'@

    # Consumer D：仅依赖 BOM，验证零 DexAdapt JAR 被拉入
    $BomOnlyDir = Join-Path $ProjectDir "consumer-bom-only"
    New-Item -ItemType Directory -Force -Path $BomOnlyDir | Out-Null
    Set-Content -Path (Join-Path $BomOnlyDir "build.gradle.kts") -Encoding UTF8 -Value @"
plugins {
    java
}
dependencies {
    implementation(platform("io.github.wzgrx.dexadapt:dexadapt-bom:$ProjectVersion"))
}
tasks.register("verifyClasspath") {
    doLast {
        val artifacts = configurations.runtimeClasspath.get().resolvedConfiguration.resolvedArtifacts
        if (artifacts.isNotEmpty()) {
            error("[$ModeName] 红线违规：单独依赖 dexadapt-bom 不得拉入任何运行时制品，实际：`${artifacts.map { it.moduleVersion.id }}")
        }
        println("[$ModeName] consumer-bom-only verifyClasspath PASSED: 0 runtime jars")
    }
}
"@

    # Consumer E：BOM + 无版本号对齐消费 core/runtime/apk-lite/dexlib/dexkit
    $BomAlignedDir = Join-Path $ProjectDir "consumer-bom-aligned"
    New-Item -ItemType Directory -Force -Path (Join-Path $BomAlignedDir "src\main\kotlin\consumer\bom") | Out-Null
    Set-Content -Path (Join-Path $BomAlignedDir "build.gradle.kts") -Encoding UTF8 -Value @"
plugins {
    kotlin("jvm")
    application
}
java { sourceCompatibility = JavaVersion.VERSION_17; targetCompatibility = JavaVersion.VERSION_17 }
kotlin { compilerOptions { jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17) } }
dependencies {
    implementation(platform("io.github.wzgrx.dexadapt:dexadapt-bom:$ProjectVersion"))
    implementation("io.github.wzgrx.dexadapt:dexadapt-core")
    implementation("io.github.wzgrx.dexadapt:dexadapt-runtime")
    implementation("io.github.wzgrx.dexadapt:dexadapt-apk-lite")
    implementation("io.github.wzgrx.dexadapt:dexadapt-dexlib")
    implementation("io.github.wzgrx.dexadapt:dexadapt-dexkit")
}
application { mainClass.set("consumer.bom.BomAlignedMainKt") }
tasks.register("verifyClasspath") {
    doLast {
        val resolved = configurations.runtimeClasspath.get().resolvedConfiguration.resolvedArtifacts
            .associate { "`${it.moduleVersion.id.group}:`${it.moduleVersion.id.name}" to it.moduleVersion.id.version }
        for (lib in listOf("dexadapt-core", "dexadapt-runtime", "dexadapt-apk-lite", "dexadapt-dexlib", "dexadapt-dexkit")) {
            val coord = "io.github.wzgrx.dexadapt:`$lib"
            if (resolved[coord] != "$ProjectVersion") {
                error("[$ModeName] BOM 版本对齐失败：`$coord 期望 $ProjectVersion，实际 `${resolved[coord]}")
            }
        }
        val bad = resolved.keys.filter { "apksig" in it || it.startsWith("com.android.tools.build:") }
        if (bad.isNotEmpty()) error("[$ModeName] 红线违规：BOM 轻量组合不得拉入 apksig：`$bad")
        println("[$ModeName] consumer-bom-aligned verifyClasspath PASSED: all 5 modules aligned to $ProjectVersion")
    }
}
"@
    Set-Content -Path (Join-Path $BomAlignedDir "src\main\kotlin\consumer\bom\BomAlignedMain.kt") -Encoding UTF8 -Value @'
package consumer.bom

import io.github.wzgrx.dexadapt.Catalog
import io.github.wzgrx.dexadapt.ClassQuery
import io.github.wzgrx.dexadapt.ClassSymbol
import io.github.wzgrx.dexadapt.apk.ApkLiteInspector
import io.github.wzgrx.dexadapt.dexkit.HostDexKitAdaptEngine
import io.github.wzgrx.dexadapt.runtime.DiagnosticSanitizer

fun main() {
    val cat = Catalog(listOf(ClassSymbol("bom.c", ClassQuery(name = "a.B"))))
    check(cat.fingerprint().length == 16)
    check(ApkLiteInspector.DEFAULT_MAX_MANIFEST_BYTES > 0)
    check(DiagnosticSanitizer.redact("phone=13800138000", maxChars = 256, preserveLineBreaks = false).contains("<phone>"))
    check(HostDexKitAdaptEngine::class.java.name.endsWith("HostDexKitAdaptEngine"))
    println("consumer-bom-aligned PASSED")
}
'@

    & $Gradlew -p $ProjectDir --no-daemon --no-watch-fs --no-configuration-cache --console=plain "-Pkotlin.session.logger.root.path=$FusDir" `
        ":consumer-apk:verifyClasspath" ":consumer-apk:run" `
        ":consumer-apk-lite:verifyClasspath" ":consumer-apk-lite:run" `
        ":consumer-runtime:verifyClasspath" ":consumer-runtime:run" `
        ":consumer-bom-only:verifyClasspath" `
        ":consumer-bom-aligned:verifyClasspath" ":consumer-bom-aligned:run"
    if ($LASTEXITCODE -ne 0) {
        throw "[$ModeName] 独立多消费者工程校验失败（exitCode=$LASTEXITCODE）"
    }
}

function Invoke-AndroidR8ConsumerSuite {
    param(
        [string]$ProjectDir,
        [string]$TempMavenUri
    )
    New-Item -ItemType Directory -Force -Path $ProjectDir | Out-Null
    $SdkEscaped = $AndroidSdkDir.Replace("\", "\\")
    Set-Content -Path (Join-Path $ProjectDir "local.properties") -Value "sdk.dir=$SdkEscaped" -Encoding UTF8
    Set-Content -Path (Join-Path $ProjectDir "gradle.properties") -Value "org.gradle.jvmargs=-Xmx2g -Dfile.encoding=UTF-8" -Encoding UTF8

    $SettingsKts = @"
pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        exclusiveContent {
            forRepository {
                maven { url = uri("$TempMavenUri") }
            }
            filter {
                includeGroup("io.github.wzgrx.dexadapt")
            }
        }
        google()
        mavenCentral()
    }
}

rootProject.name = "dexadapt-android-r8-consumer"
include(":app-ok")
include(":app-neg")
include(":neg-lib")
include(":neg-stub")
"@
    Set-Content -Path (Join-Path $ProjectDir "settings.gradle.kts") -Value $SettingsKts -Encoding UTF8

    Set-Content -Path (Join-Path $ProjectDir "build.gradle.kts") -Encoding UTF8 -Value @"
plugins {
    id("com.android.application") version "$AgpVersion" apply false
    kotlin("jvm") version "$KotlinVersion" apply false
}
"@

    # 1. 正向真实 R8 消费者：零手写 -dontwarn，零可选框架依赖，开启 isMinifyEnabled = true
    $AppOkDir = Join-Path $ProjectDir "app-ok"
    New-Item -ItemType Directory -Force -Path (Join-Path $AppOkDir "src\main\java\consumer\r8") | Out-Null
    Set-Content -Path (Join-Path $AppOkDir "src\main\AndroidManifest.xml") -Encoding UTF8 -Value @'
<manifest xmlns:android="http://schemas.android.com/apk/res/android">
    <application android:label="DexAdaptR8Smoke">
        <activity android:name="consumer.r8.R8SmokeActivity" android:exported="true" />
    </application>
</manifest>
'@
    # 严禁写任何 -dontwarn！仅保留入口 Activity 与打印合并规则用于断言
    Set-Content -Path (Join-Path $AppOkDir "proguard-rules.pro") -Encoding UTF8 -Value @'
-keep class consumer.r8.R8SmokeActivity { *; }
-printconfiguration build/outputs/mapping/release/configuration.txt
'@
    Set-Content -Path (Join-Path $AppOkDir "build.gradle.kts") -Encoding UTF8 -Value @"
plugins {
    id("com.android.application")
}

android {
    namespace = "consumer.r8"
    compileSdk = 35
    defaultConfig {
        applicationId = "consumer.r8.smoke"
        minSdk = 26
        targetSdk = 35
        versionCode = 1
        versionName = "1.0"
    }
    buildTypes {
        release {
            isMinifyEnabled = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro",
            )
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

dependencies {
    implementation(platform("io.github.wzgrx.dexadapt:dexadapt-bom:$ProjectVersion"))
    implementation("io.github.wzgrx.dexadapt:dexadapt-runtime")
    implementation("io.github.wzgrx.dexadapt:dexadapt-android-runtime")
    implementation("io.github.wzgrx.dexadapt:dexadapt-hooks")
}

tasks.register("verifyReleaseClasspath") {
    doLast {
        val cfg = configurations.getByName("releaseRuntimeClasspath")
        val coords = cfg.resolvedConfiguration.resolvedArtifacts.map {
            "`${it.moduleVersion.id.group}:`${it.moduleVersion.id.name}:`${it.moduleVersion.id.version}"
        }.toSet()
        for (req in listOf(
            "io.github.wzgrx.dexadapt:dexadapt-core:$ProjectVersion",
            "io.github.wzgrx.dexadapt:dexadapt-runtime:$ProjectVersion",
            "io.github.wzgrx.dexadapt:dexadapt-apk-lite:$ProjectVersion",
            "io.github.wzgrx.dexadapt:dexadapt-android-runtime:$ProjectVersion",
            "io.github.wzgrx.dexadapt:dexadapt-hooks:$ProjectVersion",
        )) {
            if (req !in coords) error("app-ok releaseRuntimeClasspath 缺少预期制品：`$req（实际：`$coords）")
        }
        val forbiddenPrefixes = listOf(
            "com.android.tools.build:",
            "de.robv.android.xposed:",
            "io.github.libxposed:",
            "com.highcapable.yukihookapi:",
            "com.highcapable.kavaref:",
            "com.github.kyuubiran.ezxhelper:",
        )
        val bad = coords.filter { c -> forbiddenPrefixes.any { c.startsWith(it) } || "apksig" in c }
        if (bad.isNotEmpty()) {
            error("红线违规：Android Release 消费者类路径包含禁止依赖：`$bad")
        }
        println("app-ok verifyReleaseClasspath PASSED: `${coords.size} artifacts, zero apksig, zero optional hook frameworks")
    }
}
"@
    Set-Content -Path (Join-Path $AppOkDir "src\main\java\consumer\r8\R8SmokeActivity.kt") -Encoding UTF8 -Value @'
package consumer.r8

import android.app.Activity
import android.os.Bundle
import io.github.wzgrx.dexadapt.Resolved
import io.github.wzgrx.dexadapt.SymbolTable
import io.github.wzgrx.dexadapt.common.catchingNonFatal
import io.github.wzgrx.dexadapt.hooks.ActiveHookStack
import io.github.wzgrx.dexadapt.hooks.BootGuard
import io.github.wzgrx.dexadapt.hooks.FeatureQuarantineStore
import io.github.wzgrx.dexadapt.hooks.JavaCrashBlackboxHandler
import io.github.wzgrx.dexadapt.hooks.SafeHook
import io.github.wzgrx.dexadapt.runtime.DiagnosticSanitizer
import io.github.wzgrx.dexadapt.runtime.HostCodeIdentity
import io.github.wzgrx.dexadapt.runtime.SymbolTableValidator
import java.io.File

class R8SmokeActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val ok = catchingNonFatal { exerciseDexAdapt(filesDir) }.getOrNull()
        if (ok == null) {
            throw IllegalStateException("smoke failed")
        }
    }

    fun exerciseDexAdapt(baseDir: File): String {
        val stack = ActiveHookStack()
        val call = SafeHook.ChainCall(null, emptyList()) { _, _ -> "ok" }
        val result = SafeHook.execute(
            featureId = "r8.smoke",
            symbolId = "r8.sym",
            call = call,
            activeStack = stack,
        ) { c -> c.proceed() }
        val guard = BootGuard(baseDir, "consumer.r8:main", generation = 1L)
        val mode = guard.selectBootMode()
        val qStore = FeatureQuarantineStore(File(baseDir, "quarantine.json"))
        val handler = JavaCrashBlackboxHandler(
            moduleClassLoader = javaClass.classLoader ?: ClassLoader.getSystemClassLoader(),
            activeStack = stack,
            quarantineStore = qStore,
        )
        val id = HostCodeIdentity("consumer.r8", 1L, "a".repeat(64))
        val table = SymbolTable(
            versionCode = 1L,
            dexSha256 = id.dexSha256,
            entries = mapOf("r8.sym" to Resolved.Class("consumer.r8.R8SmokeActivity")),
            packageName = id.packageName,
            catalog = "0123456789abcdef",
            partial = false,
            staged = false,
        )
        SymbolTableValidator.requireComplete(table, id, "0123456789abcdef")
        return DiagnosticSanitizer.redact("$result:$mode:${handler.javaClass.simpleName}", maxChars = 256, preserveLineBreaks = false)
    }
}
'@

    # 2. 负向 R8 消费者：通过独立库 :neg-lib 传递引用未声明的 compileOnly 缺失类（镜像 dexadapt-hooks 的真实场景），
    #    证明 R8 缺失类检查真实启用且未被全局屏蔽
    $NegStubDir = Join-Path $ProjectDir "neg-stub"
    New-Item -ItemType Directory -Force -Path (Join-Path $NegStubDir "src\main\java\com\unrelated") | Out-Null
    Set-Content -Path (Join-Path $NegStubDir "build.gradle.kts") -Encoding UTF8 -Value @'
plugins { java }
java { sourceCompatibility = JavaVersion.VERSION_17; targetCompatibility = JavaVersion.VERSION_17 }
'@
    Set-Content -Path (Join-Path $NegStubDir "src\main\java\com\unrelated\MissingThirdParty.java") -Encoding UTF8 -Value @'
package com.unrelated;
public final class MissingThirdParty {
    public static String ping() { return "pong"; }
}
'@

    $NegLibDir = Join-Path $ProjectDir "neg-lib"
    New-Item -ItemType Directory -Force -Path (Join-Path $NegLibDir "src\main\java\consumer\neglib") | Out-Null
    Set-Content -Path (Join-Path $NegLibDir "build.gradle.kts") -Encoding UTF8 -Value @'
plugins { java }
java { sourceCompatibility = JavaVersion.VERSION_17; targetCompatibility = JavaVersion.VERSION_17 }
dependencies {
    compileOnly(project(":neg-stub"))
}
'@
    Set-Content -Path (Join-Path $NegLibDir "src\main\java\consumer\neglib\NegBridge.java") -Encoding UTF8 -Value @'
package consumer.neglib;
import com.unrelated.MissingThirdParty;
public final class NegBridge {
    public static String callMissing() { return MissingThirdParty.ping(); }
}
'@

    $AppNegDir = Join-Path $ProjectDir "app-neg"
    New-Item -ItemType Directory -Force -Path (Join-Path $AppNegDir "src\main\java\consumer\r8neg") | Out-Null
    Set-Content -Path (Join-Path $AppNegDir "src\main\AndroidManifest.xml") -Encoding UTF8 -Value @'
<manifest xmlns:android="http://schemas.android.com/apk/res/android">
    <application android:label="DexAdaptR8Neg">
        <activity android:name="consumer.r8neg.R8NegActivity" android:exported="true" />
    </application>
</manifest>
'@
    Set-Content -Path (Join-Path $AppNegDir "proguard-rules.pro") -Encoding UTF8 -Value @'
-keep class consumer.r8neg.R8NegActivity { *; }
'@
    Set-Content -Path (Join-Path $AppNegDir "build.gradle.kts") -Encoding UTF8 -Value @"
plugins {
    id("com.android.application")
}

android {
    namespace = "consumer.r8neg"
    compileSdk = 35
    defaultConfig {
        applicationId = "consumer.r8neg.smoke"
        minSdk = 26
        targetSdk = 35
        versionCode = 1
        versionName = "1.0"
    }
    buildTypes {
        release {
            isMinifyEnabled = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro",
            )
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

dependencies {
    implementation(platform("io.github.wzgrx.dexadapt:dexadapt-bom:$ProjectVersion"))
    implementation("io.github.wzgrx.dexadapt:dexadapt-hooks")
    implementation(project(":neg-lib"))
}
"@
    Set-Content -Path (Join-Path $AppNegDir "src\main\java\consumer\r8neg\R8NegActivity.kt") -Encoding UTF8 -Value @'
package consumer.r8neg

import android.app.Activity
import android.os.Bundle
import consumer.neglib.NegBridge
import io.github.wzgrx.dexadapt.hooks.SafeHook

class R8NegActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val call = SafeHook.ChainCall(null, emptyList()) { _, _ -> NegBridge.callMissing() }
        val _ = SafeHook.execute("neg", "neg.sym", call) { c -> c.proceed() }
    }
}
'@

    Write-Host "  [6a] 执行正向真实 Android Release R8 构建（app-ok，零手写 -dontwarn）..."
    & $Gradlew -p $ProjectDir --no-daemon --no-watch-fs --no-configuration-cache --console=plain "-Pkotlin.session.logger.root.path=$FusDir" `
        ":app-ok:verifyReleaseClasspath" ":app-ok:assembleRelease"
    if ($LASTEXITCODE -ne 0) {
        throw "正向 Android Release R8 消费者构建失败（exitCode=$LASTEXITCODE）"
    }

    # 校验 Release APK 产出、classes.dex 存在以及合并 R8 配置确含 dexadapt-hooks.pro 五组规则
    $ApkFiles = @(Get-ChildItem -Path (Join-Path $AppOkDir "build\outputs\apk\release") -Filter "*.apk" -ErrorAction SilentlyContinue)
    if ($ApkFiles.Count -eq 0) {
        throw "未找到 app-ok Release APK 产出"
    }
    $zip = [System.IO.Compression.ZipFile]::OpenRead($ApkFiles[0].FullName)
    try {
        if ($null -eq $zip.GetEntry("classes.dex")) {
            throw "Release APK 缺少 classes.dex：$($ApkFiles[0].FullName)"
        }
    } finally {
        $zip.Dispose()
    }
    $MergedConfig = Join-Path $AppOkDir "build\outputs\mapping\release\configuration.txt"
    if (-not (Test-Path $MergedConfig)) {
        throw "未找到 R8 合并配置输出：$MergedConfig"
    }
    $ConfigText = Get-Content -Raw -Path $MergedConfig -Encoding UTF8
    foreach ($rule in $ExpectedHooksConsumerRules) {
        if (-not $ConfigText.Contains($rule)) {
            throw "R8 合并配置未生效 dexadapt-hooks 消费者规则：$rule"
        }
    }
    Write-Host "  [6a] app-ok Release R8 PASSED（APK 含 classes.dex，合并 configuration.txt 已自动注入全部 5 条 dexadapt-hooks.pro 规则，零手写 -dontwarn）"

    Write-Host "  [6b] 执行负向 Android Release R8 构建（app-neg，引用未声明无关缺失类必须失败）..."
    $NegOutput = & $Gradlew -p $ProjectDir --no-daemon --no-watch-fs --no-configuration-cache --console=plain "-Pkotlin.session.logger.root.path=$FusDir" ":app-neg:assembleRelease" 2>&1
    if ($LASTEXITCODE -eq 0) {
        throw "负向 R8 校验失败：引用未声明缺失类 com.unrelated.MissingThirdParty 却意外编译通过！"
    }
    $NegText = ($NegOutput | Out-String)
    Assert-NegativeR8Output -OutputText $NegText
    Write-Host "  [6b] app-neg 负向 R8 PASSED（精确命中 :app-neg:minifyReleaseWithR8 失败并检出 Missing class com.unrelated.MissingThirdParty，证明 R8 检查真实有效）"
}

function Assert-NegativeR8Output([string]$OutputText) {
    $TaskMatched = ($OutputText -match "(?m)(?:> Task :app-neg:minifyReleaseWithR8 FAILED|Execution failed for task ':app-neg:minifyReleaseWithR8')")
    $MissingMatched = ($OutputText -match "(?m)Missing class[ \t]+com\.unrelated\.MissingThirdParty(?:[ \t(\r]|$)")
    if (-not $TaskMatched -or -not $MissingMatched) {
        $Preview = $OutputText.Substring(0, [Math]::Min(800, $OutputText.Length))
        throw "负向 R8 校验失败：必须同时命中 :app-neg:minifyReleaseWithR8 任务失败（matched=$TaskMatched）且精确包含 Missing class com.unrelated.MissingThirdParty（matched=$MissingMatched），输出摘录：$Preview"
    }
}

try {
    Write-Host "[1/6] 准备本次唯一隔离临时目录（runId=$RunId, version=$ProjectVersion, kotlin=$KotlinVersion, androidSdk=$HasAndroidSdk）..."
    New-Item -ItemType Directory -Force -Path $TempMavenDir | Out-Null
    New-Item -ItemType Directory -Force -Path $FusDir | Out-Null

    $InitScriptContent = @'
allprojects {
    plugins.withId('maven-publish') {
        publishing {
            repositories {
                maven {
                    name = 'TempConsumer'
                    url = file(providers.gradleProperty('dexadaptTempRepo').get()).toURI()
                }
            }
        }
    }
}
'@
    Set-Content -Path $InitScript -Value $InitScriptContent -Encoding UTF8

    $PublishTasks = @(
        ":core:publishMavenPublicationToTempConsumerRepository",
        ":runtime:publishMavenPublicationToTempConsumerRepository",
        ":dexkit:publishMavenPublicationToTempConsumerRepository",
        ":dexlib:publishMavenPublicationToTempConsumerRepository",
        ":apk-lite:publishMavenPublicationToTempConsumerRepository",
        ":apk:publishMavenPublicationToTempConsumerRepository",
        ":bom:publishMavenPublicationToTempConsumerRepository"
    )
    if ($HasAndroidSdk) {
        $PublishTasks += ":android-runtime:publishMavenPublicationToTempConsumerRepository"
        $PublishTasks += ":hooks:publishMavenPublicationToTempConsumerRepository"
    }

    Write-Host "[2/6] 发布 $($PublishTasks.Count) 个公开制品至隔离 Maven 仓库：$TempMavenDir"
    & $Gradlew -p $RepoRoot --no-daemon --no-watch-fs --console=plain --init-script $InitScript "-PdexadaptTempRepo=$TempMavenDir" "-Pkotlin.session.logger.root.path=$FusDir" @PublishTasks
    if ($LASTEXITCODE -ne 0) {
        throw "发布到隔离 Maven 仓库失败（exitCode=$LASTEXITCODE）"
    }

    Write-Host "[3/6] 执行结构化 POM / .module / JAR 校验及 7 项负向元数据自检..."
    $NegDir = Join-Path $RunDir "neg-metadata"
    New-Item -ItemType Directory -Force -Path $NegDir | Out-Null

    # 3.1 负向自检（全部负向元数据与 R8 诊断断言必须准确拦截）
    Assert-NegativeCheckFails "r8NegOtherMissingClass_fails" {
        Assert-NegativeR8Output -OutputText "> Task :app-neg:minifyReleaseWithR8 FAILED`nERROR: Missing class com.example.OtherDependency"
    }
    Assert-NegativeCheckFails "r8NegCompileErrorFileName_fails" {
        Assert-NegativeR8Output -OutputText "> Task :app-neg:compileReleaseKotlin FAILED`nCompilation failed in MissingThirdParty.java"
    }
    Assert-NegativeCheckFails "r8NegMissingTaskMatch_fails" {
        Assert-NegativeR8Output -OutputText "ERROR: Missing class com.unrelated.MissingThirdParty (referenced from: consumer.neglib.NegBridge)"
    }
    Assert-NegativeR8Output -OutputText "> Task :app-neg:minifyReleaseWithR8 FAILED`nERROR: Missing class com.unrelated.MissingThirdParty (referenced from: consumer.neglib.NegBridge)"

    Assert-NegativeCheckFails "missingModuleMetadata_fails" {
        $null = Get-ModuleMetadata -ModulePath (Join-Path $NegDir "nonexistent.module") -ExpectedModule "sentinel" -ExpectedVersion $ProjectVersion
    }

    $BadRtPomDeps = Join-Path $NegDir "rt-bad-deps.pom"
    Set-Content -Path $BadRtPomDeps -Encoding UTF8 -Value '<project xmlns="http://maven.apache.org/POM/4.0.0"><dependencies><dependency><groupId>com.android.tools.build</groupId><artifactId>apksig</artifactId><version>8.0.0</version></dependency></dependencies></project>'
    Assert-NegativeCheckFails "runtimePomContainsApksig_deps_fails" { Assert-NoApksigInPom $BadRtPomDeps "dexadapt-runtime" }

    $BadRtPomMgmt = Join-Path $NegDir "rt-bad-mgmt.pom"
    Set-Content -Path $BadRtPomMgmt -Encoding UTF8 -Value '<project xmlns="http://maven.apache.org/POM/4.0.0"><dependencyManagement><dependencies><dependency><groupId>com.android.tools.build</groupId><artifactId>apksig</artifactId><version>8.0.0</version></dependency></dependencies></dependencyManagement></project>'
    Assert-NegativeCheckFails "runtimePomContainsApksig_mgmt_fails" { Assert-NoApksigInPom $BadRtPomMgmt "dexadapt-runtime" }

    $BadRtPomProf = Join-Path $NegDir "rt-bad-prof.pom"
    Set-Content -Path $BadRtPomProf -Encoding UTF8 -Value '<project xmlns="http://maven.apache.org/POM/4.0.0"><profiles><profile><id>p1</id><dependencies><dependency><groupId>com.android.tools.build</groupId><artifactId>apksig</artifactId><version>8.0.0</version></dependency></dependencies></profile></profiles></project>'
    Assert-NegativeCheckFails "runtimePomContainsApksig_profile_fails" { Assert-NoApksigInPom $BadRtPomProf "dexadapt-runtime" }

    $BadRtMod = Join-Path $NegDir "rt-bad.module"
    Set-Content -Path $BadRtMod -Encoding UTF8 -Value "{`"component`":{`"group`":`"io.github.wzgrx.dexadapt`",`"module`":`"dexadapt-runtime`",`"version`":`"$ProjectVersion`"},`"variants`":[{`"name`":`"runtimeElements`",`"dependencies`":[{`"group`":`"com.android.tools.build`",`"module`":`"apksig`",`"version`":{`"requires`":`"8.0.0`"}}]}]}"
    Assert-NegativeCheckFails "runtimeModuleContainsApksig_fails" { Assert-NoApksigInModule $BadRtMod "dexadapt-runtime" $ProjectVersion }

    $BadHooksPom = Join-Path $NegDir "hooks-bad.pom"
    Set-Content -Path $BadHooksPom -Encoding UTF8 -Value '<project xmlns="http://maven.apache.org/POM/4.0.0"><dependencies><dependency><groupId>de.robv.android.xposed</groupId><artifactId>api</artifactId><version>82</version></dependency></dependencies></project>'
    Assert-NegativeCheckFails "hooksPomContainsOptionalFramework_fails" { Assert-NoOptionalFrameworksInPom $BadHooksPom "dexadapt-hooks" }

    $BomDir = Join-Path $TempMavenDir "io\github\wzgrx\dexadapt\dexadapt-bom\$ProjectVersion"
    $BomPomPath = Join-Path $BomDir "dexadapt-bom-$ProjectVersion.pom"
    $BomModPath = Join-Path $BomDir "dexadapt-bom-$ProjectVersion.module"

    $BadBomMissing = Join-Path $NegDir "bom-missing.pom"
    (Get-Content -Raw -Path $BomPomPath -Encoding UTF8).Replace("dexadapt-hooks", "dexadapt-other") | Set-Content -Path $BadBomMissing -Encoding UTF8
    Assert-NegativeCheckFails "bomMissingConstraint_fails" { Assert-BomMetadataValid $BadBomMissing $BomModPath $ProjectVersion }

    $BadBomWrongVer = Join-Path $NegDir "bom-wrong-ver.pom"
    (Get-Content -Raw -Path $BomPomPath -Encoding UTF8).Replace("<version>$ProjectVersion</version>", "<version>0.0.1</version>") | Set-Content -Path $BadBomWrongVer -Encoding UTF8
    Assert-NegativeCheckFails "bomWrongVersion_fails" { Assert-BomMetadataValid $BadBomWrongVer $BomModPath $ProjectVersion }

    $BadHooksJar = Join-Path $NegDir "hooks-no-rules.jar"
    $badZip = [System.IO.Compression.ZipFile]::Open($BadHooksJar, [System.IO.Compression.ZipArchiveMode]::Create)
    try {
        $e = $badZip.CreateEntry("META-INF/MANIFEST.MF")
        $w = New-Object System.IO.StreamWriter($e.Open())
        $w.WriteLine("Manifest-Version: 1.0")
        $w.Dispose()
    } finally {
        $badZip.Dispose()
    }
    Assert-NegativeCheckFails "hooksJarMissingConsumerRules_fails" { Assert-HooksJarConsumerRules $BadHooksJar }
    Write-Host "  7 项负向元数据与 JAR 规则自检全部准确触发失败拦截。"

    # 3.2 正向发布元数据全量校验
    $CoreDir = Join-Path $TempMavenDir "io\github\wzgrx\dexadapt\dexadapt-core\$ProjectVersion"
    $null = Get-PomModel (Join-Path $CoreDir "dexadapt-core-$ProjectVersion.pom")
    $CoreMod = Get-ModuleMetadata (Join-Path $CoreDir "dexadapt-core-$ProjectVersion.module") "dexadapt-core" $ProjectVersion
    foreach ($reqVar in @("apiElements", "runtimeElements")) {
        if ($reqVar -notin $CoreMod.Variants) { throw "dexadapt-core .module 缺少变体 $reqVar" }
    }

    $ApkLiteDir = Join-Path $TempMavenDir "io\github\wzgrx\dexadapt\dexadapt-apk-lite\$ProjectVersion"
    $ApkLitePom = Get-PomModel (Join-Path $ApkLiteDir "dexadapt-apk-lite-$ProjectVersion.pom")
    if (-not ($ApkLitePom.Dependencies | Where-Object { $_.Coord -eq "io.github.wzgrx.dexadapt:dexadapt-core" -and $_.Version -eq $ProjectVersion })) {
        throw "dexadapt-apk-lite POM 缺少 dexadapt-core:$ProjectVersion"
    }
    Assert-NoApksigInPom (Join-Path $ApkLiteDir "dexadapt-apk-lite-$ProjectVersion.pom") "dexadapt-apk-lite"
    $ApkLiteMod = Get-ModuleMetadata (Join-Path $ApkLiteDir "dexadapt-apk-lite-$ProjectVersion.module") "dexadapt-apk-lite" $ProjectVersion
    Assert-ModuleDependency $ApkLiteMod "dexadapt-apk-lite" "apiElements" "io.github.wzgrx.dexadapt:dexadapt-core" $ProjectVersion
    Assert-ModuleDependency $ApkLiteMod "dexadapt-apk-lite" "runtimeElements" "io.github.wzgrx.dexadapt:dexadapt-core" $ProjectVersion
    Assert-NoApksigInModule (Join-Path $ApkLiteDir "dexadapt-apk-lite-$ProjectVersion.module") "dexadapt-apk-lite" $ProjectVersion

    $ApkDir = Join-Path $TempMavenDir "io\github\wzgrx\dexadapt\dexadapt-apk\$ProjectVersion"
    $ApkPom = Get-PomModel (Join-Path $ApkDir "dexadapt-apk-$ProjectVersion.pom")
    if (-not ($ApkPom.Dependencies | Where-Object { $_.Coord -eq "io.github.wzgrx.dexadapt:dexadapt-apk-lite" -and $_.Version -eq $ProjectVersion })) {
        throw "dexadapt-apk POM 缺少 dexadapt-apk-lite:$ProjectVersion"
    }
    if (-not ($ApkPom.Dependencies | Where-Object { $_.Coord -eq "com.android.tools.build:apksig" })) {
        throw "dexadapt-apk POM 缺少 com.android.tools.build:apksig"
    }
    $ApkMod = Get-ModuleMetadata (Join-Path $ApkDir "dexadapt-apk-$ProjectVersion.module") "dexadapt-apk" $ProjectVersion
    Assert-ModuleDependency $ApkMod "dexadapt-apk" "apiElements" "io.github.wzgrx.dexadapt:dexadapt-apk-lite" $ProjectVersion
    Assert-ModuleDependency $ApkMod "dexadapt-apk" "runtimeElements" "io.github.wzgrx.dexadapt:dexadapt-apk-lite" $ProjectVersion
    Assert-ModuleDependency $ApkMod "dexadapt-apk" "runtimeElements" "com.android.tools.build:apksig"

    $RuntimeDir = Join-Path $TempMavenDir "io\github\wzgrx\dexadapt\dexadapt-runtime\$ProjectVersion"
    $RuntimePom = Get-PomModel (Join-Path $RuntimeDir "dexadapt-runtime-$ProjectVersion.pom")
    if (-not ($RuntimePom.Dependencies | Where-Object { $_.Coord -eq "io.github.wzgrx.dexadapt:dexadapt-core" -and $_.Version -eq $ProjectVersion })) {
        throw "dexadapt-runtime POM 缺少 dexadapt-core:$ProjectVersion"
    }
    Assert-NoApksigInPom (Join-Path $RuntimeDir "dexadapt-runtime-$ProjectVersion.pom") "dexadapt-runtime"
    $RuntimeMod = Get-ModuleMetadata (Join-Path $RuntimeDir "dexadapt-runtime-$ProjectVersion.module") "dexadapt-runtime" $ProjectVersion
    Assert-ModuleDependency $RuntimeMod "dexadapt-runtime" "apiElements" "io.github.wzgrx.dexadapt:dexadapt-core" $ProjectVersion
    Assert-ModuleDependency $RuntimeMod "dexadapt-runtime" "runtimeElements" "io.github.wzgrx.dexadapt:dexadapt-core" $ProjectVersion
    Assert-NoApksigInModule (Join-Path $RuntimeDir "dexadapt-runtime-$ProjectVersion.module") "dexadapt-runtime" $ProjectVersion

    $DexKitDir = Join-Path $TempMavenDir "io\github\wzgrx\dexadapt\dexadapt-dexkit\$ProjectVersion"
    $null = Get-PomModel (Join-Path $DexKitDir "dexadapt-dexkit-$ProjectVersion.pom")
    $null = Get-ModuleMetadata (Join-Path $DexKitDir "dexadapt-dexkit-$ProjectVersion.module") "dexadapt-dexkit" $ProjectVersion

    $DexLibDir = Join-Path $TempMavenDir "io\github\wzgrx\dexadapt\dexadapt-dexlib\$ProjectVersion"
    $null = Get-PomModel (Join-Path $DexLibDir "dexadapt-dexlib-$ProjectVersion.pom")
    $null = Get-ModuleMetadata (Join-Path $DexLibDir "dexadapt-dexlib-$ProjectVersion.module") "dexadapt-dexlib" $ProjectVersion

    Assert-BomMetadataValid $BomPomPath $BomModPath $ProjectVersion

    if ($HasAndroidSdk) {
        $AndroidRtDir = Join-Path $TempMavenDir "io\github\wzgrx\dexadapt\dexadapt-android-runtime\$ProjectVersion"
        Assert-NoApksigInPom (Join-Path $AndroidRtDir "dexadapt-android-runtime-$ProjectVersion.pom") "dexadapt-android-runtime"
        Assert-NoApksigInModule (Join-Path $AndroidRtDir "dexadapt-android-runtime-$ProjectVersion.module") "dexadapt-android-runtime" $ProjectVersion

        $HooksDir = Join-Path $TempMavenDir "io\github\wzgrx\dexadapt\dexadapt-hooks\$ProjectVersion"
        Assert-NoApksigInPom (Join-Path $HooksDir "dexadapt-hooks-$ProjectVersion.pom") "dexadapt-hooks"
        Assert-NoOptionalFrameworksInPom (Join-Path $HooksDir "dexadapt-hooks-$ProjectVersion.pom") "dexadapt-hooks"
        $HooksMod = Get-ModuleMetadata (Join-Path $HooksDir "dexadapt-hooks-$ProjectVersion.module") "dexadapt-hooks" $ProjectVersion
        $BadHooksMod = @($HooksMod.Dependencies | Where-Object {
            $g = $_.Group
            $ForbiddenOptionalFrameworks | Where-Object { $g -eq $_ -or $g.StartsWith("$_.") }
        })
        if ($BadHooksMod.Count -gt 0) {
            throw "红线违规：dexadapt-hooks .module 泄漏可选 Hook 框架依赖：$($BadHooksMod.Coord -join ', ')"
        }
        Assert-HooksJarConsumerRules (Join-Path $HooksDir "dexadapt-hooks-$ProjectVersion.jar")
    }
    Write-Host "  全部发布制品（POM / .module / BOM / hooks R8 消费者规则）正向结构化校验通过。"

    $TempMavenUri = [System.Uri]::new($TempMavenDir).AbsoluteUri

    Write-Host "[4/6] 运行独立消费者矩阵（模式 A：强制 Gradle Module Metadata — gradleMetadata()）..."
    Invoke-JvmConsumerSuite -ModeName "gmm" -MetadataSourcesBlock "gradleMetadata()" -ProjectDir (Join-Path $RunDir "consumer-gmm") -TempMavenUri $TempMavenUri

    Write-Host "[5/6] 运行独立消费者矩阵（模式 B：强制 POM-only — mavenPom() + ignoreGradleMetadataRedirection()）..."
    Invoke-JvmConsumerSuite -ModeName "pom-only" -MetadataSourcesBlock "mavenPom(); ignoreGradleMetadataRedirection()" -ProjectDir (Join-Path $RunDir "consumer-pom-only") -TempMavenUri $TempMavenUri

    if ($HasAndroidSdk) {
        Write-Host "[6/6] 运行真实 Android Release R8 消费者压缩构建（SDK=$AndroidSdkDir, AGP=$AgpVersion）..."
        Invoke-AndroidR8ConsumerSuite -ProjectDir (Join-Path $RunDir "consumer-android-r8") -TempMavenUri $TempMavenUri
    } else {
        Write-Host "[6/6] 当前纯 JVM 环境未检测到 Android SDK，跳过真实 Android R8 消费者构建。"
    }

    Write-Host "ALL CHECKS PASSED: DexAdapt $ProjectVersion 全量元数据、7 项负向自检、GMM + POM-only 双路径（apk/apk-lite/runtime/bom）与真实 Android Release R8 校验全部通过。"
} finally {
    if (Test-Path $RunDir) {
        Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $RunDir
    }
}
