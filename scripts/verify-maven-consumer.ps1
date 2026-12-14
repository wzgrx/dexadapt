#Requires -Version 5.1
<#
.SYNOPSIS
    DexAdapt 独立多消费者 Maven 校验脚本（Windows PowerShell）。
.DESCRIPTION
    1. 每次执行创建唯一隔离临时目录（并在 finally 中彻底清理），支持并发执行且不污染本机 ~/.m2；
    2. 显式指定根工程目录将 :core、:runtime、:apk-lite、:apk 发布至本次临时 Maven 仓库；
    3. 使用 XML 解析 POM 与 JSON 解析 Gradle Module Metadata，严格校验精确依赖坐标（dexadapt-apk-lite 零 apksig）；
    4. 生成 3 个完全独立的外部消费者子工程（consumer-apk / consumer-apk-lite / consumer-runtime），
       在 settings.gradle.kts 中用 exclusiveContent 彻底隔离 io.github.wzgrx.dexadapt 防止 mavenLocal 假绿，
       逐一校验独立传递依赖图与真实运行时 API（含 ApkInspector 实调 apksig 与 apk-lite 运行期缺失 apksig 断言）。
#>

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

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

$RunId = [System.Guid]::NewGuid().ToString("N").Substring(0, 10)
$RunDir = Join-Path $RepoRoot "build\tmp-consumer-verify-$RunId"
$TempMavenDir = Join-Path $RunDir "maven-repo"
$TempProjectDir = Join-Path $RunDir "consumer-project"
$InitScript = Join-Path $RunDir "publish.init.gradle"

function Get-PomDependencies {
    param([string]$PomPath)
    if (-not (Test-Path $PomPath)) {
        throw "未找到发布 POM：$PomPath"
    }
    [xml]$doc = Get-Content -Raw -Path $PomPath -Encoding UTF8
    $ns = New-Object System.Xml.XmlNamespaceManager($doc.NameTable)
    $ns.AddNamespace("m", "http://maven.apache.org/POM/4.0.0")
    $nodes = $doc.SelectNodes("//m:project/m:dependencies/m:dependency", $ns)
    $deps = @()
    foreach ($n in $nodes) {
        $g = $n.SelectSingleNode("m:groupId", $ns).InnerText.Trim()
        $a = $n.SelectSingleNode("m:artifactId", $ns).InnerText.Trim()
        $vNode = $n.SelectSingleNode("m:version", $ns)
        $v = if ($vNode) { $vNode.InnerText.Trim() } else { "" }
        $sNode = $n.SelectSingleNode("m:scope", $ns)
        $s = if ($sNode) { $sNode.InnerText.Trim() } else { "compile" }
        $deps += [PSCustomObject]@{ Group = $g; Artifact = $a; Version = $v; Scope = $s; Coord = "${g}:${a}" }
    }
    return $deps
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
    }
    return [PSCustomObject]@{ Variants = $variants; Dependencies = $deps }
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

try {
    Write-Host "[1/4] 准备本次唯一隔离临时目录（runId=$RunId, version=$ProjectVersion, kotlin=$KotlinVersion）..."
    New-Item -ItemType Directory -Force -Path $TempMavenDir | Out-Null
    New-Item -ItemType Directory -Force -Path $TempProjectDir | Out-Null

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

    Write-Host "[2/4] 发布 :core、:runtime、:apk-lite、:apk 至隔离 Maven 仓库：$TempMavenDir"
    $FusDir = Join-Path $RunDir "fus-tmp"
    New-Item -ItemType Directory -Force -Path $FusDir | Out-Null
    & $Gradlew -p $RepoRoot --no-daemon --no-watch-fs --init-script $InitScript "-PdexadaptTempRepo=$TempMavenDir" "-Pkotlin.session.logger.root.path=$FusDir" `
        ":core:publishMavenPublicationToTempConsumerRepository" `
        ":runtime:publishMavenPublicationToTempConsumerRepository" `
        ":apk-lite:publishMavenPublicationToTempConsumerRepository" `
        ":apk:publishMavenPublicationToTempConsumerRepository"
    if ($LASTEXITCODE -ne 0) {
        throw "发布到隔离 Maven 仓库失败（exitCode=$LASTEXITCODE）"
    }

    Write-Host "[3/4] 使用 XML / JSON 结构化解析校验发布元数据（POM + 强制 .module）依赖红线..."
    # 自检：确认缺失 .module 文件必报错（绝不静默返回空集）
    $MissingSentinelRejected = $false
    try {
        $null = Get-ModuleMetadata -ModulePath (Join-Path $RunDir "nonexistent-sentinel.module") -ExpectedModule "sentinel" -ExpectedVersion $ProjectVersion
    } catch {
        $MissingSentinelRejected = $true
    }
    if (-not $MissingSentinelRejected) {
        throw "内部自检失败：缺失 .module 文件未触发失败！"
    }

    $CoreDir = Join-Path $TempMavenDir "io\github\wzgrx\dexadapt\dexadapt-core\$ProjectVersion"
    $null = Get-PomDependencies (Join-Path $CoreDir "dexadapt-core-$ProjectVersion.pom")
    $CoreMod = Get-ModuleMetadata -ModulePath (Join-Path $CoreDir "dexadapt-core-$ProjectVersion.module") -ExpectedModule "dexadapt-core" -ExpectedVersion $ProjectVersion
    foreach ($reqVar in @("apiElements", "runtimeElements")) {
        if ($reqVar -notin $CoreMod.Variants) {
            throw "校验失败：dexadapt-core .module 缺少变体 $reqVar"
        }
    }

    $ApkLiteDir = Join-Path $TempMavenDir "io\github\wzgrx\dexadapt\dexadapt-apk-lite\$ProjectVersion"
    $ApkLitePomDeps = Get-PomDependencies (Join-Path $ApkLiteDir "dexadapt-apk-lite-$ProjectVersion.pom")
    if (-not ($ApkLitePomDeps | Where-Object { $_.Coord -eq "io.github.wzgrx.dexadapt:dexadapt-core" -and $_.Version -eq $ProjectVersion })) {
        throw "校验失败：dexadapt-apk-lite POM 缺少 io.github.wzgrx.dexadapt:dexadapt-core:$ProjectVersion 依赖"
    }
    $ApkLiteForbiddenPom = @($ApkLitePomDeps | Where-Object { $_.Group -eq "com.android.tools.build" -or $_.Artifact -match "apksig" })
    if ($ApkLiteForbiddenPom.Count -gt 0) {
        throw "红线违规：dexadapt-apk-lite POM 含禁止依赖：$($ApkLiteForbiddenPom.Coord -join ', ')"
    }
    $ApkLiteMod = Get-ModuleMetadata -ModulePath (Join-Path $ApkLiteDir "dexadapt-apk-lite-$ProjectVersion.module") -ExpectedModule "dexadapt-apk-lite" -ExpectedVersion $ProjectVersion
    Assert-ModuleDependency -Metadata $ApkLiteMod -ArtifactName "dexadapt-apk-lite" -VariantName "apiElements" -RequiredCoord "io.github.wzgrx.dexadapt:dexadapt-core" -ExpectedVersion $ProjectVersion
    Assert-ModuleDependency -Metadata $ApkLiteMod -ArtifactName "dexadapt-apk-lite" -VariantName "runtimeElements" -RequiredCoord "io.github.wzgrx.dexadapt:dexadapt-core" -ExpectedVersion $ProjectVersion
    $ApkLiteForbiddenMod = @($ApkLiteMod.Dependencies | Where-Object { $_.Group -eq "com.android.tools.build" -or $_.Module -match "apksig" })
    if ($ApkLiteForbiddenMod.Count -gt 0) {
        throw "红线违规：dexadapt-apk-lite Gradle Module 元数据含禁止依赖：$($ApkLiteForbiddenMod.Coord -join ', ')"
    }

    $ApkDir = Join-Path $TempMavenDir "io\github\wzgrx\dexadapt\dexadapt-apk\$ProjectVersion"
    $ApkPomDeps = Get-PomDependencies (Join-Path $ApkDir "dexadapt-apk-$ProjectVersion.pom")
    if (-not ($ApkPomDeps | Where-Object { $_.Coord -eq "io.github.wzgrx.dexadapt:dexadapt-apk-lite" -and $_.Version -eq $ProjectVersion })) {
        throw "校验失败：dexadapt-apk POM 缺少 io.github.wzgrx.dexadapt:dexadapt-apk-lite:$ProjectVersion 依赖"
    }
    if (-not ($ApkPomDeps | Where-Object { $_.Coord -eq "com.android.tools.build:apksig" })) {
        throw "校验失败：dexadapt-apk POM 缺少 com.android.tools.build:apksig 依赖"
    }
    $ApkMod = Get-ModuleMetadata -ModulePath (Join-Path $ApkDir "dexadapt-apk-$ProjectVersion.module") -ExpectedModule "dexadapt-apk" -ExpectedVersion $ProjectVersion
    Assert-ModuleDependency -Metadata $ApkMod -ArtifactName "dexadapt-apk" -VariantName "apiElements" -RequiredCoord "io.github.wzgrx.dexadapt:dexadapt-apk-lite" -ExpectedVersion $ProjectVersion
    Assert-ModuleDependency -Metadata $ApkMod -ArtifactName "dexadapt-apk" -VariantName "runtimeElements" -RequiredCoord "io.github.wzgrx.dexadapt:dexadapt-apk-lite" -ExpectedVersion $ProjectVersion
    Assert-ModuleDependency -Metadata $ApkMod -ArtifactName "dexadapt-apk" -VariantName "runtimeElements" -RequiredCoord "com.android.tools.build:apksig"

    $RuntimeDir = Join-Path $TempMavenDir "io\github\wzgrx\dexadapt\dexadapt-runtime\$ProjectVersion"
    $RuntimePomDeps = Get-PomDependencies (Join-Path $RuntimeDir "dexadapt-runtime-$ProjectVersion.pom")
    if (-not ($RuntimePomDeps | Where-Object { $_.Coord -eq "io.github.wzgrx.dexadapt:dexadapt-core" -and $_.Version -eq $ProjectVersion })) {
        throw "校验失败：dexadapt-runtime POM 缺少 io.github.wzgrx.dexadapt:dexadapt-core:$ProjectVersion 依赖"
    }
    $RuntimeMod = Get-ModuleMetadata -ModulePath (Join-Path $RuntimeDir "dexadapt-runtime-$ProjectVersion.module") -ExpectedModule "dexadapt-runtime" -ExpectedVersion $ProjectVersion
    Assert-ModuleDependency -Metadata $RuntimeMod -ArtifactName "dexadapt-runtime" -VariantName "apiElements" -RequiredCoord "io.github.wzgrx.dexadapt:dexadapt-core" -ExpectedVersion $ProjectVersion
    Assert-ModuleDependency -Metadata $RuntimeMod -ArtifactName "dexadapt-runtime" -VariantName "runtimeElements" -RequiredCoord "io.github.wzgrx.dexadapt:dexadapt-core" -ExpectedVersion $ProjectVersion
    $RuntimeForbiddenMod = @($RuntimeMod.Dependencies | Where-Object { $_.Group -eq "com.android.tools.build" -or $_.Module -match "apksig" })
    if ($RuntimeForbiddenMod.Count -gt 0) {
        throw "红线违规：dexadapt-runtime Gradle Module 元数据含禁止依赖：$($RuntimeForbiddenMod.Coord -join ', ')"
    }
    Write-Host "  结构化 POM / .module 校验通过：4 模块 .module 齐全，apk-lite/runtime 零 apksig，apk/runtime/apk-lite 变体依赖与版本精确声明。"

    Write-Host "[4/4] 生成并运行 3 个独立隔离消费者子工程（exclusiveContent 屏蔽 mavenLocal）..."
    $TempMavenUri = [System.Uri]::new($TempMavenDir).AbsoluteUri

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
                maven { url = uri("$TempMavenUri") }
            }
            filter {
                includeGroup("io.github.wzgrx.dexadapt")
            }
        }
        mavenCentral()
        google()
    }
}

rootProject.name = "dexadapt-consumer-check"
include(":consumer-apk")
include(":consumer-apk-lite")
include(":consumer-runtime")
"@
    Set-Content -Path (Join-Path $TempProjectDir "settings.gradle.kts") -Value $SettingsKts -Encoding UTF8

    $RootBuildKts = @"
plugins {
    kotlin("jvm") version "$KotlinVersion" apply false
}
"@
    Set-Content -Path (Join-Path $TempProjectDir "build.gradle.kts") -Value $RootBuildKts -Encoding UTF8

    # Consumer A：仅直接依赖 dexadapt-apk，验证传递拉起 apk-lite + core + apksig 并实调 ApkInspector
    $ConsumerApkDir = Join-Path $TempProjectDir "consumer-apk"
    New-Item -ItemType Directory -Force -Path (Join-Path $ConsumerApkDir "src\main\kotlin\consumer\apk") | Out-Null
    $ConsumerApkBuild = @"
plugins {
    kotlin("jvm")
    application
}

java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}

kotlin {
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
    }
}

dependencies {
    implementation("io.github.wzgrx.dexadapt:dexadapt-apk:$ProjectVersion")
}

application {
    mainClass.set("consumer.apk.ApkConsumerMainKt")
}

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
            if (req !in coords) error("consumer-apk 缺少预期传递依赖：`$req（实际：`$coords）")
        }
        println("consumer-apk verifyClasspath PASSED: `${coords.size} artifacts")
    }
}
"@
    Set-Content -Path (Join-Path $ConsumerApkDir "build.gradle.kts") -Value $ConsumerApkBuild -Encoding UTF8

    $ConsumerApkMain = @'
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
    // 1. 验证传递拉起 dexadapt-core 与 dexadapt-apk-lite
    val catalog = Catalog(listOf(ClassSymbol("apk.entry", ClassQuery(strings = listOf("apk_anchor")))))
    check(catalog.fingerprint().length == 16)
    check(ApkLiteInspector.DEFAULT_MAX_MANIFEST_BYTES == 4 * 1024 * 1024)

    // 2. 验证传递拉起 apksig 类可加载且 ApkInspector.inspect 真实运行完整签名检测链路
    val apksigClass = Class.forName("com.android.apksig.ApkVerifier")
    check(apksigClass.name == "com.android.apksig.ApkVerifier")

    val tmpApk = Files.createTempFile("consumer-apk-smoke-", ".apk").toFile()
    try {
        ZipOutputStream(tmpApk.outputStream()).use { z ->
            z.putNextEntry(ZipEntry("AndroidManifest.xml"))
            z.write(minimalManifestXml("com.consumer.smoke", 123, "1.2.3"))
            z.closeEntry()
        }
        val info = ApkInspector.inspect(ApkSet.open(tmpApk))
        check(info.packageName == "com.consumer.smoke") { "包名解析不匹配：${info.packageName}" }
        check(info.versionCode == 123L) { "版本号解析不匹配：${info.versionCode}" }
        check(!info.verified && info.signers.isEmpty()) { "未签名最小 APK 应由 apksig 真实判定为 verified=false 且 signers 为空" }
    } finally {
        tmpApk.delete()
    }
    println("consumer-apk PASSED (transitive apk-lite + core + apksig runtime verified)")
}
'@
    Set-Content -Path (Join-Path $ConsumerApkDir "src\main\kotlin\consumer\apk\ApkConsumerMain.kt") -Value $ConsumerApkMain -Encoding UTF8

    # Consumer B：仅直接依赖 dexadapt-apk-lite，验证传递拉起 core 且运行期零 apksig
    $ConsumerLiteDir = Join-Path $TempProjectDir "consumer-apk-lite"
    New-Item -ItemType Directory -Force -Path (Join-Path $ConsumerLiteDir "src\main\kotlin\consumer\lite") | Out-Null
    $ConsumerLiteBuild = @"
plugins {
    kotlin("jvm")
    application
}

java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}

kotlin {
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
    }
}

dependencies {
    implementation("io.github.wzgrx.dexadapt:dexadapt-apk-lite:$ProjectVersion")
}

application {
    mainClass.set("consumer.lite.ApkLiteConsumerMainKt")
}

tasks.register("verifyClasspath") {
    doLast {
        val runtimeCfg = configurations.runtimeClasspath.get()
        val coords = runtimeCfg.resolvedConfiguration.resolvedArtifacts.map {
            val id = it.moduleVersion.id
            "`${id.group}:`${id.name}"
        }.toSet()
        for (req in listOf(
            "io.github.wzgrx.dexadapt:dexadapt-apk-lite",
            "io.github.wzgrx.dexadapt:dexadapt-core",
        )) {
            if (req !in coords) error("consumer-apk-lite 缺少预期依赖：`$req（实际：`$coords）")
        }
        val forbidden = coords.filter { "apksig" in it || it.startsWith("com.android.tools.build:") }
        if (forbidden.isNotEmpty()) {
            error("红线违规：consumer-apk-lite 运行类路径含禁止依赖：`$forbidden")
        }
        val forbiddenJars = runtimeCfg.files.map { it.name }.filter { it.contains("apksig", ignoreCase = true) }
        if (forbiddenJars.isNotEmpty()) {
            error("红线违规：consumer-apk-lite 类路径 JAR 含 apksig：`$forbiddenJars")
        }
        println("consumer-apk-lite verifyClasspath PASSED: `${coords.size} artifacts, zero apksig")
    }
}
"@
    Set-Content -Path (Join-Path $ConsumerLiteDir "build.gradle.kts") -Value $ConsumerLiteBuild -Encoding UTF8

    $ConsumerLiteMain = @'
package consumer.lite

import io.github.wzgrx.dexadapt.Catalog
import io.github.wzgrx.dexadapt.ClassQuery
import io.github.wzgrx.dexadapt.ClassSymbol
import io.github.wzgrx.dexadapt.apk.ApkLiteInspector
import java.io.File

fun main() {
    val catalog = Catalog(listOf(ClassSymbol("lite.entry", ClassQuery(strings = listOf("lite_anchor")))))
    check(catalog.fingerprint().length == 16)
    check(ApkLiteInspector.DEFAULT_MAX_MANIFEST_BYTES == 4 * 1024 * 1024)
    check(!ApkLiteInspector.hasDex(File("nonexistent-lite-consumer.apk")))

    val loadedApksig = try {
        Class.forName("com.android.apksig.ApkVerifier")
        true
    } catch (_: ClassNotFoundException) {
        false
    }
    check(!loadedApksig) { "红线违规：dexadapt-apk-lite 运行期类路径不得加载 com.android.apksig.ApkVerifier" }
    println("consumer-apk-lite PASSED (transitive core verified, runtime zero apksig)")
}
'@
    Set-Content -Path (Join-Path $ConsumerLiteDir "src\main\kotlin\consumer\lite\ApkLiteConsumerMain.kt") -Value $ConsumerLiteMain -Encoding UTF8

    # Consumer C：仅直接依赖 dexadapt-runtime，验证传递拉起 core 且核心运行时 API 可用
    $ConsumerRuntimeDir = Join-Path $TempProjectDir "consumer-runtime"
    New-Item -ItemType Directory -Force -Path (Join-Path $ConsumerRuntimeDir "src\main\kotlin\consumer\rt") | Out-Null
    $ConsumerRuntimeBuild = @"
plugins {
    kotlin("jvm")
    application
}

java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}

kotlin {
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
    }
}

dependencies {
    implementation("io.github.wzgrx.dexadapt:dexadapt-runtime:$ProjectVersion")
}

application {
    mainClass.set("consumer.rt.RuntimeConsumerMainKt")
}

tasks.register("verifyClasspath") {
    doLast {
        val coords = configurations.runtimeClasspath.get().resolvedConfiguration.resolvedArtifacts.map {
            val id = it.moduleVersion.id
            "`${id.group}:`${id.name}"
        }.toSet()
        for (req in listOf(
            "io.github.wzgrx.dexadapt:dexadapt-runtime",
            "io.github.wzgrx.dexadapt:dexadapt-core",
        )) {
            if (req !in coords) error("consumer-runtime 缺少预期传递依赖：`$req（实际：`$coords）")
        }
        val forbidden = coords.filter { "apksig" in it || it.startsWith("com.android.tools.build:") }
        if (forbidden.isNotEmpty()) {
            error("红线违规：consumer-runtime 不应拉入 apksig：`$forbidden")
        }
        println("consumer-runtime verifyClasspath PASSED: `${coords.size} artifacts")
    }
}
"@
    Set-Content -Path (Join-Path $ConsumerRuntimeDir "build.gradle.kts") -Value $ConsumerRuntimeBuild -Encoding UTF8

    $ConsumerRuntimeMain = @'
package consumer.rt

import io.github.wzgrx.dexadapt.Catalog
import io.github.wzgrx.dexadapt.ClassQuery
import io.github.wzgrx.dexadapt.ClassSymbol
import io.github.wzgrx.dexadapt.Resolved
import io.github.wzgrx.dexadapt.SymbolTable
import io.github.wzgrx.dexadapt.runtime.AdaptPolicy
import io.github.wzgrx.dexadapt.runtime.DiagnosticSummary
import io.github.wzgrx.dexadapt.runtime.SharedTables
import io.github.wzgrx.dexadapt.spec.Spec

fun main() {
    val sym = ClassSymbol("rt.main", ClassQuery(strings = listOf("rt_anchor")))
    val catalog = Catalog(listOf(sym))
    check(catalog.engineFingerprint().length == 16)
    val spec = Spec("com.example.runtime", catalog)
    check(Spec.fromYaml(spec.toYaml()).catalog.fingerprint() == catalog.fingerprint())

    val table = SymbolTable(
        versionCode = 100L,
        dexSha256 = "a".repeat(64),
        entries = mapOf("rt.main" to Resolved.Class("com.example.Main")),
    )
    check(SymbolTable.fromJson(table.toJson()).entries == table.entries)
    check(SharedTables.fileName(100L, table.dexSha256) == "100-${"a".repeat(16)}.json")
    check(AdaptPolicy.canonicalDelivery(table).entries == table.entries)

    val summaryJson = DiagnosticSummary.builder("rt-smoke")
        .hostInfo("com.example.runtime", 100L, catalog.fingerprint())
        .cacheMissReason("Authorization: Bearer secretToken123")
        .build()
        .toJson()
    check(!summaryJson.contains("secretToken123"))
    println("consumer-runtime PASSED (transitive core + runtime DiagnosticSummary verified)")
}
'@
    Set-Content -Path (Join-Path $ConsumerRuntimeDir "src\main\kotlin\consumer\rt\RuntimeConsumerMain.kt") -Value $ConsumerRuntimeMain -Encoding UTF8

    & $Gradlew -p $TempProjectDir --no-daemon --no-watch-fs --no-configuration-cache "-Pkotlin.session.logger.root.path=$FusDir" `
        ":consumer-apk:verifyClasspath" ":consumer-apk:run" `
        ":consumer-apk-lite:verifyClasspath" ":consumer-apk-lite:run" `
        ":consumer-runtime:verifyClasspath" ":consumer-runtime:run"
    if ($LASTEXITCODE -ne 0) {
        throw "独立多消费者工程校验失败（exitCode=$LASTEXITCODE）"
    }

    Write-Host "ALL CHECKS PASSED: DexAdapt $ProjectVersion 独立三消费者（apk / apk-lite / runtime）与 exclusiveContent 校验全部通过。"
} finally {
    if (Test-Path $RunDir) {
        Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $RunDir
    }
}
