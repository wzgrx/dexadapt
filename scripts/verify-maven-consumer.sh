#!/usr/bin/env bash
# DexAdapt 独立多消费者 Maven 校验脚本（Linux / macOS / Git Bash）：
# 1. 每次执行创建唯一隔离临时目录并在 trap EXIT 中清理，支持并发执行且不污染 ~/.m2；
# 2. 显式传入根工程目录将 :core、:runtime、:apk-lite、:apk 发布至本次隔离临时 Maven 仓库；
# 3. 使用结构化 XML/JSON 解析精确校验 POM 与 Gradle Module 元数据坐标（dexadapt-apk-lite 零 apksig）；
# 4. 生成 3 个完全独立的外部消费者子工程（consumer-apk / consumer-apk-lite / consumer-runtime），
#    在 settings.gradle.kts 中用 exclusiveContent 彻底隔离 io.github.wzgrx.dexadapt 防止 mavenLocal 假绿，
#    逐一校验独立传递依赖图与真实运行时 API（含 ApkInspector 实调 apksig 与 apk-lite 运行期缺失 apksig 断言）。
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BUILD_GRADLE="$REPO_ROOT/build.gradle.kts"
VERSIONS_TOML="$REPO_ROOT/gradle/libs.versions.toml"

PROJECT_VERSION="$(sed -nE 's/^[[:space:]]*version[[:space:]]*=[[:space:]]*"([^"]+)".*/\1/p' "$BUILD_GRADLE" | head -n 1)"
if [[ -z "$PROJECT_VERSION" ]]; then
  echo "错误：无法从 $BUILD_GRADLE 解析版本号" >&2
  exit 1
fi

KOTLIN_VERSION="$(sed -nE 's/^[[:space:]]*kotlin[[:space:]]*=[[:space:]]*"([^"]+)".*/\1/p' "$VERSIONS_TOML" | head -n 1)"
if [[ -z "$KOTLIN_VERSION" ]]; then
  echo "错误：无法从 $VERSIONS_TOML 解析 Kotlin 版本号" >&2
  exit 1
fi

case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*)
    GRADLEW="$REPO_ROOT/gradlew.bat"
    IS_WINDOWS=1
    ;;
  *)
    GRADLEW="$REPO_ROOT/gradlew"
    IS_WINDOWS=0
    ;;
esac

gradle_path() {
  if [[ "$IS_WINDOWS" -eq 1 ]]; then
    cygpath -m "$1"
  else
    printf '%s' "$1"
  fi
}

if [[ ! -f "$GRADLEW" ]]; then
  echo "错误：找不到 Gradle Wrapper：$GRADLEW" >&2
  exit 1
fi

mkdir -p "$REPO_ROOT/build"
RUN_DIR="$(mktemp -d "$REPO_ROOT/build/tmp-consumer-verify-XXXXXX")"
TEMP_MAVEN_DIR="$RUN_DIR/maven-repo"
TEMP_PROJECT_DIR="$RUN_DIR/consumer-project"
INIT_SCRIPT="$RUN_DIR/publish.init.gradle"

cleanup() {
  rm -rf "$RUN_DIR"
}
trap cleanup EXIT

echo "[1/4] 准备本次唯一隔离临时目录（runDir=$RUN_DIR, version=$PROJECT_VERSION, kotlin=$KOTLIN_VERSION）..."
mkdir -p "$TEMP_MAVEN_DIR" \
  "$TEMP_PROJECT_DIR/consumer-apk/src/main/kotlin/consumer/apk" \
  "$TEMP_PROJECT_DIR/consumer-apk-lite/src/main/kotlin/consumer/lite" \
  "$TEMP_PROJECT_DIR/consumer-runtime/src/main/kotlin/consumer/rt"

cat > "$INIT_SCRIPT" <<'EOF'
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
EOF

echo "[2/4] 发布 :core、:runtime、:apk-lite、:apk 至隔离 Maven 仓库：$TEMP_MAVEN_DIR"
FUS_DIR="$RUN_DIR/fus-tmp"
mkdir -p "$FUS_DIR"
"$GRADLEW" -p "$(gradle_path "$REPO_ROOT")" --no-daemon \
  --init-script "$(gradle_path "$INIT_SCRIPT")" \
  "-PdexadaptTempRepo=$(gradle_path "$TEMP_MAVEN_DIR")" \
  "-Pkotlin.session.logger.root.path=$(gradle_path "$FUS_DIR")" \
  :core:publishMavenPublicationToTempConsumerRepository \
  :runtime:publishMavenPublicationToTempConsumerRepository \
  :apk-lite:publishMavenPublicationToTempConsumerRepository \
  :apk:publishMavenPublicationToTempConsumerRepository

echo "[3/4] 使用 XML / JSON 结构化解析校验发布元数据（POM + 强制 .module）依赖红线..."
python3 - "$TEMP_MAVEN_DIR" "$PROJECT_VERSION" "$RUN_DIR" <<'PY'
import json
import os
import sys
import xml.etree.ElementTree as ET

repo, ver, run_dir = sys.argv[1], sys.argv[2], sys.argv[3]
NS = {"m": "http://maven.apache.org/POM/4.0.0"}

def pom_deps(artifact):
    path = os.path.join(repo, "io", "github", "wzgrx", "dexadapt", artifact, ver, f"{artifact}-{ver}.pom")
    if not os.path.isfile(path):
        raise SystemExit(f"未找到发布 POM：{path}")
    root = ET.parse(path).getroot()
    out = []
    for d in root.findall("./m:dependencies/m:dependency", NS):
        g = (d.findtext("m:groupId", default="", namespaces=NS) or "").strip()
        a = (d.findtext("m:artifactId", default="", namespaces=NS) or "").strip()
        v = (d.findtext("m:version", default="", namespaces=NS) or "").strip()
        out.append((g, a, v))
    return out

def load_module_meta(artifact, path_override=None):
    path = path_override or os.path.join(repo, "io", "github", "wzgrx", "dexadapt", artifact, ver, f"{artifact}-{ver}.module")
    if not os.path.isfile(path):
        raise SystemExit(f"未找到发布 Gradle Module 元数据：{path}")
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    comp = data.get("component") or {}
    if comp.get("group") != "io.github.wzgrx.dexadapt" or comp.get("module") != artifact or comp.get("version") != ver:
        raise SystemExit(f"Gradle Module 元数据坐标不匹配：{comp} != io.github.wzgrx.dexadapt:{artifact}:{ver}")
    variants = {}
    for v in data.get("variants", []):
        vname = v.get("name", "")
        vdeps = []
        for d in v.get("dependencies", []):
            req = (d.get("version") or {}).get("requires", "")
            vdeps.append((d.get("group", ""), d.get("module", ""), str(req)))
        variants[vname] = vdeps
    return variants

def assert_mod_dep(variants, artifact, variant_name, group, module, expected_version=None):
    if variant_name not in variants:
        raise SystemExit(f"校验失败：{artifact} .module 缺少变体 {variant_name}（实际：{list(variants.keys())}）")
    hits = [d for d in variants[variant_name] if d[0] == group and d[1] == module]
    if not hits:
        raise SystemExit(f"校验失败：{artifact} .module 变体 {variant_name} 缺少必需依赖 {group}:{module}")
    if expected_version is not None:
        if not any(d[2] == expected_version for d in hits):
            raise SystemExit(f"校验失败：{artifact} .module 变体 {variant_name} 依赖 {group}:{module} 版本不匹配：{hits}")
    else:
        if not any(d[2] for d in hits):
            raise SystemExit(f"校验失败：{artifact} .module 变体 {variant_name} 依赖 {group}:{module} 缺少 version.requires")

# 自检：确认缺失 .module 文件必报错（绝不静默返回空集）
missing_rejected = False
try:
    load_module_meta("sentinel", path_override=os.path.join(run_dir, "nonexistent-sentinel.module"))
except SystemExit:
    missing_rejected = True
if not missing_rejected:
    raise SystemExit("内部自检失败：缺失 .module 文件未触发失败！")

# 1. dexadapt-core
pom_deps("dexadapt-core")
core_mod = load_module_meta("dexadapt-core")
for req_var in ("apiElements", "runtimeElements"):
    if req_var not in core_mod:
        raise SystemExit(f"校验失败：dexadapt-core .module 缺少变体 {req_var}")

# 2. dexadapt-apk-lite（零 apksig 红线 + 必需 dexadapt-core）
lite_pom = pom_deps("dexadapt-apk-lite")
if ("io.github.wzgrx.dexadapt", "dexadapt-core", ver) not in lite_pom:
    raise SystemExit(f"dexadapt-apk-lite POM 缺少 dexadapt-core:{ver}：{lite_pom}")
lite_mod = load_module_meta("dexadapt-apk-lite")
assert_mod_dep(lite_mod, "dexadapt-apk-lite", "apiElements", "io.github.wzgrx.dexadapt", "dexadapt-core", ver)
assert_mod_dep(lite_mod, "dexadapt-apk-lite", "runtimeElements", "io.github.wzgrx.dexadapt", "dexadapt-core", ver)
lite_all_deps = [(g, a) for g, a, _ in lite_pom] + [(g, a) for vdeps in lite_mod.values() for g, a, _ in vdeps]
for g, a in lite_all_deps:
    if g == "com.android.tools.build" or "apksig" in a.lower():
        raise SystemExit(f"红线违规：dexadapt-apk-lite 元数据包含禁止依赖 {g}:{a}")

# 3. dexadapt-apk（必需 dexadapt-apk-lite 与 runtimeElements 中的 apksig）
apk_pom = pom_deps("dexadapt-apk")
if ("io.github.wzgrx.dexadapt", "dexadapt-apk-lite", ver) not in apk_pom:
    raise SystemExit(f"dexadapt-apk POM 缺少 dexadapt-apk-lite:{ver}：{apk_pom}")
if not any(g == "com.android.tools.build" and a == "apksig" for g, a, _ in apk_pom):
    raise SystemExit(f"dexadapt-apk POM 缺少 apksig：{apk_pom}")
apk_mod = load_module_meta("dexadapt-apk")
assert_mod_dep(apk_mod, "dexadapt-apk", "apiElements", "io.github.wzgrx.dexadapt", "dexadapt-apk-lite", ver)
assert_mod_dep(apk_mod, "dexadapt-apk", "runtimeElements", "io.github.wzgrx.dexadapt", "dexadapt-apk-lite", ver)
assert_mod_dep(apk_mod, "dexadapt-apk", "runtimeElements", "com.android.tools.build", "apksig")

# 4. dexadapt-runtime（必需 dexadapt-core + 零 apksig）
rt_pom = pom_deps("dexadapt-runtime")
if ("io.github.wzgrx.dexadapt", "dexadapt-core", ver) not in rt_pom:
    raise SystemExit(f"dexadapt-runtime POM 缺少 dexadapt-core:{ver}：{rt_pom}")
rt_mod = load_module_meta("dexadapt-runtime")
assert_mod_dep(rt_mod, "dexadapt-runtime", "apiElements", "io.github.wzgrx.dexadapt", "dexadapt-core", ver)
assert_mod_dep(rt_mod, "dexadapt-runtime", "runtimeElements", "io.github.wzgrx.dexadapt", "dexadapt-core", ver)
for vdeps in rt_mod.values():
    for g, a, _ in vdeps:
        if g == "com.android.tools.build" or "apksig" in a.lower():
            raise SystemExit(f"红线违规：dexadapt-runtime .module 包含禁止依赖 {g}:{a}")

print("  结构化 POM / .module 校验通过：4 模块 .module 齐全，apk-lite/runtime 零 apksig，apk/runtime/apk-lite 变体依赖与版本精确声明。")
PY

echo "[4/4] 生成并运行 3 个独立隔离消费者子工程（exclusiveContent 屏蔽 mavenLocal）..."
TEMP_MAVEN_URI="$(python3 -c 'import pathlib, sys; print(pathlib.Path(sys.argv[1]).resolve().as_uri())' "$(gradle_path "$TEMP_MAVEN_DIR")")"

cat > "$TEMP_PROJECT_DIR/settings.gradle.kts" <<EOF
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
                maven { url = uri("$TEMP_MAVEN_URI") }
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
EOF

cat > "$TEMP_PROJECT_DIR/build.gradle.kts" <<EOF
plugins {
    kotlin("jvm") version "$KOTLIN_VERSION" apply false
}
EOF

cat > "$TEMP_PROJECT_DIR/consumer-apk/build.gradle.kts" <<EOF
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
    implementation("io.github.wzgrx.dexadapt:dexadapt-apk:$PROJECT_VERSION")
}

application {
    mainClass.set("consumer.apk.ApkConsumerMainKt")
}

tasks.register("verifyClasspath") {
    doLast {
        val coords = configurations.runtimeClasspath.get().resolvedConfiguration.resolvedArtifacts.map {
            val id = it.moduleVersion.id
            "\${id.group}:\${id.name}"
        }.toSet()
        for (req in listOf(
            "io.github.wzgrx.dexadapt:dexadapt-apk",
            "io.github.wzgrx.dexadapt:dexadapt-apk-lite",
            "io.github.wzgrx.dexadapt:dexadapt-core",
            "com.android.tools.build:apksig",
        )) {
            if (req !in coords) error("consumer-apk 缺少预期传递依赖：\$req（实际：\$coords）")
        }
        println("consumer-apk verifyClasspath PASSED: \${coords.size} artifacts")
    }
}
EOF

cat > "$TEMP_PROJECT_DIR/consumer-apk/src/main/kotlin/consumer/apk/ApkConsumerMain.kt" <<'EOF'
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
EOF

cat > "$TEMP_PROJECT_DIR/consumer-apk-lite/build.gradle.kts" <<EOF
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
    implementation("io.github.wzgrx.dexadapt:dexadapt-apk-lite:$PROJECT_VERSION")
}

application {
    mainClass.set("consumer.lite.ApkLiteConsumerMainKt")
}

tasks.register("verifyClasspath") {
    doLast {
        val runtimeCfg = configurations.runtimeClasspath.get()
        val coords = runtimeCfg.resolvedConfiguration.resolvedArtifacts.map {
            val id = it.moduleVersion.id
            "\${id.group}:\${id.name}"
        }.toSet()
        for (req in listOf(
            "io.github.wzgrx.dexadapt:dexadapt-apk-lite",
            "io.github.wzgrx.dexadapt:dexadapt-core",
        )) {
            if (req !in coords) error("consumer-apk-lite 缺少预期依赖：\$req（实际：\$coords）")
        }
        val forbidden = coords.filter { "apksig" in it || it.startsWith("com.android.tools.build:") }
        if (forbidden.isNotEmpty()) {
            error("红线违规：consumer-apk-lite 运行类路径含禁止依赖：\$forbidden")
        }
        val forbiddenJars = runtimeCfg.files.map { it.name }.filter { it.contains("apksig", ignoreCase = true) }
        if (forbiddenJars.isNotEmpty()) {
            error("红线违规：consumer-apk-lite 类路径 JAR 含 apksig：\$forbiddenJars")
        }
        println("consumer-apk-lite verifyClasspath PASSED: \${coords.size} artifacts, zero apksig")
    }
}
EOF

cat > "$TEMP_PROJECT_DIR/consumer-apk-lite/src/main/kotlin/consumer/lite/ApkLiteConsumerMain.kt" <<'EOF'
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
EOF

cat > "$TEMP_PROJECT_DIR/consumer-runtime/build.gradle.kts" <<EOF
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
    implementation("io.github.wzgrx.dexadapt:dexadapt-runtime:$PROJECT_VERSION")
}

application {
    mainClass.set("consumer.rt.RuntimeConsumerMainKt")
}

tasks.register("verifyClasspath") {
    doLast {
        val coords = configurations.runtimeClasspath.get().resolvedConfiguration.resolvedArtifacts.map {
            val id = it.moduleVersion.id
            "\${id.group}:\${id.name}"
        }.toSet()
        for (req in listOf(
            "io.github.wzgrx.dexadapt:dexadapt-runtime",
            "io.github.wzgrx.dexadapt:dexadapt-core",
        )) {
            if (req !in coords) error("consumer-runtime 缺少预期传递依赖：\$req（实际：\$coords）")
        }
        val forbidden = coords.filter { "apksig" in it || it.startsWith("com.android.tools.build:") }
        if (forbidden.isNotEmpty()) {
            error("红线违规：consumer-runtime 不应拉入 apksig：\$forbidden")
        }
        println("consumer-runtime verifyClasspath PASSED: \${coords.size} artifacts")
    }
}
EOF

cat > "$TEMP_PROJECT_DIR/consumer-runtime/src/main/kotlin/consumer/rt/RuntimeConsumerMain.kt" <<'EOF'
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
EOF

"$GRADLEW" -p "$(gradle_path "$TEMP_PROJECT_DIR")" --no-daemon --no-configuration-cache \
  "-Pkotlin.session.logger.root.path=$(gradle_path "$FUS_DIR")" \
  :consumer-apk:verifyClasspath :consumer-apk:run \
  :consumer-apk-lite:verifyClasspath :consumer-apk-lite:run \
  :consumer-runtime:verifyClasspath :consumer-runtime:run
echo "ALL CHECKS PASSED: DexAdapt $PROJECT_VERSION 独立三消费者（apk / apk-lite / runtime）与 exclusiveContent 校验全部通过。"
