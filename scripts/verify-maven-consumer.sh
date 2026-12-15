#!/usr/bin/env bash
# DexAdapt 独立多消费者、BOM、POM-only/GMM 与真实 Android R8 校验脚本（Linux / macOS / Git Bash，DA20-20）：
# 1. 每次执行创建唯一隔离临时目录并在 trap EXIT 中清理，支持并发执行且不污染 ~/.m2；
# 2. 发布全部公开制品（含 :bom 与 Android SDK 可用时的 :android-runtime/:hooks）至隔离临时 Maven 仓库；
# 3. 使用结构化 XML/JSON/ZIP 解析精确校验 POM、Gradle Module Metadata、BOM 约束与 hooks 内嵌 R8 规则，
#    并执行全部 7 项负向元数据自检（绝不假绿）；
# 4. 分别在 Gradle Metadata 模式（gradleMetadata()）与严格 POM-only 模式（mavenPom() + ignoreGradleMetadataRedirection()）
#    下验证 apk / apk-lite / runtime / bom-only / bom-aligned 五个独立隔离消费者（exclusiveContent 屏蔽 mavenLocal）；
# 5. 在存在 Android SDK 时运行真实 Android Release R8 压缩构建（零手写 -dontwarn，并附负向缺失类校验）。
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

ANDROID_SDK_DIR=""
for cand in "${ANDROID_HOME:-}" "${ANDROID_SDK_ROOT:-}"; do
  if [[ -n "$cand" && -d "$cand/platforms" ]]; then
    ANDROID_SDK_DIR="$cand"
    break
  fi
done

HAS_ANDROID_SDK=0
if [[ -n "$ANDROID_SDK_DIR" && "${DEXADAPT_ANDROID_JAR:-}" != "none" && "${DEXADAPT_ANDROID_JAR:-}" != "off" ]]; then
  HAS_ANDROID_SDK=1
fi
AGP_VERSION="${DEXADAPT_AGP_VERSION:-9.5.3}"

mkdir -p "$REPO_ROOT/build"
RUN_DIR="$(mktemp -d "$REPO_ROOT/build/tmp-consumer-verify-XXXXXX")"
TEMP_MAVEN_DIR="$RUN_DIR/maven-repo"
FUS_DIR="$RUN_DIR/fus-tmp"
INIT_SCRIPT="$RUN_DIR/publish.init.gradle"

cleanup() {
  rm -rf "$RUN_DIR"
}
trap cleanup EXIT

echo "[1/6] 准备本次唯一隔离临时目录（runDir=$RUN_DIR, version=$PROJECT_VERSION, kotlin=$KOTLIN_VERSION, androidSdk=$HAS_ANDROID_SDK）..."
mkdir -p "$TEMP_MAVEN_DIR" "$FUS_DIR"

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

PUBLISH_TASKS=(
  :core:publishMavenPublicationToTempConsumerRepository
  :runtime:publishMavenPublicationToTempConsumerRepository
  :dexkit:publishMavenPublicationToTempConsumerRepository
  :dexlib:publishMavenPublicationToTempConsumerRepository
  :apk-lite:publishMavenPublicationToTempConsumerRepository
  :apk:publishMavenPublicationToTempConsumerRepository
  :bom:publishMavenPublicationToTempConsumerRepository
)
if [[ "$HAS_ANDROID_SDK" -eq 1 ]]; then
  PUBLISH_TASKS+=(
    :android-runtime:publishMavenPublicationToTempConsumerRepository
    :hooks:publishMavenPublicationToTempConsumerRepository
  )
fi

echo "[2/6] 发布 ${#PUBLISH_TASKS[@]} 个公开制品至隔离 Maven 仓库：$TEMP_MAVEN_DIR"
"$GRADLEW" -p "$(gradle_path "$REPO_ROOT")" --no-daemon --no-watch-fs --console=plain \
  --init-script "$(gradle_path "$INIT_SCRIPT")" \
  "-PdexadaptTempRepo=$(gradle_path "$TEMP_MAVEN_DIR")" \
  "-Pkotlin.session.logger.root.path=$(gradle_path "$FUS_DIR")" \
  "${PUBLISH_TASKS[@]}"

echo "[3/6] 执行结构化 POM / .module / JAR 校验及 7 项负向元数据自检..."
python3 - "$TEMP_MAVEN_DIR" "$PROJECT_VERSION" "$RUN_DIR" "$HAS_ANDROID_SDK" <<'PY'
import json
import os
import re
import sys
import zipfile
import xml.etree.ElementTree as ET

repo, ver, run_dir, has_android = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4] == "1"
NS = {"m": "http://maven.apache.org/POM/4.0.0"}

EXPECTED_BOM_LIBS = [
    "dexadapt-core",
    "dexadapt-runtime",
    "dexadapt-android-runtime",
    "dexadapt-dexkit",
    "dexadapt-dexlib",
    "dexadapt-apk-lite",
    "dexadapt-apk",
    "dexadapt-hooks",
]

FORBIDDEN_FRAMEWORKS = [
    "de.robv.android.xposed",
    "io.github.libxposed",
    "com.highcapable.yukihookapi",
    "com.highcapable.kavaref",
    "com.github.kyuubiran.ezxhelper",
]

EXPECTED_HOOKS_RULES = [
    "-dontwarn de.robv.android.xposed.**",
    "-dontwarn io.github.libxposed.api.**",
    "-dontwarn com.highcapable.yukihookapi.**",
    "-dontwarn com.highcapable.kavaref.**",
    "-dontwarn com.github.kyuubiran.ezxhelper.**",
]

def artifact_path(artifact, ext):
    return os.path.join(repo, "io", "github", "wzgrx", "dexadapt", artifact, ver, f"{artifact}-{ver}.{ext}")

def parse_pom(path):
    if not os.path.isfile(path):
        raise SystemExit(f"未找到发布 POM：{path}")
    root = ET.parse(path).getroot()
    packaging = (root.findtext("m:packaging", default="jar", namespaces=NS) or "jar").strip()
    def collect(xpath, section):
        out = []
        for d in root.findall(xpath, NS):
            g = (d.findtext("m:groupId", default="", namespaces=NS) or "").strip()
            a = (d.findtext("m:artifactId", default="", namespaces=NS) or "").strip()
            v = (d.findtext("m:version", default="", namespaces=NS) or "").strip()
            if g and a:
                out.append((section, g, a, v))
        return out
    direct = collect("./m:dependencies/m:dependency", "dependencies")
    managed = collect("./m:dependencyManagement/m:dependencies/m:dependency", "dependencyManagement")
    profiles = collect("./m:profiles/m:profile//m:dependency", "profiles")
    return {"packaging": packaging, "direct": direct, "managed": managed, "profiles": profiles, "all": direct + managed + profiles}

def load_module_meta(artifact, path_override=None):
    path = path_override or artifact_path(artifact, "module")
    if not os.path.isfile(path):
        raise SystemExit(f"未找到发布 Gradle Module 元数据：{path}")
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    comp = data.get("component") or {}
    if comp.get("group") != "io.github.wzgrx.dexadapt" or comp.get("module") != artifact or comp.get("version") != ver:
        raise SystemExit(f"Gradle Module 元数据坐标不匹配：{comp} != io.github.wzgrx.dexadapt:{artifact}:{ver}")
    variants = {}
    constraints = {}
    for v in data.get("variants", []):
        vname = v.get("name", "")
        variants[vname] = [
            (d.get("group", ""), d.get("module", ""), str((d.get("version") or {}).get("requires", "")))
            for d in v.get("dependencies", [])
        ]
        constraints[vname] = [
            (c.get("group", ""), c.get("module", ""), str((c.get("version") or {}).get("requires", "")))
            for c in v.get("dependencyConstraints", [])
        ]
    return variants, constraints

def assert_mod_dep(variants, artifact, variant_name, group, module, expected_version=None):
    if variant_name not in variants:
        raise SystemExit(f"校验失败：{artifact} .module 缺少变体 {variant_name}")
    hits = [d for d in variants[variant_name] if d[0] == group and d[1] == module]
    if not hits:
        raise SystemExit(f"校验失败：{artifact} .module 变体 {variant_name} 缺少必需依赖 {group}:{module}")
    if expected_version is not None:
        if not any(d[2] == expected_version for d in hits):
            raise SystemExit(f"校验失败：{artifact} .module 变体 {variant_name} 依赖 {group}:{module} 版本不匹配：{hits}")
    elif not any(d[2] for d in hits):
        raise SystemExit(f"校验失败：{artifact} .module 变体 {variant_name} 依赖 {group}:{module} 缺少 version.requires")

def assert_no_apksig_pom(path, name):
    pom = parse_pom(path)
    for sec, g, a, _ in pom["all"]:
        if g == "com.android.tools.build" or "apksig" in a.lower():
            raise SystemExit(f"红线违规：{name} POM ({sec}) 包含禁止依赖 {g}:{a}")

def assert_no_apksig_mod(path, name):
    variants, constraints = load_module_meta(name, path_override=path)
    for bucket in (variants, constraints):
        for deps in bucket.values():
            for g, m, _ in deps:
                if g == "com.android.tools.build" or "apksig" in m.lower():
                    raise SystemExit(f"红线违规：{name} .module 包含禁止依赖 {g}:{m}")

def assert_no_optional_frameworks_pom(path, name):
    pom = parse_pom(path)
    for sec, g, a, _ in pom["all"]:
        if any(g == fw or g.startswith(fw + ".") for fw in FORBIDDEN_FRAMEWORKS):
            raise SystemExit(f"红线违规：{name} POM ({sec}) 泄漏可选框架依赖 {g}:{a}")

def assert_bom_valid(pom_path, mod_path):
    pom = parse_pom(pom_path)
    if pom["packaging"] != "pom":
        raise SystemExit(f"BOM 校验失败：packaging 必须为 pom（实际：{pom['packaging']}）")
    if pom["direct"]:
        raise SystemExit(f"BOM 红线违规：POM 不得含直接 dependencies：{pom['direct']}")
    for lib in EXPECTED_BOM_LIBS:
        if not any(g == "io.github.wzgrx.dexadapt" and a == lib and v == ver for _, g, a, v in pom["managed"]):
            raise SystemExit(f"BOM 校验失败：POM dependencyManagement 缺少或版本不匹配 {lib}:{ver}")
    variants, constraints = load_module_meta("dexadapt-bom", path_override=mod_path)
    for vname, deps in variants.items():
        if deps:
            raise SystemExit(f"BOM 红线违规：.module 变体 {vname} 不得含运行时依赖：{deps}")
    for vname in ("apiElements", "runtimeElements"):
        if vname not in constraints:
            raise SystemExit(f"BOM 校验失败：.module 缺少变体 {vname}")
        for lib in EXPECTED_BOM_LIBS:
            if not any(g == "io.github.wzgrx.dexadapt" and m == lib and v == ver for g, m, v in constraints[vname]):
                raise SystemExit(f"BOM 校验失败：.module 变体 {vname} 缺少或版本不匹配约束 {lib}:{ver}")

def assert_hooks_jar_rules(jar_path):
    if not os.path.isfile(jar_path):
        raise SystemExit(f"未找到 dexadapt-hooks JAR：{jar_path}")
    with zipfile.ZipFile(jar_path, "r") as zf:
        try:
            content = zf.read("META-INF/proguard/dexadapt-hooks.pro").decode("utf-8")
        except KeyError:
            raise SystemExit("红线违规：dexadapt-hooks JAR 缺少 META-INF/proguard/dexadapt-hooks.pro")
    lines = [ln.strip() for ln in content.splitlines() if ln.strip() and not ln.strip().startswith("#")]
    for rule in EXPECTED_HOOKS_RULES:
        if rule not in lines:
            raise SystemExit(f"红线违规：dexadapt-hooks.pro 缺少必需规则 {rule}")
    for ln in lines:
        if re.match(r"^-dontwarn\s+(\*\*|\*)\s*$", ln):
            raise SystemExit(f"红线违规：dexadapt-hooks.pro 禁止过宽全局规则 {ln}")

def assert_negative_r8_output(text):
    task_ok = bool(re.search(r"(?m)(?:> Task :app-neg:minifyReleaseWithR8 FAILED|Execution failed for task ':app-neg:minifyReleaseWithR8')", text))
    missing_ok = bool(re.search(r"(?m)Missing class[ \t]+com\.unrelated\.MissingThirdParty(?:[ \t(\r]|$)", text))
    if not task_ok or not missing_ok:
        raise SystemExit(
            f"负向 R8 校验失败：必须同时命中 :app-neg:minifyReleaseWithR8（matched={task_ok}）且精确包含 Missing class com.unrelated.MissingThirdParty（matched={missing_ok}）"
        )

def expect_fail(name, fn):
    try:
        fn()
    except SystemExit:
        return
    raise SystemExit(f"负向自检失败：{name} 未触发失败拦截！")

# 1. 全部负向元数据、JAR 规则与 R8 负向诊断自检
expect_fail(
    "r8NegOtherMissingClass_fails",
    lambda: assert_negative_r8_output("> Task :app-neg:minifyReleaseWithR8 FAILED\nERROR: Missing class com.example.OtherDependency"),
)
expect_fail(
    "r8NegCompileErrorFileName_fails",
    lambda: assert_negative_r8_output("> Task :app-neg:compileReleaseKotlin FAILED\nCompilation failed in MissingThirdParty.java"),
)
expect_fail(
    "r8NegMissingTaskMatch_fails",
    lambda: assert_negative_r8_output("ERROR: Missing class com.unrelated.MissingThirdParty (referenced from: consumer.neglib.NegBridge)"),
)
assert_negative_r8_output("> Task :app-neg:minifyReleaseWithR8 FAILED\nERROR: Missing class com.unrelated.MissingThirdParty (referenced from: consumer.neglib.NegBridge)")
neg_dir = os.path.join(run_dir, "neg-meta")
os.makedirs(neg_dir, exist_ok=True)
expect_fail("missingModuleMetadata_fails", lambda: load_module_meta("sentinel", os.path.join(neg_dir, "none.module")))

for tag, xml_body in [
    ("deps", '<dependencies><dependency><groupId>com.android.tools.build</groupId><artifactId>apksig</artifactId><version>8.0.0</version></dependency></dependencies>'),
    ("mgmt", '<dependencyManagement><dependencies><dependency><groupId>com.android.tools.build</groupId><artifactId>apksig</artifactId><version>8.0.0</version></dependency></dependencies></dependencyManagement>'),
    ("prof", '<profiles><profile><id>p</id><dependencies><dependency><groupId>com.android.tools.build</groupId><artifactId>apksig</artifactId><version>8.0.0</version></dependency></dependencies></profile></profiles>'),
]:
    p = os.path.join(neg_dir, f"rt-bad-{tag}.pom")
    with open(p, "w", encoding="utf-8") as f:
        f.write(f'<project xmlns="http://maven.apache.org/POM/4.0.0">{xml_body}</project>')
    expect_fail(f"runtimePomContainsApksig_{tag}_fails", lambda path=p: assert_no_apksig_pom(path, "dexadapt-runtime"))

bad_rt_mod = os.path.join(neg_dir, "rt-bad.module")
with open(bad_rt_mod, "w", encoding="utf-8") as f:
    json.dump({"component": {"group": "io.github.wzgrx.dexadapt", "module": "dexadapt-runtime", "version": ver},
               "variants": [{"name": "runtimeElements", "dependencies": [{"group": "com.android.tools.build", "module": "apksig", "version": {"requires": "8.0.0"}}]}]}, f)
expect_fail("runtimeModuleContainsApksig_fails", lambda: assert_no_apksig_mod(bad_rt_mod, "dexadapt-runtime"))

bad_hooks_pom = os.path.join(neg_dir, "hooks-bad.pom")
with open(bad_hooks_pom, "w", encoding="utf-8") as f:
    f.write('<project xmlns="http://maven.apache.org/POM/4.0.0"><dependencies><dependency><groupId>de.robv.android.xposed</groupId><artifactId>api</artifactId><version>82</version></dependency></dependencies></project>')
expect_fail("hooksPomContainsOptionalFramework_fails", lambda: assert_no_optional_frameworks_pom(bad_hooks_pom, "dexadapt-hooks"))

bom_pom_real = artifact_path("dexadapt-bom", "pom")
bom_mod_real = artifact_path("dexadapt-bom", "module")
with open(bom_pom_real, "r", encoding="utf-8") as f:
    bom_pom_text = f.read()

bad_bom_missing = os.path.join(neg_dir, "bom-missing.pom")
with open(bad_bom_missing, "w", encoding="utf-8") as f:
    f.write(bom_pom_text.replace("dexadapt-hooks", "dexadapt-other"))
expect_fail("bomMissingConstraint_fails", lambda: assert_bom_valid(bad_bom_missing, bom_mod_real))

bad_bom_ver = os.path.join(neg_dir, "bom-ver.pom")
with open(bad_bom_ver, "w", encoding="utf-8") as f:
    f.write(bom_pom_text.replace(f"<version>{ver}</version>", "<version>0.0.1</version>"))
expect_fail("bomWrongVersion_fails", lambda: assert_bom_valid(bad_bom_ver, bom_mod_real))

bad_hooks_jar = os.path.join(neg_dir, "hooks-no-rules.jar")
with zipfile.ZipFile(bad_hooks_jar, "w") as zf:
    zf.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n")
expect_fail("hooksJarMissingConsumerRules_fails", lambda: assert_hooks_jar_rules(bad_hooks_jar))
print("  7 项负向元数据与 JAR 规则自检全部准确触发失败拦截。")

# 2. 正向发布元数据全量校验
parse_pom(artifact_path("dexadapt-core", "pom"))
core_mod, _ = load_module_meta("dexadapt-core")
for rv in ("apiElements", "runtimeElements"):
    if rv not in core_mod:
        raise SystemExit(f"dexadapt-core .module 缺少变体 {rv}")

lite_pom = parse_pom(artifact_path("dexadapt-apk-lite", "pom"))
if not any(g == "io.github.wzgrx.dexadapt" and a == "dexadapt-core" and v == ver for _, g, a, v in lite_pom["direct"]):
    raise SystemExit("dexadapt-apk-lite POM 缺少 dexadapt-core")
assert_no_apksig_pom(artifact_path("dexadapt-apk-lite", "pom"), "dexadapt-apk-lite")
lite_mod, _ = load_module_meta("dexadapt-apk-lite")
assert_mod_dep(lite_mod, "dexadapt-apk-lite", "apiElements", "io.github.wzgrx.dexadapt", "dexadapt-core", ver)
assert_mod_dep(lite_mod, "dexadapt-apk-lite", "runtimeElements", "io.github.wzgrx.dexadapt", "dexadapt-core", ver)
assert_no_apksig_mod(artifact_path("dexadapt-apk-lite", "module"), "dexadapt-apk-lite")

apk_pom = parse_pom(artifact_path("dexadapt-apk", "pom"))
if not any(g == "io.github.wzgrx.dexadapt" and a == "dexadapt-apk-lite" and v == ver for _, g, a, v in apk_pom["direct"]):
    raise SystemExit("dexadapt-apk POM 缺少 dexadapt-apk-lite")
if not any(g == "com.android.tools.build" and a == "apksig" for _, g, a, _ in apk_pom["direct"]):
    raise SystemExit("dexadapt-apk POM 缺少 apksig")
apk_mod, _ = load_module_meta("dexadapt-apk")
assert_mod_dep(apk_mod, "dexadapt-apk", "apiElements", "io.github.wzgrx.dexadapt", "dexadapt-apk-lite", ver)
assert_mod_dep(apk_mod, "dexadapt-apk", "runtimeElements", "io.github.wzgrx.dexadapt", "dexadapt-apk-lite", ver)
assert_mod_dep(apk_mod, "dexadapt-apk", "runtimeElements", "com.android.tools.build", "apksig")

rt_pom = parse_pom(artifact_path("dexadapt-runtime", "pom"))
if not any(g == "io.github.wzgrx.dexadapt" and a == "dexadapt-core" and v == ver for _, g, a, v in rt_pom["direct"]):
    raise SystemExit("dexadapt-runtime POM 缺少 dexadapt-core")
assert_no_apksig_pom(artifact_path("dexadapt-runtime", "pom"), "dexadapt-runtime")
rt_mod, _ = load_module_meta("dexadapt-runtime")
assert_mod_dep(rt_mod, "dexadapt-runtime", "apiElements", "io.github.wzgrx.dexadapt", "dexadapt-core", ver)
assert_mod_dep(rt_mod, "dexadapt-runtime", "runtimeElements", "io.github.wzgrx.dexadapt", "dexadapt-core", ver)
assert_no_apksig_mod(artifact_path("dexadapt-runtime", "module"), "dexadapt-runtime")

for extra in ("dexadapt-dexkit", "dexadapt-dexlib"):
    parse_pom(artifact_path(extra, "pom"))
    load_module_meta(extra)

assert_bom_valid(bom_pom_real, bom_mod_real)

if has_android:
    assert_no_apksig_pom(artifact_path("dexadapt-android-runtime", "pom"), "dexadapt-android-runtime")
    assert_no_apksig_mod(artifact_path("dexadapt-android-runtime", "module"), "dexadapt-android-runtime")
    assert_no_apksig_pom(artifact_path("dexadapt-hooks", "pom"), "dexadapt-hooks")
    assert_no_optional_frameworks_pom(artifact_path("dexadapt-hooks", "pom"), "dexadapt-hooks")
    hooks_mod, _ = load_module_meta("dexadapt-hooks")
    for deps in hooks_mod.values():
        for g, m, _ in deps:
            if any(g == fw or g.startswith(fw + ".") for fw in FORBIDDEN_FRAMEWORKS):
                raise SystemExit(f"红线违规：dexadapt-hooks .module 泄漏可选框架依赖 {g}:{m}")
    assert_hooks_jar_rules(artifact_path("dexadapt-hooks", "jar"))

print("  全部发布制品（POM / .module / BOM / hooks R8 消费者规则）正向结构化校验通过。")
PY

TEMP_MAVEN_URI="$(python3 -c 'import pathlib, sys; print(pathlib.Path(sys.argv[1]).resolve().as_uri())' "$(gradle_path "$TEMP_MAVEN_DIR")")"

run_jvm_consumer_suite() {
  local mode_name="$1"
  local meta_block="$2"
  local proj_dir="$3"

  mkdir -p "$proj_dir/consumer-apk/src/main/kotlin/consumer/apk" \
    "$proj_dir/consumer-apk-lite/src/main/kotlin/consumer/lite" \
    "$proj_dir/consumer-runtime/src/main/kotlin/consumer/rt" \
    "$proj_dir/consumer-bom-only" \
    "$proj_dir/consumer-bom-aligned/src/main/kotlin/consumer/bom"

  cat > "$proj_dir/settings.gradle.kts" <<EOF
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
                    url = uri("$TEMP_MAVEN_URI")
                    metadataSources {
                        $meta_block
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

rootProject.name = "dexadapt-consumer-$mode_name"
include(":consumer-apk")
include(":consumer-apk-lite")
include(":consumer-runtime")
include(":consumer-bom-only")
include(":consumer-bom-aligned")
EOF

  cat > "$proj_dir/build.gradle.kts" <<EOF
plugins {
    kotlin("jvm") version "$KOTLIN_VERSION" apply false
}
EOF

  cat > "$proj_dir/consumer-apk/build.gradle.kts" <<EOF
plugins { kotlin("jvm"); application }
java { sourceCompatibility = JavaVersion.VERSION_17; targetCompatibility = JavaVersion.VERSION_17 }
kotlin { compilerOptions { jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17) } }
dependencies { implementation("io.github.wzgrx.dexadapt:dexadapt-apk:$PROJECT_VERSION") }
application { mainClass.set("consumer.apk.ApkConsumerMainKt") }
tasks.register("verifyClasspath") {
    doLast {
        val coords = configurations.runtimeClasspath.get().resolvedConfiguration.resolvedArtifacts.map {
            val id = it.moduleVersion.id; "\${id.group}:\${id.name}"
        }.toSet()
        for (req in listOf("io.github.wzgrx.dexadapt:dexadapt-apk", "io.github.wzgrx.dexadapt:dexadapt-apk-lite", "io.github.wzgrx.dexadapt:dexadapt-core", "com.android.tools.build:apksig")) {
            if (req !in coords) error("[$mode_name] consumer-apk 缺少依赖：\$req")
        }
        println("[$mode_name] consumer-apk verifyClasspath PASSED")
    }
}
EOF

  cat > "$proj_dir/consumer-apk/src/main/kotlin/consumer/apk/ApkConsumerMain.kt" <<'EOF'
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
EOF

  cat > "$proj_dir/consumer-apk-lite/build.gradle.kts" <<EOF
plugins { kotlin("jvm"); application }
java { sourceCompatibility = JavaVersion.VERSION_17; targetCompatibility = JavaVersion.VERSION_17 }
kotlin { compilerOptions { jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17) } }
dependencies { implementation("io.github.wzgrx.dexadapt:dexadapt-apk-lite:$PROJECT_VERSION") }
application { mainClass.set("consumer.lite.ApkLiteConsumerMainKt") }
tasks.register("verifyClasspath") {
    doLast {
        val coords = configurations.runtimeClasspath.get().resolvedConfiguration.resolvedArtifacts.map {
            val id = it.moduleVersion.id; "\${id.group}:\${id.name}"
        }.toSet()
        for (req in listOf("io.github.wzgrx.dexadapt:dexadapt-apk-lite", "io.github.wzgrx.dexadapt:dexadapt-core")) {
            if (req !in coords) error("[$mode_name] consumer-apk-lite 缺少依赖：\$req")
        }
        val bad = coords.filter { "apksig" in it || it.startsWith("com.android.tools.build:") }
        if (bad.isNotEmpty()) error("[$mode_name] 红线违规：consumer-apk-lite 含 apksig：\$bad")
        println("[$mode_name] consumer-apk-lite verifyClasspath PASSED")
    }
}
EOF

  cat > "$proj_dir/consumer-apk-lite/src/main/kotlin/consumer/lite/ApkLiteConsumerMain.kt" <<'EOF'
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
EOF

  cat > "$proj_dir/consumer-runtime/build.gradle.kts" <<EOF
plugins { kotlin("jvm"); application }
java { sourceCompatibility = JavaVersion.VERSION_17; targetCompatibility = JavaVersion.VERSION_17 }
kotlin { compilerOptions { jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17) } }
dependencies { implementation("io.github.wzgrx.dexadapt:dexadapt-runtime:$PROJECT_VERSION") }
application { mainClass.set("consumer.rt.RuntimeConsumerMainKt") }
tasks.register("verifyClasspath") {
    doLast {
        val coords = configurations.runtimeClasspath.get().resolvedConfiguration.resolvedArtifacts.map {
            val id = it.moduleVersion.id; "\${id.group}:\${id.name}"
        }.toSet()
        for (req in listOf("io.github.wzgrx.dexadapt:dexadapt-runtime", "io.github.wzgrx.dexadapt:dexadapt-core")) {
            if (req !in coords) error("[$mode_name] consumer-runtime 缺少依赖：\$req")
        }
        val bad = coords.filter { "apksig" in it || it.startsWith("com.android.tools.build:") }
        if (bad.isNotEmpty()) error("[$mode_name] 红线违规：consumer-runtime 含 apksig：\$bad")
        println("[$mode_name] consumer-runtime verifyClasspath PASSED")
    }
}
EOF

  cat > "$proj_dir/consumer-runtime/src/main/kotlin/consumer/rt/RuntimeConsumerMain.kt" <<'EOF'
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
    check(catchingNonFatal { 42 }.getOrThrow() == 42)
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
EOF

  cat > "$proj_dir/consumer-bom-only/build.gradle.kts" <<EOF
plugins { java }
dependencies { implementation(platform("io.github.wzgrx.dexadapt:dexadapt-bom:$PROJECT_VERSION")) }
tasks.register("verifyClasspath") {
    doLast {
        val artifacts = configurations.runtimeClasspath.get().resolvedConfiguration.resolvedArtifacts
        if (artifacts.isNotEmpty()) error("[$mode_name] 单独依赖 BOM 不得拉入运行时 JAR：\$artifacts")
        println("[$mode_name] consumer-bom-only verifyClasspath PASSED")
    }
}
EOF

  cat > "$proj_dir/consumer-bom-aligned/build.gradle.kts" <<EOF
plugins { kotlin("jvm"); application }
java { sourceCompatibility = JavaVersion.VERSION_17; targetCompatibility = JavaVersion.VERSION_17 }
kotlin { compilerOptions { jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17) } }
dependencies {
    implementation(platform("io.github.wzgrx.dexadapt:dexadapt-bom:$PROJECT_VERSION"))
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
            .associate { "\${it.moduleVersion.id.group}:\${it.moduleVersion.id.name}" to it.moduleVersion.id.version }
        for (lib in listOf("dexadapt-core", "dexadapt-runtime", "dexadapt-apk-lite", "dexadapt-dexlib", "dexadapt-dexkit")) {
            val coord = "io.github.wzgrx.dexadapt:\$lib"
            if (resolved[coord] != "$PROJECT_VERSION") error("[$mode_name] BOM 版本对齐失败：\$coord=\${resolved[coord]}")
        }
        val bad = resolved.keys.filter { "apksig" in it || it.startsWith("com.android.tools.build:") }
        if (bad.isNotEmpty()) error("[$mode_name] 红线违规：BOM 轻量组合含 apksig：\$bad")
        println("[$mode_name] consumer-bom-aligned verifyClasspath PASSED")
    }
}
EOF

  cat > "$proj_dir/consumer-bom-aligned/src/main/kotlin/consumer/bom/BomAlignedMain.kt" <<'EOF'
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
EOF

  "$GRADLEW" -p "$(gradle_path "$proj_dir")" --no-daemon --no-watch-fs --no-configuration-cache --console=plain \
    "-Pkotlin.session.logger.root.path=$(gradle_path "$FUS_DIR")" \
    :consumer-apk:verifyClasspath :consumer-apk:run \
    :consumer-apk-lite:verifyClasspath :consumer-apk-lite:run \
    :consumer-runtime:verifyClasspath :consumer-runtime:run \
    :consumer-bom-only:verifyClasspath \
    :consumer-bom-aligned:verifyClasspath :consumer-bom-aligned:run
}

echo "[4/6] 运行独立消费者矩阵（模式 A：强制 Gradle Module Metadata — gradleMetadata()）..."
run_jvm_consumer_suite "gmm" "gradleMetadata()" "$RUN_DIR/consumer-gmm"

echo "[5/6] 运行独立消费者矩阵（模式 B：强制 POM-only — mavenPom() + ignoreGradleMetadataRedirection()）..."
run_jvm_consumer_suite "pom-only" "mavenPom(); ignoreGradleMetadataRedirection()" "$RUN_DIR/consumer-pom-only"

if [[ "$HAS_ANDROID_SDK" -eq 1 ]]; then
  echo "[6/6] 运行真实 Android Release R8 消费者压缩构建（SDK=$ANDROID_SDK_DIR, AGP=$AGP_VERSION）..."
  R8_DIR="$RUN_DIR/consumer-android-r8"
  mkdir -p "$R8_DIR/app-ok/src/main/java/consumer/r8" \
    "$R8_DIR/app-neg/src/main/java/consumer/r8neg" \
    "$R8_DIR/neg-lib/src/main/java/consumer/neglib" \
    "$R8_DIR/neg-stub/src/main/java/com/unrelated"

  printf 'sdk.dir=%s\n' "$(gradle_path "$ANDROID_SDK_DIR")" > "$R8_DIR/local.properties"
  printf 'org.gradle.jvmargs=-Xmx2g -Dfile.encoding=UTF-8\n' > "$R8_DIR/gradle.properties"

  cat > "$R8_DIR/settings.gradle.kts" <<EOF
pluginManagement {
    repositories { google(); mavenCentral(); gradlePluginPortal() }
}
dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        exclusiveContent {
            forRepository { maven { url = uri("$TEMP_MAVEN_URI") } }
            filter { includeGroup("io.github.wzgrx.dexadapt") }
        }
        google(); mavenCentral()
    }
}
rootProject.name = "dexadapt-android-r8-consumer"
include(":app-ok"); include(":app-neg"); include(":neg-lib"); include(":neg-stub")
EOF

  cat > "$R8_DIR/build.gradle.kts" <<EOF
plugins {
    id("com.android.application") version "$AGP_VERSION" apply false
    kotlin("jvm") version "$KOTLIN_VERSION" apply false
}
EOF

  cat > "$R8_DIR/app-ok/src/main/AndroidManifest.xml" <<'EOF'
<manifest xmlns:android="http://schemas.android.com/apk/res/android">
    <application android:label="DexAdaptR8Smoke">
        <activity android:name="consumer.r8.R8SmokeActivity" android:exported="true" />
    </application>
</manifest>
EOF

  cat > "$R8_DIR/app-ok/proguard-rules.pro" <<'EOF'
-keep class consumer.r8.R8SmokeActivity { *; }
-printconfiguration build/outputs/mapping/release/configuration.txt
EOF

  cat > "$R8_DIR/app-ok/build.gradle.kts" <<EOF
plugins { id("com.android.application") }
android {
    namespace = "consumer.r8"
    compileSdk = 35
    defaultConfig {
        applicationId = "consumer.r8.smoke"
        minSdk = 26; targetSdk = 35; versionCode = 1; versionName = "1.0"
    }
    buildTypes {
        release {
            isMinifyEnabled = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
        }
    }
    compileOptions { sourceCompatibility = JavaVersion.VERSION_17; targetCompatibility = JavaVersion.VERSION_17 }
}
dependencies {
    implementation(platform("io.github.wzgrx.dexadapt:dexadapt-bom:$PROJECT_VERSION"))
    implementation("io.github.wzgrx.dexadapt:dexadapt-runtime")
    implementation("io.github.wzgrx.dexadapt:dexadapt-android-runtime")
    implementation("io.github.wzgrx.dexadapt:dexadapt-hooks")
}
tasks.register("verifyReleaseClasspath") {
    doLast {
        val coords = configurations.getByName("releaseRuntimeClasspath").resolvedConfiguration.resolvedArtifacts.map {
            "\${it.moduleVersion.id.group}:\${it.moduleVersion.id.name}:\${it.moduleVersion.id.version}"
        }.toSet()
        for (req in listOf(
            "io.github.wzgrx.dexadapt:dexadapt-core:$PROJECT_VERSION",
            "io.github.wzgrx.dexadapt:dexadapt-runtime:$PROJECT_VERSION",
            "io.github.wzgrx.dexadapt:dexadapt-apk-lite:$PROJECT_VERSION",
            "io.github.wzgrx.dexadapt:dexadapt-android-runtime:$PROJECT_VERSION",
            "io.github.wzgrx.dexadapt:dexadapt-hooks:$PROJECT_VERSION",
        )) {
            if (req !in coords) error("app-ok 缺少依赖：\$req")
        }
        val forbidden = listOf("com.android.tools.build:", "de.robv.android.xposed:", "io.github.libxposed:", "com.highcapable.yukihookapi:", "com.highcapable.kavaref:", "com.github.kyuubiran.ezxhelper:")
        val bad = coords.filter { c -> forbidden.any { c.startsWith(it) } || "apksig" in c }
        if (bad.isNotEmpty()) error("Android Release 含禁止依赖：\$bad")
        println("app-ok verifyReleaseClasspath PASSED")
    }
}
EOF

  cat > "$R8_DIR/app-ok/src/main/java/consumer/r8/R8SmokeActivity.kt" <<'EOF'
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
        if (ok == null) throw IllegalStateException("smoke failed")
    }

    fun exerciseDexAdapt(baseDir: File): String {
        val stack = ActiveHookStack()
        val call = SafeHook.ChainCall(null, emptyList()) { _, _ -> "ok" }
        val result = SafeHook.execute("r8.smoke", "r8.sym", call, activeStack = stack) { c -> c.proceed() }
        val mode = BootGuard(baseDir, "consumer.r8:main", generation = 1L).selectBootMode()
        val qStore = FeatureQuarantineStore(File(baseDir, "quarantine.json"))
        val handler = JavaCrashBlackboxHandler(
            moduleClassLoader = javaClass.classLoader ?: ClassLoader.getSystemClassLoader(),
            activeStack = stack,
            quarantineStore = qStore,
        )
        val id = HostCodeIdentity("consumer.r8", 1L, "a".repeat(64))
        val table = SymbolTable(1L, id.dexSha256, mapOf("r8.sym" to Resolved.Class("consumer.r8.R8SmokeActivity")), packageName = id.packageName, catalog = "0123456789abcdef", partial = false, staged = false)
        SymbolTableValidator.requireComplete(table, id, "0123456789abcdef")
        return DiagnosticSanitizer.redact("$result:$mode:${handler.javaClass.simpleName}", maxChars = 256, preserveLineBreaks = false)
    }
}
EOF

  cat > "$R8_DIR/neg-stub/build.gradle.kts" <<'EOF'
plugins { java }
java { sourceCompatibility = JavaVersion.VERSION_17; targetCompatibility = JavaVersion.VERSION_17 }
EOF
  cat > "$R8_DIR/neg-stub/src/main/java/com/unrelated/MissingThirdParty.java" <<'EOF'
package com.unrelated;
public final class MissingThirdParty { public static String ping() { return "pong"; } }
EOF

  cat > "$R8_DIR/neg-lib/build.gradle.kts" <<'EOF'
plugins { java }
java { sourceCompatibility = JavaVersion.VERSION_17; targetCompatibility = JavaVersion.VERSION_17 }
dependencies { compileOnly(project(":neg-stub")) }
EOF
  cat > "$R8_DIR/neg-lib/src/main/java/consumer/neglib/NegBridge.java" <<'EOF'
package consumer.neglib;
import com.unrelated.MissingThirdParty;
public final class NegBridge { public static String callMissing() { return MissingThirdParty.ping(); } }
EOF

  cat > "$R8_DIR/app-neg/src/main/AndroidManifest.xml" <<'EOF'
<manifest xmlns:android="http://schemas.android.com/apk/res/android">
    <application android:label="DexAdaptR8Neg">
        <activity android:name="consumer.r8neg.R8NegActivity" android:exported="true" />
    </application>
</manifest>
EOF
  cat > "$R8_DIR/app-neg/proguard-rules.pro" <<'EOF'
-keep class consumer.r8neg.R8NegActivity { *; }
EOF
  cat > "$R8_DIR/app-neg/build.gradle.kts" <<EOF
plugins { id("com.android.application") }
android {
    namespace = "consumer.r8neg"
    compileSdk = 35
    defaultConfig { applicationId = "consumer.r8neg.smoke"; minSdk = 26; targetSdk = 35; versionCode = 1; versionName = "1.0" }
    buildTypes { release { isMinifyEnabled = true; proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro") } }
    compileOptions { sourceCompatibility = JavaVersion.VERSION_17; targetCompatibility = JavaVersion.VERSION_17 }
}
dependencies {
    implementation(platform("io.github.wzgrx.dexadapt:dexadapt-bom:$PROJECT_VERSION"))
    implementation("io.github.wzgrx.dexadapt:dexadapt-hooks")
    implementation(project(":neg-lib"))
}
EOF
  cat > "$R8_DIR/app-neg/src/main/java/consumer/r8neg/R8NegActivity.kt" <<'EOF'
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
EOF

  "$GRADLEW" -p "$(gradle_path "$R8_DIR")" --no-daemon --no-watch-fs --no-configuration-cache --console=plain \
    "-Pkotlin.session.logger.root.path=$(gradle_path "$FUS_DIR")" \
    :app-ok:verifyReleaseClasspath :app-ok:assembleRelease

  python3 - "$R8_DIR/app-ok" <<'PY'
import glob, os, sys, zipfile
app_ok = sys.argv[1]
apks = glob.glob(os.path.join(app_ok, "build", "outputs", "apk", "release", "*.apk"))
if not apks:
    raise SystemExit("未找到 app-ok Release APK")
with zipfile.ZipFile(apks[0], "r") as zf:
    if "classes.dex" not in zf.namelist():
        raise SystemExit(f"Release APK 缺少 classes.dex：{apks[0]}")
cfg_path = os.path.join(app_ok, "build", "outputs", "mapping", "release", "configuration.txt")
if not os.path.isfile(cfg_path):
    raise SystemExit(f"未找到合并 R8 配置：{cfg_path}")
with open(cfg_path, "r", encoding="utf-8") as f:
    txt = f.read()
for rule in (
    "-dontwarn de.robv.android.xposed.**",
    "-dontwarn io.github.libxposed.api.**",
    "-dontwarn com.highcapable.yukihookapi.**",
    "-dontwarn com.highcapable.kavaref.**",
    "-dontwarn com.github.kyuubiran.ezxhelper.**",
):
    if rule not in txt:
        raise SystemExit(f"R8 合并配置未生效规则：{rule}")
print("  app-ok Release R8 PASSED")
PY

  NEG_LOG="$R8_DIR/app-neg-r8.log"
  set +e
  "$GRADLEW" -p "$(gradle_path "$R8_DIR")" --no-daemon --no-watch-fs --no-configuration-cache --console=plain "-Pkotlin.session.logger.root.path=$(gradle_path "$FUS_DIR")" :app-neg:assembleRelease >"$NEG_LOG" 2>&1
  NEG_RC=$?
  set -e
  if [[ "$NEG_RC" -eq 0 ]]; then
    echo "负向 R8 校验失败：引用未声明缺失类 com.unrelated.MissingThirdParty 却意外编译通过！" >&2
    exit 1
  fi
  if ! grep -qE "(> Task :app-neg:minifyReleaseWithR8 FAILED|Execution failed for task ':app-neg:minifyReleaseWithR8')" "$NEG_LOG"; then
    echo "负向 R8 校验失败：构建失败但未命中 :app-neg:minifyReleaseWithR8 任务失败" >&2
    head -c 800 "$NEG_LOG" >&2 || true
    exit 1
  fi
  if ! grep -qE "Missing class[[:space:]]+com\.unrelated\.MissingThirdParty([[:space:](]|$)" "$NEG_LOG"; then
    echo "负向 R8 校验失败：构建失败但未精确报 Missing class com.unrelated.MissingThirdParty" >&2
    head -c 800 "$NEG_LOG" >&2 || true
    exit 1
  fi
  echo "  app-neg 负向 R8 PASSED（精确命中 :app-neg:minifyReleaseWithR8 失败并检出 Missing class com.unrelated.MissingThirdParty）"
else
  echo "[6/6] 当前纯 JVM 环境未检测到 Android SDK，跳过真实 Android R8 消费者构建。"
fi

echo "ALL CHECKS PASSED: DexAdapt $PROJECT_VERSION 全量元数据、7 项负向自检、GMM + POM-only 双路径（apk/apk-lite/runtime/bom）与真实 Android Release R8 校验全部通过。"
