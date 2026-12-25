import org.jetbrains.kotlin.gradle.dsl.KotlinJvmProjectExtension
import org.jetbrains.kotlin.gradle.dsl.abi.ExperimentalAbiValidation

plugins {
    alias(libs.plugins.kotlin.jvm) apply false
    alias(libs.plugins.kotlin.serialization) apply false
}

allprojects {
    group = "io.github.wzgrx.dexadapt"
    version = "0.23.0"
}

// 公开库模块开启 Kotlin 2.5.0 原生 JVM 二进制 ABI 守卫（自动挂入 check -> checkKotlinAbi）
val abiCheckedModules = setOf("core", "runtime", "android-runtime", "dexkit", "dexlib", "apk", "apk-lite", "hooks")

// 每个模块：JVM 17 字节码（Android 也能用）、JUnit 4、发布到本地 Maven（下游宿主工程可直接消费或复合构建引用）。
subprojects {
    plugins.withId("org.jetbrains.kotlin.jvm") {
        apply(plugin = "maven-publish")
        extensions.configure<JavaPluginExtension> {
            sourceCompatibility = JavaVersion.VERSION_17
            targetCompatibility = JavaVersion.VERSION_17
            withSourcesJar()
        }
        extensions.configure<KotlinJvmProjectExtension> {
            compilerOptions {
                jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
                allWarningsAsErrors.set(true)
            }
            if (project.name in abiCheckedModules) {
                @OptIn(ExperimentalAbiValidation::class)
                abiValidation {
                    referenceDumpDir.set(layout.projectDirectory.dir("api"))
                }
            }
        }
        // 同时请求更新和校验时先写完快照。单独执行校验时仍只读，不自动刷新基线。
        tasks.matching { it.name == "checkKotlinAbi" }.configureEach {
            mustRunAfter("updateKotlinAbi")
        }
        // dexkit-desktop 用 System.load 载入本机库：JDK 24 起不声明会警告，以后的 JDK 会直接拦下
        tasks.withType<Test>().configureEach { jvmArgs("--enable-native-access=ALL-UNNAMED") }
        extensions.configure<PublishingExtension> {
            publications.create<MavenPublication>("maven") {
                artifactId = "dexadapt-${project.name}"
                from(components["java"])
            }
        }
    }
}
