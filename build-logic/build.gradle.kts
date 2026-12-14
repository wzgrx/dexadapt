plugins {
    `java-gradle-plugin`
    alias(libs.plugins.kotlin.jvm)
}

java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}

kotlin {
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
        allWarningsAsErrors.set(true)
    }
    sourceSets.named("main") {
        kotlin.srcDir("src/selector/kotlin")
    }
}

gradlePlugin {
    plugins {
        register("androidSdk") {
            id = "io.github.wzgrx.dexadapt.android-sdk"
            implementationClass = "io.github.wzgrx.dexadapt.buildlogic.AndroidSdkSettingsPlugin"
        }
    }
}

dependencies {
    testImplementation(libs.junit)
}
