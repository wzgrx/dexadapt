plugins {
    alias(libs.plugins.kotlin.jvm)
}

dependencies {
    api(project(":core"))
    implementation(libs.dexlib2)
    testImplementation(project(":apk-lite"))
    testImplementation(project(":runtime"))
    testImplementation(libs.junit)
}

tasks.test {
    // IndexCacheTest 同时放两份大型宿主 APK 的完整索引
    maxHeapSize = "12g"
    testLogging { events("standard_error") }
}
