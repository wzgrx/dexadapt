plugins {
    alias(libs.plugins.kotlin.jvm)
    alias(libs.plugins.kotlin.serialization)
}

dependencies {
    api(project(":apk-lite"))
    implementation(libs.apksig)
    testImplementation(libs.junit)
}

tasks.test {
    testLogging { events("standard_error") }
}
