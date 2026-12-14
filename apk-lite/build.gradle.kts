plugins {
    alias(libs.plugins.kotlin.jvm)
}

dependencies {
    api(project(":core"))
    testImplementation(libs.junit)
}

tasks.test {
    testLogging { events("standard_error") }
}
