plugins { alias(libs.plugins.kotlin.jvm) }

// Android IPC 适配层不引入任何 Hook 框架；宿主和模块共用同一份通知协议，并依赖零 apksig 的 :apk-lite。
dependencies {
    api(project(":runtime"))
    api(project(":apk-lite"))
    compileOnly(files(gradle.extra["androidJar"] as String))
    testImplementation(libs.junit)
    testImplementation(files(gradle.extra["androidJar"] as String))
}
