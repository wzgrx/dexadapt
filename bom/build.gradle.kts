plugins {
    `java-platform`
    `maven-publish`
}

// 首版 BOM 严格对齐全部 8 个公开库模块坐标，不引入任何运行时传递依赖
val publicLibraries = listOf(
    "core",
    "runtime",
    "android-runtime",
    "dexkit",
    "dexlib",
    "apk-lite",
    "apk",
    "hooks",
)

dependencies {
    constraints {
        publicLibraries.forEach { name ->
            api("${project.group}:dexadapt-$name:${project.version}")
        }
    }
}

publishing {
    publications {
        create<MavenPublication>("maven") {
            artifactId = "dexadapt-bom"
            from(components["javaPlatform"])
        }
    }
}
