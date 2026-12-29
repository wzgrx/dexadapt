plugins {
    `java-platform`
    `maven-publish`
}

// BOM 严格对齐全部 8 个公开库模块坐标，复用 settings.gradle.kts 单一真相源，不引入任何运行时传递依赖
@Suppress("UNCHECKED_CAST")
val publicLibraries = gradle.extra["publicLibraryModules"] as List<String>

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
