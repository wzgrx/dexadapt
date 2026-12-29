import java.security.MessageDigest
import java.util.Locale

plugins {
    alias(libs.plugins.kotlin.jvm)
    alias(libs.plugins.kotlin.serialization)
}

dependencies {
    api(libs.kotlinx.serialization.json)
    implementation(libs.snakeyaml.engine)
    testImplementation(libs.junit)
}

val generateEngineInfo = tasks.register("generateEngineInfo") {
    val outDir = layout.buildDirectory.dir("generated/source/engine/kotlin")
    val engineVersion = project.version.toString()
    val resolverFiles = listOf(
        "core/src/main/kotlin/io/github/wzgrx/dexadapt/Catalog.kt",
        "core/src/main/kotlin/io/github/wzgrx/dexadapt/Queries.kt",
        "core/src/main/kotlin/io/github/wzgrx/dexadapt/JointGroup.kt",
        "core/src/main/kotlin/io/github/wzgrx/dexadapt/resolve/SymbolSource.kt",
        "core/src/main/kotlin/io/github/wzgrx/dexadapt/resolve/SymbolGraph.kt",
        "core/src/main/kotlin/io/github/wzgrx/dexadapt/resolve/ResolutionFunnel.kt",
        "core/src/main/kotlin/io/github/wzgrx/dexadapt/resolve/SymbolResolver.kt",
        "core/src/main/kotlin/io/github/wzgrx/dexadapt/resolve/ResolverDiagnostics.kt",
        "core/src/main/kotlin/io/github/wzgrx/dexadapt/resolve/ResolverMatcher.kt",
        "core/src/main/kotlin/io/github/wzgrx/dexadapt/resolve/IncrementalAndTableRunner.kt",
        "core/src/main/kotlin/io/github/wzgrx/dexadapt/resolve/StagedAndJointResolver.kt",
        "core/src/main/kotlin/io/github/wzgrx/dexadapt/resolve/ResolverTypeHelpers.kt",
        "core/src/main/kotlin/io/github/wzgrx/dexadapt/resolve/WarmStart.kt",
        "core/src/main/kotlin/io/github/wzgrx/dexadapt/resolve/JointSolver.kt",
        "core/src/main/kotlin/io/github/wzgrx/dexadapt/resolve/QueryHelpers.kt",
        "core/src/main/kotlin/io/github/wzgrx/dexadapt/resolve/MemberRefs.kt",
        "core/src/main/kotlin/io/github/wzgrx/dexadapt/resolve/IncrementalResolutionPlan.kt",
        "core/src/main/kotlin/io/github/wzgrx/dexadapt/resolve/ResolutionDependencyGraph.kt",
        "core/src/main/kotlin/io/github/wzgrx/dexadapt/resolve/CandidateLookup.kt",
        "dexkit/src/main/kotlin/io/github/wzgrx/dexadapt/dexkit/DexKitSource.kt",
        "dexkit/src/main/kotlin/io/github/wzgrx/dexadapt/dexkit/DexKitMatches.kt",
        "dexkit/src/main/kotlin/io/github/wzgrx/dexadapt/dexkit/DexKitCandidateLookup.kt",
    ).map { it to rootProject.file(it) }

    inputs.property("engineVersion", engineVersion)
    inputs.files(resolverFiles.map { (relPath, file) ->
        check(file.isFile) { "解析器摘要输入文件缺失：$relPath (${file.absolutePath})" }
        file
    })
    outputs.dir(outDir)

    doLast {
        val md = MessageDigest.getInstance("SHA-256")
        md.update("dexadapt-resolver-digest-v1\n".toByteArray(Charsets.UTF_8))
        for ((relPath, file) in resolverFiles) {
            check(file.isFile) { "解析器摘要输入文件缺失：$relPath (${file.absolutePath})" }
            val normalized = file.readText(Charsets.UTF_8).replace("\r\n", "\n").replace('\r', '\n')
            md.update(relPath.toByteArray(Charsets.UTF_8))
            md.update('\n'.code.toByte())
            md.update(normalized.toByteArray(Charsets.UTF_8))
            md.update('\n'.code.toByte())
        }
        val digest = md.digest().joinToString("") { String.format(Locale.ROOT, "%02x", it.toInt() and 0xff) }.take(16)
        val outFile = outDir.get().file("io/github/wzgrx/dexadapt/DexAdaptBuildInfo.kt").asFile
        outFile.parentFile.mkdirs()
        outFile.writeText(
            """
            package io.github.wzgrx.dexadapt

            /** 构建期自动生成（core/build.gradle.kts），请勿手动修改。 */
            internal object DexAdaptBuildInfo {
                const val VERSION: String = "$engineVersion"
                const val RESOLVER_DIGEST: String = "$digest"
            }
            """.trimIndent() + "\n",
            Charsets.UTF_8,
        )
    }
}

kotlin.sourceSets.named("main") {
    kotlin.srcDir(generateEngineInfo)
}

// 将构建期唯一生产实现 build-logic/src/selector/kotlin 接入测试源码集，杜绝测试副本漂移
kotlin.sourceSets.named("test") {
    kotlin.srcDir(rootProject.file("build-logic/src/selector/kotlin"))
}

tasks.test {
    dependsOn(gradle.includedBuild("build-logic").task(":test"))
    inputs.file(rootProject.file("docs/TEST_SKIP_LEDGER.md"))
    inputs.file(rootProject.file("settings.gradle.kts"))
    inputs.files(
        rootProject.fileTree(rootProject.projectDir) {
            include("*/src/test/**/*.kt", "*/src/test/**/*.java")
        },
    )
}
