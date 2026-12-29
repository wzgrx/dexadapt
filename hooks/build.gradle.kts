import java.util.zip.ZipFile

plugins {
    alias(libs.plugins.kotlin.jvm)
}

/**
 * libxposed API 102 以 AAR 形式发布：用 artifact transform 取出里面的 classes.jar，
 * 只用来编译（compileOnly）；使用方自己依赖框架，DexAdapt 不打包任何 Hook 框架。
 */
abstract class AarClasses : TransformAction<TransformParameters.None> {
    @get:InputArtifact
    abstract val input: Provider<FileSystemLocation>

    override fun transform(outputs: TransformOutputs) {
        val aar = input.get().asFile
        ZipFile(aar).use { zip ->
            val entry = zip.getEntry("classes.jar")
                ?: throw GradleException("AAR 产物缺少 classes.jar：${aar.name}")
            val out = outputs.file(aar.nameWithoutExtension + ".jar")
            zip.getInputStream(entry).use { i -> out.outputStream().use { o -> i.copyTo(o) } }
        }
    }
}

val artifactType = Attribute.of("artifactType", String::class.java)
val aar: Configuration = configurations.create("aar") { isTransitive = false }

dependencies {
    registerTransform(AarClasses::class) {
        from.attribute(artifactType, "aar")
        to.attribute(artifactType, "aar-classes")
    }
    aar("${libs.libxposed.api.get()}@aar")

    api(project(":runtime"))
    val aarClasses = files(aar.incoming.artifactView { attributes.attribute(artifactType, "aar-classes") }.files)
    compileOnly(aarClasses)
    compileOnly(files(gradle.extra["androidJar"] as String))
    testImplementation(libs.junit)
    testImplementation(aarClasses)
    testImplementation(files(gradle.extra["androidJar"] as String))
}
