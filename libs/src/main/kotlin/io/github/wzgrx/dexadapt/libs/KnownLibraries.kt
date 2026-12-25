package io.github.wzgrx.dexadapt.libs

import io.github.wzgrx.dexadapt.dexlib.ClassInfo
import java.util.concurrent.CancellationException

/** 随 DexAdapt 发布的指纹库收录哪些库（Android App 里最常见、最常被 Hook 的）。 */
object KnownLibraries {
    data class Entry(val group: String, val artifact: String, val name: String, val minVersion: String? = null, val maxVersion: String? = null) {
        val id get() = "$group:$artifact"
    }

    val ALL = listOf(
        Entry("com.squareup.okhttp3", "okhttp", "OkHttp", "3.0.0"),
        Entry("com.squareup.okhttp3", "okhttp-jvm", "OkHttp（5.x JVM）", "5.0.0"),
        Entry("com.squareup.okio", "okio", "Okio", "1.13.0"),
        Entry("com.squareup.okio", "okio-jvm", "Okio（3.x）"),
        Entry("com.squareup.retrofit2", "retrofit", "Retrofit"),
        Entry("io.ktor", "ktor-client-core-jvm", "Ktor Client"),
        Entry("com.google.code.gson", "gson", "Gson", "2.5"),
        Entry("com.squareup.moshi", "moshi", "Moshi"),
        Entry("org.jetbrains.kotlinx", "kotlinx-serialization-json-jvm", "Kotlinx Serialization"),
        // 2.x 的 fastjson 是 fastjson2 的兼容壳，App 里常见的是 1.2.x
        Entry("com.alibaba", "fastjson", "Fastjson", "1.2.40", maxVersion = "1.2.83"),
        Entry("com.alibaba.fastjson2", "fastjson2", "Fastjson 2"),
        Entry("io.reactivex.rxjava2", "rxjava", "RxJava 2"),
        Entry("io.reactivex.rxjava3", "rxjava", "RxJava 3"),
        Entry("org.jetbrains.kotlinx", "kotlinx-coroutines-core-jvm", "Kotlin 协程"),
        Entry("org.jetbrains.kotlin", "kotlin-stdlib", "Kotlin 标准库", "1.4.0"),
        Entry("com.github.bumptech.glide", "glide", "Glide", "4.0.0"),
        Entry("io.coil-kt", "coil-base", "Coil 2"),
        Entry("io.coil-kt.coil3", "coil-core-jvm", "Coil 3"),
        Entry("com.airbnb.android", "lottie", "Lottie", "3.0.0"),
        Entry("com.google.protobuf", "protobuf-javalite", "Protobuf Lite"),
        Entry("com.google.protobuf", "protobuf-java", "Protobuf", "3.5.0"),
        Entry("com.squareup.wire", "wire-runtime-jvm", "Wire Protobuf"),
        Entry("org.greenrobot", "eventbus", "EventBus", "3.0.0"),
        Entry("com.tencent", "mmkv", "MMKV"),
        Entry("androidx.room", "room-runtime", "Jetpack Room"),
        Entry("androidx.work", "work-runtime", "Jetpack WorkManager"),
        Entry("androidx.datastore", "datastore-preferences-core-jvm", "Jetpack DataStore"),
        Entry("io.insert-koin", "koin-core-jvm", "Koin"),
        Entry("io.sentry", "sentry-android-core", "Sentry Android"),
        Entry("com.google.android.exoplayer", "exoplayer-core", "ExoPlayer", "2.10.0"),
        Entry("androidx.media3", "media3-exoplayer", "Media3 ExoPlayer"),
        Entry("com.facebook.fresco", "imagepipeline", "Fresco ImagePipeline", "2.0.0"),
        Entry("com.google.crypto.tink", "tink-android", "Google Tink", "1.7.0"),
        Entry("org.bouncycastle", "bcprov-jdk18on", "BouncyCastle"),
        Entry("io.grpc", "grpc-core", "gRPC Core", "1.40.0"),
        Entry("com.apollographql.apollo", "apollo-runtime-jvm", "Apollo Kotlin", "4.0.0"),
        Entry("com.fasterxml.jackson.core", "jackson-databind", "Jackson Databind", "2.12.0"),
        Entry("org.jsoup", "jsoup", "Jsoup", "1.14.1"),
        Entry("com.jakewharton.timber", "timber", "Timber"),
        Entry("com.getkeepsafe.relinker", "relinker", "ReLinker"),
        Entry("com.google.dagger", "dagger", "Dagger", "2.40"),
        Entry("com.google.dagger", "hilt-android", "Dagger Hilt", "2.40"),
        Entry("androidx.paging", "paging-common-jvm", "Jetpack Paging 3", "3.1.0"),
    )

    /** 每个库最多收录的版本数。 */
    const val MAX_VERSIONS = 40

    /**
     * 收录哪些版本：正式版、在 [Entry.minVersion] 和 [Entry.maxVersion] 之间，每个“主.次”版本取最后一个修订版（修订版之间字符串几乎不变）；
     * 只有一两个“主.次”版本的库（Fastjson 一直是 1.2.x）改为逐个修订版。最多 [MAX_VERSIONS] 个，多了丢最旧的。
     */
    fun pick(entry: Entry, published: List<String>): List<String> {
        val stable = published.filter(Maven::stable)
            .filter { v -> entry.minVersion == null || Maven.VersionOrder.compare(v, entry.minVersion) >= 0 }
            .filter { v -> entry.maxVersion == null || Maven.VersionOrder.compare(v, entry.maxVersion) <= 0 }
            .sortedWith(Maven.VersionOrder)
        val minors = stable.groupBy { it.split('.').take(2).joinToString(".") }
        val chosen = if (minors.size <= 2) stable else minors.values.map { it.last() }
        return chosen.takeLast(MAX_VERSIONS)
    }

    /** 下载各版本、建指纹（[log] 报进度），单库或单版本失败互相隔离不中断其余库构建。 */
    fun build(maven: Maven, entries: List<Entry> = ALL, log: (String) -> Unit = {}): LibraryDb {
        var db = LibraryDb(libraries = emptyList())
        for (e in entries) {
            try {
                val versions = pick(e, maven.versions(e.group, e.artifact))
                if (versions.isEmpty()) {
                    log("${e.id}: 没有可收录的版本，跳过")
                    continue
                }
                log("${e.id}: ${versions.size} 个版本（${versions.first()} ～ ${versions.last()}）")
                val classes = ArrayList<Pair<String, List<ClassInfo>>>(versions.size)
                for (v in versions) {
                    try {
                        classes += v to JarIndex.load(maven.artifact(e.group, e.artifact, v))
                    } catch (err: InterruptedException) {
                        Thread.currentThread().interrupt()
                        throw err
                    } catch (err: CancellationException) {
                        throw err
                    } catch (err: VirtualMachineError) {
                        throw err
                    } catch (err: Exception) {
                        log("${e.id}:$v 跳过（${err.message ?: err.javaClass.simpleName}）")
                    }
                }
                if (classes.isEmpty()) {
                    log("${e.id}: 所有版本均拉取失败，跳过")
                    continue
                }
                db = db.with(LibraryDb.build(e.id, e.name, classes))
            } catch (err: InterruptedException) {
                Thread.currentThread().interrupt()
                throw err
            } catch (err: CancellationException) {
                throw err
            } catch (err: VirtualMachineError) {
                throw err
            } catch (err: Exception) {
                log("${e.id}: 构建失败已跳过（${err.message ?: err.javaClass.simpleName}）")
            }
        }
        return db
    }
}
