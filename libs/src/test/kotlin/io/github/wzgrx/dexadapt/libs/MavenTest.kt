package io.github.wzgrx.dexadapt.libs

import com.sun.net.httpserver.HttpServer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.objectweb.asm.ClassWriter
import org.objectweb.asm.Opcodes
import java.io.ByteArrayOutputStream
import java.io.File
import java.net.InetSocketAddress
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/**
 * `Maven` 与 `KnownLibraries` 回归测试：覆盖路径穿越拒绝、HTTPS 校验、流式限额防 OOM、
 * 重定向限制与跨主机阻断、线程中断透传、超 Int 版本号比较以及建库单库异常隔离。
 */
class MavenTest {
    @get:Rule
    val temp = TemporaryFolder()

    private fun miniJarBytes(className: String, marker: String): ByteArray {
        val cw = ClassWriter(0)
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, className, null, "java/lang/Object", null)
        val mv = cw.visitMethod(Opcodes.ACC_PUBLIC, "run", "()V", null, null)
        mv.visitCode()
        mv.visitLdcInsn(marker)
        mv.visitInsn(Opcodes.POP)
        mv.visitInsn(Opcodes.RETURN)
        mv.visitMaxs(1, 1)
        mv.visitEnd()
        cw.visitEnd()
        val cls = cw.toByteArray()
        return ByteArrayOutputStream().apply {
            ZipOutputStream(this).use { z ->
                z.putNextEntry(ZipEntry("$className.class"))
                z.write(cls)
                z.closeEntry()
            }
        }.toByteArray()
    }

    @Test
    fun `拒绝非法与路径穿越坐标以及非 HTTPS 仓库`() {
        val cache = temp.newFolder("maven-cache")
        val maven = Maven(cache = cache)

        for (bad in listOf("../escape", "a/b", "a\\b", "..", ".", "com..demo", "com.demo\u0000")) {
            assertThrows(IllegalArgumentException::class.java) { maven.artifact(bad, "ok", "1.0.0") }
            assertThrows(IllegalArgumentException::class.java) { maven.artifact("com.demo", bad, "1.0.0") }
            assertThrows(IllegalArgumentException::class.java) { maven.artifact("com.demo", "ok", bad) }
        }
        assertThrows(IllegalArgumentException::class.java) {
            Maven(cache = cache, repos = listOf("http://example.com/maven2"))
        }
        assertThrows(IllegalArgumentException::class.java) {
            Maven(cache = cache, repos = listOf("http://127.0.0.1:8080/maven2"))
        }
    }

    @Test
    fun `流式限额防 OOM、阻止跨主机重定向并允许同主机合法跳转与中断透传`() {
        val okJar = miniJarBytes("com/demo/Good", "good_maven_artifact_marker!")
        val enteredSlow = CountDownLatch(1)
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        try {
            server.createContext("/m2/com/demo/good/maven-metadata.xml") { ex ->
                val body = "<metadata><versioning><versions><version>1.0.0</version></versions></versioning></metadata>".toByteArray()
                ex.sendResponseHeaders(200, body.size.toLong())
                ex.responseBody.use { it.write(body) }
            }
            // 同主机重定向到真实构件
            server.createContext("/m2/com/demo/good/1.0.0/good-1.0.0.jar") { ex ->
                ex.responseHeaders.add("Location", "/m2/cdn/good-1.0.0.jar")
                ex.sendResponseHeaders(302, -1)
                ex.close()
            }
            server.createContext("/m2/cdn/good-1.0.0.jar") { ex ->
                ex.sendResponseHeaders(200, okJar.size.toLong())
                ex.responseBody.use { it.write(okJar) }
            }
            // 超出上限的构件不得入缓存
            server.createContext("/m2/com/demo/huge/1.0.0/huge-1.0.0.jar") { ex ->
                val body = ByteArray(4096) { 0x55 }
                ex.sendResponseHeaders(200, body.size.toLong())
                ex.responseBody.use { it.write(body) }
            }
            // 跨主机重定向必须被拦截
            server.createContext("/m2/com/demo/cross/1.0.0/cross-1.0.0.jar") { ex ->
                ex.responseHeaders.add("Location", "https://evil.example.invalid/cross-1.0.0.jar")
                ex.sendResponseHeaders(302, -1)
                ex.close()
            }
            // 慢端点用于验证线程中断透传
            server.createContext("/m2/com/demo/slow/maven-metadata.xml") { ex ->
                enteredSlow.countDown()
                try {
                    Thread.sleep(5_000)
                } catch (_: InterruptedException) {
                    // 结束清理
                }
                ex.close()
            }
            server.start()
            val port = server.address.port
            val cache = temp.newFolder("http-cache")
            val maven = Maven(
                cache = cache,
                repos = listOf("http://127.0.0.1:$port/m2"),
                allowLoopbackHttp = true,
                maxMetadataBytes = 1024L,
                maxArtifactBytes = 2048L,
            )

            assertEquals(listOf("1.0.0"), maven.versions("com.demo", "good"))
            val downloaded = maven.artifact("com.demo", "good", "1.0.0")
            assertTrue(downloaded.isFile)
            assertEquals(okJar.size.toLong(), downloaded.length())

            // 超额构件失败且不写缓存文件
            assertThrows(IllegalStateException::class.java) {
                maven.artifact("com.demo", "huge", "1.0.0")
            }
            assertFalse(File(cache, "com.demo/huge/1.0.0/huge-1.0.0.jar").exists())

            // 跨主机重定向失败
            assertThrows(IllegalStateException::class.java) {
                maven.artifact("com.demo", "cross", "1.0.0")
            }

            // KnownLibraries.build 单库异常隔离：broken 失败时仍成功收录 good
            val logs = ArrayList<String>()
            val db = KnownLibraries.build(
                maven = maven,
                entries = listOf(
                    KnownLibraries.Entry("com.demo", "missing-lib", "Missing"),
                    KnownLibraries.Entry("com.demo", "good", "Good"),
                ),
                log = { logs += it },
            )
            assertEquals(listOf("com.demo:good"), db.libraries.map { it.id })
            assertTrue(logs.any { "missing-lib" in it })

            // 线程中断必须恢复中断标记并向外传播，不得转成仓库未命中
            val caught = AtomicReference<Throwable?>()
            val interruptedAfterCatch = AtomicReference(false)
            val worker = Thread {
                try {
                    maven.versions("com.demo", "slow")
                } catch (t: Throwable) {
                    caught.set(t)
                    interruptedAfterCatch.set(Thread.currentThread().isInterrupted)
                }
            }
            worker.start()
            assertTrue(enteredSlow.await(5, TimeUnit.SECONDS))
            worker.interrupt()
            worker.join(5_000)
            assertTrue("应直接传播 InterruptedException，实际=${caught.get()}", caught.get() is InterruptedException)
            assertTrue("捕获中断后必须恢复线程中断标志", interruptedAfterCatch.get())
        } finally {
            server.stop(0)
        }
    }

    @Test
    fun `VersionOrder 正确比较超过 Int 范围的数字段且 KnownLibraries 清单与 pick 符合规范`() {
        assertTrue(Maven.VersionOrder.compare("1.20260401123456", "1.20260401123455") > 0)
        assertTrue(Maven.VersionOrder.compare("1.99999999999999999999", "1.2") > 0)
        assertEquals(0, Maven.VersionOrder.compare("1.002", "1.2"))

        // 3 个主.次分支时不再走逐修订版，防止最新分支 40 个修订版挤掉前两个分支
        val threeMinors = listOf("1.0.0", "1.0.1", "1.1.0", "1.1.1") + (0 until 45).map { "1.2.$it" }
        val picked = KnownLibraries.pick(KnownLibraries.Entry("g", "a", "A"), threeMinors)
        assertEquals(listOf("1.0.1", "1.1.1", "1.2.44"), picked)

        // 2 个主.次分支仍保留逐修订版
        val twoMinors = listOf("1.0.0", "1.0.1", "1.1.0", "1.1.1")
        assertEquals(twoMinors, KnownLibraries.pick(KnownLibraries.Entry("g", "a", "A"), twoMinors))

        // ALL 列表包含 2025-2026 新增库且 id 全局唯一
        val ids = KnownLibraries.ALL.map { it.id }
        assertEquals(ids.size, ids.toSet().size)
        for (expectedId in listOf(
            "com.squareup.okhttp3:okhttp-jvm",
            "org.jetbrains.kotlinx:kotlinx-serialization-json-jvm",
            "io.coil-kt.coil3:coil-core-jvm",
            "io.coil-kt:coil-base",
            "com.alibaba.fastjson2:fastjson2",
            "io.ktor:ktor-client-core-jvm",
            "com.squareup.wire:wire-runtime-jvm",
            "androidx.room:room-runtime",
            "androidx.work:work-runtime",
            "androidx.datastore:datastore-preferences-core-jvm",
            "io.insert-koin:koin-core-jvm",
            "io.sentry:sentry-android-core",
            "com.tencent:mmkv",
        )) {
            assertTrue("缺少内置库 $expectedId", expectedId in ids)
        }
    }

    @Test
    fun `P0-03 保留 v0_17 Maven 双参构造器与 Kotlin default 桥接构造器`() {
        val cache = temp.newFolder("compat-maven-cache")
        val markerClass = Class.forName("kotlin.jvm.internal.DefaultConstructorMarker")

        // 1. 精确匹配 v0.17.0 双参构造器 Maven(File, List)
        val legacyTwoArg = Maven::class.java.getDeclaredConstructor(File::class.java, List::class.java)
        val m1 = legacyTwoArg.newInstance(cache, listOf("https://repo1.maven.org/maven2"))
        assertTrue(m1 is Maven)

        // 2. 精确匹配 v0.17.0 Kotlin 默认参数桥接构造器 Maven(File, List, int, DefaultConstructorMarker)
        val legacyDefault = Maven::class.java.getDeclaredConstructor(
            File::class.java,
            List::class.java,
            Int::class.javaPrimitiveType,
            markerClass,
        )
        // mask = 0b11 表示两个参数均使用默认值
        val m2 = legacyDefault.newInstance(null, null, 0b11, null)
        assertTrue(m2 is Maven)

        // 3. Java 零参与单参重载同样可用
        assertTrue(Maven::class.java.getDeclaredConstructor().newInstance() is Maven)
        assertTrue(Maven::class.java.getDeclaredConstructor(File::class.java).newInstance(cache) is Maven)
    }
}
