package io.github.wzgrx.dexadapt.dexkit

import io.github.wzgrx.dexadapt.Catalog
import io.github.wzgrx.dexadapt.ClassQuery
import io.github.wzgrx.dexadapt.ClassSymbol
import io.github.wzgrx.dexadapt.TypeRef
import io.github.wzgrx.dexadapt.resolve.ClassView
import io.github.wzgrx.dexadapt.resolve.FieldView
import io.github.wzgrx.dexadapt.resolve.MethodView
import io.github.wzgrx.dexadapt.resolve.SymbolSource
import io.github.wzgrx.dexadapt.runtime.HostCodeIdentity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.io.IOException
import java.net.URLClassLoader
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class V023HostDexKitClassLoaderFallbackTest {
    @get:Rule
    val temp = TemporaryFolder()

    @Test
    fun `scheduleFallback succeeds on classloader_memory fallback and hits pre-JNI cold cache on next run`() {
        val fakeApk = File(temp.root, "base.apk")
        ZipOutputStream(fakeApk.outputStream()).use { z ->
            z.putNextEntry(ZipEntry("classes.dex"))
            z.write("dex\n035\u0000".toByteArray(Charsets.US_ASCII) + ByteArray(104) { (it + 7).toByte() })
            z.closeEntry()
        }
        val fileChecks = AtomicInteger()
        val urlLoader = object : URLClassLoader(arrayOf(fakeApk.toURI().toURL()), null) {
            override fun getURLs(): Array<java.net.URL> {
                fileChecks.incrementAndGet()
                return super.getURLs()
            }
        }
        val loaderSha = DynamicDexIdentity.ofClassLoader(urlLoader, null)
        val fastLoaderSha = DynamicDexIdentity.ofClassLoaderFilesOrNull(urlLoader)
        assertNotNull(fastLoaderSha)
        assertEquals(loaderSha, fastLoaderSha)

        val physicalSha = "a".repeat(64)
        assertNotEquals(physicalSha, loaderSha)

        val sym = ClassSymbol("demo.Target", ClassQuery(name = "com.demo.Target"))
        val catalog = Catalog(listOf(sym))
        val catalogFp = catalog.engineFingerprint()
        val hostCode = HostCodeIdentity("com.demo", 9601801L, physicalSha)
        val cacheDir = temp.newFolder("dexkit-cache")
        val nativeLoadCalls = AtomicInteger(0)

        val fakeClassView = object : ClassView {
            override val name: String = "com.demo.Target"
            override val superName: String = "java.lang.Object"
            override val interfaces: List<String> = emptyList()
            override val flags: Int = 1
            override val sourceFile: String? = null
            override val annotations: List<String> = emptyList()
            override val fields: List<FieldView> = emptyList()
            override val methods: List<MethodView> = emptyList()
        }
        val fakeLoaderSource = object : SymbolSource {
            override val dexSha256: String = loaderSha
            override fun classByName(name: String): ClassView? = fakeClassView.takeIf { it.name == name }
            override fun methodsUsingString(s: String): List<MethodView> = emptyList()
            override fun classesInPackage(packagePrefix: String): Sequence<ClassView> = sequenceOf(fakeClassView)
            override fun classesInExactPackage(pkg: String): Sequence<ClassView> = sequenceOf(fakeClassView)
            override fun candidateClasses(q: ClassQuery, typeName: (TypeRef) -> String): Sequence<ClassView> = sequenceOf(fakeClassView)
        }

        val exec = Executors.newSingleThreadExecutor()
        val dispatcher = HostScanDispatcher(workerFactory = { exec })
        try {
            val done1 = CountDownLatch(1)
            val res1 = AtomicReference<HostDexKitAdaptEngine.Result?>()
            val err1 = AtomicReference<String?>()

            val req1 = HostDexKitAdaptEngine.Request(
                targetId = "xhs",
                packageName = "com.demo",
                versionCode = 9601801L,
                moduleVersion = "4.37.0",
                catalog = catalog,
                catalogFingerprint = catalogFp,
                hostCode = hostCode,
                hostApkPaths = listOf(fakeApk),
                hostClassLoader = urlLoader,
                cacheDir = cacheDir,
                ensureNativeLoaded = {
                    nativeLoadCalls.incrementAndGet()
                    true
                },
                openApkScan = { _, _, _ -> throw IOException("simulated_apk_unreadable") },
                openClassLoaderScan = { _, _ -> fakeLoaderSource to AutoCloseable {} },
            )

            HostDexKitAdaptEngine.scheduleFallbackWithDispatcher(
                dispatcher = dispatcher,
                request = req1,
                isActive = { true },
                onSuccess = {
                    res1.set(it)
                    done1.countDown()
                },
                onFailure = {
                    err1.set(it)
                    done1.countDown()
                },
            )
            assertTrue(done1.await(10, TimeUnit.SECONDS))
            assertEquals(null, err1.get())
            val first = res1.get()
            assertNotNull(first)
            assertEquals("classloader_memory", first!!.source)
            assertTrue(first.persisted)
            assertEquals(loaderSha, first.table.dexSha256)
            assertEquals(1, nativeLoadCalls.get())
            assertFalse(HostDexKitAdaptEngine.isInFailureCooldown(cacheDir, "xhs", hostCode, catalogFp))

            // Second run with the same physical-file ClassLoader hits cache BEFORE ensureNativeLoaded()
            val done2 = CountDownLatch(1)
            val res2 = AtomicReference<HostDexKitAdaptEngine.Result?>()
            HostDexKitAdaptEngine.scheduleFallbackWithDispatcher(
                dispatcher = dispatcher,
                request = req1,
                isActive = { true },
                onSuccess = {
                    res2.set(it)
                    done2.countDown()
                },
                onFailure = { done2.countDown() },
            )
            assertTrue(done2.await(10, TimeUnit.SECONDS))
            assertNotNull(res2.get())
            assertEquals("cache", res2.get()!!.source)
            assertEquals("Cache fast-hit must not invoke ensureNativeLoaded again", 1, nativeLoadCalls.get())

            // 缓存与标准宿主摘要直接匹配时，连加载器文件列表也不应读取。
            fileChecks.set(0)
            val direct = req1.copy(hostCode = hostCode.copy(dexSha256 = loaderSha))
            val hit = CountDownLatch(1)
            HostDexKitAdaptEngine.scheduleFallbackWithDispatcher(dispatcher, direct, { true }, {
                if (it.source == "cache") hit.countDown()
            })
            assertTrue(hit.await(5, TimeUnit.SECONDS))
            assertEquals(0, fileChecks.get())
            assertEquals(1, nativeLoadCalls.get())
        } finally {
            urlLoader.close()
            exec.shutdownNow()
        }
    }
}
