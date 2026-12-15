package io.github.wzgrx.dexadapt.dexkit

import io.github.wzgrx.dexadapt.Catalog
import io.github.wzgrx.dexadapt.ClassQuery
import io.github.wzgrx.dexadapt.ClassSymbol
import io.github.wzgrx.dexadapt.MethodQuery
import io.github.wzgrx.dexadapt.MethodShape
import io.github.wzgrx.dexadapt.MethodSymbol
import io.github.wzgrx.dexadapt.Resolved
import io.github.wzgrx.dexadapt.SymbolTable
import io.github.wzgrx.dexadapt.TypeRef
import io.github.wzgrx.dexadapt.resolve.AccessFlag
import io.github.wzgrx.dexadapt.resolve.ClassView
import io.github.wzgrx.dexadapt.resolve.FieldView
import io.github.wzgrx.dexadapt.resolve.MethodView
import io.github.wzgrx.dexadapt.resolve.SymbolResolver
import io.github.wzgrx.dexadapt.resolve.SymbolSource
import io.github.wzgrx.dexadapt.resolve.packageOf
import io.github.wzgrx.dexadapt.runtime.HostCodeIdentity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.IOException
import java.util.concurrent.CancellationException
import java.util.concurrent.atomic.AtomicInteger

class HostDexKitIncrementalScanTest {
    private data class M(
        override val owner: String,
        override val name: String,
        override val params: List<String> = emptyList(),
        override val returns: String = "void",
        override val flags: Int = AccessFlag.PUBLIC,
        override val strings: Set<String> = emptySet(),
        override val calls: Set<String> = emptySet(),
        override val fieldRefs: Set<String> = emptySet(),
    ) : MethodView

    private data class C(
        override val name: String,
        override val superName: String? = "java.lang.Object",
        override val interfaces: List<String> = emptyList(),
        override val flags: Int = AccessFlag.PUBLIC,
        override val fields: List<FieldView> = emptyList(),
        override val methods: List<MethodView> = emptyList(),
    ) : ClassView

    private class SimpleSource(
        private val classes: List<ClassView>,
        override val dexSha256: String,
    ) : SymbolSource {
        private val byName = classes.associateBy { it.name }
        override fun classByName(name: String): ClassView? = byName[name]
        override fun methodsUsingString(s: String): List<MethodView> = classes.flatMap { it.methods }.filter { s in it.strings }
        override fun classesUsingString(s: String): List<ClassView> = classes.filter { c -> c.methods.any { s in it.strings } }
        override fun classesInPackage(packagePrefix: String): Sequence<ClassView> = classes.asSequence()
        override fun classesInExactPackage(pkg: String): Sequence<ClassView> = classes.asSequence().filter { packageOf(it.name) == pkg }
        override fun candidateClasses(q: ClassQuery, typeName: (TypeRef) -> String): Sequence<ClassView> = classes.asSequence()
    }

    @Test
    fun scanIncrementally_opensOnceClosesOnceAndMatchesColdResolution() {
        val sha = "c".repeat(64)
        val c1 = ClassSymbol("c.1", ClassQuery(name = "com.host.Core"))
        val m1 = MethodSymbol("m.1", MethodQuery(owner = TypeRef.Of(c1), shape = MethodShape(strings = listOf("m1"))))
        val m2 = MethodSymbol("m.2", MethodQuery(owner = TypeRef.Of(c1), shape = MethodShape(strings = listOf("m2"))))
        val catalog = Catalog(listOf(c1, m1, m2))
        val classes = listOf(
            C(
                "com.host.Core",
                methods = listOf(
                    M("com.host.Core", "fn1", strings = setOf("m1")),
                    M("com.host.Core", "fn2", strings = setOf("m2")),
                ),
            ),
        )
        val openCount = AtomicInteger(0)
        val closeCount = AtomicInteger(0)
        val request = HostDexKitAdaptEngine.Request(
            targetId = "demo",
            packageName = "com.host",
            versionCode = 200L,
            moduleVersion = "0.20.0",
            catalog = catalog,
            catalogFingerprint = catalog.fingerprint(),
            hostCode = HostCodeIdentity("com.host", 200L, sha),
            hostApkPaths = emptyList(),
            hostClassLoader = javaClass.classLoader,
            cacheDir = null,
            ensureNativeLoaded = { true },
            openClassLoaderScan = { _, _ ->
                openCount.incrementAndGet()
                SimpleSource(classes, sha) to AutoCloseable { closeCount.incrementAndGet() }
            },
        )
        val seed = SymbolTable(
            versionCode = 199L,
            dexSha256 = "d".repeat(64),
            entries = mapOf(
                "c.1" to Resolved.Class("com.host.Core"),
                "m.1" to Resolved.Method("com.host.Core", "fn1", emptyList(), "void"),
            ),
            partial = false,
            staged = false,
        )
        val stages = ArrayList<SymbolTable>()
        val progress = ArrayList<Pair<Int, Int>>()
        val full = HostDexKitAdaptEngine.scanIncrementally(
            request = request,
            seed = seed,
            priorityIds = setOf("m.1"),
            onStage = { stages += it },
            onProgress = { d, t -> progress += d to t },
        )
        val cold = SymbolResolver(SimpleSource(classes, sha), 200L).table(catalog)
        assertEquals(1, openCount.get())
        assertEquals(1, closeCount.get())
        assertEquals(1, stages.size)
        assertTrue(stages[0].partial && stages[0].staged == true)
        assertEquals(cold.entries, full.entries)
        assertEquals(listOf(1 to 3, 2 to 3, 3 to 3), progress)
    }

    @Test
    fun dexSha256GetterThrows_closesResourceExactlyOnce() {
        val sha = "e".repeat(64)
        val c1 = ClassSymbol("c.1", ClassQuery(name = "com.host.Core"))
        val catalog = Catalog(listOf(c1))
        val closeCount = AtomicInteger(0)
        val brokenShaSource = object : SymbolSource {
            override val dexSha256: String
                get() = throw IllegalStateException("dexSha256 getter exploded")
            override fun classByName(name: String): ClassView? = null
            override fun methodsUsingString(s: String): List<MethodView> = emptyList()
            override fun classesInPackage(packagePrefix: String): Sequence<ClassView> = emptySequence()
            override fun classesInExactPackage(pkg: String): Sequence<ClassView> = emptySequence()
            override fun candidateClasses(q: ClassQuery, typeName: (TypeRef) -> String): Sequence<ClassView> = emptySequence()
        }
        val req = HostDexKitAdaptEngine.Request(
            targetId = "demo-sha-throw",
            packageName = "com.host",
            versionCode = 200L,
            moduleVersion = "0.20.0",
            catalog = catalog,
            catalogFingerprint = catalog.fingerprint(),
            hostCode = HostCodeIdentity("com.host", 200L, sha),
            hostApkPaths = emptyList(),
            hostClassLoader = javaClass.classLoader,
            cacheDir = null,
            ensureNativeLoaded = { true },
            openClassLoaderScan = { _, _ -> brokenShaSource to AutoCloseable { closeCount.incrementAndGet() } },
        )
        try {
            val _ = HostDexKitAdaptEngine.scanIncrementally(req, null, emptySet(), {}, { _, _ -> })
            fail("dexSha256 getter 异常应向上传播")
        } catch (e: IllegalStateException) {
            assertEquals("dexSha256 getter exploded", e.message)
        }
        assertEquals("dexSha256 校验失败时已打开数据源必须恰好关闭一次", 1, closeCount.get())
    }

    @Test
    fun closeThrowsControlExceptions_propagatesAndPreservesSuppressedOnDualFailure() {
        val sha = "f".repeat(64)
        val c1 = ClassSymbol("c.1", ClassQuery(name = "com.host.Core"))
        val catalog = Catalog(listOf(c1))
        val classes = listOf(C("com.host.Core"))

        fun requestWithClose(
            sourceProvider: () -> SymbolSource = { SimpleSource(classes, sha) },
            onClose: () -> Unit,
        ) = HostDexKitAdaptEngine.Request(
            targetId = "demo-close",
            packageName = "com.host",
            versionCode = 200L,
            moduleVersion = "0.20.0",
            catalog = catalog,
            catalogFingerprint = catalog.fingerprint(),
            hostCode = HostCodeIdentity("com.host", 200L, sha),
            hostApkPaths = emptyList(),
            hostClassLoader = javaClass.classLoader,
            cacheDir = null,
            ensureNativeLoaded = { true },
            openClassLoaderScan = { _, _ -> sourceProvider() to AutoCloseable { onClose() } },
        )

        // 1. 正常扫描后 close() 抛出 CancellationException：绝不得吞噬
        try {
            val _ = HostDexKitAdaptEngine.scanIncrementally(
                request = requestWithClose { throw CancellationException("close-cancelled") },
                seed = null,
                priorityIds = emptySet(),
                onStage = {},
                onProgress = { _, _ -> },
            )
            fail("close() 抛出 CancellationException 必须传播")
        } catch (e: CancellationException) {
            assertEquals("close-cancelled", e.message)
        }

        // 2. 正常扫描后 close() 抛出 InterruptedException：必须恢复线程中断位并传播
        try {
            val _ = HostDexKitAdaptEngine.scanIncrementally(
                request = requestWithClose { throw InterruptedException("close-interrupted") },
                seed = null,
                priorityIds = emptySet(),
                onStage = {},
                onProgress = { _, _ -> },
            )
            fail("close() 抛出 InterruptedException 必须传播")
        } catch (e: InterruptedException) {
            assertEquals("close-interrupted", e.message)
            assertTrue("close() 抛出 InterruptedException 后必须恢复线程中断标志", Thread.interrupted())
        }

        // 3. 扫描失败且 close() 同时失败：保留原始扫描异常并将关闭异常附加为 suppressed
        val failingReq = requestWithClose(
            onClose = { throw IOException("close-secondary-boom") },
        )
        try {
            val _ = HostDexKitAdaptEngine.scanIncrementally(
                request = failingReq,
                seed = null,
                priorityIds = emptySet(),
                onStage = {},
                onProgress = { _, _ -> throw IllegalStateException("scan-primary-boom") },
            )
            fail("扫描失败异常应传播")
        } catch (e: IllegalStateException) {
            assertEquals("scan-primary-boom", e.message)
            assertTrue(
                "双失败时关闭异常必须附加为 suppressed",
                e.suppressed.any { it is IOException && it.message == "close-secondary-boom" },
            )
        }
    }
}
