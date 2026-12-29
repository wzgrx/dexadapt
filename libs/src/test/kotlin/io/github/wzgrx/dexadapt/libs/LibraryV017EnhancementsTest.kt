package io.github.wzgrx.dexadapt.libs

import io.github.wzgrx.dexadapt.dexlib.ClassInfo
import io.github.wzgrx.dexadapt.dexlib.DexIndex
import io.github.wzgrx.dexadapt.dexlib.FieldInfo
import io.github.wzgrx.dexadapt.dexlib.MethodInfo
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class LibraryV017EnhancementsTest {
    @get:Rule
    val temp = TemporaryFolder()

    private fun cls(
        name: String,
        superName: String = "java.lang.Object",
        interfaces: List<String> = emptyList(),
        fieldCount: Int = 0,
        vararg strings: String,
    ): ClassInfo = ClassInfo(name, superName, interfaces, 1).apply {
        for (i in 0 until fieldCount) {
            fields += FieldInfo(name, "f$i", "int", 2)
        }
        methods += MethodInfo(name, "m", emptyList(), "void", 1, strings.toSet(), emptySet(), emptySet())
    }

    @Test
    fun `supports 85 versions beyond 64-bit ceiling and round-trips format 3`() {
        val versions = (0 until 85).map { i ->
            val v = "1.$i.0"
            val classes = listOf(
                cls("org.biglib.Core", "java.lang.Object", emptyList(), 2, "biglib core init!", "biglib shared msg: ", "biglib-ver-$i!"),
                cls("org.biglib.Net", "java.io.InputStream", listOf("java.io.Closeable"), 3, "biglib net timeout!", "biglib socket closed!"),
            )
            v to classes
        }
        val lib = LibraryDb.build("org.biglib:core", "BigLib", versions)
        val db = LibraryDb(libraries = listOf(lib))

        assertEquals(LibraryDb.FORMAT, db.format)
        assertEquals(85, lib.versions.size)
        assertTrue(lib.hasVersion(84))
        assertEquals(78, lib.versionIndex("1.78.0"))
        assertEquals(1L shl 5, lib.mask("1.5.0"))
        assertThrows(IllegalArgumentException::class.java) { lib.mask("1.78.0") }
        assertTrue(lib.features("1.78.0").any { it.s == "biglib-ver-78!" })
        assertEquals(2, lib.classCount("1.78.0"))

        // GZIP JSON 往返一致
        val gz = temp.newFile("biglib-v3.json.gz")
        db.write(gz)
        val reloaded = LibraryDb.read(gz)
        assertEquals(db, reloaded)

        // 扫描命中第 79 个版本（索引 78 > 64）并准确映射混淆类
        val app = DexIndex.of(
            listOf(
                cls("a.x", "java.lang.Object", emptyList(), 2, "biglib core init!", "biglib shared msg: ", "biglib-ver-78!"),
                cls("a.y", "java.io.InputStream", listOf("java.io.Closeable"), 3, "biglib net timeout!", "biglib socket closed!"),
            ),
        )
        val found = LibraryScanner(reloaded, minHits = 3).scan(app)
        assertEquals(1, found.size)
        val d = found.single()
        assertEquals(listOf("1.78.0"), d.versions)
        assertEquals(0, d.against)
        assertEquals(mapOf("org.biglib.Core" to "a.x", "org.biglib.Net" to "a.y"), d.classes.associate { it.library to it.apk })
    }

    @Test
    fun `reads legacy format 2 json and bundled libs_json_gz seamlessly`() {
        val legacyJson = """
            {
              "format": 2,
              "libraries": [
                {
                  "id": "demo:legacy",
                  "name": "Legacy",
                  "versions": ["1.0", "2.0"],
                  "classes": ["demo.Client"],
                  "classVersions": [3],
                  "features": [
                    {"s": "legacy client init!", "v": 3, "c": [0]},
                    {"s": "legacy v2 feature!", "v": 2, "c": [0]},
                    {"s": "legacy extra marker!", "v": 3, "c": [0]}
                  ]
                }
              ]
            }
        """.trimIndent()
        val legacyDb = LibraryDb.fromJson(legacyJson)
        assertEquals(2, legacyDb.format)
        val app = DexIndex.of(listOf(cls("x.a", "java.lang.Object", emptyList(), 0, "legacy client init!", "legacy v2 feature!", "legacy extra marker!")))
        val hits = LibraryScanner(legacyDb, minHits = 3).scan(app)
        assertEquals(1, hits.size)
        assertEquals(listOf("2.0"), hits.single().versions)
        assertEquals("x.a", hits.single().classes.single().apk)

        // 内置 /dexadapt/libs.json.gz 必须无缝可读、为 FORMAT 3 且完整覆盖全部 43 项 KnownLibraries.ALL
        val bundled = checkNotNull(LibraryDb.bundled())
        assertEquals(LibraryDb.FORMAT, bundled.format)
        assertEquals(
            KnownLibraries.ALL.map { it.id }.toSet(),
            bundled.libraries.map { it.id }.toSet(),
        )
        assertTrue(bundled.libraries.any { it.id == "com.squareup.okhttp3:okhttp" })
    }

    @Test
    fun `LibraryScanner breaks class vote ties using superclass, interfaces and fieldCount`() {
        val v1 = listOf(
            cls("lib.StreamReader", "java.io.InputStream", listOf("java.io.Closeable"), 3, "stream header invalid!", "stream eof reached!", "stream closed!"),
            cls("lib.Helper", "java.lang.Object", emptyList(), 1, "helper init ok!", "helper version check!"),
        )
        val db = LibraryDb(libraries = listOf(LibraryDb.build("g:stream", "StreamLib", listOf("1.0" to v1))))

        // 两个混淆类拿到完全相同的 3 票字符串，仅 a.b 的父类/接口/字段数与 lib.StreamReader 一致
        val app = DexIndex.of(
            listOf(
                cls("a.b", "java.io.InputStream", listOf("java.io.Closeable"), 3, "stream header invalid!", "stream eof reached!", "stream closed!"),
                cls("a.c", "java.lang.Object", emptyList(), 0, "stream header invalid!", "stream eof reached!", "stream closed!"),
                cls("a.h", "java.lang.Object", emptyList(), 1, "helper init ok!", "helper version check!"),
            ),
        )
        val found = LibraryScanner(db, minHits = 3).scan(app)
        assertEquals(1, found.size)
        val mapped = found.single().classes.associate { it.library to it.apk }
        assertEquals("a.b", mapped["lib.StreamReader"])
        assertEquals("a.h", mapped["lib.Helper"])
    }

    @Test
    fun `P1-19 classCount 按类版本位集精确统计，不受跨版本共享特征字符串虚高影响`() {
        val lib = LibraryDb.build(
            id = "demo:shared",
            name = "SharedFeatureLib",
            versions = listOf(
                "v1" to listOf(cls("demo.ClassA", "java.lang.Object", emptyList(), 0, "example-feature-shared!")),
                "v2" to listOf(cls("demo.ClassB", "java.lang.Object", emptyList(), 0, "example-feature-shared!")),
            ),
        )
        assertEquals(1, lib.classCount("v1"))
        assertEquals(1, lib.classCount("v2"))

        // 超过 64 个版本时基于变长 classVersionBits 同样精确统计
        val manyVersions = (0 until 70).map { i ->
            "v$i" to listOf(cls("demo.VerClass$i", "java.lang.Object", emptyList(), 0, "shared-across-all-versions!"))
        }
        val bigLib = LibraryDb.build("demo:many-shared", "ManyShared", manyVersions)
        assertEquals(1, bigLib.classCount("v0"))
        assertEquals(1, bigLib.classCount("v68"))
        assertEquals(1, bigLib.classCount("v69"))

        // 历史 JSON 缺失 classVersions 与 classVersionBits 时平滑走特征回退统计
        val legacyWithoutClassBits = LibraryDb.fromJson(
            """
            {
              "format": 2,
              "libraries": [
                {
                  "id": "demo:nobits",
                  "name": "NoBits",
                  "versions": ["1.0"],
                  "classes": ["demo.Only"],
                  "features": [
                    {"s": "legacy-no-class-bits!", "v": 1, "c": [0]}
                  ]
                }
              ]
            }
            """.trimIndent(),
        ).libraries.single()
        assertEquals(1, legacyWithoutClassBits.classCount("1.0"))
    }
}
