package io.github.wzgrx.dexadapt.libs

import io.github.wzgrx.dexadapt.dexlib.ClassInfo
import io.github.wzgrx.dexadapt.dexlib.DexIndex
import io.github.wzgrx.dexadapt.dexlib.MethodInfo
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class LibraryScannerTest {
    private fun cls(name: String, vararg strings: String) = ClassInfo(name, "java.lang.Object", emptyList(), 1).apply {
        methods += MethodInfo(name, "m", emptyList(), "void", 1, strings.toSet(), emptySet(), emptySet())
    }

    private val v1 = listOf(
        cls("lib.Client", "Client closed!", "timeout == null", "unexpected url: "),
        cls("lib.Cache", "cache dir missing: ", "journal is corrupt"),
        cls("lib.Util", "UTF-8 BOM", "Expected leading [0-9a-fA-F] character but was 0x"),
    )
    private val v2 = listOf(
        cls("lib.Client", "Client closed!", "timeout == null", "unexpected url: ", "HTTP/2 only"),
        cls("lib.Cache", "cache dir missing: ", "journal is corrupt (v2)"),
        cls("lib.Util", "UTF-8 BOM", "Expected leading [0-9a-fA-F] character but was 0x"),
    )
    private val db = LibraryDb(libraries = listOf(LibraryDb.build("g:lib", "Lib", listOf("1.0" to v1, "2.0" to v2))))

    @Test
    fun `identifies the version and maps renamed classes back`() {
        val app = DexIndex.of(
            listOf(
                cls("a.b", "Client closed!", "timeout == null", "unexpected url: ", "HTTP/2 only"),
                cls("a.c", "cache dir missing: ", "journal is corrupt (v2)"),
                cls("a.d", "UTF-8 BOM", "Expected leading [0-9a-fA-F] character but was 0x"),
                cls("com.app.Main", "hello world!"),
            ),
        )
        val found = LibraryScanner(db, minHits = 3).scan(app)
        assertEquals(1, found.size)
        val d = found.single()
        assertEquals(listOf("2.0"), d.versions)
        assertEquals(0, d.against)
        assertEquals(mapOf("lib.Client" to "a.b", "lib.Cache" to "a.c", "lib.Util" to "a.d"), d.classes.associate { it.library to it.apk })
        assertEquals(mapOf("lib" to "a"), d.packages)
    }

    @Test
    fun `an app without the library finds nothing`() {
        val app = DexIndex.of(listOf(cls("com.app.Main", "UTF-8 BOM", "hello world!")))
        assertTrue(LibraryScanner(db, minHits = 3).scan(app).isEmpty())
    }

    @Test
    fun `db round trips through gzip json`() {
        val f = java.io.File.createTempFile("libs", ".json.gz")
        try {
            db.write(f)
            assertEquals(db, LibraryDb.read(f))
        } finally {
            f.delete()
        }
    }

    @Test
    fun `picks the last patch of each minor version`() {
        val e = KnownLibraries.Entry("g", "a", "A", "3.0.0")
        val published = listOf("2.9.0", "3.0.0", "3.0.1", "3.1.0", "3.1.2-RC1", "3.1.1", "3.2.0", "4.0.0-alpha01", "4.0.0", "4.0.3")
        assertEquals(listOf("3.0.1", "3.1.1", "3.2.0", "4.0.3"), KnownLibraries.pick(e, published))
        assertEquals(listOf("1.2.40", "1.2.83"), KnownLibraries.pick(KnownLibraries.Entry("g", "f", "F"), listOf("1.2.40", "1.2.83")))
    }

    @Test
    fun `零命中同名类不得凭 NaN 抢走有效字符串投票的类映射`() {
        // lib.a 的特征串不在 APK 中（present == 0），但 APK 恰好有名为 lib.a 的混淆类且载有 lib.Real 的全部特征字符串
        val libClasses = listOf(
            cls("lib.a", "ghost_only_str_1!", "ghost_only_str_2!"),
            cls("lib.Real", "real_str_alpha_1!", "real_str_alpha_2!", "real_str_alpha_3!"),
        )
        val nanDb = LibraryDb(libraries = listOf(LibraryDb.build("g:nan", "NanTest", listOf("1.0" to libClasses))))
        val app = DexIndex.of(
            listOf(
                cls("lib.a", "real_str_alpha_1!", "real_str_alpha_2!", "real_str_alpha_3!"),
            ),
        )
        val found = LibraryScanner(nanDb, minHits = 3).scan(app)
        assertEquals(1, found.size)
        val matched = found.single().classes.single { it.apk == "lib.a" }
        assertEquals("有真实证据的 lib.Real 必须胜出而非被 0/0 NaN 的 lib.a 抢占", "lib.Real", matched.library)
        assertEquals(3, matched.votes)
    }

    @Test
    fun `分数并列时低召回新版不会抹掉高召回旧版`() {
        val shared = (1..8).map { "shared_lib_feature_marker_$it!" }.toTypedArray()
        val extraV2 = (1..32).map { "v2_only_unmatched_marker_$it!" }.toTypedArray()
        val oldVer = listOf(cls("lib.Core", *shared))
        val newVer = listOf(cls("lib.Core", *(shared + extraV2)))
        val tieDb = LibraryDb(libraries = listOf(LibraryDb.build("g:tie", "TieLib", listOf("1.0" to oldVer, "2.0" to newVer))))
        val app = DexIndex.of(listOf(cls("z.a", *shared)))

        val found = LibraryScanner(tieDb, minHits = 8).scan(app)
        assertEquals("旧版召回 100% 应保留命中，不能被新版 20% 召回抹掉", 1, found.size)
        assertEquals(listOf("1.0"), found.single().versions)
        assertEquals(1.0, found.single().recall, 1e-6)
    }
}
