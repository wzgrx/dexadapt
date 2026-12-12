package io.github.wzgrx.dexadapt.cli

import com.android.tools.smali.dexlib2.AccessFlags
import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.Opcodes
import com.android.tools.smali.dexlib2.builder.MutableMethodImplementation
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction10x
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction21c
import com.android.tools.smali.dexlib2.immutable.ImmutableClassDef
import com.android.tools.smali.dexlib2.immutable.ImmutableMethod
import com.android.tools.smali.dexlib2.immutable.ImmutableMethodImplementation
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableStringReference
import com.android.tools.smali.dexlib2.writer.io.MemoryDataStore
import com.android.tools.smali.dexlib2.writer.pool.DexPool
import io.github.wzgrx.dexadapt.AliasSymbol
import io.github.wzgrx.dexadapt.Catalog
import io.github.wzgrx.dexadapt.ClassQuery
import io.github.wzgrx.dexadapt.ClassSymbol
import io.github.wzgrx.dexadapt.MethodQuery
import io.github.wzgrx.dexadapt.MethodShape
import io.github.wzgrx.dexadapt.MethodSymbol
import io.github.wzgrx.dexadapt.absentInChannels
import io.github.wzgrx.dexadapt.audit.AuditReport
import io.github.wzgrx.dexadapt.audit.AuditVerdict
import io.github.wzgrx.dexadapt.spec.Spec
import kotlinx.serialization.json.Json
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class AuditCliTest {
    @get:Rule
    val temp = TemporaryFolder()

    private var oldCache: String? = null

    @Before
    fun setup() {
        oldCache = System.getProperty("dexadapt.cache.dir")
        System.setProperty("dexadapt.cache.dir", "off")
    }

    @After
    fun cleanup() {
        if (oldCache == null) System.clearProperty("dexadapt.cache.dir")
        else System.setProperty("dexadapt.cache.dir", oldCache)
    }

    private fun manifestXml(pkg: String, versionCode: Int, versionName: String): ByteArray {
        val strings = listOf("manifest", "package", pkg, "versionCode", "versionName", versionName)
        val strData = ByteArrayOutputStream()
        val offsets = IntArray(strings.size)
        strings.forEachIndexed { idx, s ->
            offsets[idx] = strData.size()
            val utf8 = s.toByteArray(Charsets.UTF_8)
            strData.write(s.length); strData.write(utf8.size); strData.write(utf8); strData.write(0)
        }
        while (strData.size() % 4 != 0) strData.write(0)
        val stringsStart = 28 + strings.size * 4
        val poolSize = stringsStart + strData.size()
        val pool = ByteArray(poolSize)
        ByteBuffer.wrap(pool).order(ByteOrder.LITTLE_ENDIAN).apply {
            putShort(0, 0x0001); putShort(2, 28); putInt(4, poolSize)
            putInt(8, strings.size); putInt(16, 1 shl 8); putInt(20, stringsStart)
            offsets.forEachIndexed { i, off -> putInt(28 + i * 4, off) }
        }
        System.arraycopy(strData.toByteArray(), 0, pool, stringsStart, strData.size())
        val startElem = ByteArray(16 + 20 + 60)
        ByteBuffer.wrap(startElem).order(ByteOrder.LITTLE_ENDIAN).apply {
            putShort(0, 0x0102); putShort(2, 16); putInt(4, startElem.size)
            putInt(8, 1); putInt(12, -1); putInt(16, -1); putInt(20, 0)
            putShort(24, 20); putShort(26, 20); putShort(28, 3)
            fun attr(i: Int, n: Int, r: Int, t: Int, d: Int) {
                val p = 36 + i * 20
                putInt(p, -1); putInt(p + 4, n); putInt(p + 8, r); putShort(p + 12, 8); put(p + 15, t.toByte()); putInt(p + 16, d)
            }
            attr(0, 1, 2, 0x03, 2); attr(1, 3, -1, 0x10, versionCode); attr(2, 4, 5, 0x03, 5)
        }
        val endElem = ByteArray(24)
        ByteBuffer.wrap(endElem).order(ByteOrder.LITTLE_ENDIAN).apply {
            putShort(0, 0x0103); putShort(2, 16); putInt(4, 24); putInt(8, 1); putInt(12, -1); putInt(16, -1); putInt(20, 0)
        }
        val out = ByteArray(8 + pool.size + startElem.size + endElem.size)
        ByteBuffer.wrap(out).order(ByteOrder.LITTLE_ENDIAN).apply {
            putShort(0, 0x0003); putShort(2, 8); putInt(4, out.size)
        }
        System.arraycopy(pool, 0, out, 8, pool.size)
        System.arraycopy(startElem, 0, out, 8 + pool.size, startElem.size)
        System.arraycopy(endElem, 0, out, 8 + pool.size + startElem.size, endElem.size)
        return out
    }

    private fun synthApk(name: String, versionCode: Int, includeCnOnly: Boolean): File {
        fun methodWithStrings(owner: String, mName: String, vararg ss: String): ImmutableMethod {
            val impl = MutableMethodImplementation(2).apply {
                for (s in ss) addInstruction(BuilderInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference(s)))
                addInstruction(BuilderInstruction10x(Opcode.RETURN_VOID))
            }
            return ImmutableMethod(owner, mName, emptyList(), "V", AccessFlags.PUBLIC.value, null, null, ImmutableMethodImplementation.of(impl))
        }
        val classes = mutableListOf(
            ImmutableClassDef(
                "Lcom/demo/Guard;", AccessFlags.PUBLIC.value, "Ljava/lang/Object;", emptyList(), null, null, emptyList(),
                listOf(methodWithStrings("Lcom/demo/Guard;", "check", "guard_anchor", "shared_anchor")),
            ),
            ImmutableClassDef(
                "Lcom/demo/Other;", AccessFlags.PUBLIC.value, "Ljava/lang/Object;", emptyList(), null, null, emptyList(),
                listOf(methodWithStrings("Lcom/demo/Other;", "run", "other_anchor")),
            ),
        )
        if (includeCnOnly) {
            classes += ImmutableClassDef("Lcom/demo/CnFeature;", AccessFlags.PUBLIC.value, "Ljava/lang/Object;", emptyList(), null, null, emptyList(), emptyList())
        }
        val pool = DexPool(Opcodes.getDefault())
        classes.forEach(pool::internClass)
        val store = MemoryDataStore()
        pool.writeTo(store)
        val dex = store.data.copyOf(store.size)

        return temp.newFile(name).also { f ->
            ZipOutputStream(f.outputStream()).use { z ->
                z.putNextEntry(ZipEntry("AndroidManifest.xml")); z.write(manifestXml("com.demo.app", versionCode, "1.$versionCode")); z.closeEntry()
                z.putNextEntry(ZipEntry("classes.dex")); z.write(dex); z.closeEntry()
            }
        }
    }

    @Test
    fun `audit cli passes clean multi-channel run, blocks collisions, and registers in MCP`() {
        assertTrue("audit" in Mcp.toolNames)

        val cnApk = synthApk("cn.apk", 3220, includeCnOnly = true)
        val playApk = synthApk("play.apk", 3200, includeCnOnly = false)

        val guard = MethodSymbol("antiDetect.guard", MethodQuery(shape = MethodShape(strings = listOf("guard_anchor"))))
        val guardAlias = AliasSymbol("feat.guardAlias", guard)
        val other = MethodSymbol("feat.other", MethodQuery(shape = MethodShape(strings = listOf("other_anchor"))))
        val cnOnly = ClassSymbol("cn.only", ClassQuery(name = "com.demo.CnFeature")).absentInChannels("play")

        val cleanSpec = temp.newFile("clean.yaml").apply {
            writeText(Spec("com.demo.app", Catalog(listOf(guard, guardAlias, other, cnOnly))).toYaml())
        }
        val outDir = temp.newFolder("audit-clean-out")
        val code = run(
            listOf(
                "audit",
                "--spec=${cleanSpec.path}",
                "--apk=${cnApk.path}",
                "--apk=${playApk.path}",
                "--channel=${cnApk.path}=cn",
                "--channel=${playApk.path}=play",
                "--critical=antiDetect.",
                "--min-coverage=100",
                "--out=${outDir.path}",
            ),
        )
        assertEquals(0, code)
        val jsonFile = File(outDir, "audit-report.json")
        val mdFile = File(outDir, "audit-report.md")
        assertTrue(jsonFile.isFile)
        assertTrue(mdFile.isFile)
        val report = Json.decodeFromString(AuditReport.serializer(), jsonFile.readText())
        assertTrue(report.passed)
        assertEquals(2, report.builds.size)
        assertEquals(0, report.totalCollisions)
        assertTrue(report.builds.all { it.fourStateConserved && it.verdict == AuditVerdict.SAFE_UPGRADE })
        assertEquals(1, report.builds.first { it.channel == "play" }.absent)

        // 构造含跨组隐式碰撞的 spec -> audit 必须以退出码 3 阻断！
        val colliding = MethodSymbol("feat.collideGuard", MethodQuery(shape = MethodShape(strings = listOf("shared_anchor"))))
        val badSpec = temp.newFile("collide.yaml").apply {
            writeText(Spec("com.demo.app", Catalog(listOf(guard, colliding))).toYaml())
        }
        val badOut = temp.newFolder("audit-bad-out")
        val badCode = run(listOf("audit", "--spec", badSpec.path, "--apk", cnApk.path, "--out", badOut.path))
        assertEquals(3, badCode)
        val badReport = Json.decodeFromString(AuditReport.serializer(), File(badOut, "audit-report.json").readText())
        assertFalse(badReport.passed)
        assertEquals(1, badReport.totalCollisions)
        assertEquals(AuditVerdict.HOLD_UPGRADE, badReport.builds.single().verdict)
    }
}
