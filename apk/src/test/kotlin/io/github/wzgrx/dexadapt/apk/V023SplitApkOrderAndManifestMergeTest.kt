package io.github.wzgrx.dexadapt.apk

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class V023SplitApkOrderAndManifestMergeTest {
    @get:Rule
    val temp = TemporaryFolder()

    @Test
    fun `ApkSet identifies true base apk without split attribute in xapk and ApkInspector merges split manifests`() {
        // Alphabetically earlier feature split with classes.dex + <manifest split="ad_dynamic">
        val featureSplit = createSplitOrBaseApk(
            target = File(temp.root, "ad_dynamic.apk"),
            pkg = "com.xingin.xhs",
            versionCode = 9602904,
            versionName = "9.60.2",
            splitName = "ad_dynamic",
            appClass = null,
            permission = "android.permission.VIBRATE",
            activityName = ".ad.DynamicAdActivity",
        )
        // Standard XAPK base named <packageName>.apk (sorts AFTER ad_dynamic.apk!) without split attribute
        val realBase = createSplitOrBaseApk(
            target = File(temp.root, "com.xingin.xhs.apk"),
            pkg = "com.xingin.xhs",
            versionCode = 9602904,
            versionName = "9.60.2",
            splitName = null,
            appClass = ".app.XhsApplication",
            permission = "android.permission.INTERNET",
            activityName = ".index.MainActivity",
        )

        assertEquals("ad_dynamic", ApkLiteInspector.readSplitName(featureSplit))
        assertFalse(ApkLiteInspector.isBaseApk(featureSplit))
        assertEquals(null, ApkLiteInspector.readSplitName(realBase))
        assertTrue(ApkLiteInspector.isBaseApk(realBase))

        val xapk = File(temp.root, "xhs-play.xapk")
        ZipOutputStream(xapk.outputStream()).use { z ->
            z.putNextEntry(ZipEntry("ad_dynamic.apk"))
            z.write(featureSplit.readBytes())
            z.closeEntry()
            z.putNextEntry(ZipEntry("com.xingin.xhs.apk"))
            z.write(realBase.readBytes())
            z.closeEntry()
        }

        val set = ApkSet.open(xapk, workDir = temp.newFolder("extract"))
        assertEquals("com.xingin.xhs.apk", set.base.name)
        assertEquals(listOf("com.xingin.xhs.apk", "ad_dynamic.apk"), set.files.map { it.name })

        val info = ApkInspector.inspect(set)
        assertEquals("com.xingin.xhs", info.packageName)
        assertEquals("com.xingin.xhs.app.XhsApplication", info.manifest.applicationClass)
        assertEquals(
            listOf("android.permission.INTERNET", "android.permission.VIBRATE"),
            info.manifest.usesPermissions,
        )
        assertEquals(
            listOf("com.xingin.xhs.index.MainActivity", "com.xingin.xhs.ad.DynamicAdActivity"),
            info.manifest.components.map { it.name },
        )
        assertEquals(listOf("classes.dex"), info.dex.map { it.name })
        assertEquals(listOf("ad_dynamic.apk!classes.dex"), info.splitDex.map { it.name })
    }

    private fun createSplitOrBaseApk(
        target: File,
        pkg: String,
        versionCode: Int,
        versionName: String,
        splitName: String?,
        appClass: String?,
        permission: String,
        activityName: String,
    ): File {
        val manifestBytes = buildAxml(
            pkg = pkg,
            versionCode = versionCode,
            versionName = versionName,
            splitName = splitName,
            appClass = appClass,
            permission = permission,
            activityName = activityName,
        )
        ZipOutputStream(target.outputStream()).use { z ->
            z.putNextEntry(ZipEntry("AndroidManifest.xml"))
            z.write(manifestBytes)
            z.closeEntry()
            z.putNextEntry(ZipEntry("classes.dex"))
            z.write("dex\n035\u0000".toByteArray(Charsets.US_ASCII) + ByteArray(104))
            z.closeEntry()
        }
        return target
    }

    private fun buildAxml(
        pkg: String,
        versionCode: Int,
        versionName: String,
        splitName: String?,
        appClass: String?,
        permission: String,
        activityName: String,
    ): ByteArray {
        val poolStrings = ArrayList<String>()
        fun sid(s: String): Int {
            val idx = poolStrings.indexOf(s)
            if (idx >= 0) return idx
            poolStrings += s
            return poolStrings.lastIndex
        }

        val sManifest = sid("manifest")
        val sPackage = sid("package")
        val sPkgVal = sid(pkg)
        val sVersionCode = sid("versionCode")
        val sVersionName = sid("versionName")
        val sVerNameVal = sid(versionName)
        val sSplit = if (splitName != null) sid("split") else -1
        val sSplitVal = if (splitName != null) sid(splitName) else -1
        val sUsesPerm = sid("uses-permission")
        val sName = sid("name")
        val sPermVal = sid(permission)
        val sApplication = sid("application")
        val sAppVal = if (appClass != null) sid(appClass) else -1
        val sActivity = sid("activity")
        val sActVal = sid(activityName)

        val strData = ByteArrayOutputStream()
        val offsets = IntArray(poolStrings.size)
        poolStrings.forEachIndexed { idx, s ->
            offsets[idx] = strData.size()
            val utf8 = s.toByteArray(Charsets.UTF_8)
            strData.write(s.length)
            strData.write(utf8.size)
            strData.write(utf8)
            strData.write(0)
        }
        while (strData.size() % 4 != 0) strData.write(0)
        val stringsStart = 28 + poolStrings.size * 4
        val poolSize = stringsStart + strData.size()
        val pool = ByteArray(poolSize)
        ByteBuffer.wrap(pool).order(ByteOrder.LITTLE_ENDIAN).apply {
            putShort(0, 0x0001)
            putShort(2, 28)
            putInt(4, poolSize)
            putInt(8, poolStrings.size)
            putInt(16, 1 shl 8)
            putInt(20, stringsStart)
            offsets.forEachIndexed { i, off -> putInt(28 + i * 4, off) }
        }
        System.arraycopy(strData.toByteArray(), 0, pool, stringsStart, strData.size())

        val body = ByteArrayOutputStream()
        fun writeStart(line: Int, elemNameIdx: Int, attrs: List<Triple<Int, Int, Pair<Int, Int>>>) {
            val chunk = ByteArray(16 + 20 + attrs.size * 20)
            ByteBuffer.wrap(chunk).order(ByteOrder.LITTLE_ENDIAN).apply {
                putShort(0, 0x0102)
                putShort(2, 16)
                putInt(4, chunk.size)
                putInt(8, line)
                putInt(12, -1)
                putInt(16, -1)
                putInt(20, elemNameIdx)
                putShort(24, 20)
                putShort(26, 20)
                putShort(28, attrs.size.toShort())
                attrs.forEachIndexed { i, (attrName, rawStr, typeAndData) ->
                    val p = 36 + i * 20
                    putInt(p, -1)
                    putInt(p + 4, attrName)
                    putInt(p + 8, rawStr)
                    putShort(p + 12, 8)
                    put(p + 15, typeAndData.first.toByte())
                    putInt(p + 16, typeAndData.second)
                }
            }
            body.write(chunk)
        }

        fun writeEnd(line: Int, elemNameIdx: Int) {
            val chunk = ByteArray(24)
            ByteBuffer.wrap(chunk).order(ByteOrder.LITTLE_ENDIAN).apply {
                putShort(0, 0x0103)
                putShort(2, 16)
                putInt(4, 24)
                putInt(8, line)
                putInt(12, -1)
                putInt(16, -1)
                putInt(20, elemNameIdx)
            }
            body.write(chunk)
        }

        val manifestAttrs = mutableListOf(
            Triple(sPackage, sPkgVal, 0x03 to sPkgVal),
            Triple(sVersionCode, -1, 0x10 to versionCode),
            Triple(sVersionName, sVerNameVal, 0x03 to sVerNameVal),
        )
        if (splitName != null) {
            manifestAttrs += Triple(sSplit, sSplitVal, 0x03 to sSplitVal)
        }
        writeStart(1, sManifest, manifestAttrs)
        writeStart(2, sUsesPerm, listOf(Triple(sName, sPermVal, 0x03 to sPermVal)))
        writeEnd(2, sUsesPerm)
        val appAttrs = if (appClass != null) listOf(Triple(sName, sAppVal, 0x03 to sAppVal)) else emptyList()
        writeStart(3, sApplication, appAttrs)
        writeStart(4, sActivity, listOf(Triple(sName, sActVal, 0x03 to sActVal)))
        writeEnd(4, sActivity)
        writeEnd(5, sApplication)
        writeEnd(6, sManifest)

        val bodyBytes = body.toByteArray()
        val out = ByteArray(8 + pool.size + bodyBytes.size)
        ByteBuffer.wrap(out).order(ByteOrder.LITTLE_ENDIAN).apply {
            putShort(0, 0x0003)
            putShort(2, 8)
            putInt(4, out.size)
        }
        System.arraycopy(pool, 0, out, 8, pool.size)
        System.arraycopy(bodyBytes, 0, out, 8 + pool.size, bodyBytes.size)
        return out
    }
}
