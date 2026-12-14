package io.github.wzgrx.dexadapt.diff

import io.github.wzgrx.dexadapt.apk.ApkInfo
import io.github.wzgrx.dexadapt.apk.Manifest
import kotlinx.serialization.json.Json
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * `PackageDiff` 回归测试：覆盖双空签名不误判相同、签名三态、拆包 DEX/签名问题与旧版 JSON 反序列化兼容。
 */
class PackageDiffTest {
    private val json = Json { ignoreUnknownKeys = true }

    private fun sampleApk(
        versionCode: Long,
        versionName: String,
        signers: List<ApkInfo.Signer> = emptyList(),
        verified: Boolean = false,
        splitDex: List<ApkInfo.FileEntry> = emptyList(),
        splitConsistent: Boolean = true,
        splitErrors: List<String> = emptyList(),
    ): ApkInfo = ApkInfo(
        packageName = "com.demo.app",
        versionCode = versionCode,
        versionName = versionName,
        minSdk = 24,
        targetSdk = 35,
        compileSdk = 35,
        files = listOf(ApkInfo.FileEntry("base.apk", 1024L)),
        signers = signers,
        verified = verified,
        signatureSchemes = if (verified) listOf("v2") else emptyList(),
        sourceStamp = false,
        signatureFiles = emptyList(),
        manifest = Manifest(
            usesPermissions = listOf("android.permission.INTERNET"),
            permissions = emptyList(),
            components = emptyList(),
            metaData = emptyMap(),
            applicationClass = "com.demo.App",
            debuggable = false,
        ),
        dex = listOf(ApkInfo.FileEntry("classes.dex", 4096L)),
        extraDex = emptyList(),
        nativeLibs = emptyList(),
        otherFiles = 1,
        otherBytes = 100L,
        splitDex = splitDex,
        splitSignaturesConsistent = splitConsistent,
        splitSignatureErrors = splitErrors,
    )

    @Test
    fun `双空签名绝不误判为 sameSigner 且 signerStatus 为 UNKNOWN`() {
        val a = sampleApk(1L, "1.0.0", signers = emptyList(), verified = false)
        val b = sampleApk(2L, "1.1.0", signers = emptyList(), verified = false)
        val diff = PackageDiff.of(a, b)
        assertFalse("双空签名不得判定 sameSigner=true", diff.sameSigner)
        assertEquals(SignerStatus.UNKNOWN, diff.signerStatus)
        assertEquals(false, diff.verifiedOld)
        assertEquals(false, diff.verifiedNew)
    }

    @Test
    fun `双侧有证书时准确区分相同与不同签名`() {
        val certA = listOf(ApkInfo.Signer("CN=Prod", "aa".repeat(32)))
        val certB = listOf(ApkInfo.Signer("CN=Repack", "bb".repeat(32)))
        val same = PackageDiff.of(
            sampleApk(1L, "1.0", signers = certA, verified = true),
            sampleApk(2L, "2.0", signers = certA, verified = true),
        )
        assertTrue(same.sameSigner)
        assertEquals(SignerStatus.SAME, same.signerStatus)

        val different = PackageDiff.of(
            sampleApk(1L, "1.0", signers = certA, verified = true),
            sampleApk(2L, "2.0", signers = certB, verified = true),
        )
        assertFalse(different.sameSigner)
        assertEquals(SignerStatus.DIFFERENT, different.signerStatus)
    }

    @Test
    fun `记录拆分包 DEX 数量变化与拆分包签名异常`() {
        val oldApk = sampleApk(
            versionCode = 1L,
            versionName = "1.0",
            splitDex = listOf(ApkInfo.FileEntry("split_feat.apk!classes.dex", 1024L)),
            splitConsistent = true,
        )
        val newApk = sampleApk(
            versionCode = 2L,
            versionName = "2.0",
            splitDex = listOf(
                ApkInfo.FileEntry("split_feat.apk!classes.dex", 1024L),
                ApkInfo.FileEntry("split_feat.apk!classes2.dex", 2048L),
            ),
            splitConsistent = false,
            splitErrors = listOf("split_feat.apk: 签名证书与 base.apk 不一致"),
        )
        val diff = PackageDiff.of(oldApk, newApk)
        assertEquals(1, diff.splitDexOld)
        assertEquals(2, diff.splitDexNew)
        assertEquals(listOf("新版：split_feat.apk: 签名证书与 base.apk 不一致"), diff.splitSignatureIssues)
    }

    @Test
    fun `旧版缺少新增字段的 JSON 反序列化保持向后兼容`() {
        val legacyJson = """
            {
              "old": "com.demo 1.0 (1)",
              "new": "com.demo 2.0 (2)",
              "fields": {},
              "sameSigner": true,
              "signatureFiles": {},
              "files": {},
              "dexCount": {"first": 1, "second": 1},
              "dexBytes": {"first": 100, "second": 100},
              "extraDex": {},
              "nativeLibs": {},
              "usesPermissions": {},
              "permissions": {},
              "components": {},
              "deepLinks": {},
              "metaData": {}
            }
        """.trimIndent()
        val parsed = json.decodeFromString(PackageDiff.serializer(), legacyJson)
        assertTrue(parsed.sameSigner)
        assertEquals(SignerStatus.SAME, parsed.signerStatus)
        assertEquals(0, parsed.splitDexOld)
        assertEquals(0, parsed.splitDexNew)
        assertTrue(parsed.splitSignatureIssues.isEmpty())
    }
}
