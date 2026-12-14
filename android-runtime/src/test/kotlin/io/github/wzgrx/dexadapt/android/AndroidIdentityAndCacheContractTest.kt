package io.github.wzgrx.dexadapt.android

import io.github.wzgrx.dexadapt.Resolved
import io.github.wzgrx.dexadapt.SymbolTable
import io.github.wzgrx.dexadapt.runtime.HostCodeIdentity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.ConcurrentHashMap

/**
 * DA-02 `:android-runtime` 侧身份与远程文件通道隔离契约测试：
 * 验证 `RemoteFileTableChannel` 的同 `versionCode` 多渠道隔离、分阶段半成品拒收、规则变更失效与等价跳过写入。
 */
class AndroidIdentityAndCacheContractTest {
    private class InMemoryBackend : RemoteFileTableChannel.Backend {
        val files = ConcurrentHashMap<String, String>()
        var writes = 0

        override fun listFiles(): List<String> = files.keys.sorted()
        override fun readText(name: String): String? = files[name]
        override fun writeText(name: String, text: String): Boolean {
            writes++
            files[name] = text
            return true
        }
        override fun delete(name: String): Boolean = files.remove(name) != null
    }

    @Test
    fun `RemoteFileTableChannel 同 versionCode 多渠道互不串表且拒绝分阶段半成品冷启读取`() {
        val backend = InMemoryBackend()
        val channel = RemoteFileTableChannel(backend)
        val cnId = HostCodeIdentity("com.example.app", 500L, "1".repeat(64))
        val playId = HostCodeIdentity("com.example.app", 500L, "2".repeat(64))

        val cnTable = SymbolTable(
            versionCode = 500L,
            dexSha256 = cnId.dexSha256,
            packageName = cnId.packageName,
            catalog = "cat-v1",
            entries = mapOf("a" to Resolved.Class("com.example.CnA")),
            staged = false,
            partial = false,
            generatedAt = 100L,
            seconds = 2L,
        )
        val playTable = SymbolTable(
            versionCode = 500L,
            dexSha256 = playId.dexSha256,
            packageName = playId.packageName,
            catalog = "cat-v1",
            entries = mapOf("a" to Resolved.Class("com.example.PlayA")),
            staged = false,
            partial = false,
        )

        val rCn = channel.syncTable(cnId, cnTable, channel = "国内版")
        val rPlay = channel.syncTable(playId, playTable, channel = "play")
        assertTrue(rCn.written)
        assertTrue(rPlay.written)

        // 仅耗时与时间戳变化 -> 跳过冗余写入
        val rCnDup = channel.syncTable(cnId, cnTable.copy(generatedAt = 999L, seconds = 99L), channel = "国内版")
        assertFalse(rCnDup.written)
        assertTrue(rCnDup.skippedEquivalent)

        // 渠道隔离读取
        assertEquals(Resolved.Class("com.example.CnA"), channel.readVerifiedTable(cnId, "cat-v1", channel = "国内版")?.entries?.get("a"))
        assertEquals(Resolved.Class("com.example.PlayA"), channel.readVerifiedTable(playId, "cat-v1", channel = "play")?.entries?.get("a"))
        // 规则指纹变化拒绝复用
        assertNull(channel.readVerifiedTable(cnId, "cat-v2", channel = "国内版"))
        // 同版本号换 DEX 字节拒绝复用
        val alteredCn = HostCodeIdentity("com.example.app", 500L, "9".repeat(64))
        assertNull(channel.readVerifiedTable(alteredCn, "cat-v1", channel = "国内版"))

        // 分阶段半成品表默认冷启拒绝，仅显式 allowStagedPartial=true 可见
        val stagedTable = cnTable.copy(staged = true, partial = true, recoveryToken = "tok-stage")
        val rStage = channel.syncTable(cnId, stagedTable, channel = "staged-ch")
        assertTrue(rStage.written)
        assertNull(channel.readVerifiedTable(cnId, "cat-v1", channel = "staged-ch", allowStagedPartial = false))
        assertNotNull(channel.readVerifiedTable(cnId, "cat-v1", channel = "staged-ch", allowStagedPartial = true))
    }
}
