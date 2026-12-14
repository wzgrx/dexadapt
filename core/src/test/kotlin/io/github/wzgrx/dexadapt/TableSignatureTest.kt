package io.github.wzgrx.dexadapt

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class TableSignatureTest {
    @Test
    fun `ecdsa sign and verify round-trip succeeds with pure-kotlin base64 and rejects tampering or malformed input`() {
        val pair = TableSignature.generate()
        val payload = "{\"versionCode\":100,\"entries\":{}}".toByteArray(Charsets.UTF_8)
        val sig = TableSignature.sign(payload, pair.privateKey)

        assertTrue("有效签名必须验证通过", TableSignature.verify(payload, sig, pair.publicKey))
        assertTrue("含换行/空白的 PEM 风格编码也应正常解码", TableSignature.verify(payload, "  $sig\n", " ${pair.publicKey}\r\n"))
        assertFalse("篡改内容后签名验证必须失败", TableSignature.verify(payload + byteArrayOf(0x20), sig, pair.publicKey))
        assertFalse("错误公钥验证必须失败", TableSignature.verify(payload, sig, TableSignature.generate().publicKey))
        assertFalse("畸形 Base64 签名返回 false 而非抛异常", TableSignature.verify(payload, "%%%not-base64%%%", pair.publicKey))
        assertFalse("截断 Base64 公钥返回 false", TableSignature.verify(payload, sig, "A"))
    }
}
