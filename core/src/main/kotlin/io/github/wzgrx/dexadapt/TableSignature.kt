package io.github.wzgrx.dexadapt

import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.PublicKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import java.util.concurrent.CancellationException

/**
 * 共享适配表的签名（ECDSA P-256 + SHA-256；所有 Android 版本和 JDK 都自带，不用另带密码库）。
 * 开发者（CI）用私钥给生成的表签名，模块里只放公钥；下载来的表签名对不上一律不用。
 * 密钥写成 Base64：私钥 PKCS#8，公钥 X.509（SubjectPublicKeyInfo）。
 * 内置零外部依赖 RFC 4648 Base64 编解码，兼容 Android API 24–25 避免依赖 `java.util.Base64`。
 */
object TableSignature {
    private const val ALGORITHM = "SHA256withECDSA"
    private val B64_ENCODE = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".toCharArray()
    private val B64_DECODE = IntArray(128) { -1 }.apply {
        B64_ENCODE.forEachIndexed { idx, ch -> this[ch.code] = idx }
    }

    data class KeyPair(val privateKey: String, val publicKey: String)

    fun generate(): KeyPair {
        val g = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }
        val kp = g.generateKeyPair()
        return KeyPair(b64(kp.private.encoded), b64(kp.public.encoded))
    }

    /** 给 [content]（表文件的原始字节）签名，返回 Base64。 */
    fun sign(content: ByteArray, privateKey: String): String {
        val s = Signature.getInstance(ALGORITHM).apply { initSign(private(privateKey)); update(content) }
        return b64(s.sign())
    }

    /** [signature] 是不是 [publicKey] 对应的私钥给 [content] 签的。格式不对也返回 false。 */
    fun verify(content: ByteArray, signature: String, publicKey: String): Boolean = try {
        val s = Signature.getInstance(ALGORITHM).apply { initVerify(public(publicKey)); update(content) }
        s.verify(decodeB64(signature.trim()))
    } catch (e: CancellationException) {
        throw e
    } catch (_: Exception) {
        false
    }

    private fun private(key: String): PrivateKey = KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(decodeB64(key.trim())))
    private fun public(key: String): PublicKey = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(decodeB64(key.trim())))

    private fun b64(bytes: ByteArray): String {
        if (bytes.isEmpty()) return ""
        val out = CharArray(((bytes.size + 2) / 3) * 4)
        var oi = 0
        var i = 0
        while (i < bytes.size) {
            val b0 = bytes[i++].toInt() and 0xff
            val has1 = i < bytes.size
            val b1 = if (has1) bytes[i++].toInt() and 0xff else 0
            val has2 = i < bytes.size
            val b2 = if (has2) bytes[i++].toInt() and 0xff else 0
            out[oi++] = B64_ENCODE[b0 ushr 2]
            out[oi++] = B64_ENCODE[((b0 and 0x03) shl 4) or (b1 ushr 4)]
            out[oi++] = if (has1) B64_ENCODE[((b1 and 0x0f) shl 2) or (b2 ushr 6)] else '='
            out[oi++] = if (has2) B64_ENCODE[b2 and 0x3f] else '='
        }
        return String(out)
    }

    private fun decodeB64(input: String): ByteArray {
        if (input.isEmpty()) return ByteArray(0)
        val len = input.length
        require(len % 4 != 1) { "非法 Base64 长度: $len" }
        var padding = 0
        if (input[len - 1] == '=') {
            padding++
            if (len >= 2 && input[len - 2] == '=') padding++
        }
        if (padding > 0) require(len % 4 == 0) { "非法 Base64 填充长度: $len" }
        val nonPad = len - padding
        val fullGroups = nonPad / 4
        val rem = nonPad % 4
        val outSize = fullGroups * 3 + when (rem) {
            0 -> 0
            2 -> 1
            3 -> 2
            else -> throw IllegalArgumentException("非法 Base64 尾部长度: $rem")
        }
        val out = ByteArray(outSize)
        var oi = 0
        var i = 0
        fun sextet(idx: Int): Int {
            val ch = input[idx].code
            val v = if (ch < B64_DECODE.size) B64_DECODE[ch] else -1
            require(v >= 0) { "非法 Base64 字符: ${input[idx]}" }
            return v
        }
        repeat(fullGroups) {
            val c0 = sextet(i++)
            val c1 = sextet(i++)
            val c2 = sextet(i++)
            val c3 = sextet(i++)
            val triple = (c0 shl 18) or (c1 shl 12) or (c2 shl 6) or c3
            out[oi++] = (triple ushr 16).toByte()
            out[oi++] = (triple ushr 8).toByte()
            out[oi++] = triple.toByte()
        }
        when (rem) {
            2 -> {
                val c0 = sextet(i++)
                val c1 = sextet(i)
                out[oi] = ((c0 shl 2) or (c1 ushr 4)).toByte()
            }
            3 -> {
                val c0 = sextet(i++)
                val c1 = sextet(i++)
                val c2 = sextet(i)
                out[oi++] = ((c0 shl 2) or (c1 ushr 4)).toByte()
                out[oi] = (((c1 and 0x0f) shl 4) or (c2 ushr 2)).toByte()
            }
        }
        return out
    }
}
