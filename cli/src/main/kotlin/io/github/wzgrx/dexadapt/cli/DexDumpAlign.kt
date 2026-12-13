package io.github.wzgrx.dexadapt.cli

import io.github.wzgrx.dexadapt.io.AtomicFiles
import kotlinx.serialization.Serializable
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.util.zip.Adler32

/**
 * 运行态内存 Dump DEX 的 4 字节尾对齐修复工具（承接加固壳运行时脱壳 DEX 无法直接被 dexlib2/jadx 读取的痛点）：
 * - 校验 DEX Header 魔数（`dex\n035\0`..`dex\n041\0`）与最小头部长度（112 字节）；
 * - 核对并修复尾部的 4 字节对齐（按需补零填充至 4 字节边界或按 header `file_size` 裁剪多余尾填充）；
 * - 更新 header `file_size`（偏移 32）、可选重算 SHA-1 签名（偏移 12..31）与 Adler-32 校验和（偏移 8..11）。
 */
object DexDumpAlign {
    private const val DEX_HEADER_SIZE = 112
    private const val FILE_SIZE_OFFSET = 32
    private const val SIGNATURE_OFFSET = 12
    private const val CHECKSUM_OFFSET = 8

    @Serializable
    data class AlignResult(
        val originalSize: Int,
        val headerFileSizeBefore: Int,
        val alignedSize: Int,
        val paddedBytes: Int,
        val trimmedBytes: Int,
        val checksumUpdated: Boolean,
        val dexVersion: String,
    )

    /** 校验字节数组是否以合法 DEX 魔数开头，返回 3 位版本号（如 `"035"`、`"039"`）；非法返回 null。 */
    fun dexVersion(bytes: ByteArray): String? {
        if (bytes.size < DEX_HEADER_SIZE) return null
        if (bytes[0] != 'd'.code.toByte() || bytes[1] != 'e'.code.toByte() ||
            bytes[2] != 'x'.code.toByte() || bytes[3] != '\n'.code.toByte() ||
            bytes[7] != 0.toByte()
        ) return null
        val ver = String(bytes, 4, 3, Charsets.US_ASCII)
        return ver.takeIf { it.all(Char::isDigit) }
    }

    /**
     * 对运行态 Dump 得到的 DEX 字节数组执行 4 字节尾对齐与头部修复，返回 `(对齐后字节, 报告)`。
     * - 当输入字节长度不是 4 的倍数时，自动在末尾补 `0x00` 对齐至 4 字节边界；
     * - 当 header 声称的 `file_size` 合理（位于 `DEX_HEADER_SIZE..bytes.size`）且末尾存在未对齐多余尾字节时，
     *   对齐至 `ceil4(effectiveSize)` 并同步修正 header `file_size`；
     * - [recomputeChecksums] 为 true 时同步重算 DEX SHA-1 签名与 Adler-32 校验和。
     */
    fun alignBytes(raw: ByteArray, recomputeChecksums: Boolean = true): Pair<ByteArray, AlignResult> {
        val version = dexVersion(raw) ?: throw IllegalArgumentException("输入文件不是合法的 DEX 头部（缺少 dex\\nNNN\\0 魔数或不足 112 字节）")
        val hdr = ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN)
        val headerSizeBefore = hdr.getInt(FILE_SIZE_OFFSET)

        val effectiveEnd = when {
            headerSizeBefore in DEX_HEADER_SIZE..raw.size && headerSizeBefore % 4 == 0 -> headerSizeBefore
            headerSizeBefore in DEX_HEADER_SIZE..raw.size -> headerSizeBefore
            else -> raw.size
        }
        val alignedSize = (effectiveEnd + 3) and 3.inv()
        val padded = (alignedSize - raw.size).coerceAtLeast(0)
        val trimmed = (raw.size - alignedSize).coerceAtLeast(0)

        val out = ByteArray(alignedSize)
        val copyLen = minOf(raw.size, alignedSize)
        System.arraycopy(raw, 0, out, 0, copyLen)

        val outBuf = ByteBuffer.wrap(out).order(ByteOrder.LITTLE_ENDIAN)
        val sizeChanged = headerSizeBefore != alignedSize
        if (sizeChanged) {
            outBuf.putInt(FILE_SIZE_OFFSET, alignedSize)
        }
        val shouldHash = recomputeChecksums && (sizeChanged || padded > 0 || trimmed > 0 || !verifyChecksum(out))
        if (shouldHash) {
            val sha1 = MessageDigest.getInstance("SHA-1")
            sha1.update(out, FILE_SIZE_OFFSET, out.size - FILE_SIZE_OFFSET)
            System.arraycopy(sha1.digest(), 0, out, SIGNATURE_OFFSET, 20)

            val adler = Adler32()
            adler.update(out, SIGNATURE_OFFSET, out.size - SIGNATURE_OFFSET)
            outBuf.putInt(CHECKSUM_OFFSET, adler.value.toInt())
        }

        return out to AlignResult(
            originalSize = raw.size,
            headerFileSizeBefore = headerSizeBefore,
            alignedSize = alignedSize,
            paddedBytes = padded,
            trimmedBytes = trimmed,
            checksumUpdated = shouldHash,
            dexVersion = version,
        )
    }

    /** 原子修复磁盘上的运行态 Dump DEX 文件并写出到 [output]（默认原地原子覆盖）。 */
    fun alignFile(input: File, output: File = input, recomputeChecksums: Boolean = true): AlignResult {
        val (aligned, result) = alignBytes(input.readBytes(), recomputeChecksums)
        AtomicFiles.writeBytes(output, aligned, fsync = true)
        return result
    }

    private fun verifyChecksum(dex: ByteArray): Boolean {
        val buf = ByteBuffer.wrap(dex).order(ByteOrder.LITTLE_ENDIAN)
        val expected = buf.getInt(CHECKSUM_OFFSET)
        val adler = Adler32()
        adler.update(dex, SIGNATURE_OFFSET, dex.size - SIGNATURE_OFFSET)
        return adler.value.toInt() == expected
    }
}
