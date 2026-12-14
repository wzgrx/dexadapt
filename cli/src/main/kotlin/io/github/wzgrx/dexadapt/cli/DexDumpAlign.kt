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
 * - 白名单校验标准 112 字节 DEX Header 魔数（`035` / `037` / `038` / `039` / `040`），明确拒绝未实现容器感知的 `041`；
 * - 拒绝盲信过期 `file_size` 截断有效非零尾部数据：仅当尾部全为 `0x00` 填充、或前缀 `0..file_size` 同时通过 SHA-1 与 Adler-32 校验、
 *   或显式指定 [trimToHeader] 时才按 `file_size` 裁剪，否则默认按实际文件长度向上补零对齐至 4 字节边界；
 * - 同步重算 DEX SHA-1 签名（偏移 12..31）与 Adler-32 校验和（偏移 8..11），并校验两者一致才跳过重算。
 */
object DexDumpAlign {
    private const val DEX_HEADER_SIZE = 112
    private const val FILE_SIZE_OFFSET = 32
    private const val SIGNATURE_OFFSET = 12
    private const val SIGNATURE_LENGTH = 20
    private const val CHECKSUM_OFFSET = 8
    private const val MAX_DEX_BYTES = 256L * 1024L * 1024L
    private val SUPPORTED_STANDARD_VERSIONS = setOf("035", "037", "038", "039", "040")
    private const val CONTAINER_DEX_VERSION = "041"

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

    /** 校验字节数组是否以合法已知 DEX 魔数开头，返回 3 位版本号（`035`/`037`/`038`/`039`/`040`/`041`）；非法或未知版本返回 null。 */
    fun dexVersion(bytes: ByteArray): String? {
        if (bytes.size < DEX_HEADER_SIZE) return null
        if (bytes[0] != 'd'.code.toByte() || bytes[1] != 'e'.code.toByte() ||
            bytes[2] != 'x'.code.toByte() || bytes[3] != '\n'.code.toByte() ||
            bytes[7] != 0.toByte()
        ) return null
        val ver = String(bytes, 4, 3, Charsets.US_ASCII)
        return ver.takeIf { it in SUPPORTED_STANDARD_VERSIONS || it == CONTAINER_DEX_VERSION }
    }

    /** 兼容 v0.17.0 双参签名与 Kotlin `$default` 桥接（默认不强制按过期头部裁剪非零尾部）。 */
    @JvmOverloads
    fun alignBytes(
        raw: ByteArray,
        recomputeChecksums: Boolean = true,
    ): Pair<ByteArray, AlignResult> = alignBytes(raw, recomputeChecksums, trimToHeader = false)

    /**
     * 对运行态 Dump 得到的 DEX 字节数组执行 4 字节尾对齐与头部修复，返回 `(对齐后字节, 报告)`。
     * - 仅当 `header.file_size` 位于 `112 until raw.size` 且满足下列任一条件时按头部尺寸裁剪：
     *   1. 尾部多余字节全为 `0x00` 填充；
     *   2. 前缀 `raw[0 until header.file_size]` 同时通过头部 SHA-1 与 Adler-32 校验（确认为完整 DEX 后的脏尾）；
     *   3. 调用方显式指定 [trimToHeader] = `true`；
     *   否则保留全部 [raw] 数据并向上补零至 4 字节对齐，杜绝过期头部裁毁有效 DEX 内容；
     * - [recomputeChecksums] 为 true 时同时校验 SHA-1 与 Adler-32，任一失效即重算。
     */
    fun alignBytes(
        raw: ByteArray,
        recomputeChecksums: Boolean = true,
        trimToHeader: Boolean,
    ): Pair<ByteArray, AlignResult> {
        val version = dexVersion(raw)
            ?: throw IllegalArgumentException("输入文件不是支持的 DEX 头部（需满足 dex\\nNNN\\0 魔数且版本属于 ${SUPPORTED_STANDARD_VERSIONS.joinToString()}，长度 >= 112 字节）")
        if (version == CONTAINER_DEX_VERSION) {
            throw IllegalArgumentException("暂不支持 DEX 041 容器格式自动对齐，避免破坏扩展头与多 DEX 容器布局")
        }
        val hdr = ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN)
        val headerSizeBefore = hdr.getInt(FILE_SIZE_OFFSET)

        val effectiveEnd = if (headerSizeBefore in DEX_HEADER_SIZE until raw.size) {
            val trailingAllZero = (headerSizeBefore until raw.size).all { raw[it] == 0.toByte() }
            val verifiedPrefix = !trailingAllZero && verifyChecksums(raw, headerSizeBefore)
            if (trimToHeader || trailingAllZero || verifiedPrefix) {
                headerSizeBefore
            } else {
                raw.size
            }
        } else {
            raw.size
        }
        val alignedSize = (effectiveEnd + 3) and 3.inv()
        require(alignedSize >= DEX_HEADER_SIZE) { "对齐后 DEX 尺寸溢出或非法：$alignedSize" }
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
        val shouldHash = recomputeChecksums && (sizeChanged || padded > 0 || trimmed > 0 || !verifyChecksums(out, out.size))
        if (shouldHash) {
            val sha1 = MessageDigest.getInstance("SHA-1")
            sha1.update(out, FILE_SIZE_OFFSET, out.size - FILE_SIZE_OFFSET)
            System.arraycopy(sha1.digest(), 0, out, SIGNATURE_OFFSET, SIGNATURE_LENGTH)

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

    /** 兼容 v0.17.0 三参签名与 Kotlin `$default` 桥接（默认原地原子覆盖，施加 256 MiB 上限）。 */
    @JvmOverloads
    fun alignFile(
        input: File,
        output: File = input,
        recomputeChecksums: Boolean = true,
    ): AlignResult = alignFile(input, output, recomputeChecksums, trimToHeader = false)

    /** 原子修复磁盘上的运行态 Dump DEX 文件并写出到 [output]（默认原地原子覆盖，施加 256 MiB 上限）。 */
    fun alignFile(
        input: File,
        output: File = input,
        recomputeChecksums: Boolean = true,
        trimToHeader: Boolean,
    ): AlignResult {
        require(input.isFile) { "输入 DEX 文件不存在：${input.path}" }
        val fileLen = input.length()
        require(fileLen in DEX_HEADER_SIZE.toLong()..MAX_DEX_BYTES) {
            "输入 DEX 文件大小超出允许范围（${DEX_HEADER_SIZE}B..${MAX_DEX_BYTES}B）：${input.path} ($fileLen B)"
        }
        val (aligned, result) = alignBytes(input.readBytes(), recomputeChecksums, trimToHeader)
        AtomicFiles.writeBytes(output, aligned, fsync = true)
        return result
    }

    /** 同时校验 DEX 头部 SHA-1（12..31）与 Adler-32（8..11）对 `0 until length` 的完整性。 */
    private fun verifyChecksums(dex: ByteArray, length: Int): Boolean {
        if (length < DEX_HEADER_SIZE || length > dex.size) return false
        val sha1 = MessageDigest.getInstance("SHA-1")
        sha1.update(dex, FILE_SIZE_OFFSET, length - FILE_SIZE_OFFSET)
        val expectedSha1 = sha1.digest()
        for (i in 0 until SIGNATURE_LENGTH) {
            if (dex[SIGNATURE_OFFSET + i] != expectedSha1[i]) return false
        }
        val buf = ByteBuffer.wrap(dex).order(ByteOrder.LITTLE_ENDIAN)
        val expectedAdler = buf.getInt(CHECKSUM_OFFSET)
        val adler = Adler32()
        adler.update(dex, SIGNATURE_OFFSET, length - SIGNATURE_OFFSET)
        return adler.value.toInt() == expectedAdler
    }
}
