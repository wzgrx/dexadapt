package io.github.wzgrx.dexadapt.io

import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.nio.file.StandardOpenOption

/**
 * 受硬性字节预算约束的流式文件读取工具（DA20-13）：
 * - 拒绝符号链接与非普通文件；
 * - 读取前以文件长度做快速拒绝，读取中按流式字节计数器强制拦截（最多读取 `maxBytes + 1` 字节），
 *   即使文件在读取期间并发增长也不会造成 OOM 或返回被静默截断的半成品数据。
 */
object BoundedFileReads {
    /** 读取文件超过允许字节上限时抛出的明确 [IOException] 子类。 */
    class FileSizeLimitExceededException(
        val file: File,
        val maxBytes: Long,
    ) : IOException("文件超出允许读取上限（maxBytes=$maxBytes）：${file.name}")

    /** JVM 单一 ByteArray 可表示的安全长度上限。 */
    private const val MAX_ARRAY_BYTES: Long = (Int.MAX_VALUE - 8).toLong()

    /** 按严格上限 [maxBytes] 流式读取文件字节；超限抛出 [FileSizeLimitExceededException]。 */
    fun readBytes(file: File, maxBytes: Long): ByteArray {
        require(maxBytes >= 0L) { "maxBytes 不能为负：$maxBytes" }
        val path = file.toPath()
        if (Files.isSymbolicLink(path)) {
            throw IOException("拒绝读取符号链接文件：${file.name}")
        }
        if (!Files.isRegularFile(path)) {
            throw IOException("目标不是普通文件：${file.name}")
        }
        val effectiveMax = minOf(maxBytes, MAX_ARRAY_BYTES)
        val initialSize = Files.size(path)
        if (initialSize > effectiveMax) {
            throw FileSizeLimitExceededException(file, maxBytes)
        }
        val bufferSize = minOf(effectiveMax, 8192L).toInt().coerceAtLeast(1)
        val initialCap = minOf(initialSize, 65_536L).toInt().coerceAtLeast(0)
        val out = ByteArrayOutputStream(initialCap)
        val buf = ByteArray(bufferSize)
        var total = 0L
        Files.newInputStream(path, StandardOpenOption.READ).use { input ->
            while (true) {
                // 先按剩余预算比较再执行有界加一，避免 maxBytes = Long.MAX_VALUE 时溢出为负值导致 toRead = 0 无限循环
                val remaining = effectiveMax - total
                val toRead = if (remaining >= buf.size.toLong()) {
                    buf.size
                } else {
                    (remaining.toInt() + 1).coerceAtMost(buf.size)
                }
                val n = input.read(buf, 0, toRead)
                if (n < 0) break
                total += n.toLong()
                if (total > effectiveMax) {
                    throw FileSizeLimitExceededException(file, maxBytes)
                }
                out.write(buf, 0, n)
            }
        }
        return out.toByteArray()
    }

    /** 按严格上限 [maxBytes] 流式读取 UTF-8 文本；超限抛出 [FileSizeLimitExceededException]。 */
    fun readUtf8(file: File, maxBytes: Long): String =
        readBytes(file, maxBytes).toString(Charsets.UTF_8)
}
