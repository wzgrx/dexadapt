package io.github.wzgrx.dexadapt.io

import java.io.File
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.charset.Charset
import java.nio.file.AccessDeniedException
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption

/**
 * 跨平台原子文件持久化工具：
 *  - 使用 `Files.createTempFile` 生成同目录唯一临时文件，杜绝固定 `.tmp` 名称的并发覆写竞争；
 *  - 严格拒绝向符号链接目标写入或移动，防范路径劫持与跨目录覆盖；
 *  - 支持可选 `fsync`（底层通道 `force(true)` / `fd.sync()`），防止掉电或进程骤停导致截断空文件；
 *  - `moveReplace` 优先执行 `ATOMIC_MOVE`，捕获 `AtomicMoveNotSupportedException` 安全降级至 `REPLACE_EXISTING`，
 *    并对 Windows 只读目标文件先解除只读属性再重试，彻底消除 `File.renameTo` 在 Windows 上的静默失败。
 */
object AtomicFiles {
    /** 将字节数组原子写入 [target]，[fsync] 为 true 时在替换前强制刷盘。 */
    fun writeBytes(target: File, bytes: ByteArray, fsync: Boolean = false) {
        writeBytes(target.toPath(), bytes, fsync)
    }

    /** 将字节数组原子写入 [target]，[fsync] 为 true 时在替换前强制刷盘。 */
    fun writeBytes(target: Path, bytes: ByteArray, fsync: Boolean = false) {
        val normalized = target.toAbsolutePath().normalize()
        rejectSymbolicLink(normalized)
        val parent = normalized.parent ?: throw IOException("目标路径没有父目录：$normalized")
        Files.createDirectories(parent)
        val prefix = safeTempPrefix(normalized.fileName?.toString().orEmpty())
        val tmp = Files.createTempFile(parent, prefix, ".tmp")
        var moved = false
        try {
            FileChannel.open(tmp, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING).use { channel ->
                val buf = ByteBuffer.wrap(bytes)
                while (buf.hasRemaining()) {
                    val written = channel.write(buf)
                    if (written < 0) throw IOException("写入临时文件意外终止：$tmp")
                }
                if (fsync) {
                    channel.force(true)
                }
            }
            moveReplace(tmp, normalized)
            moved = true
        } finally {
            if (!moved) {
                deleteQuietly(tmp)
            }
        }
    }

    /** 将文本按 [charset] 原子写入 [target]，[fsync] 为 true 时在替换前强制刷盘。 */
    fun writeText(target: File, text: String, charset: Charset = Charsets.UTF_8, fsync: Boolean = false) {
        writeBytes(target.toPath(), text.toByteArray(charset), fsync)
    }

    /** 将文本按 [charset] 原子写入 [target]，[fsync] 为 true 时在替换前强制刷盘。 */
    fun writeText(target: Path, text: String, charset: Charset = Charsets.UTF_8, fsync: Boolean = false) {
        writeBytes(target, text.toByteArray(charset), fsync)
    }

    /** 将临时文件 [source] 原子替换为 [target]，自动处理跨文件系统降级与 Windows 只读目标。 */
    fun moveReplace(source: File, target: File) {
        moveReplace(source.toPath(), target.toPath())
    }

    /** 将临时文件 [source] 原子替换为 [target]，自动处理跨文件系统降级与 Windows 只读目标。 */
    fun moveReplace(source: Path, target: Path) {
        val src = source.toAbsolutePath().normalize()
        val dst = target.toAbsolutePath().normalize()
        rejectSymbolicLink(src)
        rejectSymbolicLink(dst)
        dst.parent?.let { Files.createDirectories(it) }
        try {
            moveAtomicOrFallback(src, dst)
        } catch (e: AccessDeniedException) {
            if (!makeWritableIfReadOnly(dst)) throw e
            moveAtomicOrFallback(src, dst)
        }
    }

    private fun moveAtomicOrFallback(src: Path, dst: Path) {
        try {
            val _ = Files.move(src, dst, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
        } catch (_: AtomicMoveNotSupportedException) {
            val _ = Files.move(src, dst, StandardCopyOption.REPLACE_EXISTING)
        }
    }

    private fun rejectSymbolicLink(path: Path) {
        if (Files.isSymbolicLink(path)) {
            throw IOException("拒绝操作符号链接路径：$path")
        }
    }

    private fun makeWritableIfReadOnly(target: Path): Boolean {
        if (!Files.exists(target, LinkOption.NOFOLLOW_LINKS) || Files.isSymbolicLink(target)) return false
        var changed = false
        try {
            val readonly = Files.getAttribute(target, "dos:readonly", LinkOption.NOFOLLOW_LINKS) as? Boolean
            if (readonly == true) {
                val _ = Files.setAttribute(target, "dos:readonly", false, LinkOption.NOFOLLOW_LINKS)
                changed = true
            }
        } catch (_: UnsupportedOperationException) {
            // 非 Windows/DOS 属性文件系统忽略
        } catch (_: Exception) {
            // 忽略属性读取失败，继续尝试标准可写位
        }
        val file = target.toFile()
        if (!file.canWrite() && file.setWritable(true)) {
            changed = true
        }
        return changed
    }

    private fun safeTempPrefix(fileName: String): String {
        val clean = fileName.map { if (it.isLetterOrDigit() || it == '.' || it == '_' || it == '-') it else '_' }
            .joinToString("")
            .take(32)
        val candidate = ".$clean."
        return if (candidate.length >= 3) candidate else ".da."
    }

    private fun deleteQuietly(path: Path) {
        try {
            val _ = Files.deleteIfExists(path)
        } catch (_: Exception) {
            // 临时文件清理失败不覆盖主异常
        }
    }
}
