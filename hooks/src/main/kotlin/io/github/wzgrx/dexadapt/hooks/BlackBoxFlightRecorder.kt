package io.github.wzgrx.dexadapt.hooks

import io.github.wzgrx.dexadapt.common.catchingNonFatalOrNull
import io.github.wzgrx.dexadapt.io.AtomicFiles
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.io.File
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.file.FileAlreadyExistsException
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.BasicFileAttributes
import java.util.concurrent.CancellationException
import java.util.concurrent.Executor
import java.util.concurrent.atomic.AtomicBoolean

/**
 * L1 黑匣子飞行记录器（纯 JVM 可测，零 Hook 框架依赖）：
 * - 冷启幂等轮转（[rotateSessionOnBoot]）：通过 [AtomicFiles.moveReplace] 将上次会话的 `flight_current.jsonl`
 *   原子保存为 `flight_prev.jsonl`（拒绝符号链接）；
 * - 固定容量 256 条内存面包屑环形缓冲（[snapshotBreadcrumbs] / [latestBreadcrumb]），可一键接入
 *   [JavaCrashBlackboxHandler]；
 * - 全部落盘字段强制经 [DiagnosticRedact.redact] 脱敏与长度裁剪；
 * - `INFO` 按 `category` 做 [infoThrottleMs] 节流（桶上限 256 防泄）；`WARN`/`ERROR`/`ANR`/`CRASH` 绝不节流；
 * - 危急事件（`CRASH`/`ANR`/`ERROR`、`syncFlush = true` 或关键分类）绕过异步队列直走 `FileChannel.force(true)`
 *   （`fd.sync()`），防止宿主猝死丢日志；超容按行裁剪保留最新 2/3 并原子替换。
 */
class BlackBoxFlightRecorder @JvmOverloads constructor(
    val dir: File,
    private val processName: String,
    private val scopeTag: String = "main",
    private val asyncExecutor: Executor? = null,
    private val clockMs: () -> Long = System::currentTimeMillis,
    private val maxFlightBytes: Long = DEFAULT_MAX_FLIGHT_BYTES,
    private val maxAnrBytes: Long = DEFAULT_MAX_ANR_BYTES,
    private val infoThrottleMs: Long = DEFAULT_INFO_THROTTLE_MS,
    private val onPermissions: ((File) -> Unit)? = null,
) {
    /** 飞行记录级别。 */
    enum class Level {
        INFO,
        WARN,
        ERROR,
        ANR,
        CRASH,
    }

    /** ANR 黑匣子结构化快照（与 [MainThreadAnrWatchdog] 无缝对接）。 */
    data class AnrSnapshot(
        val timestampMs: Long,
        val processName: String,
        val durationMs: Long,
        val critical: Boolean,
        val threadName: String,
        val attributionLevel: CrashGuard.AttributionLevel,
        val featureId: String? = null,
        val symbolId: String? = null,
        val activeFrames: List<ActiveHookStack.Frame> = emptyList(),
        val redactedMainStack: String = "",
        val recentBreadcrumbs: List<CrashGuard.Breadcrumb> = emptyList(),
    )

    private val rotated = AtomicBoolean(false)
    private val ioLock = Any()
    private val breadcrumbLock = Any()
    private val breadcrumbs = ArrayDeque<CrashGuard.Breadcrumb>(MAX_BREADCRUMBS)
    private val infoLastEmittedMs = HashMap<String, Long>()
    // 清理时同时持有 ioLock 和 breadcrumbLock。记录时只持后者，写入时只持前者。
    private var flightGeneration = 0L

    val currentFlightFile: File get() = File(dir, "flight_current.jsonl")
    val previousFlightFile: File get() = File(dir, "flight_prev.jsonl")
    val crashBlackboxFile: File get() = File(dir, "crash_blackbox.json")
    val anrBlackboxFile: File get() = File(dir, "anr_blackbox.jsonl")

    /** 当前日志目录的容量快照，计数包含空文件。 */
    data class StorageReport(
        val flightCurrentBytes: Long,
        val flightPrevBytes: Long,
        val crashBytes: Long,
        val anrBytes: Long,
        val orphanTempBytes: Long,
        val totalBytes: Long,
        val fileCount: Int,
    )

    /** 仅统计四个核心文件和同目录的普通 .tmp 文件，不创建目录。 */
    fun storageReport(): StorageReport = synchronized(ioLock) {
        if (!isStorageDirectory()) return@synchronized StorageReport(0, 0, 0, 0, 0, 0, 0)
        var count = 0
        fun bytes(file: File): Long {
            val size = regularFileSize(file) ?: return 0L
            count++
            return size
        }
        val current = bytes(currentFlightFile)
        val previous = bytes(previousFlightFile)
        val crash = bytes(crashBlackboxFile)
        val anr = bytes(anrBlackboxFile)
        val temp = tempFiles().sumOf(::bytes)
        StorageReport(current, previous, crash, anr, temp, current + previous + crash + anr + temp, count)
    }

    /** 清理飞行日志并重置 INFO 节流，丢弃清理前排队的写入。返回实际删除数。 */
    fun clearFlightLogs(includePrevious: Boolean = true, clearBreadcrumbs: Boolean = false): Int =
        synchronized(ioLock) { clearFlightLocked(includePrevious, clearBreadcrumbs) }

    /** 删除崩溃快照，文件缺失或跳过时返回 false。 */
    fun clearCrashBlackbox(): Boolean = synchronized(ioLock) { deleteRegular(crashBlackboxFile) }

    /** 删除 ANR 日志，文件缺失或跳过时返回 false。 */
    fun clearAnrBlackbox(): Boolean = synchronized(ioLock) { deleteRegular(anrBlackboxFile) }

    /** 清理全部黑匣子日志及残留临时文件，不递归，不处理其他文件。 */
    fun clearAll(clearBreadcrumbs: Boolean = true): Int = synchronized(ioLock) {
        var count = clearFlightLocked(includePrevious = true, clearBreadcrumbs = clearBreadcrumbs)
        if (deleteRegular(crashBlackboxFile)) count++
        if (deleteRegular(anrBlackboxFile)) count++
        if (isStorageDirectory()) count += tempFiles().count(::deleteRegular)
        count
    }

    private fun clearFlightLocked(includePrevious: Boolean, clearBreadcrumbs: Boolean): Int {
        synchronized(breadcrumbLock) {
            flightGeneration++
            infoLastEmittedMs.clear()
            if (clearBreadcrumbs) breadcrumbs.clear()
        }
        var count = if (deleteRegular(currentFlightFile)) 1 else 0
        if (includePrevious && deleteRegular(previousFlightFile)) count++
        return count
    }

    // 逐级检查后才进入下一层。写入时只创建当前缺失的一层，避免递归创建穿过中间软链。
    private fun isStorageDirectory(create: Boolean = false): Boolean = catchingNonFatalOrNull {
        val path = dir.toPath().toAbsolutePath()
        var current = path.root ?: return@catchingNonFatalOrNull false
        for (name in path) {
            current = current.resolve(name)
            if (Files.isDirectory(current, NOFOLLOW_LINKS)) continue
            if (!create) return@catchingNonFatalOrNull false
            try {
                val _ = Files.createDirectory(current)
            } catch (_: FileAlreadyExistsException) {
                // 其他进程可能刚刚创建此层，仍须按相同规则检查。
            }
            if (!Files.isDirectory(current, NOFOLLOW_LINKS)) return@catchingNonFatalOrNull false
        }
        true
    } == true

    private fun tempFiles(): Array<out File> = catchingNonFatalOrNull {
        dir.listFiles { _, name -> name.endsWith(".tmp") }
    }.orEmpty()

    private fun regularFileSize(file: File): Long? = catchingNonFatalOrNull {
        Files.readAttributes(file.toPath(), BasicFileAttributes::class.java, NOFOLLOW_LINKS)
            .takeIf { it.isRegularFile }?.size()
    }

    private fun deleteRegular(file: File): Boolean = isStorageDirectory() && regularFileSize(file) != null &&
        catchingNonFatalOrNull { Files.deleteIfExists(file.toPath()) } == true

    /** 冷启幂等轮转：将上次会话的 `flight_current.jsonl` 原子轮转到 `flight_prev.jsonl`。 */
    fun rotateSessionOnBoot(): Boolean {
        if (!rotated.compareAndSet(false, true)) return false
        return synchronized(ioLock) {
            try {
                if (!isStorageDirectory(create = true)) return@synchronized false
                val cur = currentFlightFile
                val prev = previousFlightFile
                if (regularFileSize(cur) == null) {
                    return@synchronized false
                }
                if (Files.isSymbolicLink(prev.toPath())) {
                    return@synchronized false
                }
                AtomicFiles.moveReplace(cur, prev)
                onPermissions?.invoke(prev)
                true
            } catch (e: CancellationException) {
                throw e
            } catch (e: InterruptedException) {
                Thread.currentThread().interrupt()
                throw e
            } catch (_: Exception) {
                false
            } catch (_: LinkageError) {
                false
            }
        }
    }

    /** 记录一条脱敏事件：同步压入内存 256 条面包屑环，按级别与分类决定同步 `fd.sync()` 或异步落盘。 */
    fun record(
        level: Level,
        category: String,
        featureId: String = "",
        symbolId: String = "",
        message: String,
        detail: String = "",
        syncFlush: Boolean = false,
    ) {
        val now = clockMs()
        val safeCat = DiagnosticRedact.redact(category).take(64)
        val safeFeat = DiagnosticRedact.redact(featureId).take(96)
        val safeSym = DiagnosticRedact.redact(symbolId).take(128)
        val safeMsg = DiagnosticRedact.redact(message).take(512)
        val safeDetail = DiagnosticRedact.redact(detail).take(1024)

        val crumbDetail = buildString {
            append(level.name).append(':').append(safeCat)
            if (safeSym.isNotEmpty()) append('[').append(safeSym).append(']')
            if (safeMsg.isNotEmpty()) append(' ').append(safeMsg)
        }.take(256)
        val crumbFeature = safeFeat.ifEmpty { safeCat }
        val generation = synchronized(breadcrumbLock) {
            if (breadcrumbs.size >= MAX_BREADCRUMBS) {
                val _ = breadcrumbs.removeFirst()
            }
            breadcrumbs.addLast(CrashGuard.Breadcrumb(crumbFeature, crumbDetail, now))

            // 仅对非 syncFlush 的 INFO 按 category 节流；WARN / ERROR / ANR / CRASH 绝不节流
            if (level == Level.INFO && !syncFlush && infoThrottleMs > 0L) {
                val prevTs = infoLastEmittedMs[safeCat]
                if (prevTs != null && now - prevTs in 0L until infoThrottleMs) {
                    return
                }
                if (infoLastEmittedMs.size >= MAX_THROTTLE_BUCKETS && !infoLastEmittedMs.containsKey(safeCat)) {
                    infoLastEmittedMs.clear()
                }
                infoLastEmittedMs[safeCat] = now
            }
            flightGeneration
        }

        val line = buildJsonObject {
            put("ts", now)
            put("proc", DiagnosticRedact.redact(processName).take(96))
            put("scope", scopeTag.take(32))
            put("level", level.name)
            put("category", safeCat)
            if (safeFeat.isNotEmpty()) put("featureId", safeFeat)
            if (safeSym.isNotEmpty()) put("symbolId", safeSym)
            put("message", safeMsg)
            if (safeDetail.isNotEmpty()) put("detail", safeDetail)
        }.toString() + "\n"

        val mustSync = syncFlush ||
            level == Level.CRASH ||
            level == Level.ANR ||
            level == Level.ERROR ||
            safeCat in SYNC_CATEGORIES

        if (mustSync || asyncExecutor == null) {
            appendLineLocked(currentFlightFile, line, maxFlightBytes, forceSync = mustSync, generation = generation)
        } else {
            try {
                asyncExecutor.execute {
                    appendLineLocked(currentFlightFile, line, maxFlightBytes, forceSync = false, generation = generation)
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: InterruptedException) {
                Thread.currentThread().interrupt()
                throw e
            } catch (_: Exception) {
                appendLineLocked(currentFlightFile, line, maxFlightBytes, forceSync = false, generation = generation)
            } catch (_: LinkageError) {
                appendLineLocked(currentFlightFile, line, maxFlightBytes, forceSync = false, generation = generation)
            }
        }
    }

    /** 取出最近 [limit] 条内存面包屑快照（按时间升序，最新在末尾）。 */
    fun snapshotBreadcrumbs(limit: Int = DEFAULT_BREADCRUMB_SNAPSHOT): List<CrashGuard.Breadcrumb> {
        if (limit <= 0) return emptyList()
        return synchronized(breadcrumbLock) {
            val n = breadcrumbs.size
            if (n <= limit) breadcrumbs.toList()
            else breadcrumbs.subList(n - limit, n).toList()
        }
    }

    /** 返回最新一条内存面包屑，可直接作为 `JavaCrashBlackboxHandler.recentBreadcrumbProvider`。 */
    fun latestBreadcrumb(): CrashGuard.Breadcrumb? = synchronized(breadcrumbLock) {
        breadcrumbs.lastOrNull()
    }

    /** 与 `JavaCrashBlackboxHandler.onBlackboxRecord` 一行对接：原子且 `fsync` 写出 `crash_blackbox.json`。 */
    fun writeCrashBlackboxSync(
        record: JavaCrashBlackboxHandler.BlackboxRecord,
        pid: Int,
        hostVersion: String,
    ) {
        synchronized(ioLock) {
            val recent = snapshotBreadcrumbs(DEFAULT_BREADCRUMB_SNAPSHOT)
            val payload = buildJsonObject {
                put("timestampMs", record.timestampMs)
                put("pid", pid)
                put("processName", DiagnosticRedact.redact(processName).take(96))
                put("scope", scopeTag.take(32))
                put("hostVersion", DiagnosticRedact.redact(hostVersion).take(128))
                put("threadName", DiagnosticRedact.redact(record.threadName).take(96))
                put("quarantinedNow", record.quarantinedNow)
                put("attributionLevel", record.attribution.level.name)
                record.attribution.featureId?.let { put("featureId", DiagnosticRedact.redact(it).take(96)) }
                record.attribution.symbolId?.let { put("symbolId", DiagnosticRedact.redact(it).take(128)) }
                record.attribution.moduleFrame?.let { put("moduleFrame", DiagnosticRedact.redact(it).take(256)) }
                put("crossedHostBoundary", record.attribution.crossedHostBoundary)
                put("summary", DiagnosticRedact.redact(record.attribution.redactedSummary).take(512))
                put("stackTrace", DiagnosticRedact.redact(record.redactedStackTrace).take(16_384))
                put(
                    "activeFrames",
                    buildJsonArray {
                        for (f in record.attribution.activeFrames) {
                            add(
                                buildJsonObject {
                                    put("featureId", DiagnosticRedact.redact(f.featureId).take(96))
                                    put("symbolId", DiagnosticRedact.redact(f.symbolId).take(128))
                                    put("enteredAtMs", f.enteredAtMs)
                                },
                            )
                        }
                    },
                )
                put(
                    "recentBreadcrumbs",
                    buildJsonArray {
                        for (b in recent) {
                            add(
                                buildJsonObject {
                                    put("ts", b.timestampMs)
                                    put("featureId", b.featureId)
                                    put("detail", b.detail)
                                },
                            )
                        }
                    },
                )
            }.toString()

            try {
                if (!isStorageDirectory(create = true)) return
                val target = crashBlackboxFile
                if (Files.isSymbolicLink(target.toPath())) return
                AtomicFiles.writeText(target, payload, fsync = true)
                onPermissions?.invoke(target)
            } catch (e: CancellationException) {
                throw e
            } catch (e: InterruptedException) {
                Thread.currentThread().interrupt()
                throw e
            } catch (_: Exception) {
                // 崩溃落盘失败绝不覆盖主异常
            } catch (_: LinkageError) {
            }
        }
    }

    /** 同步追加并 `fd.sync()` 写入 ANR 快照至 `anr_blackbox.jsonl`（超容保留最新 2/3）。 */
    fun appendAnrBlackboxSync(snapshot: AnrSnapshot) = synchronized(ioLock) {
        val crumbs = snapshot.recentBreadcrumbs.ifEmpty { snapshotBreadcrumbs(DEFAULT_BREADCRUMB_SNAPSHOT) }
        val line = buildJsonObject {
            put("timestampMs", snapshot.timestampMs)
            put("processName", DiagnosticRedact.redact(snapshot.processName).take(96))
            put("scope", scopeTag.take(32))
            put("durationMs", snapshot.durationMs)
            put("critical", snapshot.critical)
            put("threadName", DiagnosticRedact.redact(snapshot.threadName).take(96))
            put("attributionLevel", snapshot.attributionLevel.name)
            snapshot.featureId?.let { put("featureId", DiagnosticRedact.redact(it).take(96)) }
            snapshot.symbolId?.let { put("symbolId", DiagnosticRedact.redact(it).take(128)) }
            put("mainStack", DiagnosticRedact.redact(snapshot.redactedMainStack).take(16_384))
            put(
                "activeFrames",
                buildJsonArray {
                    for (f in snapshot.activeFrames) {
                        add(
                            buildJsonObject {
                                put("featureId", DiagnosticRedact.redact(f.featureId).take(96))
                                put("symbolId", DiagnosticRedact.redact(f.symbolId).take(128))
                                put("enteredAtMs", f.enteredAtMs)
                            },
                        )
                    }
                },
            )
            put(
                "recentBreadcrumbs",
                buildJsonArray {
                    for (b in crumbs) {
                        add(
                            buildJsonObject {
                                put("ts", b.timestampMs)
                                put("featureId", b.featureId)
                                put("detail", b.detail)
                            },
                        )
                    }
                },
            )
        }.toString() + "\n"
        appendLineLocked(anrBlackboxFile, line, maxAnrBytes, forceSync = true)
    }

    private fun appendLineLocked(file: File, line: String, maxBytes: Long, forceSync: Boolean, generation: Long? = null) {
        synchronized(ioLock) {
            if (generation != null && generation != flightGeneration) return
            try {
                if (!isStorageDirectory(create = true)) return
                val path = file.toPath()
                if (Files.isSymbolicLink(path)) return
                val bytes = line.toByteArray(Charsets.UTF_8)
                FileChannel.open(
                    path,
                    StandardOpenOption.CREATE,
                    StandardOpenOption.WRITE,
                    StandardOpenOption.APPEND,
                    NOFOLLOW_LINKS,
                ).use { ch ->
                    val buf = ByteBuffer.wrap(bytes)
                    while (buf.hasRemaining()) {
                        val _ = ch.write(buf)
                    }
                    if (forceSync) ch.force(true)
                }
                onPermissions?.invoke(file)
                if (maxBytes > 0L && file.length() > maxBytes) {
                    trimKeepLatestTwoThirdsLocked(file, maxBytes)
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: InterruptedException) {
                Thread.currentThread().interrupt()
                throw e
            } catch (_: Exception) {
                // 日志写入失败绝不影响宿主主路径
            } catch (_: LinkageError) {
            }
        }
    }

    /**
     * 有界尾部读取并按完整 JSONL 行边界裁剪：
     * - 绝不执行整文件 `readBytes()`，严格按有界窗口从文件尾部定位读取；
     * - 当最后一条记录超过 2/3 窗口但仍不超过 `maxBytes` 时保留该完整末行，若单行自身超过 `maxBytes` 则清空避免残留半行破损 JSON。
     */
    private fun trimKeepLatestTwoThirdsLocked(file: File, maxBytes: Long) {
        val fileSize = file.length()
        if (fileSize <= maxBytes || maxBytes <= 0L) return
        val boundedMax = minOf(maxBytes, MAX_TRIM_WINDOW_BYTES)
        val targetBytes = ((maxBytes * 2L) / 3L)
            .coerceAtLeast(minOf(maxBytes, 1024L))
            .coerceAtMost(boundedMax)
            .toInt()
        if (targetBytes <= 0 || fileSize <= targetBytes.toLong()) return

        val path = file.toPath()
        val (readStart, tail) = readTailBounded(path, fileSize, targetBytes)
        val trimmed = extractCompleteTailLines(readStart, tail) ?: run {
            // 2/3 窗口内不存在完整行（最后一条记录长于 targetBytes），尝试在 maxBytes 有界窗口内保留最后一条完整行
            val maxWindow = boundedMax.toInt()
            if (maxWindow > targetBytes) {
                val (fullStart, fullTail) = readTailBounded(path, fileSize, maxWindow)
                extractLastCompleteLine(fullStart, fullTail, maxWindow) ?: ByteArray(0)
            } else {
                ByteArray(0)
            }
        }
        AtomicFiles.writeBytes(file, trimmed, fsync = true)
        onPermissions?.invoke(file)
    }

    /** 使用 FileChannel 仅读取文件末尾至多 `windowBytes + 1` 字节（多读 1 字节前导哨兵以判断边界前是否恰为换行符）。 */
    private fun readTailBounded(path: java.nio.file.Path, fileSize: Long, windowBytes: Int): Pair<Long, ByteArray> {
        val readStart = (fileSize - windowBytes.toLong() - 1L).coerceAtLeast(0L)
        val toRead = (fileSize - readStart).coerceAtMost(windowBytes.toLong() + 1L).toInt()
        val buf = ByteArray(toRead)
        FileChannel.open(path, StandardOpenOption.READ).use { ch ->
            val _ = ch.position(readStart)
            val bb = ByteBuffer.wrap(buf)
            while (bb.hasRemaining()) {
                val n = ch.read(bb)
                if (n <= 0) break
            }
            val actual = bb.position()
            return readStart to if (actual == buf.size) buf else buf.copyOf(actual)
        }
    }

    /** 从有界尾部切片中提取对齐到完整行起点且以换行结束的 JSONL 载荷；无完整行时返回 null。 */
    private fun extractCompleteTailLines(readStart: Long, tail: ByteArray): ByteArray? {
        if (tail.isEmpty()) return null
        val nl = '\n'.code.toByte()
        var end = tail.size
        while (end > 0 && tail[end - 1] != nl) {
            end--
        }
        if (end <= 0) return null
        val start = if (readStart == 0L) {
            0
        } else if (tail[0] == nl) {
            1
        } else {
            var idx = 1
            while (idx < end && tail[idx] != nl) {
                idx++
            }
            if (idx < end) idx + 1 else end
        }
        if (start >= end) return null
        return tail.copyOfRange(start, end)
    }

    /** 在 `maxWindow` 有界尾部内提取最后一条完整行（若其长度不超过 `maxWindow`）；否则返回 null 避免半行 JSON。 */
    private fun extractLastCompleteLine(readStart: Long, tail: ByteArray, maxWindow: Int): ByteArray? {
        if (tail.isEmpty()) return null
        val nl = '\n'.code.toByte()
        var end = tail.size
        while (end > 0 && tail[end - 1] != nl) {
            end--
        }
        if (end <= 0) return null
        var prevNl = end - 2
        while (prevNl >= 0 && tail[prevNl] != nl) {
            prevNl--
        }
        val lineStart = when {
            prevNl >= 0 -> prevNl + 1
            readStart == 0L -> 0
            else -> return null
        }
        val lineLen = end - lineStart
        if (lineLen <= 0 || lineLen > maxWindow) return null
        return tail.copyOfRange(lineStart, end)
    }

    companion object {
        const val DEFAULT_MAX_FLIGHT_BYTES: Long = 512L * 1024L
        const val DEFAULT_MAX_ANR_BYTES: Long = 256L * 1024L
        const val DEFAULT_INFO_THROTTLE_MS: Long = 1_000L
        const val MAX_BREADCRUMBS: Int = 256
        const val DEFAULT_BREADCRUMB_SNAPSHOT: Int = 30
        private const val MAX_THROTTLE_BUCKETS: Int = 256
        private const val MAX_TRIM_WINDOW_BYTES: Long = 16L * 1024L * 1024L
        private val SYNC_CATEGORIES = setOf("slow_hook", "hook_tripped", "quarantine")
    }
}
