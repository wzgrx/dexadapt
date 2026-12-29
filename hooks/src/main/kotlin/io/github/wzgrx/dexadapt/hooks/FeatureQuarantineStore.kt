package io.github.wzgrx.dexadapt.hooks

import io.github.wzgrx.dexadapt.io.AtomicFiles
import io.github.wzgrx.dexadapt.io.BoundedFileReads
import io.github.wzgrx.dexadapt.io.BoundedStateFile
import io.github.wzgrx.dexadapt.runtime.DiagnosticSanitizer
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.longOrNull
import java.io.File
import java.nio.file.Files
import java.util.concurrent.CancellationException
import java.util.concurrent.TimeUnit
import java.util.concurrent.locks.ReentrantLock

/**
 * 持久化功能级 2-Strike 滑动窗口隔离存储（基于 `:core` [AtomicFiles]）：
 * - 在 [strikeWindowMs]（默认 15 分钟）内累计达到 [strikesToQuarantine]（默认 2 次）崩溃归因后，
 *   将该功能隔离 [quarantineDurationMs]（默认 6 小时），绝不连坐其他健康兄弟功能；
 * - 支持经由 [applyResetToken] 远端或手动一次性清除隔离态（同一 `resetToken` 幂等不重复清除）。
 */
class FeatureQuarantineStore(
    private val file: File,
    private val strikesToQuarantine: Int = DEFAULT_STRIKES,
    private val strikeWindowMs: Long = DEFAULT_STRIKE_WINDOW_MS,
    private val quarantineDurationMs: Long = DEFAULT_QUARANTINE_DURATION_MS,
    private val clockMs: () -> Long = System::currentTimeMillis,
) {
    init {
        require(strikesToQuarantine >= 1) { "strikesToQuarantine 必须 >= 1" }
        require(strikeWindowMs >= 0L) { "strikeWindowMs 不能为负" }
        require(quarantineDurationMs >= 0L) { "quarantineDurationMs 不能为负" }
    }

    data class FeatureRecord(
        val strikeTimestamps: List<Long> = emptyList(),
        val quarantinedUntilMs: Long = 0L,
        val lastReason: String = "",
    )

    data class StoreState(
        val appliedResetTokens: List<String> = emptyList(),
        val features: Map<String, FeatureRecord> = emptyMap(),
    )

    data class StrikeResult(
        val featureId: String,
        val strikesInWindow: Int,
        val quarantined: Boolean,
        val quarantinedUntilMs: Long,
    )

    private sealed class DiskReadResult {
        data object NotFound : DiskReadResult()
        data class Loaded(val state: StoreState) : DiskReadResult()
        data object Failed : DiskReadResult()
    }

    private val lock = ReentrantLock()
    @Volatile
    private var state: StoreState = when (val initial = readStateFromDisk()) {
        is DiskReadResult.Loaded -> initial.state
        DiskReadResult.NotFound, DiskReadResult.Failed -> StoreState()
    }

    private inline fun <T> withInstanceLock(block: () -> T): T {
        lock.lock()
        try {
            return block()
        } finally {
            lock.unlock()
        }
    }

    /** 查询功能当前是否处于隔离期（到期自动解除）。 */
    fun isQuarantined(featureId: String, nowMs: Long = clockMs()): Boolean = withInstanceLock {
        refreshFromDiskLocked()
        val rec = state.features[featureId] ?: return@withInstanceLock false
        rec.quarantinedUntilMs > nowMs
    }

    /** 返回当前所有仍在隔离期内的功能 ID 及解除时间戳。 */
    fun quarantinedFeatures(nowMs: Long = clockMs()): Map<String, Long> = withInstanceLock {
        refreshFromDiskLocked()
        state.features.mapNotNull { (id, rec) ->
            if (rec.quarantinedUntilMs > nowMs) id to rec.quarantinedUntilMs else null
        }.toMap()
    }

    /**
     * 记录一次模块功能归因崩溃，经有界共享截止时间锁（实例锁 + 路径锁 + 跨进程文件锁总等待严格不超过 [CRASH_LOCK_WAIT_MS]）
     * 执行跨进程读改写；磁盘读取失败时绝不用空状态覆盖历史记录。
     */
    fun recordStrike(featureId: String, reason: String, nowMs: Long = clockMs()): StrikeResult {
        val deadlineNanos = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(CRASH_LOCK_WAIT_MS)
        val cutoff = saturatingSub(nowMs, strikeWindowMs)
        val safeReason = DiagnosticSanitizer.redact(reason, maxChars = MAX_REASON_CHARS, preserveLineBreaks = false)
        val instanceLocked = try {
            val remNanos = deadlineNanos - System.nanoTime()
            if (remNanos <= 0L) false else lock.tryLock(remNanos, TimeUnit.NANOSECONDS)
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            throw e
        }
        if (instanceLocked) {
            try {
                var result: StrikeResult? = null
                val executed = if (deadlineNanos - System.nanoTime() > 0L) {
                    withStoreLockUntil(deadlineNanos) {
                        val latest = when (val disk = readStateFromDisk()) {
                            is DiskReadResult.Loaded -> disk.state
                            DiskReadResult.NotFound -> StoreState()
                            DiskReadResult.Failed -> {
                                // 读取失败时终止本次读改写，避免用空状态覆写磁盘历史隔离与 reset token
                                return@withStoreLockUntil
                            }
                        }
                        val prev = latest.features[featureId]
                        val recent = (prev?.strikeTimestamps.orEmpty().filter { it >= cutoff } + nowMs).takeLast(MAX_STRIKE_HISTORY)
                        val shouldQuarantine = recent.size >= strikesToQuarantine
                        val targetUntil = saturatingAdd(nowMs, quarantineDurationMs)
                        val until = if (shouldQuarantine) maxOf(prev?.quarantinedUntilMs ?: 0L, targetUntil) else (prev?.quarantinedUntilMs ?: 0L)
                        val updated = LinkedHashMap(latest.features)
                        updated[featureId] = FeatureRecord(
                            strikeTimestamps = recent,
                            quarantinedUntilMs = until,
                            lastReason = safeReason,
                        )
                        val candidate = latest.copy(features = updated)
                        val persisted = persistBoundedLocked(candidate, nowMs)
                        if (persisted != null) {
                            state = persisted
                        }
                        result = StrikeResult(
                            featureId = featureId,
                            strikesInWindow = recent.size,
                            quarantined = until > nowMs,
                            quarantinedUntilMs = until,
                        )
                    }
                } else {
                    false
                }
                val committed = result
                if (executed && committed != null) {
                    return committed
                }
                return computeFallbackStrike(state, featureId, cutoff, nowMs)
            } finally {
                lock.unlock()
            }
        }
        // 崩溃期未能在有界预算内获取实例锁时，基于 @Volatile 内存快照尽力计算返回而不卡死崩溃链
        return computeFallbackStrike(state, featureId, cutoff, nowMs)
    }

    private fun computeFallbackStrike(
        snapshot: StoreState,
        featureId: String,
        cutoff: Long,
        nowMs: Long,
    ): StrikeResult {
        val prev = snapshot.features[featureId]
        val recent = (prev?.strikeTimestamps.orEmpty().filter { it >= cutoff } + nowMs).takeLast(MAX_STRIKE_HISTORY)
        val shouldQuarantine = recent.size >= strikesToQuarantine
        val until = if (shouldQuarantine) maxOf(prev?.quarantinedUntilMs ?: 0L, saturatingAdd(nowMs, quarantineDurationMs)) else (prev?.quarantinedUntilMs ?: 0L)
        return StrikeResult(
            featureId = featureId,
            strikesInWindow = recent.size,
            quarantined = until > nowMs,
            quarantinedUntilMs = until,
        )
    }

    /** 手动解除单个功能的隔离状态（先落盘再更新内存态）。 */
    fun clearFeature(featureId: String): Boolean = withInstanceLock {
        var cleared = false
        val _ = withStoreLock(maxWaitMs = 0L) {
            val latest = when (val disk = readStateFromDisk()) {
                is DiskReadResult.Loaded -> disk.state
                DiskReadResult.NotFound -> {
                    state = StoreState()
                    return@withStoreLock
                }
                DiskReadResult.Failed -> return@withStoreLock
            }
            if (featureId !in latest.features) {
                state = latest
                return@withStoreLock
            }
            val updated = LinkedHashMap(latest.features)
            val _ = updated.remove(featureId)
            val persisted = persistBoundedLocked(latest.copy(features = updated), clockMs())
            if (persisted != null) {
                state = persisted
                cleared = true
            }
        }
        cleared
    }

    /**
     * 消费一个远端/配置下发的 [resetToken]：若该令牌尚未使用过，先原子落盘清空所有功能的隔离与违规计数并记录令牌，
     * 成功后再提交内存态并返回 `true`；重复收到同一令牌返回 `false`（幂等）。
     */
    fun applyResetToken(resetToken: String): Boolean {
        val clean = resetToken.trim()
        if (clean.isEmpty()) return false
        return withInstanceLock {
            var applied = false
            val _ = withStoreLock(maxWaitMs = 0L) {
                val latest = when (val disk = readStateFromDisk()) {
                    is DiskReadResult.Loaded -> disk.state
                    DiskReadResult.NotFound -> StoreState()
                    DiskReadResult.Failed -> return@withStoreLock
                }
                if (clean in latest.appliedResetTokens) {
                    state = latest
                    return@withStoreLock
                }
                val tokens = (latest.appliedResetTokens + clean).takeLast(MAX_RESET_TOKENS)
                val persisted = persistBoundedLocked(StoreState(appliedResetTokens = tokens, features = emptyMap()), clockMs())
                if (persisted != null) {
                    state = persisted
                    applied = true
                }
            }
            applied
        }
    }

    private fun refreshFromDiskLocked() {
        when (val disk = readStateFromDisk()) {
            is DiskReadResult.Loaded -> state = disk.state
            DiskReadResult.NotFound -> state = StoreState()
            DiskReadResult.Failed -> {
                // IO 或解析失败时保留现有内存快照，绝不覆写为空态
            }
        }
    }

    private fun withStoreLockUntil(deadlineNanos: Long, block: () -> Unit): Boolean {
        return try {
            val parent = file.parentFile?.toPath()
            if (parent != null && Files.exists(parent) && Files.isSymbolicLink(parent)) return false
            BoundedStateFile.withFileLockUntil(file, deadlineNanos = deadlineNanos) {
                block()
                true
            } ?: false
        } catch (e: CancellationException) {
            throw e
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            throw e
        } catch (e: VirtualMachineError) {
            throw e
        } catch (_: Exception) {
            false
        } catch (_: LinkageError) {
            false
        }
    }

    private fun withStoreLock(maxWaitMs: Long, block: () -> Unit): Boolean {
        return try {
            val parent = file.parentFile?.toPath()
            if (parent != null && Files.exists(parent) && Files.isSymbolicLink(parent)) return false
            BoundedStateFile.withFileLock(file, maxWaitMs = maxWaitMs) {
                block()
                true
            } ?: false
        } catch (e: CancellationException) {
            throw e
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            throw e
        } catch (e: VirtualMachineError) {
            throw e
        } catch (_: Exception) {
            false
        } catch (_: LinkageError) {
            false
        }
    }

    private fun readStateFromDisk(): DiskReadResult {
        val path = file.toPath()
        if (Files.isSymbolicLink(path)) return DiskReadResult.Failed
        if (!Files.exists(path)) return DiskReadResult.NotFound
        if (!Files.isRegularFile(path)) return DiskReadResult.Failed
        return try {
            val raw = BoundedFileReads.readUtf8(file, MAX_STORE_BYTES)
            // 刚创建的 0 字节空文件（如 createTempFile/newFile）视为尚未初始化；非空空白或损坏 JSON 视为读取失败
            if (raw.isEmpty()) return DiskReadResult.NotFound
            if (raw.isBlank()) return DiskReadResult.Failed
            val root = json.parseToJsonElement(raw).jsonObject
            val tokens = (root["appliedResetTokens"] as? JsonArray)
                ?.mapNotNull { (it as? JsonPrimitive)?.contentOrNull }
                ?.takeLast(MAX_RESET_TOKENS)
                .orEmpty()
            val featuresObj = root["features"] as? JsonObject
            val features = LinkedHashMap<String, FeatureRecord>()
            if (featuresObj != null) {
                for ((id, elem) in featuresObj) {
                    val obj = elem as? JsonObject ?: continue
                    val strikes = (obj["strikeTimestamps"] as? JsonArray)
                        ?.mapNotNull { (it as? JsonPrimitive)?.longOrNull }
                        ?.takeLast(MAX_STRIKE_HISTORY)
                        .orEmpty()
                    val until = (obj["quarantinedUntilMs"] as? JsonPrimitive)?.longOrNull ?: 0L
                    val reason = (obj["lastReason"] as? JsonPrimitive)?.contentOrNull.orEmpty().take(MAX_REASON_CHARS)
                    features[id] = FeatureRecord(strikes, until, reason)
                }
            }
            DiskReadResult.Loaded(StoreState(tokens, features))
        } catch (e: CancellationException) {
            throw e
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            throw e
        } catch (e: VirtualMachineError) {
            throw e
        } catch (_: Exception) {
            DiskReadResult.Failed
        } catch (_: LinkageError) {
            DiskReadResult.Failed
        }
    }

    private fun persistBoundedLocked(candidate: StoreState, nowMs: Long): StoreState? {
        return try {
            if (Files.isSymbolicLink(file.toPath())) return null
            val bounded = enforceStoreBudget(candidate, nowMs)
            val payload = encodeStateJson(bounded)
            if (payload.toByteArray(Charsets.UTF_8).size.toLong() > MAX_STORE_BYTES) {
                return null
            }
            AtomicFiles.writeText(file, payload, fsync = true)
            bounded
        } catch (e: CancellationException) {
            throw e
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            throw e
        } catch (e: VirtualMachineError) {
            throw e
        } catch (_: Exception) {
            null
        } catch (_: LinkageError) {
            null
        }
    }

    /** 严格裁剪功能数量、历史长度与总 UTF-8 字节数，绝不落盘超出自身读取上限 [MAX_STORE_BYTES] 的文件。 */
    private fun enforceStoreBudget(candidate: StoreState, nowMs: Long): StoreState {
        val tokens = candidate.appliedResetTokens.takeLast(MAX_RESET_TOKENS)
        val sortedEntries = candidate.features.entries
            .map { (id, rec) ->
                id to FeatureRecord(
                    strikeTimestamps = rec.strikeTimestamps.takeLast(MAX_STRIKE_HISTORY),
                    quarantinedUntilMs = rec.quarantinedUntilMs,
                    lastReason = rec.lastReason.take(MAX_REASON_CHARS),
                )
            }
            // 保留活跃隔离及最近发生故障的功能，优先淘汰已过期且最久远条目
            .sortedWith(
                compareByDescending<Pair<String, FeatureRecord>> { (_, rec) -> rec.quarantinedUntilMs > nowMs }
                    .thenByDescending { (_, rec) -> rec.strikeTimestamps.maxOrNull() ?: rec.quarantinedUntilMs }
                    .thenBy { (id, _) -> id },
            )
            .take(MAX_FEATURES)
            .toMutableList()

        while (true) {
            val map = LinkedHashMap<String, FeatureRecord>(sortedEntries.size)
            for ((id, rec) in sortedEntries) {
                map[id] = rec
            }
            val trial = StoreState(appliedResetTokens = tokens, features = map)
            val bytes = encodeStateJson(trial).toByteArray(Charsets.UTF_8).size.toLong()
            if (bytes <= MAX_STORE_BYTES || sortedEntries.isEmpty()) {
                return trial
            }
            // 超出字节预算时按确定性淘汰末尾最旧条目
            val _ = sortedEntries.removeAt(sortedEntries.lastIndex)
        }
    }

    private fun encodeStateJson(s: StoreState): String {
        val obj = buildJsonObject {
            if (s.appliedResetTokens.isNotEmpty()) {
                put("appliedResetTokens", buildJsonArray { s.appliedResetTokens.forEach { add(JsonPrimitive(it)) } })
            }
            put(
                "features",
                buildJsonObject {
                    for ((id, rec) in s.features.toSortedMap()) {
                        put(
                            id,
                            buildJsonObject {
                                put("strikeTimestamps", buildJsonArray { rec.strikeTimestamps.forEach { add(JsonPrimitive(it)) } })
                                put("quarantinedUntilMs", JsonPrimitive(rec.quarantinedUntilMs))
                                if (rec.lastReason.isNotEmpty()) put("lastReason", JsonPrimitive(rec.lastReason))
                            },
                        )
                    }
                },
            )
        }
        return obj.toString()
    }

    companion object {
        const val DEFAULT_STRIKES = 2
        const val DEFAULT_STRIKE_WINDOW_MS = 15L * 60_000L
        const val DEFAULT_QUARANTINE_DURATION_MS = 6L * 3600_000L
        private const val MAX_STRIKE_HISTORY = 16
        private const val MAX_RESET_TOKENS = 32
        private const val MAX_FEATURES = 256
        private const val MAX_REASON_CHARS = 300
        private const val MAX_STORE_BYTES = 512L * 1024L
        private const val CRASH_LOCK_WAIT_MS = 250L
        private val json = Json { prettyPrint = false; ignoreUnknownKeys = true; encodeDefaults = false }

        private fun saturatingAdd(a: Long, b: Long): Long {
            if (b <= 0L) return a
            return if (Long.MAX_VALUE - a < b) Long.MAX_VALUE else a + b
        }

        private fun saturatingSub(a: Long, b: Long): Long {
            if (b <= 0L) return a
            return if (a < Long.MIN_VALUE + b) Long.MIN_VALUE else a - b
        }
    }
}
