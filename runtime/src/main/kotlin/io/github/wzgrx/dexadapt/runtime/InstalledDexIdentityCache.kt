package io.github.wzgrx.dexadapt.runtime

import io.github.wzgrx.dexadapt.ScanTiming
import io.github.wzgrx.dexadapt.common.catchingNonFatalOrNull
import io.github.wzgrx.dexadapt.io.AtomicFiles
import io.github.wzgrx.dexadapt.io.BoundedFileReads
import io.github.wzgrx.dexadapt.resolve.DexDigest
import java.io.File
import java.io.IOException
import java.io.RandomAccessFile
import java.nio.file.Files
import java.nio.file.attribute.BasicFileAttributes
import java.nio.file.attribute.FileTime
import java.security.MessageDigest
import java.util.concurrent.CancellationException
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutionException
import java.util.concurrent.ForkJoinPool
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicReference

/**
 * 仅对同一份系统安装记录及同一批未变动的文件复用摘要；私有持久缓存只保留已经完整读取的摘要。
 *
 * v0.17.0 增强：
 * - 新增带 `packageName` 上下文的 [withPackageTickets] 与 [withPackageTicketsChecked] 重载，消除下游 `ThreadLocal` 走私包名与过宽 URI 授权；
 * - 新增 [awaitTicket]（基于 [CompletableFuture] 事件唤醒，零 `Thread.sleep` 忙等）与 [getOrComputeTicket]；
 * - 持久化全面切换至 `:core` 的 [AtomicFiles] 唯一临时文件 + `fsync` 原子替换，消除固定 `.tmp` 并发竞争。
 */
class InstalledDexIdentityCache(
    private val snapshot: (String) -> Installation?,
    private val directory: File? = null,
    private val digest: (List<File>) -> String = DEFAULT_DIGEST,
) {
    data class Installation(val versionCode: Long, val lastUpdateTime: Long, val files: List<File>)
    private data class FileState(val path: String, val bytes: Long, val modified: FileTime, val key: String?, val changed: FileTime?)
    private data class Snapshot(val installation: Installation, val files: List<FileState>)
    private data class Entry(val generation: Long, val snapshot: Snapshot, val identity: HostCodeIdentity)
    private class SlotState(val generation: Long, val entry: Entry?)
    private class Flight(val generation: Long) {
        val owner: Thread = Thread.currentThread()
        val result = CompletableFuture<Pair<HostCodeIdentity?, VerifiedDigestTicket?>>()
    }

    private class Slot {
        @Volatile var inFlight: Flight? = null
        val state = AtomicReference(SlotState(0L, null))
        val generation: Long get() = state.get().generation

        fun bumpGeneration(): Long {
            while (true) {
                val cur = state.get()
                val next = SlotState(cur.generation + 1L, null)
                if (state.compareAndSet(cur, next)) return next.generation
            }
        }

        fun tryPublish(expectedGeneration: Long, entry: Entry): Boolean {
            while (true) {
                val cur = state.get()
                if (cur.generation != expectedGeneration) return false
                if (state.compareAndSet(cur, SlotState(expectedGeneration, entry))) return true
            }
        }

        fun clearEntryIfGeneration(expectedGeneration: Long) {
            while (true) {
                val cur = state.get()
                if (cur.generation != expectedGeneration || cur.entry == null) return
                if (state.compareAndSet(cur, SlotState(expectedGeneration, null))) return
            }
        }
    }

    private val slots = ConcurrentHashMap<String, Slot>()
    private var timing = ScanTiming.NONE
    private var readTicket: (String, String) -> String? = { _, _ -> null }
    private var ticketClock: () -> Long = System::nanoTime
    private var readsTickets = false
    private var publishesTickets = false
    private var publishTicket: (String, String, String) -> Boolean = { _, _, _ -> false }
    private val published = ConcurrentHashMap<String, String>()

    /** 在首次查询之前配置。read 必须只读取模块控制的认证通道，不能直接暴露给未认证输入。 */
    fun withTickets(
        read: ((String) -> String?)? = null,
        publish: ((String, String) -> Boolean)? = null,
        leaseClock: () -> Long = System::nanoTime,
    ): InstalledDexIdentityCache {
        check(slots.isEmpty())
        ticketClock = leaseClock
        readsTickets = read != null
        publishesTickets = publish != null
        readTicket = if (read != null) { _, name -> read(name) } else { _, _ -> null }
        publishTicket = if (publish != null) { _, name, payload -> publish(name, payload) } else { _, _, _ -> false }
        return this
    }

    /**
     * 带 `packageName` 上下文的票据通道配置（不抛异常视为发布成功），
     * 允许模块只向当前目标包授予最小 URI/文件权限，彻底消灭 `ThreadLocal` 传参与全量广播授权。
     */
    fun withPackageTickets(
        read: ((packageName: String, name: String) -> String?)? = null,
        publish: ((packageName: String, name: String, payload: String) -> Unit)? = null,
        leaseClock: () -> Long = System::nanoTime,
    ): InstalledDexIdentityCache {
        check(slots.isEmpty())
        ticketClock = leaseClock
        readsTickets = read != null
        publishesTickets = publish != null
        readTicket = read ?: { _, _ -> null }
        publishTicket = if (publish != null) {
            { pkg, name, payload ->
                publish(pkg, name, payload)
                true
            }
        } else {
            { _, _, _ -> false }
        }
        return this
    }

    /** 带 `packageName` 上下文与显式布尔返回结果的票据通道配置。 */
    fun withPackageTicketsChecked(
        read: ((packageName: String, name: String) -> String?)? = null,
        publish: ((packageName: String, name: String, payload: String) -> Boolean)? = null,
        leaseClock: () -> Long = System::nanoTime,
    ): InstalledDexIdentityCache {
        check(slots.isEmpty())
        ticketClock = leaseClock
        readsTickets = read != null
        publishesTickets = publish != null
        readTicket = read ?: { _, _ -> null }
        publishTicket = publish ?: { _, _, _ -> false }
        return this
    }

    fun withTiming(value: ScanTiming): InstalledDexIdentityCache {
        check(slots.isEmpty())
        timing = value
        return this
    }

    /** 仅取可靠快照的票据名，不计算内容摘要；用于模块清理自身生成的核验文件。 */
    fun ticketName(packageName: String): String? = capture(packageName)?.takeIf {
        it.files.all { file -> file.canReuse(System.currentTimeMillis()) }
    }?.let { VerifiedDigestTicket.fileName(key(packageName, it)) }

    /** 只导出已经由本实例完整核验/从可信通道导入且仍匹配快照的身份，不在此启动读取（无锁快路径，绝不被在途摘要计算阻塞）。 */
    fun cachedTicket(packageName: String): VerifiedDigestTicket? {
        val slot = slots[packageName] ?: return null
        val snapState = slot.state.get()
        val entry = snapState.entry ?: return null
        val current = capture(packageName) ?: return null
        if (entry.generation != snapState.generation ||
            slot.generation != snapState.generation ||
            entry.snapshot != current ||
            !current.files.all { it.canReuse(System.currentTimeMillis()) }
        ) return null
        return VerifiedDigestTicket(
            packageName = packageName,
            versionCode = entry.identity.versionCode,
            installation = key(packageName, current),
            dexSha256 = entry.identity.dexSha256,
        )
    }

    /**
     * 事件驱动等待正在进行中的票据计算（零 `Thread.sleep` 忙等）：
     * - 已有缓存有效票据时立即返回；
     * - 存在同包在途读取时通过 [CompletableFuture.get] 阻塞等待至完成或 [timeoutMs] 超时；
     * - 若无在途读取且配置了只读票据通道，尝试从通道直接读取并校验一次。
     */
    fun awaitTicket(packageName: String, timeoutMs: Long = 3_000L): VerifiedDigestTicket? {
        require(timeoutMs >= 0L) { "timeoutMs 不能为负" }
        checkNotInterrupted()
        if (timeoutMs == 0L) return null
        val deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMs)
        val slot = slots.computeIfAbsent(packageName) { Slot() }
        val generation = slot.generation
        val pending = slot.inFlight
        // 等待共享计算只占用调用线程，超时或中断时不得取消生产者。
        val waited = if (pending != null) {
            if (pending.owner === Thread.currentThread() || pending.generation != generation) return null
            try {
                waitResult { pending.result.get(deadline - System.nanoTime(), TimeUnit.NANOSECONDS) }.second ?: return null
            } catch (_: TimeoutException) {
                return null
            }
        } else null
        if (slot.generation != generation || deadline - System.nanoTime() <= 0L) return null
        if (waited == null && slot.state.get().entry == null && !readsTickets) return null

        // 安装快照和通道都可能阻塞。只取消本次私有读取，总预算从进入 awaitTicket 开始。
        val read = FutureTask<VerifiedDigestTicket?> {
            if (waited != null) return@FutureTask waited.takeIf { matchesCurrent(packageName, it) }
            cachedTicket(packageName)?.let { return@FutureTask it }
            if (!readsTickets || deadline - System.nanoTime() <= 0L) return@FutureTask null
            val before = reusableSnapshot(packageName) ?: return@FutureTask null
            val stamp = key(packageName, before)
            checkNotInterrupted()
            if (deadline - System.nanoTime() <= 0L || slot.generation != generation) return@FutureTask null
            val raw = safeReadTicket(packageName, VerifiedDigestTicket.fileName(stamp)) ?: return@FutureTask null
            val ticket = VerifiedDigestTicket.parse(raw) ?: return@FutureTask null
            checkNotInterrupted()
            ticket.takeIf {
                deadline - System.nanoTime() > 0L && it.matches(packageName, before.installation.versionCode, stamp) &&
                    reusableSnapshot(packageName) == before
            }
        }
        ForkJoinPool.commonPool().execute(read)
        return try {
            val ticket = waitResult { read.get(deadline - System.nanoTime(), TimeUnit.NANOSECONDS) }
            ticket.takeIf { slot.generation == generation && deadline - System.nanoTime() > 0L }
        } catch (_: TimeoutException) {
            null
        } finally {
            val _ = read.cancel(true)
        }
    }

    private fun reusableSnapshot(pkg: String): Snapshot? = capture(pkg)?.takeIf { snap ->
        snap.files.all { it.canReuse(System.currentTimeMillis()) }
    }

    private fun matchesCurrent(pkg: String, ticket: VerifiedDigestTicket): Boolean {
        val current = reusableSnapshot(pkg) ?: return false
        return ticket.matches(pkg, current.installation.versionCode, key(pkg, current))
    }

    private inline fun <T> waitResult(get: () -> T): T = try {
        get()
    } catch (e: InterruptedException) {
        Thread.currentThread().interrupt()
        throw e
    } catch (e: ExecutionException) {
        val cause = e.cause ?: throw e
        if (cause is InterruptedException) Thread.currentThread().interrupt()
        throw cause
    }

    /**
     * 获取当前有效核验票据；缓存未命中时通过 [current] 单飞计算完整 DEX 摘要并构造票据。
     * 注意：即便底层文件系统未提供 POSIX `fileKey`/`ctime`（如 Windows 测试环境），只要本次完整计算成功仍会返回有效票据。
     */
    fun getOrComputeTicket(packageName: String, onRead: () -> Unit = {}): VerifiedDigestTicket? =
        query(packageName, onRead).second

    private fun publish(pkg: String, snapshot: Snapshot, identity: HostCodeIdentity): VerifiedDigestTicket {
        val stamp = key(pkg, snapshot)
        val document = VerifiedDigestTicket(
            packageName = pkg,
            versionCode = identity.versionCode,
            installation = stamp,
            dexSha256 = identity.dexSha256,
        )
        if (!publishesTickets) return document
        if (published[pkg] == stamp) return document
        val ok = timing.measure("ticket_publish") {
            safePublishTicket(pkg, VerifiedDigestTicket.fileName(stamp), document.toJson())
        }
        if (ok) published[pkg] = stamp
        return document
    }

    private fun safeReadTicket(pkg: String, name: String): String? =
        catchingNonFatalOrNull { readTicket(pkg, name) }

    private fun safePublishTicket(pkg: String, name: String, payload: String): Boolean =
        catchingNonFatalOrNull { publishTicket(pkg, name, payload) } ?: false

    private fun checkNotInterrupted() {
        if (Thread.currentThread().isInterrupted) {
            throw InterruptedException("DEX 身份核验已中断")
        }
    }

    fun current(packageName: String): HostCodeIdentity? = current(packageName) {}

    /** 每次实际开始完整 DEX 摘要读取仅回调一次；缓存命中不回调。 */
    fun current(packageName: String, onRead: () -> Unit): HostCodeIdentity? =
        query(packageName, onRead).first

    private fun query(packageName: String, onRead: () -> Unit): Pair<HostCodeIdentity?, VerifiedDigestTicket?> {
        checkNotInterrupted()
        val slot = slots.computeIfAbsent(packageName) { Slot() }
        // 锁内只选出唯一执行者，等待者在锁外复用同一次核验的身份和票据。
        val flight = synchronized(slot) {
            val pending = slot.inFlight
            check(pending?.owner !== Thread.currentThread()) { "不能递归核验同一安装包" }
            pending ?: Flight(slot.generation).also { slot.inFlight = it }
        }
        if (flight.owner !== Thread.currentThread()) {
            val result = waitResult { flight.result.get() }
            val ticket = result.second ?: return null to null
            return if (matchesCurrent(packageName, ticket) && slot.generation == flight.generation) result else null to null
        }
        return try {
            val result = locked(packageName) { persistent ->
                currentLocked(packageName, slot, onRead, persistent)
            }
            val _ = flight.result.complete(result)
            result
        } catch (t: Throwable) {
            val _ = flight.result.completeExceptionally(t)
            if (t is InterruptedException) Thread.currentThread().interrupt()
            throw t
        } finally {
            slot.inFlight = null
        }
    }

    private fun currentLocked(
        packageName: String,
        slot: Slot,
        onRead: () -> Unit,
        persistent: Boolean,
    ): Pair<HostCodeIdentity?, VerifiedDigestTicket?> {
        checkNotInterrupted()
        val initialState = slot.state.get()
        val generation = initialState.generation
        val before = capture(packageName)
        if (before == null || before.installation.files.isEmpty()) {
            slot.clearEntryIfGeneration(generation)
            return null to null
        }
        val reusable = before.files.all { it.canReuse(System.currentTimeMillis()) }
        val prior = initialState.entry
        if (prior?.generation == generation && prior.snapshot == before && reusable) {
            timing.record("identity_memory_hit", 0)
            val ticket = publish(packageName, before, prior.identity)
            val valid = prior.identity.takeIf { slot.generation == generation }
            return valid to (if (valid != null) ticket else null)
        }
        slot.clearEntryIfGeneration(generation)

        fun finalizeCandidate(
            candidate: HostCodeIdentity,
            persistRecord: Boolean,
            publishOutboundTicket: Boolean,
            existingTicket: VerifiedDigestTicket? = null,
        ): Pair<HostCodeIdentity?, VerifiedDigestTicket?> {
            checkNotInterrupted()
            if (slot.generation != generation || capture(packageName) != before || slot.generation != generation) {
                return null to null
            }
            val ticketObj = existingTicket ?: VerifiedDigestTicket(
                packageName = packageName,
                versionCode = candidate.versionCode,
                installation = key(packageName, before),
                dexSha256 = candidate.dexSha256,
            )
            if (reusable) {
                // 原子 CAS 校对代际并发布内存缓存：若并发发生 invalidate，立即拒绝发布与落盘
                if (!slot.tryPublish(generation, Entry(generation, before, candidate))) {
                    return null to null
                }
                if (persistRecord && slot.generation == generation) {
                    save(packageName, before, candidate)
                }
                if (publishOutboundTicket && slot.generation == generation) {
                    val _ = publish(packageName, before, candidate)
                }
                if (slot.generation != generation) {
                    val _ = record(packageName)?.delete()
                    slot.clearEntryIfGeneration(generation)
                    return null to null
                }
            }
            return candidate to ticketObj
        }

        // 路径 1：私有持久化记录命中
        val stored = if (reusable && persistent) load(packageName, before) else null
        if (stored != null) {
            val finalized = finalizeCandidate(stored, persistRecord = false, publishOutboundTicket = true)
            if (finalized.first != null) {
                timing.record("identity_record_hit", 0)
                return finalized
            }
            if (slot.generation != generation) return null to null
        }

        // 路径 2：可信票据通道命中或有界等待同包在途读取（遇中断立即终止，不落入重型摘要计算）
        if (reusable && readsTickets) {
            checkNotInterrupted()
            val stamp = key(packageName, before)
            val ticket = timing.measure("ticket_read") {
                var document = safeReadTicket(packageName, VerifiedDigestTicket.fileName(stamp))?.let(VerifiedDigestTicket::parse)
                val lease = if (document == null) safeReadTicket(packageName, VerifiedDigestTicket.pendingName(stamp))?.let(DigestReadLease::parse) else null
                val now = ticketClock()
                val leaseRemaining = if (lease != null) lease.expiresNanos - now else 0L
                if (document == null && lease?.installation == stamp && leaseRemaining in 1L..MAX_LEASE_WAIT_NANOS) {
                    timing.measure("ticket_wait") {
                        val localDeadlineMono = System.nanoTime() + minOf(leaseRemaining, MAX_LEASE_WAIT_NANOS)
                        var iterations = 0
                        while (document == null &&
                            slot.generation == generation &&
                            iterations < MAX_TICKET_WAIT_ITERATIONS &&
                            ticketClock() - lease.expiresNanos < 0L &&
                            System.nanoTime() - localDeadlineMono < 0L
                        ) {
                            checkNotInterrupted()
                            try {
                                Thread.sleep(TICKET_POLL_INTERVAL_MS)
                            } catch (e: InterruptedException) {
                                Thread.currentThread().interrupt()
                                throw e
                            }
                            checkNotInterrupted()
                            iterations++
                            document = safeReadTicket(packageName, VerifiedDigestTicket.fileName(stamp))?.let(VerifiedDigestTicket::parse)
                        }
                    }
                }
                document
            }
            checkNotInterrupted()
            if (ticket?.matches(packageName, before.installation.versionCode, stamp) == true) {
                val imported = HostCodeIdentity(packageName, before.installation.versionCode, ticket.dexSha256)
                val finalized = finalizeCandidate(
                    candidate = imported,
                    persistRecord = persistent,
                    publishOutboundTicket = false,
                    existingTicket = ticket,
                )
                if (finalized.first != null) {
                    timing.record("ticket_hit", 0)
                    return finalized
                }
                if (slot.generation != generation) return null to null
            }
        }

        // 路径 3：冷计算完整 DEX 摘要（计算前/后均检查中断与代际一致性）
        checkNotInterrupted()
        if (slot.generation != generation) return null to null
        val identity = try {
            if (reusable && publishesTickets) {
                val stamp = key(packageName, before)
                val _ = safePublishTicket(
                    packageName,
                    VerifiedDigestTicket.pendingName(stamp),
                    DigestReadLease(stamp, ticketClock() + MAX_LEASE_WAIT_NANOS).toJson(),
                )
            }
            checkNotInterrupted()
            onRead()
            val computedSha = timing.measure("digest_full") {
                if (digest === DEFAULT_DIGEST) DexDigest.of(before.installation.files, timing) else digest(before.installation.files)
            }
            checkNotInterrupted()
            HostCodeIdentity(packageName, before.installation.versionCode, computedSha)
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            throw e
        } catch (e: CancellationException) {
            throw e
        } catch (_: IOException) {
            return null to null
        } catch (_: IllegalArgumentException) {
            // 例如拆分包尚未完全落盘，安装快照没有可用的 DEX。
            return null to null
        }
        return finalizeCandidate(identity, persistRecord = persistent, publishOutboundTicket = true)
    }

    /** 不等磁盘读取结束；下一次查询不能复用当前代际的结果。 */
    fun invalidate(packageName: String) {
        val _ = slots.computeIfAbsent(packageName) { Slot() }.bumpGeneration()
        val _ = published.remove(packageName)
        val _ = record(packageName)?.delete()
    }

    private fun record(pkg: String): File? = directory?.let { File(it, hash(pkg) + ".identity") }
    private fun hash(value: String): String = io.github.wzgrx.dexadapt.Hex.of(
        MessageDigest.getInstance("SHA-256").digest(value.toByteArray(Charsets.UTF_8)),
    )

    private fun key(pkg: String, value: Snapshot): String {
        val fields = listOf(
            "identity-v1",
            pkg,
            value.installation.versionCode.toString(),
            value.installation.lastUpdateTime.toString(),
            value.files.size.toString(),
        ) + value.files.flatMap { listOf(it.path, it.bytes.toString(), it.modified.toString(), it.key.orEmpty(), it.changed.toString()) }
        return hash(fields.joinToString("") { it.length.toString() + ":" + it })
    }

    private fun load(pkg: String, value: Snapshot): HostCodeIdentity? = try {
        val file = record(pkg)
        val raw = if (file != null && file.isFile && !Files.isSymbolicLink(file.toPath())) {
            BoundedFileReads.readUtf8(file, 1024L)
        } else {
            null
        }
        val lines = raw?.trimEnd('\r', '\n')?.lines()
        if (lines == null || lines.size != 3 || lines[0] != key(pkg, value) || !lines[1].matches(Regex("[a-f0-9]{64}")) ||
            lines[2] != hash(lines[0] + "\n" + lines[1])
        ) {
            null
        } else {
            HostCodeIdentity(pkg, value.installation.versionCode, lines[1])
        }
    } catch (e: CancellationException) {
        throw e
    } catch (e: InterruptedException) {
        Thread.currentThread().interrupt()
        throw e
    } catch (e: VirtualMachineError) {
        throw e
    } catch (_: Exception) {
        null
    }

    private fun save(pkg: String, value: Snapshot, identity: HostCodeIdentity) {
        val file = record(pkg) ?: return
        val _ = catchingNonFatalOrNull {
            val keyText = key(pkg, value)
            val text = keyText + "\n" + identity.dexSha256
            AtomicFiles.writeText(file, text + "\n" + hash(text) + "\n", fsync = true)
        }
    }

    private fun <T> locked(pkg: String, block: (Boolean) -> T): T {
        val file = record(pkg) ?: return block(false)
        return synchronized(locks.computeIfAbsent(file.absolutePath) { Any() }) {
            val lockFile = try {
                val _ = file.parentFile?.mkdirs()
                RandomAccessFile(File(file.path + ".lock"), "rw")
            } catch (_: IOException) {
                null
            } catch (_: SecurityException) {
                null
            }
            if (lockFile == null) block(false) else lockFile.use { channel ->
                val lock = try {
                    timing.measure("digest_lock_wait") { channel.channel.lock() }
                } catch (_: IOException) {
                    null
                }
                if (lock == null) block(false) else lock.use { block(true) }
            }
        }
    }

    private companion object {
        const val MAX_LEASE_WAIT_NANOS: Long = 3_000_000_000L
        const val TICKET_POLL_INTERVAL_MS: Long = 20L
        const val MAX_TICKET_WAIT_ITERATIONS: Int = 180
        val locks = ConcurrentHashMap<String, Any>()
        val DEFAULT_DIGEST: (List<File>) -> String = DexDigest::of
    }

    private fun capture(packageName: String): Snapshot? = timing.measure("install_snapshot") { captureSnapshot(packageName) }

    private fun captureSnapshot(packageName: String): Snapshot? {
        val installation = snapshot(packageName)?.let { it.copy(files = it.files.toList()) } ?: return null
        val files = try {
            installation.files.map(::fileState)
        } catch (_: IOException) {
            return null
        }
        return Snapshot(installation, files)
    }

    private fun FileState.canReuse(nowMillis: Long): Boolean {
        if (key == null || changed == null) return false
        val instant = changed.toInstant()
        // 部分 Android 文件系统/实现的 ctime 只有秒级精度；同一秒内的多次写入可能不可区分。
        // 对该精度及不可靠的未来时钟，只返回本次读取结果，不留下可复用的条目。
        if (instant.nano == 0 && nowMillis - changed.toMillis() < 2_000L) return false
        return changed.toMillis() <= nowMillis
    }

    private fun fileState(file: File): FileState {
        val path = file.toPath()
        val unix = try {
            Files.readAttributes(path, "unix:size,lastModifiedTime,fileKey,ctime")
        } catch (_: UnsupportedOperationException) {
            null
        } catch (_: IllegalArgumentException) {
            null
        }
        if (unix != null) {
            return FileState(
                file.absolutePath,
                unix.getValue("size") as Long,
                unix.getValue("lastModifiedTime") as FileTime,
                unix["fileKey"]?.toString(),
                unix["ctime"] as? FileTime,
            )
        }
        val basic = Files.readAttributes(path, BasicFileAttributes::class.java)
        return FileState(file.absolutePath, basic.size(), basic.lastModifiedTime(), basic.fileKey()?.toString(), null)
    }
}
