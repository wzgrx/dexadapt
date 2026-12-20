package io.github.wzgrx.dexadapt.hooks

import io.github.wzgrx.dexadapt.hooks.BlackBoxFlightRecorder.Level
import io.github.wzgrx.dexadapt.hooks.BlackBoxFlightRecorder.StorageReport
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.nio.file.Files
import java.util.concurrent.CyclicBarrier
import java.util.concurrent.Executors
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit

class BlackBoxStorageTest {
    @get:Rule val temp = TemporaryFolder()

    @Test
    fun `分类统计包括空文件且仅清理指定范围`() {
        val dir = File(temp.root, "logs")
        val box = BlackBoxFlightRecorder(dir, "main")
        val empty = StorageReport(0, 0, 0, 0, 0, 0, 0)
        assertEquals(empty, box.storageReport())
        assertEquals(0, box.clearAll())
        assertFalse(dir.exists())
        assertTrue(dir.mkdir())
        box.currentFlightFile.writeBytes(ByteArray(2))
        box.previousFlightFile.writeBytes(ByteArray(3))
        box.crashBlackboxFile.writeBytes(ByteArray(5))
        box.anrBlackboxFile.writeBytes(ByteArray(7))
        File(dir, "orphan.tmp").writeBytes(ByteArray(11))
        File(dir, "empty.tmp").writeBytes(ByteArray(0))
        val other = File(dir, "other.txt").apply { writeText("保留") }
        val nested = File(dir, "nested.tmp").apply { assertTrue(mkdir()) }
        val child = File(nested, "x.tmp").apply { writeText("保留") }
        assertEquals(StorageReport(2, 3, 5, 7, 11, 28, 6), box.storageReport())
        assertEquals(1, box.clearFlightLogs(includePrevious = false))
        assertEquals(StorageReport(0, 3, 5, 7, 11, 26, 5), box.storageReport())
        assertTrue(box.clearCrashBlackbox())
        assertFalse(box.clearCrashBlackbox())
        assertTrue(box.clearAnrBlackbox())
        assertFalse(box.clearAnrBlackbox())
        assertEquals(3, box.clearAll())
        assertEquals(0, box.clearAll())
        assertEquals(empty, box.storageReport())
        assertTrue(other.isFile && child.isFile)
    }

    @Test
    fun `清理复位节流和指定的面包屑并丢弃旧队列写入`() {
        val queue = ArrayDeque<Runnable>()
        val box = BlackBoxFlightRecorder(temp.root, "main", asyncExecutor = { queue.addLast(it) }, clockMs = { 1L })
        fun emit(text: String) = box.record(Level.INFO, "event", message = text)
        emit("old")
        emit("throttled")
        assertEquals(1, queue.size)
        assertEquals(0, box.clearFlightLogs())
        assertEquals(2, box.snapshotBreadcrumbs().size)
        emit("new")
        assertEquals(2, queue.size)
        queue.removeFirst().run()
        assertFalse(box.currentFlightFile.exists())
        queue.removeFirst().run()
        assertTrue(box.currentFlightFile.readText().contains("new"))
        assertEquals(1, box.clearAll(clearBreadcrumbs = false))
        assertNotNull(box.latestBreadcrumb())
        emit("again")
        queue.removeFirst().run()
        assertEquals(1, box.clearFlightLogs(clearBreadcrumbs = true))
        assertNull(box.latestBreadcrumb())
        emit("last")
        queue.removeFirst().run()
        box.previousFlightFile.writeText("prev")
        box.crashBlackboxFile.writeText("crash")
        box.anrBlackboxFile.writeText("anr")
        assertEquals(4, box.clearAll())
        assertNull(box.latestBreadcrumb())
    }

    @Test
    fun `并发清理仅计数一次且容量快照不出现半清理状态`() {
        val box = BlackBoxFlightRecorder(temp.root, "main")
        val files = listOf(
            box.currentFlightFile, box.previousFlightFile, box.crashBlackboxFile, box.anrBlackboxFile,
            File(temp.root, "pending.tmp"),
        )
        val pool = Executors.newFixedThreadPool(4)
        val start = CyclicBarrier(4)
        try {
            repeat(8) {
                for (file in files) file.writeBytes(byteArrayOf(1))
                val clears = List(2) {
                    pool.submit<Int> {
                        val _ = start.await(10, TimeUnit.SECONDS)
                        box.clearAll()
                    }
                }
                val reports = List(2) {
                    pool.submit<StorageReport> {
                        val _ = start.await(10, TimeUnit.SECONDS)
                        box.storageReport()
                    }
                }
                assertEquals(listOf(0, 5), clears.map { it.get(10, TimeUnit.SECONDS) }.sorted())
                for (future in reports) {
                    val report = future.get(10, TimeUnit.SECONDS)
                    assertTrue(report.fileCount == 0 || report.fileCount == 5)
                    assertEquals(report.fileCount.toLong(), report.totalBytes)
                }
            }
        } finally {
            val _ = pool.shutdownNow()
        }
    }

    @Test
    fun `核心文件和临时文件的软链以及目录软链均不跟随也不删除`() {
        val outside = temp.newFolder("outside")
        val original = File(outside, "flight_current.jsonl").apply { writeText("保留") }
        val box = BlackBoxFlightRecorder(temp.newFolder("logs"), "main")
        val links = listOf(
            box.currentFlightFile, box.previousFlightFile, box.crashBlackboxFile, box.anrBlackboxFile,
            File(box.dir, "file.tmp"), File(box.dir, "dir.tmp"), File(temp.root, "linked"),
        )
        try {
            for (file in links) {
                val target = if (file.name == "linked" || file.name == "dir.tmp") outside else original
                val _ = Files.createSymbolicLink(file.toPath(), target.toPath())
            }
            for (recorder in listOf(box, BlackBoxFlightRecorder(links.last(), "main"))) {
                assertEquals(StorageReport(0, 0, 0, 0, 0, 0, 0), recorder.storageReport())
                assertFalse(recorder.clearCrashBlackbox())
                assertFalse(recorder.clearAnrBlackbox())
                assertEquals(0, recorder.clearFlightLogs())
                assertEquals(0, recorder.clearAll())
            }
            assertTrue(links.all { Files.isSymbolicLink(it.toPath()) })
            assertEquals("保留", original.readText())
        } finally {
            for (link in links) {
                val _ = Files.deleteIfExists(link.toPath())
            }
        }
    }

    private fun writeCrash(box: BlackBoxFlightRecorder) {
        val attribution = CrashGuard.Attribution(
            CrashGuard.AttributionLevel.HOST_OR_UNKNOWN, null, null, null, false, emptyList(), "summary",
        )
        box.writeCrashBlackboxSync(JavaCrashBlackboxHandler.BlackboxRecord("main", attribution, false, "stack", 1), 1, "1")
    }

    private fun writeAnr(box: BlackBoxFlightRecorder) {
        box.appendAnrBlackboxSync(
            BlackBoxFlightRecorder.AnrSnapshot(1, "main", 100, true, "main", CrashGuard.AttributionLevel.HOST_OR_UNKNOWN),
        )
    }

    @Test
    fun `中间软链阻止创建子目录及已有目录内的轮转写入和清理`() {
        val outside = temp.newFolder("real")
        val link = Files.createSymbolicLink(File(temp.root, "alias").toPath(), outside.toPath())
        try {
            val path = link.resolve("nested/logs").toFile()
            val real = File(outside, "nested/logs")
            fun attempt() {
                val box = BlackBoxFlightRecorder(path, "main")
                assertFalse(box.rotateSessionOnBoot())
                box.record(Level.ERROR, "event", message = "blocked")
                writeCrash(box)
                writeAnr(box)
                assertEquals(0, box.storageReport().fileCount)
                assertEquals(0, box.clearAll())
            }
            attempt()
            assertFalse(File(outside, "nested").exists())
            val normal = BlackBoxFlightRecorder(real, "main")
            normal.record(Level.WARN, "event", message = "original")
            val original = normal.currentFlightFile.readText()
            attempt()
            assertEquals(original, normal.currentFlightFile.readText())
            assertEquals(1, real.listFiles()?.size)
            assertTrue(normal.rotateSessionOnBoot())
            writeCrash(normal)
            writeAnr(normal)
            assertEquals(3, normal.clearAll())
        } finally {
            Files.delete(link)
        }
    }

    @Test
    fun `等待写入锁期间清空记录后崩溃和 ANR 均不复写旧面包屑`() {
        val box = BlackBoxFlightRecorder(temp.root, "main")
        val lockField = BlackBoxFlightRecorder::class.java.getDeclaredField("ioLock").apply { isAccessible = true }
        val lock = requireNotNull(lockField.get(box))
        for (crash in listOf(true, false)) {
            box.record(Level.WARN, "event", message = "oldMarker")
            val write = FutureTask {
                if (crash) writeCrash(box) else writeAnr(box)
            }
            val writer = Thread(write)
            // 持有写入锁，等写线程确实阻塞后先清理，再让它继续。旧实现此时已取走旧快照。
            synchronized(lock) {
                writer.start()
                val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
                while (writer.state != Thread.State.BLOCKED && !write.isDone && System.nanoTime() < deadline) {
                    Thread.sleep(1)
                }
                assertEquals(Thread.State.BLOCKED, writer.state)
                val _ = box.clearAll(clearBreadcrumbs = true)
                box.record(Level.WARN, "event", message = "newMarker")
            }
            write.get(5, TimeUnit.SECONDS)
            val payload = (if (crash) box.crashBlackboxFile else box.anrBlackboxFile).readText()
            assertFalse("oldMarker" in payload)
            assertTrue("newMarker" in payload)
            val _ = box.clearAll()
        }
    }
}
