package io.github.wzgrx.dexadapt.diff

import io.github.wzgrx.dexadapt.apk.Elf
import io.github.wzgrx.dexadapt.apk.FlutterSnapshotInspector
import java.io.File
import java.util.concurrent.CancellationException
import java.util.zip.ZipFile
import kotlin.math.abs

/**
 * 原生层的差异（设计 10.10）：同一个 `.so` 在新旧两版的导出符号、符号尺寸漂移、Build-ID 变化、
 * 依赖库与 Flutter `libapp.so` AOT 快照哈希漂移。
 *
 * v0.17.0：
 * - `libapp.so` 在同一个 [Elf.withZipEntryChannel] 通道内先 `Elf.parse` 再复用
 *   [FlutterSnapshotInspector.inspectParsed]，彻底消除双重打开与双重解析；
 * - 补齐 `buildId` 变化检测与同名导出符号 `st_size` 显著漂移检测；
 * - 清除 `runCatching`，绝不吞噬 [VirtualMachineError] 与 [CancellationException]。
 */
object NativeDiff {
    private val PREFERRED = listOf("arm64-v8a", "armeabi-v7a", "x86_64", "x86")
    private const val MIN_SIZE_DRIFT_BYTES = 64L
    private const val MIN_SIZE_DRIFT_RATIO_BYTES = 8L
    private const val MIN_SIZE_DRIFT_RATIO = 0.25

    private data class LibRef(val apk: File, val entryName: String)

    private data class ParsedLib(
        val elf: Elf,
        val flutterSnapshotHash: String? = null,
    )

    /** [old]、[new] 是两个版本的安装包文件（base 和拆分包）；遍历所有共同 ABI 下的同名库，结果的 changed 每行标明 `abi/库名`。 */
    fun of(old: List<File>, new: List<File>, limit: Int = 12): Delta {
        val a = libs(old)
        val b = libs(new)
        val commonAbis = PREFERRED.filter { it in a.keys && it in b.keys } +
            ((a.keys intersect b.keys) - PREFERRED.toSet()).sorted()
        if (commonAbis.isEmpty()) return Delta()
        val changed = ArrayList<String>()
        for (abi in commonAbis) {
            val la = a.getValue(abi)
            val lb = b.getValue(abi)
            for (name in (la.keys intersect lb.keys).sorted()) {
                val parsedA = parseLib(la.getValue(name), name, abi) ?: continue
                val parsedB = parseLib(lb.getValue(name), name, abi) ?: continue
                val x = parsedA.elf
                val y = parsedB.elf

                val xExportsByName = x.exportedSymbols.associateBy { it.name }
                val yExportsByName = y.exportedSymbols.associateBy { it.name }
                val ex = xExportsByName.keys
                val ey = yExportsByName.keys

                // JNI 函数（Java_…）排前面：原生 Hook 和 Java 层的 native 方法都靠它们
                val jniFirst = compareBy<String>({ !it.startsWith("Java_") }, { it })
                val added = (ey - ex).sortedWith(jniFirst)
                val removed = (ex - ey).sortedWith(jniFirst)
                val neededAdded = y.needed - x.needed.toSet()
                val neededRemoved = x.needed - y.needed.toSet()

                // Build-ID 变化检测
                val buildIdNote = if (x.buildId != null && y.buildId != null && x.buildId != y.buildId) {
                    "Build-ID 变化（${x.buildId?.take(12)} → ${y.buildId?.take(12)}）"
                } else {
                    null
                }

                // 同名导出符号 st_size 显著漂移检测
                val sizeDrifts = ArrayList<Triple<String, Long, Long>>()
                for (symName in ex intersect ey) {
                    val oldSize = xExportsByName.getValue(symName).size
                    val newSize = yExportsByName.getValue(symName).size
                    if (isSignificantSizeDrift(oldSize, newSize)) {
                        sizeDrifts += Triple(symName, oldSize, newSize)
                    }
                }
                sizeDrifts.sortWith(
                    compareBy<Triple<String, Long, Long>>({ !it.first.startsWith("Java_") })
                        .thenByDescending { abs(it.third - it.second) }
                        .thenBy { it.first },
                )

                // Flutter AOT 快照哈希漂移（已复用同通道单次解析结果）
                val hashA = parsedA.flutterSnapshotHash
                val hashB = parsedB.flutterSnapshotHash
                val flutterNote = if (hashA != null && hashB != null && hashA != hashB) {
                    "Flutter AOT snapshot_hash 变化（${hashA.take(12)} → ${hashB.take(12)}）"
                } else {
                    null
                }

                if (added.isEmpty() && removed.isEmpty() && neededAdded.isEmpty() && neededRemoved.isEmpty() &&
                    buildIdNote == null && sizeDrifts.isEmpty() && flutterNote == null
                ) {
                    continue
                }

                changed += buildString {
                    append(abi).append('/').append(name).append("：")
                    val parts = ArrayList<String>()
                    if (removed.isNotEmpty()) parts += "去掉导出 ${removed.size}（${sample(removed, limit)}）"
                    if (added.isNotEmpty()) parts += "新增导出 ${added.size}（${sample(added, limit)}）"
                    val jniGone = removed.count { it.startsWith("Java_") }
                    if (jniGone > 0) parts += "其中 JNI 函数去掉 $jniGone 个"
                    if (sizeDrifts.isNotEmpty()) {
                        val driftText = sizeDrifts.map { (n, o, nw) -> "$n($o→$nw)" }
                        parts += "导出尺寸漂移 ${sizeDrifts.size}（${sample(driftText, limit)}）"
                    }
                    if (neededAdded.isNotEmpty()) parts += "新依赖 ${neededAdded.joinToString()}"
                    if (neededRemoved.isNotEmpty()) parts += "不再依赖 ${neededRemoved.joinToString()}"
                    if (buildIdNote != null) parts += buildIdNote
                    if (flutterNote != null) parts += flutterNote
                    append(parts.joinToString("；"))
                }
            }
        }
        return Delta(changed = changed)
    }

    /** 在单一通道内完成 ELF 解析及 `libapp.so` 的 Flutter 快照检查，避免双重打开与双重解析。 */
    private fun parseLib(ref: LibRef, name: String, abi: String): ParsedLib? = try {
        Elf.withZipEntryChannel(ref.apk, ref.entryName) { ch, off, len ->
            val elf = Elf.parse(ch, off, len)
            val flutterHash = if (name == "libapp.so") {
                try {
                    FlutterSnapshotInspector.inspectParsed(elf, ch, off, len, abi, emptyList(), false).snapshotHash
                } catch (e: CancellationException) {
                    throw e
                } catch (e: VirtualMachineError) {
                    throw e
                } catch (_: Exception) {
                    null
                }
            } else {
                null
            }
            ParsedLib(elf, flutterHash)
        }
    } catch (e: CancellationException) {
        throw e
    } catch (e: VirtualMachineError) {
        throw e
    } catch (_: Exception) {
        null
    }

    /** 判断同名导出符号的 `st_size` 是否发生显著漂移（绝对变化 >= 64B 对称生效；双侧正尺寸时变化 >= 8B 且比例 >= 25%）。 */
    internal fun isSignificantSizeDrift(oldSize: Long, newSize: Long): Boolean {
        if (oldSize < 0L || newSize < 0L || newSize == oldSize) return false
        val delta = abs(newSize - oldSize)
        if (delta >= MIN_SIZE_DRIFT_BYTES) return true
        return oldSize > 0L && newSize > 0L &&
            delta >= MIN_SIZE_DRIFT_RATIO_BYTES &&
            delta.toDouble() / oldSize.toDouble() >= MIN_SIZE_DRIFT_RATIO
    }

    private fun sample(list: List<String>, n: Int) = list.take(n).joinToString(", ") + if (list.size > n) " …" else ""

    /** ABI → 库名 → (APK, ZipEntry) 索引（不读取字节）。 */
    private fun libs(files: List<File>): Map<String, Map<String, LibRef>> {
        val out = LinkedHashMap<String, MutableMap<String, LibRef>>()
        for (f in files) ZipFile(f).use { z ->
            for (e in z.entries()) {
                val parts = e.name.split('/')
                if (parts.size != 3 || parts[0] != "lib" || !e.name.endsWith(".so")) continue
                val _ = out.getOrPut(parts[1]) { LinkedHashMap() }.putIfAbsent(parts[2], LibRef(f, e.name))
            }
        }
        return out
    }
}
