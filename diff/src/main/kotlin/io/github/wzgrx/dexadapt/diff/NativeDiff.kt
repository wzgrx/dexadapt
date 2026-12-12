package io.github.wzgrx.dexadapt.diff

import io.github.wzgrx.dexadapt.apk.Elf
import io.github.wzgrx.dexadapt.apk.FlutterSnapshotInspector
import java.io.File
import java.util.zip.ZipFile

/**
 * 原生层的差异（设计 10.10）：同一个 `.so` 在新旧两版的导出符号、依赖库与 Flutter `libapp.so` AOT 快照哈希漂移。
 *
 * v0.15.0：改用 [Elf.parseFromZip] 流式随机访问，解析 80–150MB `libapp.so` / `libxwebcore.so` 不再整文件读入堆内存。
 */
object NativeDiff {
    private val PREFERRED = listOf("arm64-v8a", "armeabi-v7a", "x86_64", "x86")

    private data class LibRef(val apk: File, val entryName: String)

    /** [old]、[new] 是两个版本的安装包文件（base 和拆分包）；结果的 changed 每行一个库。 */
    fun of(old: List<File>, new: List<File>, limit: Int = 12): Delta {
        val a = libs(old)
        val b = libs(new)
        val abi = PREFERRED.firstOrNull { it in a.keys && it in b.keys } ?: (a.keys intersect b.keys).firstOrNull() ?: return Delta()
        val la = a.getValue(abi)
        val lb = b.getValue(abi)
        val changed = ArrayList<String>()
        for (name in (la.keys intersect lb.keys).sorted()) {
            val refA = la.getValue(name)
            val refB = lb.getValue(name)
            val x = runCatching { Elf.parseFromZip(refA.apk, refA.entryName) }.getOrNull() ?: continue
            val y = runCatching { Elf.parseFromZip(refB.apk, refB.entryName) }.getOrNull() ?: continue
            val ex = x.exported.toSet()
            val ey = y.exported.toSet()
            // JNI 函数（Java_…）排前面：原生 Hook 和 Java 层的 native 方法都靠它们
            val jniFirst = compareBy<String>({ !it.startsWith("Java_") }, { it })
            val added = (ey - ex).sortedWith(jniFirst)
            val removed = (ex - ey).sortedWith(jniFirst)
            val neededAdded = y.needed - x.needed.toSet()
            val neededRemoved = x.needed - y.needed.toSet()

            val flutterNote = if (name == "libapp.so") {
                val snapA = runCatching {
                    Elf.withZipEntryChannel(refA.apk, refA.entryName) { ch, off, len -> FlutterSnapshotInspector.inspect(ch, off, len, abi) }
                }.getOrNull()
                val snapB = runCatching {
                    Elf.withZipEntryChannel(refB.apk, refB.entryName) { ch, off, len -> FlutterSnapshotInspector.inspect(ch, off, len, abi) }
                }.getOrNull()
                val hashA = snapA?.snapshotHash
                val hashB = snapB?.snapshotHash
                if (hashA != null && hashB != null && hashA != hashB) {
                    "Flutter AOT snapshot_hash 变化（${hashA.take(12)} → ${hashB.take(12)}）"
                } else null
            } else null

            if (added.isEmpty() && removed.isEmpty() && neededAdded.isEmpty() && neededRemoved.isEmpty() && flutterNote == null) continue
            changed += buildString {
                append(name).append("：")
                val parts = ArrayList<String>()
                if (removed.isNotEmpty()) parts += "去掉导出 ${removed.size}（${sample(removed, limit)}）"
                if (added.isNotEmpty()) parts += "新增导出 ${added.size}（${sample(added, limit)}）"
                val jniGone = removed.count { it.startsWith("Java_") }
                if (jniGone > 0) parts += "其中 JNI 函数去掉 $jniGone 个"
                if (neededAdded.isNotEmpty()) parts += "新依赖 ${neededAdded.joinToString()}"
                if (neededRemoved.isNotEmpty()) parts += "不再依赖 ${neededRemoved.joinToString()}"
                if (flutterNote != null) parts += flutterNote
                append(parts.joinToString("；"))
            }
        }
        return Delta(changed = changed)
    }

    private fun sample(list: List<String>, n: Int) = list.take(n).joinToString(", ") + if (list.size > n) " …" else ""

    /** ABI → 库名 → (APK, ZipEntry) 索引（不读取字节）。 */
    private fun libs(files: List<File>): Map<String, Map<String, LibRef>> {
        val out = LinkedHashMap<String, MutableMap<String, LibRef>>()
        for (f in files) ZipFile(f).use { z ->
            for (e in z.entries()) {
                val parts = e.name.split('/')
                if (parts.size != 3 || parts[0] != "lib" || !e.name.endsWith(".so")) continue
                out.getOrPut(parts[1]) { LinkedHashMap() }.putIfAbsent(parts[2], LibRef(f, e.name))
            }
        }
        return out
    }
}
