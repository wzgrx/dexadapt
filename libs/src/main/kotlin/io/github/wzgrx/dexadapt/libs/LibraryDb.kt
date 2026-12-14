@file:OptIn(kotlinx.serialization.ExperimentalSerializationApi::class)

package io.github.wzgrx.dexadapt.libs

import io.github.wzgrx.dexadapt.dexlib.ClassInfo
import io.github.wzgrx.dexadapt.io.AtomicFiles
import kotlinx.serialization.EncodeDefault
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.InputStream
import java.util.BitSet
import java.util.zip.GZIPInputStream
import java.util.zip.GZIPOutputStream

/**
 * 开源库指纹库：每个库若干版本，记下各版本用到的“有特征的字符串”（错误消息、头字段、配置键……）和用到它的类。
 *
 * 为什么用字符串：R8 会内联、合并类、删参数，方法体整段的指纹在 App 里只剩两三成对得上；字符串常量即使被内联到
 * 调用者里也还在。实测大型宿主 APK：OkHttp 3.14.9 的字符串 99% 都在，相邻版本之间靠“只有某些版本才有的字符串”区分。
 *
 * v0.17.0（FORMAT = 3）：
 * - 破除 64 版本硬上限，内部版本集合升级为变长 [BitSet] / `List<Long>` 位图，支持 64+ / 500+ 任意数量版本；
 * - 100% 兼容读取既有 `FORMAT = 2`（含内置 `/dexadapt/libs.json.gz`）与新 `FORMAT = 3`；
 * - 可选记录每个库类的轻量结构特征（父类、接口、字段数），供 [LibraryScanner] 在类投票平票时做结构消歧。
 */
@Serializable
data class LibraryDb(
    @EncodeDefault
    val format: Int = FORMAT,
    val libraries: List<Library>,
) {
    /** 库类的轻量结构摘要（父类、接口、字段数），用于类投票平票时辅助消歧。 */
    @Serializable
    data class ClassShape(
        val superName: String? = null,
        val interfaces: List<String> = emptyList(),
        val fieldCount: Int = 0,
    )

    @Serializable
    data class Library(
        /** Maven 坐标 `group:artifact`。 */
        val id: String,
        /** 显示名（OkHttp、Gson……）。 */
        val name: String,
        /** 收录的版本，旧的在前；FORMAT 3 不再受 64 版本上限限制。 */
        val versions: List<String>,
        /** 各版本的类名并集。 */
        val classes: List<String>,
        /** [classes] 每个类在低 64 个版本中的位掩码（兼容 FORMAT 2；完整位图见 [classVersionBits]）。 */
        val classVersions: List<Long> = emptyList(),
        val features: List<Feature>,
        /** FORMAT 3 变长 64 位字位图（支持 64+ 版本；版本数 ≤ 64 时为空以保持 JSON 紧凑）。 */
        val classVersionBits: List<List<Long>> = emptyList(),
        /** FORMAT 3 可选类结构特征列表（与 [classes] 下标对齐；旧 FORMAT 2 中为空）。 */
        val classShapes: List<ClassShape> = emptyList(),
    ) {
        /** 返回指定版本名的索引；不存在时抛出 [IllegalArgumentException]。 */
        fun versionIndex(version: String): Int =
            versions.indexOf(version).also { require(it >= 0) { "$id 没有版本 $version" } }

        /** 判断指定版本下标是否在收录范围内。 */
        fun hasVersion(index: Int): Boolean = index in versions.indices

        /** 判断指定版本名是否存在于本库中。 */
        fun hasVersion(version: String): Boolean = version in versions

        /**
         * 兼容旧版 64 位掩码接口（`< 64` 个版本时完全兼容既有调用方；
         * 当版本下标 ≥ 64 时请改用 [versionIndex] / [hasVersion] / [features]）。
         */
        fun mask(version: String): Long {
            val idx = versionIndex(version)
            require(idx < 64) { "$id 版本 $version 下标 $idx 超出 64 位 Long 掩码范围，请改用 versionIndex/hasVersion" }
            return 1L shl idx
        }

        /** 判断第 [classIndex] 个类是否出现在第 [versionIndex] 个版本中（全版本无上限支持）。 */
        fun classHasVersion(classIndex: Int, versionIndex: Int): Boolean {
            if (classIndex !in classes.indices || versionIndex < 0) return false
            val wordIdx = versionIndex ushr 6
            val bit = 1L shl (versionIndex and 63)
            val words = classVersionBits.getOrNull(classIndex)
            return if (!words.isNullOrEmpty()) {
                wordIdx < words.size && (words[wordIdx] and bit) != 0L
            } else {
                wordIdx == 0 && ((classVersions.getOrNull(classIndex) ?: 0L) and bit) != 0L
            }
        }

        /** 返回第 [classIndex] 个类对应的版本 [BitSet] 副本。 */
        fun classVersionBitSet(classIndex: Int): BitSet {
            if (classIndex !in classes.indices) return BitSet()
            val words = classVersionBits.getOrNull(classIndex)
            return when {
                !words.isNullOrEmpty() -> BitSet.valueOf(words.toLongArray())
                else -> {
                    val low = classVersions.getOrNull(classIndex) ?: 0L
                    if (low != 0L) BitSet.valueOf(longArrayOf(low)) else BitSet()
                }
            }
        }

        /** 指定版本的特征（基于全版本位图，支持 64+ / 500+ 任意版本）。 */
        fun features(version: String): List<Feature> {
            val idx = versionIndex(version)
            return features.filter { it.hasVersion(idx) }
        }

        /** 指定版本的类（有特征字符串的，全版本无上限支持；若历史格式缺失类版本位集则回退按特征聚合）。 */
        fun classCount(version: String): Int {
            val idx = versionIndex(version)
            if (classVersionBits.isEmpty() && classVersions.isEmpty()) {
                return features.asSequence()
                    .filter { it.hasVersion(idx) }
                    .flatMap { it.c.asSequence() }
                    .toSet()
                    .size
            }
            return classes.indices.count { ci -> classHasVersion(ci, idx) }
        }
    }

    /**
     * 一个字符串特征：
     * - [v] 为低 64 位版本掩码（兼容 FORMAT 2）；
     * - [vw] 为 FORMAT 3 变长 64 位字位图（支持 64+ 任意版本；为空时回退使用 [v]）；
     * - [c] 为用到该字符串的类下标列表（对应 [Library.classes]）。
     */
    @Serializable
    data class Feature(
        val s: String,
        val v: Long = 0L,
        val c: List<Int>,
        val vw: List<Long> = emptyList(),
    ) {
        /** 判断该特征是否出现在第 [versionIndex] 个版本中（O(1) 零分配）。 */
        fun hasVersion(versionIndex: Int): Boolean {
            if (versionIndex < 0) return false
            val wordIdx = versionIndex ushr 6
            val bit = 1L shl (versionIndex and 63)
            return if (vw.isNotEmpty()) {
                wordIdx < vw.size && (vw[wordIdx] and bit) != 0L
            } else {
                wordIdx == 0 && (v and bit) != 0L
            }
        }

        /** 将版本位图转换为 [BitSet]。 */
        fun versionBitSet(): BitSet = when {
            vw.isNotEmpty() -> BitSet.valueOf(vw.toLongArray())
            v != 0L -> BitSet.valueOf(longArrayOf(v))
            else -> BitSet()
        }

        /** 按升序零分配遍历所有置位的版本下标。 */
        inline fun forEachVersionIndex(action: (Int) -> Unit) {
            if (vw.isNotEmpty()) {
                for (wIdx in vw.indices) {
                    var word = vw[wIdx]
                    val base = wIdx shl 6
                    while (word != 0L) {
                        val tz = java.lang.Long.numberOfTrailingZeros(word)
                        action(base + tz)
                        word = word and (word - 1L)
                    }
                }
            } else {
                var word = v
                while (word != 0L) {
                    val tz = java.lang.Long.numberOfTrailingZeros(word)
                    action(tz)
                    word = word and (word - 1L)
                }
            }
        }
    }

    fun toJson(): String = json.encodeToString(serializer(), this)

    fun write(file: File) {
        val jsonBytes = toJson().toByteArray(Charsets.UTF_8)
        val payload = if (file.name.endsWith(".gz", ignoreCase = true)) {
            ByteArrayOutputStream().apply {
                GZIPOutputStream(this).use { it.write(jsonBytes) }
            }.toByteArray()
        } else {
            jsonBytes
        }
        AtomicFiles.writeBytes(file, payload)
    }

    fun library(id: String): Library? = libraries.firstOrNull { it.id == id }

    /** 加入（或替换）一个库。 */
    fun with(lib: Library) = copy(libraries = libraries.filter { it.id != lib.id } + lib)

    companion object {
        /** 旧版 64 位掩码格式版本号（只读兼容，含内置 `/dexadapt/libs.json.gz`）。 */
        const val FORMAT_V2 = 2
        /** 当前格式版本号（变长 BitSet 位图 + 类结构消歧提示）。 */
        const val FORMAT = 3
        /** 已解除 63/64 版本上限限制，保留常量名兼容旧引用方。 */
        const val MAX_VERSIONS = Int.MAX_VALUE
        private val SUPPORTED_FORMATS = setOf(FORMAT_V2, FORMAT)
        private val json = Json { ignoreUnknownKeys = true }

        fun fromJson(text: String): LibraryDb = json.decodeFromString(serializer(), text).also {
            require(it.format in SUPPORTED_FORMATS) { "指纹库格式 ${it.format}，这个版本只认 ${SUPPORTED_FORMATS.sorted()}" }
        }

        fun read(file: File): LibraryDb = file.inputStream().use { read(it, file.name.endsWith(".gz", ignoreCase = true)) }

        fun read(input: InputStream, gzip: Boolean): LibraryDb =
            fromJson((if (gzip) GZIPInputStream(input) else input).bufferedReader(Charsets.UTF_8).readText())

        /** 随 DexAdapt 发布的指纹库（常用的 Android 开源库，`scripts/build-libdb.sh` 生成）。 */
        fun bundled(): LibraryDb? = LibraryDb::class.java.getResourceAsStream("/dexadapt/libs.json.gz")?.use { read(it, true) }

        /** 有特征的字符串：至少 6 个字符，并且不是单纯的标识符（含空格、标点等），这样的字符串很少在两个不相干的库里重复。 */
        fun distinctive(s: String): Boolean = s.length in 6..400 && s.any { !it.isLetterOrDigit() && it != '_' && it != '$' } && s.isNotBlank()

        /** 从各版本的类建一个库的指纹（支持 64+ / 500+ 任意数量版本，自动提取轻量类结构特征）。 */
        fun build(id: String, name: String, versions: List<Pair<String, List<ClassInfo>>>): Library {
            require(versions.isNotEmpty()) { "$id：版本数不能为 0" }
            val multiWord = versions.size > 64
            val classIds = LinkedHashMap<String, Int>()
            val classSets = ArrayList<BitSet>()
            val classShapes = ArrayList<ClassShape>()
            val featureSets = LinkedHashMap<String, BitSet>()
            val users = HashMap<String, MutableSet<Int>>()

            versions.forEachIndexed { i, (_, classes) ->
                for (c in classes) {
                    val strings = c.methods.flatMap { it.strings }.filter(::distinctive).toSet()
                    if (strings.isEmpty()) continue
                    val existing = classIds[c.name]
                    val ci = if (existing != null) {
                        // 更新为最新版本的类结构特征
                        classShapes[existing] = ClassShape(
                            superName = c.superName,
                            interfaces = c.interfaces.sorted(),
                            fieldCount = c.fields.size,
                        )
                        existing
                    } else {
                        val nextId = classIds.size
                        classIds[c.name] = nextId
                        classSets += BitSet(versions.size)
                        classShapes += ClassShape(
                            superName = c.superName,
                            interfaces = c.interfaces.sorted(),
                            fieldCount = c.fields.size,
                        )
                        nextId
                    }
                    classSets[ci].set(i)
                    for (s in strings) {
                        featureSets.getOrPut(s) { BitSet(versions.size) }.set(i)
                        val _ = users.getOrPut(s) { HashSet() }.add(ci)
                    }
                }
            }

            val classLowMasks = classSets.map { bs -> bs.toLongArray().firstOrNull() ?: 0L }
            val classWordLists = if (multiWord) classSets.map { bs -> bs.toLongArray().toList() } else emptyList()
            val features = featureSets.entries.sortedBy { it.key }.map { (s, bs) ->
                val words = bs.toLongArray()
                val low = words.firstOrNull() ?: 0L
                val vw = if (multiWord) words.toList() else emptyList()
                Feature(s = s, v = low, c = users.getValue(s).sorted(), vw = vw)
            }
            return Library(
                id = id,
                name = name,
                versions = versions.map { it.first },
                classes = classIds.keys.toList(),
                classVersions = classLowMasks,
                features = features,
                classVersionBits = classWordLists,
                classShapes = classShapes,
            )
        }
    }
}
