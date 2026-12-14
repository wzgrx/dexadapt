package io.github.wzgrx.dexadapt.libs

import io.github.wzgrx.dexadapt.dexlib.ClassInfo
import io.github.wzgrx.dexadapt.dexlib.DexIndex
import io.github.wzgrx.dexadapt.dexlib.FieldInfo
import io.github.wzgrx.dexadapt.dexlib.MethodInfo
import org.objectweb.asm.ClassReader
import org.objectweb.asm.ClassVisitor
import org.objectweb.asm.FieldVisitor
import org.objectweb.asm.Handle
import org.objectweb.asm.MethodVisitor
import org.objectweb.asm.Opcodes
import org.objectweb.asm.Type
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.util.zip.ZipInputStream

/**
 * 开源库官方发布的 jar / aar 读成和 dex 一样的类模型（[ClassInfo]），好和 APK 里的类比较。
 * 只读字符串常量、调用、字段读写和方法签名这些 dex 编译（d8 / R8）前后不变的东西；
 * javac 的 `makeConcatWithConstants`（Java 9+ 的字符串拼接）拆成常量片段，和 d8 脱糖后的 `const-string` 一致。
 */
object JarIndex {
    const val DEFAULT_MAX_ENTRIES = 50_000
    const val DEFAULT_MAX_ENTRY_BYTES = 16L * 1024 * 1024
    const val DEFAULT_MAX_TOTAL_BYTES = 256L * 1024 * 1024
    private const val MAX_NESTING_DEPTH = 4

    /** 跨内外层嵌套压缩包共享的防 ZIP 炸弹预算。 */
    private class Budget(
        val maxEntries: Int,
        val maxEntryBytes: Long,
        val maxTotalBytes: Long,
    ) {
        var entries: Int = 0
        var totalBytes: Long = 0L

        fun countEntry(name: String) {
            entries++
            if (entries > maxEntries) {
                throw IOException("归档条目数超出上限（$maxEntries）：$name")
            }
        }

        fun consume(n: Int, name: String) {
            totalBytes += n
            if (totalBytes > maxTotalBytes) {
                throw IOException("归档累计展开字节超出上限（$maxTotalBytes 字节）：$name")
            }
        }
    }

    /** 解析 JAR / AAR 内的类元数据并施加防压缩炸弹预算；保留 `@JvmOverloads` 兼容 v0.17.0 `load(File)` 二进制入口。 */
    @JvmOverloads
    fun load(
        file: File,
        maxEntries: Int = DEFAULT_MAX_ENTRIES,
        maxEntryBytes: Long = DEFAULT_MAX_ENTRY_BYTES,
        maxTotalBytes: Long = DEFAULT_MAX_TOTAL_BYTES,
    ): List<ClassInfo> {
        require(maxEntries > 0) { "条目上限必须大于 0" }
        require(maxEntryBytes > 0L) { "单条目上限必须大于 0" }
        require(maxTotalBytes > 0L) { "总展开字节上限必须大于 0" }
        val budget = Budget(maxEntries, maxEntryBytes, maxTotalBytes)
        return file.inputStream().buffered().use {
            read(it, aar = file.name.endsWith(".aar", ignoreCase = true), budget = budget, depth = 0)
        }
    }

    private fun read(input: InputStream, aar: Boolean, budget: Budget, depth: Int): List<ClassInfo> {
        if (depth > MAX_NESTING_DEPTH) {
            throw IOException("归档嵌套层数超出上限（$MAX_NESTING_DEPTH）")
        }
        val out = ArrayList<ClassInfo>()
        val scratch = ByteArray(16 * 1024)
        ZipInputStream(input).use { zip ->
            while (true) {
                val e = zip.nextEntry ?: break
                budget.countEntry(e.name)
                if (e.isDirectory) {
                    zip.closeEntry()
                    continue
                }
                val name = e.name
                when {
                    // aar 里的代码在 classes.jar 和 libs/*.jar
                    aar && name.endsWith(".jar", ignoreCase = true) -> {
                        val jarBytes = readEntryBounded(zip, budget, name, scratch)
                        out += read(ByteArrayInputStream(jarBytes), aar = false, budget = budget, depth = depth + 1)
                    }
                    !aar && name.endsWith(".class") && !name.startsWith("META-INF/") && !name.endsWith("module-info.class") -> {
                        val clsBytes = readEntryBounded(zip, budget, name, scratch)
                        out += readClass(clsBytes)
                    }
                    else -> {
                        // 被忽略条目同样计入总展开字节预算，避免 nextEntry 静默排空压缩炸弹
                        drainEntryBounded(zip, budget, name, scratch)
                    }
                }
                zip.closeEntry()
            }
        }
        return out
    }

    private fun readEntryBounded(zip: ZipInputStream, budget: Budget, name: String, buf: ByteArray): ByteArray {
        val out = ByteArrayOutputStream(4096)
        var entryBytes = 0L
        while (true) {
            val n = zip.read(buf)
            if (n <= 0) break
            entryBytes += n
            if (entryBytes > budget.maxEntryBytes) {
                throw IOException("归档单条目展开体积超出上限（${budget.maxEntryBytes} 字节）：$name")
            }
            budget.consume(n, name)
            out.write(buf, 0, n)
        }
        return out.toByteArray()
    }

    private fun drainEntryBounded(zip: ZipInputStream, budget: Budget, name: String, buf: ByteArray) {
        while (true) {
            val n = zip.read(buf)
            if (n <= 0) break
            budget.consume(n, name)
        }
    }

    fun readClass(bytes: ByteArray): ClassInfo {
        var info: ClassInfo? = null
        fun currentClass() = checkNotNull(info) { "未读取到类头" }
        ClassReader(bytes).accept(object : ClassVisitor(Opcodes.ASM9) {
            override fun visit(version: Int, access: Int, name: String, signature: String?, superName: String?, interfaces: Array<out String>?) {
                info = ClassInfo(dotted(name), superName?.let(::dotted), interfaces.orEmpty().map(::dotted), access and 0xffff)
            }

            override fun visitSource(source: String?, debug: String?) {
                val c = currentClass()
                info = ClassInfo(c.name, c.superName, c.interfaces, c.flags, source).also { n -> n.fields += c.fields; n.methods += c.methods }
            }

            override fun visitField(access: Int, name: String, descriptor: String, signature: String?, value: Any?): FieldVisitor? {
                val c = currentClass()
                c.fields += FieldInfo(c.name, name, DexIndex.jvmName(descriptor), access and 0xffff)
                return null
            }

            override fun visitMethod(access: Int, name: String, descriptor: String, signature: String?, exceptions: Array<out String>?): MethodVisitor {
                val owner = currentClass()
                val strings = LinkedHashSet<String>()
                val calls = HashSet<String>()
                val fields = HashSet<String>()
                return object : MethodVisitor(Opcodes.ASM9) {
                    override fun visitLdcInsn(value: Any?) {
                        if (value is String) strings += value
                    }

                    override fun visitMethodInsn(opcode: Int, o: String, n: String, d: String, isInterface: Boolean) {
                        // 数组的 clone() 之类，owner 是数组描述符
                        val ownerName = if (o.startsWith("[")) DexIndex.jvmName(o) else dotted(o)
                        calls += MethodInfo.signature(ownerName, n, Type.getArgumentTypes(d).map { DexIndex.jvmName(it.descriptor) }, DexIndex.jvmName(Type.getReturnType(d).descriptor))
                    }

                    override fun visitFieldInsn(opcode: Int, o: String, n: String, d: String) {
                        fields += dotted(o) + "#" + n
                    }

                    override fun visitInvokeDynamicInsn(n: String, d: String, bsm: Handle, vararg args: Any?) {
                        if (bsm.name == "makeConcatWithConstants") {
                            (args.firstOrNull() as? String)?.split('\u0001', '\u0002')?.filter { it.isNotEmpty() }?.let { strings += it }
                        }
                    }

                    override fun visitEnd() {
                        val t = Type.getMethodType(descriptor)
                        owner.methods += MethodInfo(
                            owner.name, name, t.argumentTypes.map { DexIndex.jvmName(it.descriptor) }, DexIndex.jvmName(t.returnType.descriptor),
                            access and 0xffff, strings, calls, fields,
                        )
                    }
                }
            }
        }, ClassReader.SKIP_FRAMES)
        return currentClass()
    }

    private fun dotted(internal: String) = internal.replace('/', '.')
}
