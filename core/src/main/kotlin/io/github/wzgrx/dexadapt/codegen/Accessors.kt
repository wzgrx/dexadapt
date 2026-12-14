package io.github.wzgrx.dexadapt.codegen

import io.github.wzgrx.dexadapt.AliasSymbol
import io.github.wzgrx.dexadapt.Catalog
import io.github.wzgrx.dexadapt.ClassSymbol
import io.github.wzgrx.dexadapt.FieldSymbol
import io.github.wzgrx.dexadapt.MethodSymbol
import io.github.wzgrx.dexadapt.Symbol
import io.github.wzgrx.dexadapt.TypeRef
import java.util.Locale

/**
 * 从目录生成类型化的访问器（Kotlin 源码）：模块里不再按名字反射（`Reflect.get(feed, "poi")`，名字一变就静默拿到 null），
 * 而是调用 `access.note.poi(feed)`——字段、方法都在目录里，版本矩阵会验证每个版本都找得到；运行时找不到时抛
 * `SymbolUnavailable`（说明哪个符号、为什么），`xxxOrNull` 版本返回 null。
 *
 * 类型：查询里写死的类型（`TypeRef.Exact`）在每个版本都一样，能写成 Kotlin 类型的（基本类型、String、集合、已确认非泛型 android 类）
 * 就生成带类型的签名；宿主自己的类、混淆的类、未确认泛型类一律 `Any?`。生成的类按组分成内部类：`access.<组>.<成员>`。
 */
object Accessors {
    data class Options @JvmOverloads constructor(
        val packageName: String,
        val className: String = "HostAccess",
        /** 文件头注释里说明怎么重新生成。 */
        val regenerate: String = "dexadapt codegen",
        /** 为显式标记 `isStatic == true` 的方法省略多余的 `receiver: Any?` 参数（默认 false 以保持既有生成签名兼容）。 */
        val omitStaticReceiver: Boolean = false,
        /** 生成的 `OrNull` 访问器显式透传取消异常与 VM 错误（v0.18.0 默认 true，彻底消除裸 runCatching）。 */
        val explicitExceptionCatch: Boolean = true,
    )

    fun kotlin(catalog: Catalog, options: Options): String = buildString {
        val visibleSymbols = catalog.publicSymbols
        val regenLine = singleLineComment(options.regenerate)
        appendLine("// 由 DexAdapt 生成（$regenLine），不要手改。")
        appendLine("@file:Suppress(\"unused\", \"RedundantSuppression\", \"UNCHECKED_CAST\", \"FunctionName\", \"PropertyName\")")
        appendLine()
        appendLine("package ${options.packageName}")
        appendLine()
        appendLine("import io.github.wzgrx.dexadapt.Catalog")
        appendLine("import io.github.wzgrx.dexadapt.ClassSymbol")
        appendLine("import io.github.wzgrx.dexadapt.FieldSymbol")
        appendLine("import io.github.wzgrx.dexadapt.MethodSymbol")
        appendLine("import io.github.wzgrx.dexadapt.runtime.SymbolLinker")
        appendLine("import java.lang.reflect.Constructor")
        appendLine("import java.lang.reflect.Field")
        appendLine("import java.lang.reflect.Member")
        appendLine("import java.lang.reflect.Method")
        appendLine("import java.lang.reflect.Modifier")
        appendLine("import java.util.concurrent.CancellationException")
        appendLine()
        appendLine("/**")
        appendLine(" * 目录里 ${visibleSymbols.size} 个符号的类型化访问器。用不了的符号抛 SymbolUnavailable（原因同 SymbolLinker），")
        appendLine(" * `OrNull` 版本返回 null；字段的 `OrNull` 版本在对象不是字段所在类的实例时也返回 null（模型对象可能是别的类）。")
        appendLine(" */")
        appendLine("class ${options.className}(private val linker: SymbolLinker, catalog: Catalog) {")
        appendLine("    private val ids = catalog.symbols.associateBy { it.id }")
        appendLine()
        appendLine("    private fun c(id: String): Class<*> = linker.clazz(ids.getValue(id) as ClassSymbol)")
        appendLine("    private fun f(id: String): Field = linker.field(ids.getValue(id) as FieldSymbol)")
        appendLine("    private fun m(id: String): Member = linker.method(ids.getValue(id) as MethodSymbol)")
        appendLine()
        appendLine("    private fun read(id: String, target: Any?): Any? = f(id).get(target)")
        appendLine()
        appendLine("    private fun readOrNull(id: String, target: Any?): Any? {")
        appendLine("        val field = try { f(id) } catch (e: CancellationException) { throw e } catch (_: Exception) { return null }")
        appendLine("        if (!Modifier.isStatic(field.modifiers) && !field.declaringClass.isInstance(target)) return null")
        appendLine("        return try { field.get(target) } catch (e: CancellationException) { throw e } catch (_: Exception) { null }")
        appendLine("    }")
        appendLine()
        appendLine("    private fun call(id: String, receiver: Any?, args: Array<out Any?>): Any? = when (val e = m(id)) {")
        appendLine("        is Method -> try { e.invoke(receiver, *args) } catch (t: java.lang.reflect.InvocationTargetException) { throw t.targetException }")
        appendLine("        is Constructor<*> -> try { e.newInstance(*args) } catch (t: java.lang.reflect.InvocationTargetException) { throw t.targetException }")
        appendLine("        else -> error(\"\$id: \$e\")")
        appendLine("    }")

        val groups = visibleSymbols.groupBy { it.id.substringBefore('.') }
        val usedGroupProps = HashSet(OUTER_RESERVED_NAMES)
        val usedGroupTypes = HashSet<String>().apply {
            add(options.className.lowercase(Locale.ROOT))
            add("companion")
        }
        for ((group, symbols) in groups) {
            val rawProp = rawIdent(group).let { if (it == "class") "clazz" else it }
            val uniqueProp = uniqueSimple(rawProp, usedGroupProps)
            val propName = quoteKeyword(uniqueProp)
            val rawType = rawIdent(group.replaceFirstChar(Char::uppercaseChar)).let {
                if (it == "Companion") "CompanionGroup" else it
            }
            val uniqueType = uniqueCaseInsensitive(rawType, usedGroupTypes)
            val typeDecl = quoteKeyword(uniqueType)
            appendLine()
            appendLine("    val $propName: $typeDecl = $typeDecl()")
            appendLine()
            appendLine("    /** 组 `${kdocSafe(group)}`。 */")
            appendLine("    inner class $typeDecl {")
            val usedMembers = HashSet(INNER_RESERVED_NAMES)
            val usedJvmGetters = HashSet<String>().apply { add("getClass") }
            symbols.forEachIndexed { i, s ->
                if (i > 0) appendLine()
                // “class” 做属性名时 getter 是 getClass()，和 Object.getClass 冲突
                val base = rawIdent(memberName(s.id.substringAfter('.', s.id))).let { if (it == "class") "clazz" else it }
                val raw = allocateMemberBase(s, base, usedMembers, usedJvmGetters)
                member(s, raw, options)
            }
            appendLine("    }")
        }
        appendLine("}")
    }

    /** 读出来的值本来就是 `Any?`，转成 `Any?` 是多余的（编译器警告“Cast is redundant”）。 */
    private fun castTo(type: String) = if (type == "Any?") "" else " as $type"

    /** [raw] 是不带反引号的基名：自身是关键字时加反引号，派生的名字（xxxOrNull、setXxx）不是关键字。 */
    private fun StringBuilder.member(s: Symbol, raw: String, options: Options) {
        val id = s.id
        val litId = escapeKotlinString(id)
        val name = quoteKeyword(raw)
        when (s) {
            is ClassSymbol -> {
                appendLine("        /** `${kdocSafe(id)}`：类。 */")
                appendLine("        val $name: Class<*> get() = c(\"$litId\")")
                appendLine("        val ${raw}OrNull: Class<*>? get() = try { c(\"$litId\") } catch (e: CancellationException) { throw e } catch (_: Exception) { null }")
            }
            is FieldSymbol -> emitFieldAccessor(id, id, s, raw, name, aliasNote = null)
            is MethodSymbol -> emitMethodAccessor(id, id, s, raw, name, aliasNote = null, options = options)
            is AliasSymbol -> {
                val target = s.canonicalTarget()
                val note = "别名 → `${kdocSafe(s.target.id)}`"
                when (target) {
                    is ClassSymbol -> {
                        val litTarget = escapeKotlinString(target.id)
                        appendLine("        /** `${kdocSafe(id)}`（$note）：类。 */")
                        appendLine("        val $name: Class<*> get() = c(\"$litTarget\")")
                        appendLine("        val ${raw}OrNull: Class<*>? get() = try { c(\"$litTarget\") } catch (e: CancellationException) { throw e } catch (_: Exception) { null }")
                    }
                    is FieldSymbol -> emitFieldAccessor(id, target.id, target, raw, name, aliasNote = note)
                    is MethodSymbol -> emitMethodAccessor(id, target.id, target, raw, name, aliasNote = note, options = options)
                    else -> appendLine("        // 别名 ${singleLineComment(id)} 目标无法展开")
                }
            }
        }
    }

    private fun StringBuilder.emitFieldAccessor(
        displayId: String,
        targetId: String,
        target: FieldSymbol,
        raw: String,
        name: String,
        aliasNote: String?,
    ) {
        val t = target.query.type?.let(::kotlinType) ?: "Any?"
        val primitive = !t.endsWith("?")
        val desc = target.query.type?.let(::describe)?.let { "（${kdocSafe(it)}）" } ?: ""
        val prefix = if (aliasNote == null) "`${kdocSafe(displayId)}`" else "`${kdocSafe(displayId)}`（$aliasNote）"
        val litTarget = escapeKotlinString(targetId)
        appendLine("        /** $prefix：字段$desc。 */")
        appendLine("        fun $name(target: Any?): $t = read(\"$litTarget\", target)${castTo(t)}")
        appendLine("        fun ${raw}OrNull(target: Any?): ${if (primitive) "$t?" else t} = readOrNull(\"$litTarget\", target)${castTo(if (primitive) "$t?" else t)}")
        appendLine("        fun set${raw.replaceFirstChar(Char::uppercaseChar)}(target: Any?, value: $t) = f(\"$litTarget\").set(target, value)")
    }

    private fun StringBuilder.emitMethodAccessor(
        displayId: String,
        targetId: String,
        target: MethodSymbol,
        raw: String,
        name: String,
        aliasNote: String?,
        options: Options,
    ) {
        if (target.query.variants.isNotEmpty()) {
            multiMethod(displayId, targetId, target, raw, name, aliasNote, options)
            return
        }
        val shape = target.query.shape
        val ret = shape.returns?.let(::kotlinType) ?: "Any?"
        val ctor = shape.name == "<init>"
        val isStatic = !ctor && shape.isStatic == true
        val omitReceiver = ctor || (options.omitStaticReceiver && isStatic)
        val result = if (ctor) "Any" else if (ret == "Unit") "Unit" else ret
        val params = shape.params
        val desc = buildString {
            append(
                when {
                    ctor -> "构造方法"
                    options.omitStaticReceiver && isStatic -> "静态方法"
                    else -> "方法"
                },
            )
            params?.let { p -> append("（").append(p.joinToString(", ", transform = ::describe)).append("）") }
            if (!ctor) shape.returns?.let { append(" → ").append(describe(it)) }
        }
        val prefix = if (aliasNote == null) "`${kdocSafe(displayId)}`" else "`${kdocSafe(displayId)}`（$aliasNote）"
        val hint = if (omitReceiver) "" else "静态方法 receiver 传 null。"
        val litTarget = escapeKotlinString(targetId)
        val litDisplay = escapeKotlinString(displayId)
        appendLine("        /** $prefix：${kdocSafe(desc)}。$hint */")
        val receiver = if (omitReceiver) "" else "receiver: Any?, "
        val recv = if (omitReceiver) "null" else "receiver"
        val cast = if (result == "Unit") "" else castTo(result)
        if (params != null) {
            val decl = params.mapIndexed { i, p -> "a$i: ${kotlinType(p).let { if (it == "Unit") "Any?" else it }}" }.joinToString(", ")
            val pass = params.indices.joinToString(", ") { "a$it" }
            val sig = (receiver + decl).trimEnd(',', ' ')
            if (result == "Unit") {
                appendLine("        fun $name($sig) { call(\"$litTarget\", $recv, arrayOf<Any?>($pass)) }")
            } else {
                appendLine("        fun $name($sig): $result = call(\"$litTarget\", $recv, arrayOf<Any?>($pass))$cast")
            }
        } else {
            val sig = "${receiver}vararg args: Any?"
            if (result == "Unit") appendLine("        fun $name($sig) { call(\"$litTarget\", $recv, args) }")
            else appendLine("        fun $name($sig): $result = call(\"$litTarget\", $recv, args)$cast")
        }
        appendLine("        val ${raw}Available: Boolean get() = linker.available(ids.getValue(\"$litDisplay\"))")
    }

    private fun StringBuilder.multiMethod(
        displayId: String,
        targetId: String,
        symbol: MethodSymbol,
        raw: String,
        name: String,
        aliasNote: String?,
        options: Options,
    ) {
        val shapes = symbol.query.shapesFor(null, "").map { it.second }
        val ctor = shapes.all { it.name == "<init>" }
        require(ctor || shapes.none { it.name == "<init>" }) { "$displayId: cannot generate one accessor for constructors and methods" }
        val allStatic = !ctor && shapes.all { it.isStatic == true }
        val omitReceiver = ctor || (options.omitStaticReceiver && allStatic)
        val ret = if (ctor) "Any" else shapes.map { it.returns }.distinct().singleOrNull()?.let(::kotlinType) ?: "Any?"
        val signature = if (omitReceiver) "vararg args: Any?" else "receiver: Any?, vararg args: Any?"
        val receiver = if (omitReceiver) "null" else "receiver"
        val litTarget = escapeKotlinString(targetId)
        val litDisplay = escapeKotlinString(displayId)
        val call = "linker.invokeChecked(ids.getValue(\"$litTarget\") as MethodSymbol, $receiver, args)"
        val prefix = if (aliasNote == null) "`${kdocSafe(displayId)}`" else "`${kdocSafe(displayId)}`（$aliasNote）"
        appendLine("        /** $prefix：多签名。传入当前宿主签名的参数。 */")
        if (ret == "Unit") appendLine("        fun $name($signature) { $call }")
        else appendLine("        fun $name($signature): $ret = $call${castTo(ret)}")
        appendLine("        val ${raw}Available: Boolean get() = linker.available(ids.getValue(\"$litDisplay\"))")
    }

    /** 查询里的类型 → Kotlin 类型（仅输出已确认的非泛型或星投影类型，其余一律回落 `Any?` 避免编译失败）。 */
    fun kotlinType(t: TypeRef): String {
        if (t !is TypeRef.Exact) return "Any?"
        val name = t.name
        PRIMITIVES[name]?.let { return it }
        BOXED[name]?.let { return "$it?" }
        if (name.endsWith("[]")) return "Any?"
        GENERIC[name]?.let { return "$it?" }
        if ('$' in name) return "Any?"
        if (name in ANDROID_PLAIN) return "$name?"
        if (name in JAVA_PLAIN) return "$name?"
        return "Any?"
    }

    private fun describe(t: TypeRef, depth: Int = 0): String {
        if (depth > 32) return "..."
        return when (t) {
            is TypeRef.Exact -> t.name
            is TypeRef.Of -> "$" + t.symbol.id
            is TypeRef.SuperOf -> "super($" + t.symbol.id + ")"
            is TypeRef.ReturnOf -> "ret($" + t.symbol.id + ")"
            is TypeRef.ParamOf -> "param($" + t.symbol.id + "," + t.index + ")"
            is TypeRef.OwnerOf -> "owner($" + t.symbol.id + ")"
            is TypeRef.FieldTypeOf -> "fieldType($" + t.symbol.id + ")"
            is TypeRef.OneOf -> "oneOf(" + t.options.joinToString("|") { describe(it, depth + 1) } + ")"
            is TypeRef.SubtypeOf -> "subtype(" + describe(t.base, depth + 1) + ")"
            is TypeRef.OuterOf -> "outer($" + t.symbol.id + ")"
            is TypeRef.HierarchyOf -> "hierarchy($" + t.symbol.id + ")"
            TypeRef.Any -> "*"
        }
    }

    private fun memberName(path: String): String =
        path.split('.', '_', '-').filter { it.isNotEmpty() }.mapIndexed { i, p -> if (i == 0) p else p.replaceFirstChar(Char::uppercaseChar) }.joinToString("")

    private fun rawIdent(raw: String): String {
        val cleaned = raw.map { if (it.isLetterOrDigit() || it == '_') it else '_' }.joinToString("")
        if (cleaned.isEmpty() || cleaned.all { it == '_' }) return "sym"
        return if (cleaned[0].isDigit()) "_$cleaned" else cleaned
    }

    private fun quoteKeyword(raw: String): String = if (raw in KEYWORDS) "`$raw`" else raw

    private fun uniqueSimple(base: String, used: MutableSet<String>): String {
        var n = base
        var i = 2
        while (!used.add(n)) {
            n = "$base$i"
            i++
        }
        return n
    }

    private fun uniqueCaseInsensitive(base: String, usedLower: MutableSet<String>): String {
        var n = base
        var i = 2
        while (!usedLower.add(n.lowercase(Locale.ROOT))) {
            n = "$base$i"
            i++
        }
        return n
    }

    /** 为成员分配基名并同时预占全部派生属性/函数名与 JVM getter 名，彻底避免同类内签名冲突。 */
    private fun allocateMemberBase(
        s: Symbol,
        base: String,
        usedNames: MutableSet<String>,
        usedJvmGetters: MutableSet<String>,
    ): String {
        val effective = if (s is AliasSymbol) s.canonicalTarget() else s
        var candidate = base
        var suffix = 2
        while (true) {
            val names = derivedMemberNames(effective, candidate)
            val getters = derivedJvmGetters(effective, candidate)
            if (names.none { it in usedNames } && getters.none { it in usedJvmGetters }) {
                usedNames.addAll(names)
                usedJvmGetters.addAll(getters)
                return candidate
            }
            candidate = "$base$suffix"
            suffix++
        }
    }

    private fun derivedMemberNames(effective: Symbol?, base: String): List<String> = when (effective) {
        is ClassSymbol -> listOf(base, "${base}OrNull")
        is FieldSymbol -> listOf(base, "${base}OrNull", "set${base.replaceFirstChar(Char::uppercaseChar)}")
        is MethodSymbol -> listOf(base, "${base}Available")
        else -> listOf(base)
    }

    private fun derivedJvmGetters(effective: Symbol?, base: String): List<String> = when (effective) {
        is ClassSymbol -> listOf(jvmGetterName(base), jvmGetterName("${base}OrNull"))
        is MethodSymbol -> listOf(jvmGetterName("${base}Available"))
        else -> emptyList()
    }

    private fun jvmGetterName(prop: String): String =
        if (prop.startsWith("is") && prop.length > 2 && !prop[2].isLowerCase()) prop
        else "get${prop.replaceFirstChar(Char::uppercaseChar)}"

    internal fun escapeKotlinString(s: String): String = buildString(s.length) {
        for (c in s) {
            when (c) {
                '\\' -> append("\\\\")
                '"' -> append("\\\"")
                '$' -> append("\\$")
                '\n' -> append("\\n")
                '\r' -> append("\\r")
                '\t' -> append("\\t")
                '\b' -> append("\\b")
                else -> if (c.code < 0x20 || c.code == 0x7f) {
                    append("\\u").append(c.code.toString(16).padStart(4, '0'))
                } else {
                    append(c)
                }
            }
        }
    }

    private fun singleLineComment(s: String): String =
        s.replace("\r\n", " ").replace('\r', ' ').replace('\n', ' ')

    private fun kdocSafe(s: String): String =
        singleLineComment(s).replace("*/", "* /").replace("/*", "/ *")

    private val OUTER_RESERVED_NAMES = setOf("ids", "linker", "c", "f", "m", "read", "readOrNull", "call")
    private val INNER_RESERVED_NAMES = setOf("toString", "hashCode", "equals")

    private val PRIMITIVES = mapOf(
        "boolean" to "Boolean", "byte" to "Byte", "short" to "Short", "char" to "Char", "int" to "Int",
        "long" to "Long", "float" to "Float", "double" to "Double", "void" to "Unit",
    )
    private val BOXED = mapOf(
        "java.lang.Boolean" to "Boolean", "java.lang.Byte" to "Byte", "java.lang.Short" to "Short", "java.lang.Character" to "Char",
        "java.lang.Integer" to "Int", "java.lang.Long" to "Long", "java.lang.Float" to "Float", "java.lang.Double" to "Double",
        "java.lang.String" to "String", "java.lang.CharSequence" to "CharSequence", "java.lang.Object" to "Any",
    )
    private val GENERIC = mapOf(
        "java.util.List" to "List<*>", "java.util.ArrayList" to "java.util.ArrayList<*>", "java.util.Collection" to "Collection<*>",
        "java.util.Set" to "Set<*>", "java.util.Map" to "Map<*, *>", "java.util.HashMap" to "java.util.HashMap<*, *>",
        "java.lang.Class" to "Class<*>", "kotlin.jvm.functions.Function0" to "Function0<*>", "kotlin.jvm.functions.Function1" to "Function1<*, *>",
    )
    private val JAVA_PLAIN = setOf("java.lang.Runnable", "java.lang.Throwable", "java.lang.Exception", "java.lang.reflect.Method", "java.io.File", "java.lang.Number")
    /** 明确已核验为非泛型的常见 Android 平台类白名单（其余未知或泛型 Android 类一律安全回落为 `Any?`）。 */
    private val ANDROID_PLAIN = setOf(
        "android.app.Activity", "android.app.Application", "android.app.Dialog", "android.app.Fragment",
        "android.app.Notification", "android.app.PendingIntent", "android.app.Service",
        "android.content.BroadcastReceiver", "android.content.ComponentName", "android.content.ContentResolver",
        "android.content.ContentValues", "android.content.Context", "android.content.Intent",
        "android.content.IntentFilter", "android.content.SharedPreferences",
        "android.content.pm.ActivityInfo", "android.content.pm.ApplicationInfo",
        "android.content.pm.PackageInfo", "android.content.pm.PackageManager",
        "android.content.res.AssetManager", "android.content.res.ColorStateList",
        "android.content.res.Configuration", "android.content.res.Resources", "android.content.res.TypedArray",
        "android.database.Cursor", "android.database.sqlite.SQLiteDatabase",
        "android.graphics.Bitmap", "android.graphics.Canvas", "android.graphics.ColorFilter",
        "android.graphics.Matrix", "android.graphics.Paint", "android.graphics.Path",
        "android.graphics.Point", "android.graphics.PointF", "android.graphics.Rect", "android.graphics.RectF",
        "android.graphics.Typeface", "android.graphics.drawable.Drawable",
        "android.net.Uri",
        "android.os.BaseBundle", "android.os.Binder", "android.os.Bundle", "android.os.CancellationSignal",
        "android.os.Handler", "android.os.IBinder", "android.os.Looper", "android.os.Message",
        "android.os.Parcel", "android.os.ParcelFileDescriptor", "android.os.Parcelable",
        "android.text.Editable", "android.text.Layout", "android.text.Spannable",
        "android.text.SpannableString", "android.text.SpannableStringBuilder", "android.text.Spanned",
        "android.text.TextPaint",
        "android.util.AttributeSet", "android.util.DisplayMetrics", "android.util.Size", "android.util.SizeF",
        "android.view.KeyEvent", "android.view.LayoutInflater", "android.view.Menu", "android.view.MenuItem",
        "android.view.MotionEvent", "android.view.Surface", "android.view.View", "android.view.ViewGroup",
        "android.view.ViewParent", "android.view.Window", "android.view.WindowInsets", "android.view.WindowManager",
        "android.webkit.WebResourceRequest", "android.webkit.WebResourceResponse", "android.webkit.WebSettings",
        "android.webkit.WebView", "android.webkit.WebViewClient",
        "android.widget.Button", "android.widget.CheckBox", "android.widget.CompoundButton",
        "android.widget.EditText", "android.widget.FrameLayout", "android.widget.HorizontalScrollView",
        "android.widget.ImageButton", "android.widget.ImageView", "android.widget.LinearLayout",
        "android.widget.ListView", "android.widget.PopupWindow", "android.widget.ProgressBar",
        "android.widget.RelativeLayout", "android.widget.ScrollView", "android.widget.SeekBar",
        "android.widget.Switch", "android.widget.TextView", "android.widget.Toast", "android.widget.Toolbar",
    )
    private val KEYWORDS = setOf(
        "as", "break", "class", "continue", "do", "else", "false", "for", "fun", "if", "in", "interface", "is", "null", "object",
        "package", "return", "super", "this", "throw", "true", "try", "typealias", "typeof", "val", "var", "when", "while",
    )
}
