package io.github.wzgrx.dexadapt.hooks.kavaref

import com.highcapable.kavaref.KavaRef
import com.highcapable.kavaref.KavaRef.Companion.resolve
import com.highcapable.kavaref.resolver.ConstructorResolver
import com.highcapable.kavaref.resolver.FieldResolver
import com.highcapable.kavaref.resolver.MethodResolver
import io.github.wzgrx.dexadapt.AliasSymbol
import io.github.wzgrx.dexadapt.ClassSymbol
import io.github.wzgrx.dexadapt.FieldSymbol
import io.github.wzgrx.dexadapt.MethodSymbol
import io.github.wzgrx.dexadapt.runtime.SymbolLinker
import io.github.wzgrx.dexadapt.runtime.SymbolUnavailable
import java.lang.reflect.Constructor
import java.lang.reflect.Field
import java.lang.reflect.Method

/**
 * KavaRef (`kavaref-core:1.1.1`) 桥接扩展：
 * 将 DexAdapt [SymbolLinker] 已完成多 ClassLoader 链接与类型校验的符号无缝转换为 KavaRef 解析器，
 * 全程仅调用 KavaRef 公开 API，保留一致的 [SymbolUnavailable] 语义（成员缺失时按常规抛出或经 `*OrNull` 安全返回 null）。
 */

/** 将 [ClassSymbol] 转为 KavaRef 类成员解析作用域（[KavaRef.MemberScope]）。 */
fun SymbolLinker.kavaClass(symbol: ClassSymbol): KavaRef.MemberScope<*> =
    clazz(symbol).resolve()

/** 将指向类符号的 [AliasSymbol] 转为 KavaRef 类成员解析作用域。 */
fun SymbolLinker.kavaClass(symbol: AliasSymbol): KavaRef.MemberScope<*> =
    clazz(symbol).resolve()

/** 找不到类符号时返回 null 的 KavaRef 类作用域入口。 */
fun SymbolLinker.kavaClassOrNull(symbol: ClassSymbol): KavaRef.MemberScope<*>? =
    clazzOrNull(symbol)?.resolve()

/** 找不到类别名符号时返回 null 的 KavaRef 类作用域入口。 */
fun SymbolLinker.kavaClassOrNull(symbol: AliasSymbol): KavaRef.MemberScope<*>? =
    clazzOrNull(symbol)?.resolve()

/** 将普通方法 [MethodSymbol] 转为 KavaRef [MethodResolver]；若符号实际指向构造器则抛出 [SymbolUnavailable]。 */
fun SymbolLinker.kavaMethod(symbol: MethodSymbol): MethodResolver<Any> {
    val exec = method(symbol)
    val m = exec as? Method ?: throw SymbolUnavailable(symbol.id, "符号指向构造方法而非普通方法，请改用 kavaConstructor")
    return toMethodResolver(m, symbol.id)
}

/** 将指向普通方法的 [AliasSymbol] 转为 KavaRef [MethodResolver]。 */
fun SymbolLinker.kavaMethod(symbol: AliasSymbol): MethodResolver<Any> {
    val exec = method(symbol)
    val m = exec as? Method ?: throw SymbolUnavailable(symbol.id, "别名指向构造方法而非普通方法，请改用 kavaConstructor")
    return toMethodResolver(m, symbol.id)
}

/** 找不到方法符号（或为构造器）时返回 null。 */
fun SymbolLinker.kavaMethodOrNull(symbol: MethodSymbol): MethodResolver<Any>? =
    (methodOrNull(symbol) as? Method)?.let { toMethodResolverOrNull(it) }

/** 找不到方法别名符号（或为构造器）时返回 null。 */
fun SymbolLinker.kavaMethodOrNull(symbol: AliasSymbol): MethodResolver<Any>? =
    (methodOrNull(symbol) as? Method)?.let { toMethodResolverOrNull(it) }

/** 将构造器 [MethodSymbol] 转为 KavaRef [ConstructorResolver]；若符号实际指向普通方法则抛出 [SymbolUnavailable]。 */
fun SymbolLinker.kavaConstructor(symbol: MethodSymbol): ConstructorResolver<Any> {
    val exec = method(symbol)
    val ctor = exec as? Constructor<*>
        ?: throw SymbolUnavailable(symbol.id, "符号指向普通方法而非构造方法，请改用 kavaMethod")
    return toConstructorResolver(ctor, symbol.id)
}

/** 将指向构造器的 [AliasSymbol] 转为 KavaRef [ConstructorResolver]。 */
fun SymbolLinker.kavaConstructor(symbol: AliasSymbol): ConstructorResolver<Any> {
    val exec = method(symbol)
    val ctor = exec as? Constructor<*>
        ?: throw SymbolUnavailable(symbol.id, "别名指向普通方法而非构造方法，请改用 kavaMethod")
    return toConstructorResolver(ctor, symbol.id)
}

/** 找不到构造器符号时返回 null。 */
fun SymbolLinker.kavaConstructorOrNull(symbol: MethodSymbol): ConstructorResolver<Any>? =
    (methodOrNull(symbol) as? Constructor<*>)?.let { toConstructorResolverOrNull(it) }

/** 找不到构造器别名符号时返回 null。 */
fun SymbolLinker.kavaConstructorOrNull(symbol: AliasSymbol): ConstructorResolver<Any>? =
    (methodOrNull(symbol) as? Constructor<*>)?.let { toConstructorResolverOrNull(it) }

/** 将 [FieldSymbol] 转为 KavaRef [FieldResolver]。 */
fun SymbolLinker.kavaField(symbol: FieldSymbol): FieldResolver<Any> =
    toFieldResolver(field(symbol), symbol.id)

/** 将指向字段的 [AliasSymbol] 转为 KavaRef [FieldResolver]。 */
fun SymbolLinker.kavaField(symbol: AliasSymbol): FieldResolver<Any> =
    toFieldResolver(field(symbol), symbol.id)

/** 找不到字段符号时返回 null。 */
fun SymbolLinker.kavaFieldOrNull(symbol: FieldSymbol): FieldResolver<Any>? =
    fieldOrNull(symbol)?.let { toFieldResolverOrNull(it) }

/** 找不到字段别名符号时返回 null。 */
fun SymbolLinker.kavaFieldOrNull(symbol: AliasSymbol): FieldResolver<Any>? =
    fieldOrNull(symbol)?.let { toFieldResolverOrNull(it) }

@Suppress("UNCHECKED_CAST")
private fun toMethodResolverOrNull(method: Method): MethodResolver<Any>? {
    val scope = (method.declaringClass as Class<Any>).resolve()
    val paramTypes = method.parameterTypes
    return scope.firstMethodOrNull {
        name = method.name
        if (paramTypes.isEmpty()) {
            val _ = emptyParameters()
        } else {
            val _ = parameters(*paramTypes)
        }
        returnType = method.returnType
    }
}

private fun toMethodResolver(method: Method, symbolId: String): MethodResolver<Any> =
    toMethodResolverOrNull(method)
        ?: throw SymbolUnavailable(symbolId, "KavaRef 无法绑定已解析方法：${method.declaringClass.name}#${method.name}")

@Suppress("UNCHECKED_CAST")
private fun toConstructorResolverOrNull(ctor: Constructor<*>): ConstructorResolver<Any>? {
    val scope = (ctor.declaringClass as Class<Any>).resolve()
    val paramTypes = ctor.parameterTypes
    return scope.firstConstructorOrNull {
        if (paramTypes.isEmpty()) {
            val _ = emptyParameters()
        } else {
            val _ = parameters(*paramTypes)
        }
    }
}

private fun toConstructorResolver(ctor: Constructor<*>, symbolId: String): ConstructorResolver<Any> =
    toConstructorResolverOrNull(ctor)
        ?: throw SymbolUnavailable(symbolId, "KavaRef 无法绑定已解析构造方法：${ctor.declaringClass.name}")

@Suppress("UNCHECKED_CAST")
private fun toFieldResolverOrNull(field: Field): FieldResolver<Any>? {
    val scope = (field.declaringClass as Class<Any>).resolve()
    return scope.firstFieldOrNull {
        name = field.name
        type = field.type
    }
}

private fun toFieldResolver(field: Field, symbolId: String): FieldResolver<Any> =
    toFieldResolverOrNull(field)
        ?: throw SymbolUnavailable(symbolId, "KavaRef 无法绑定已解析字段：${field.declaringClass.name}#${field.name}")
