package com.highcapable.kavaref.platform

import java.lang.reflect.AnnotatedElement
import java.lang.reflect.Constructor
import java.lang.reflect.Executable
import java.lang.reflect.Field
import java.lang.reflect.Member
import java.lang.reflect.Method
import java.lang.reflect.Type
import java.lang.reflect.TypeVariable

/**
 * 仅供 `:hooks` JVM 单元测试使用：补齐 `kavaref-core:1.1.1` 纯 JAR 构件省略的平台反射访问器，
 * 让单测能真正在 JVM 上端到端执行 KavaRef 反射解析与调用；不会打入生产构件。
 */
internal open class MemberAccessor(val member: Member) {
    val name: String get() = member.name
    val modifiers: Int get() = member.modifiers
    val isSynthetic: Boolean get() = member.isSynthetic
    val annotations: Array<Annotation>
        get() = (member as? AnnotatedElement)?.annotations ?: emptyArray()
    val genericString: String
        get() = when (member) {
            is Method -> member.toGenericString()
            is Constructor<*> -> member.toGenericString()
            is Field -> member.toGenericString()
            else -> member.toString()
        }
}

internal open class ExecutableAccessor(member: Member) : MemberAccessor(member) {
    private val exec: Executable get() = member as Executable

    val parameterTypes: Array<Class<*>> get() = exec.parameterTypes
    val genericParameterTypes: Array<Type> get() = exec.genericParameterTypes
    val parameterCount: Int get() = exec.parameterCount
    val typeParameters: Array<TypeVariable<*>> get() = exec.typeParameters
    val exceptionTypes: Array<Class<*>> get() = exec.exceptionTypes
    val genericExceptionTypes: Array<Type> get() = exec.genericExceptionTypes
    val isVarArgs: Boolean get() = exec.isVarArgs
    val parameterAnnotations: Array<Array<Annotation>> get() = exec.parameterAnnotations
    val annotatedReturnType: AnnotatedElement? get() = null
    val annotatedReceiverType: AnnotatedElement? get() = null
    val annotatedParameterTypes: Array<AnnotatedElement> get() = emptyArray()
    val annotatedExceptionTypes: Array<AnnotatedElement> get() = emptyArray()
}

internal class MethodAccessor(member: Member) : ExecutableAccessor(member) {
    private val target: Method get() = member as Method

    val returnType: Class<*> get() = target.returnType
    val genericReturnType: Type get() = target.genericReturnType
    val isBridge: Boolean get() = target.isBridge
    val isDefault: Boolean get() = target.isDefault
    val defaultValue: Any? get() = target.defaultValue
}

internal class FieldAccessor(member: Member) : MemberAccessor(member) {
    private val target: Field get() = member as Field

    val type: Class<*> get() = target.type
    val genericType: Type get() = target.genericType
    val isEnumConstant: Boolean get() = target.isEnumConstant
}
