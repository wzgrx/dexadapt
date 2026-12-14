package io.github.wzgrx.dexadapt.diff

import kotlinx.serialization.Serializable

/**
 * 编译器和 R8 生成的名字（设计 11.2 第 7 点）：R8 的 `$$ExternalSyntheticLambda0`、外提（Outline）、兼容（Backport）、
 * `Record`/`Condy`/`APIConversion`、`$r8$lambda$…`，Kotlin / javac 的 `$lambda$12`、`$$inlined$`、匿名类 `$1`、`access$000`、`lambda$foo$3`。
 * 这些名字里的编号随代码前后增删而变（重新编号），不代表功能改动；diff 把它们单独计数，不放进“新增 / 删除”。
 */
object Generated {
    private val R8 = Regex("""[$][$]ExternalSynthetic\w*|[$]r8[$]|-[$][$]Lambda[$]""")
    private val COMPILER_CLASS = Regex("""[$]lambda[$]\d+|[$][$]inlined[$]|[$]\d+(?=[$]|\z)|[$]default(?=[$]|\z)""")
    private val COMPILER_MEMBER = Regex("""[$]lambda[$]\d+|[$][$]inlined[$]|(?:^|[$])access[$]\d+|^lambda[$][\w$]*[$]\d+|[$]default(?=[$]|\z|\()""")
    /** 仅匹配 DEX 字符串常量中明确属于编译器/R8 合成标识的片段，避免误伤含 `$数字` 的业务字符串。 */
    private val COMPILER_STRING = Regex("""[$]lambda[$]\d+|[$][$]inlined[$]""")
    private val NUMBER = Regex("""(?<=[$]|lambda|Lambda|Outline|Backport|Record|Condy|APIConversion|ThrowCCEIfNotNull|ThrowIAE|ThrowNSME|StaticInterfaceCall|NonNull)\d+""")

    /** 判断类名、完整成员签名（`类#成员`）是否含编译器或 R8 生成部分。 */
    fun isGenerated(name: String): Boolean {
        if (name.any { it.isWhitespace() }) return false
        val hash = name.indexOf('#')
        if (hash >= 0) {
            val owner = name.substring(0, hash)
            val member = name.substring(hash + 1)
            return isGeneratedClass(owner) || isGeneratedMember(member)
        }
        return isGeneratedClass(name) || isGeneratedMember(name)
    }

    /** 判断普通 DEX 字符串常量是否属于编译器/R8 合成符号名（不把末尾 `$数字` 业务文案误当匿名类）。 */
    fun isGeneratedString(text: String): Boolean {
        if (text.any { it.isWhitespace() }) return false
        return R8.containsMatchIn(text) || COMPILER_STRING.containsMatchIn(text)
    }

    private fun isGeneratedClass(className: String): Boolean =
        R8.containsMatchIn(className) || COMPILER_CLASS.containsMatchIn(className)

    private fun isGeneratedMember(memberPart: String): Boolean {
        val memberName = memberPart.substringBefore('(').substringBefore(':')
        return R8.containsMatchIn(memberPart) || COMPILER_MEMBER.containsMatchIn(memberName)
    }

    /** 是 R8 生成的（不是编译器）。 */
    fun isR8(name: String): Boolean = R8.containsMatchIn(name)

    /** 去掉编号：重新编号前后的同一个东西得到同一个结果。 */
    fun normalize(name: String): String = NUMBER.replace(name, "#")

    /**
     * 把一组类名或成员签名分成“真的”和“生成的”：生成的名字去掉编号后两边都有的，算重新编号（抵消掉）；
     * 剩下的生成名字单独计数。
     */
    fun split(added: Collection<String>, removed: Collection<String>): Pair<Delta, Stats> =
        splitBy(added, removed, ::isGenerated)

    /** 对普通 DEX 字符串集合应用独立过滤规则，仅剥离确凿的 R8/编译器合成串，保留普通业务字符串。 */
    fun splitStrings(added: Collection<String>, removed: Collection<String>): Pair<Delta, Stats> =
        splitBy(added, removed, ::isGeneratedString)

    private fun splitBy(
        added: Collection<String>,
        removed: Collection<String>,
        predicate: (String) -> Boolean,
    ): Pair<Delta, Stats> {
        val (genAdded, realAdded) = added.partition(predicate)
        val (genRemoved, realRemoved) = removed.partition(predicate)
        val na = genAdded.groupingBy(::normalize).eachCount()
        val nr = genRemoved.groupingBy(::normalize).eachCount()
        val renumbered = (na.keys intersect nr.keys).sumOf { minOf(na.getValue(it), nr.getValue(it)) }
        val stats = Stats(
            added = genAdded.size, removed = genRemoved.size, renumbered = renumbered,
            r8 = (genAdded + genRemoved).count(::isR8),
        )
        return Delta(realAdded.sorted(), realRemoved.sorted()) to stats
    }

    @Serializable
    data class Stats(
        /** 新增 / 删除的生成名字。 */
        val added: Int = 0,
        val removed: Int = 0,
        /** 其中去掉编号后两边都有的对数（只是重新编号）。 */
        val renumbered: Int = 0,
        /** 其中 R8 生成的个数（其余是 Kotlin / javac）。 */
        val r8: Int = 0,
    ) {
        operator fun plus(o: Stats) = Stats(added + o.added, removed + o.removed, renumbered + o.renumbered, r8 + o.r8)
        val empty: Boolean get() = added == 0 && removed == 0
    }
}
