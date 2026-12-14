package io.github.wzgrx.dexadapt.resolve

/**
 * 结构化方法调用引用（替代反复手工切割 `owner#name(p1,p2)ret` 字符串）。
 */
data class CallRef(
    val owner: String,
    val name: String,
    val params: List<String>,
    val returns: String,
) {
    /** 是否为构造方法引用（构造器不参与继承链向上查找）。 */
    val isConstructor: Boolean get() = name == "<init>"

    /** 是否为静态初始化块。 */
    val isStaticInitializer: Boolean get() = name == "<clinit>"

    /** 标准签名格式：`owner#name(p1,p2)ret`。 */
    val signature: String get() = MethodView.signature(owner, name, params, returns)

    override fun toString(): String = signature

    companion object {
        /**
         * 解析标准方法签名 `owner#name(p1,p2)ret`；格式非法时返回 null。
         */
        fun parse(sig: String): CallRef? {
            val hash = sig.indexOf('#')
            if (hash <= 0) return null
            val open = sig.indexOf('(', hash + 1)
            if (open <= hash + 1) return null
            val close = sig.indexOf(')', open + 1)
            if (close < open || close + 1 >= sig.length) return null
            val owner = sig.substring(0, hash)
            val name = sig.substring(hash + 1, open)
            val rawParams = sig.substring(open + 1, close)
            val returns = sig.substring(close + 1)
            if (owner.isBlank() || name.isBlank() || returns.isBlank()) return null
            if ('#' in name || '#' in returns || '(' in owner || ')' in owner ||
                '(' in name || ')' in name || '(' in returns || ')' in returns
            ) return null
            val params = if (rawParams.isEmpty()) emptyList() else rawParams.split(',')
            if (params.any { it.isBlank() || '#' in it || '(' in it || ')' in it }) return null
            return CallRef(owner, name, params, returns)
        }
    }
}

/**
 * 结构化字段引用（替代反复手工切割 `owner#name` 字符串）。
 */
data class FieldRef(
    val owner: String,
    val name: String,
) {
    /** 标准字段键格式：`owner#name`。 */
    val key: String get() = "$owner#$name"

    override fun toString(): String = key

    companion object {
        /**
         * 解析标准字段引用 `owner#name`；格式非法时返回 null。
         */
        fun parse(ref: String): FieldRef? {
            val hash = ref.indexOf('#')
            if (hash <= 0 || hash + 1 >= ref.length) return null
            val owner = ref.substring(0, hash)
            val name = ref.substring(hash + 1)
            if (owner.isBlank() || name.isBlank() || '#' in name) return null
            return FieldRef(owner, name)
        }
    }
}
