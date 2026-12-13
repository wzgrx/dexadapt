package io.github.wzgrx.dexadapt

/**
 * 联合求解子图（[JointGroup]）成员间的关系约束。
 *
 * 用于多个成员各自存在多个候选、无法按单向 DAG 逐个唯一定位，但联合满足多个互相关联约束时
 * 全组恰好存在唯一合法解的场景。
 */
sealed interface JointConstraint {
    /** 类 [holder] 必须声明至少一个类型为 [fieldType] 的字段。 */
    data class PairFieldOf(val holder: ClassSymbol, val fieldType: ClassSymbol) : JointConstraint

    /** 方法 [caller] 的方法体必须调用方法 [callee]（支持 R8 member rebinding）。 */
    data class PairCalls(val caller: MethodSymbol, val callee: MethodSymbol) : JointConstraint

    /** 类 [a] 与 [b] 必须位于完全相同的包（不含子包）。 */
    data class SamePackage(val a: ClassSymbol, val b: ClassSymbol) : JointConstraint

    /** 成员 [a] 与 [b] 的解析结果不得指向同一个底层宿主目标。 */
    data class DistinctTargets(val a: Symbol, val b: Symbol) : JointConstraint

    /** 类 [sub] 必须直接或间接继承/实现类 [sup]。 */
    data class SubtypeOf(val sub: ClassSymbol, val sup: ClassSymbol) : JointConstraint

    /** 方法 [method] 必须声明在类 [owner]（或 [searchHierarchy] 为 true 时其继承链）上。 */
    data class MemberOf(val owner: ClassSymbol, val method: MethodSymbol, val searchHierarchy: Boolean = false) : JointConstraint

    /** 字段 [field] 必须声明在类 [owner]（或 [searchHierarchy] 为 true 时其继承链）上。 */
    data class FieldMemberOf(val owner: ClassSymbol, val field: FieldSymbol, val searchHierarchy: Boolean = false) : JointConstraint

    /** 方法 [method] 必须读取/写入字段 [field]（可按 [access] 限定方向）。 */
    data class UsesField(val method: MethodSymbol, val field: FieldSymbol, val access: FieldAccess = FieldAccess.ANY) : JointConstraint

    /** 类 [created] 必须在方法 [creator] 中被实例化（调用 `<init>`）。 */
    data class InstantiatedIn(val created: ClassSymbol, val creator: MethodSymbol) : JointConstraint

    /** 返回本约束涉及的成员符号列表。 */
    fun involvedSymbols(): List<Symbol> = when (this) {
        is PairFieldOf -> listOf(holder, fieldType)
        is PairCalls -> listOf(caller, callee)
        is SamePackage -> listOf(a, b)
        is DistinctTargets -> listOf(a, b)
        is SubtypeOf -> listOf(sub, sup)
        is MemberOf -> listOf(owner, method)
        is FieldMemberOf -> listOf(owner, field)
        is UsesField -> listOf(method, field)
        is InstantiatedIn -> listOf(created, creator)
    }
}

/**
 * 显式联合求解子图（Joint CSP）：
 * - 对 [members] 各自收集候选域（默认上限 [maxDomainSize] = 64 防组合爆炸）；
 * - 执行 AC-3 弧相容剪枝 + MRV 有界回溯枚举解空间；
 * - 坚守 DexAdapt 唯一命中铁律：全组**恰好存在唯一一组**满足全部 [constraints] 的合法解才成功落表，
 *   0 解或多解均拒绝并给出结构化诊断。
 */
data class JointGroup(
    val id: String,
    val members: List<Symbol>,
    val constraints: List<JointConstraint>,
    val maxDomainSize: Int = 64,
) {
    init {
        require(id.isNotBlank()) { "JointGroup.id 不能为空" }
        require(members.size >= 2) { "JointGroup($id) 至少需要 2 个成员" }
        require(members.none { it is AliasSymbol }) { "JointGroup($id) 不支持直接包含 AliasSymbol" }
        require(members.map { it.id }.distinct().size == members.size) { "JointGroup($id) 存在重复成员" }
        require(constraints.isNotEmpty()) { "JointGroup($id) 至少需要 1 条联合约束" }
        require(maxDomainSize in 2..1024) { "JointGroup($id).maxDomainSize 必须在 2..1024 之间: $maxDomainSize" }
        val memberIds = members.mapTo(HashSet()) { it.id }
        for (c in constraints) {
            for (s in c.involvedSymbols()) {
                require(s.id in memberIds) { "JointGroup($id) 约束引用了非组成员符号 ${s.id}" }
            }
        }
    }
}
