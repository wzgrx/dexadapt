package io.github.wzgrx.dexadapt.dexlib

import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReferenceArray

/**
 * 操作码名称与单字节编号的双向映射表（索引里每条指令仅存一个字节）。
 *
 * - 槽位 `0..226`：预置全部标准 Dalvik 0x00–0xFF 操作码与 smali payload 伪指令，不可变、无锁且跨进程完全确定；
 * - 槽位 `227..254`：线程安全地按需分配给少量非标准/ODEX 扩展名；
 * - 槽位 `255`：保留哨兵槽（`"<unknown>"`），超额扩展名与未分配槽位均安全回落至此，永不抛出上限异常。
 */
internal object OpcodeNames {
    internal const val UNKNOWN_NAME = "<unknown>"
    internal const val UNKNOWN_SLOT = 255
    internal val UNKNOWN_ID: Byte = UNKNOWN_SLOT.toByte()

    /** 标准 Dalvik 0x00–0xFF 全部非 ODEX 指令名及 smali payload 伪指令（共 227 项）。 */
    private val STANDARD_NAMES: List<String> = listOf(
        "nop",
        "move",
        "move/from16",
        "move/16",
        "move-wide",
        "move-wide/from16",
        "move-wide/16",
        "move-object",
        "move-object/from16",
        "move-object/16",
        "move-result",
        "move-result-wide",
        "move-result-object",
        "move-exception",
        "return-void",
        "return",
        "return-wide",
        "return-object",
        "const/4",
        "const/16",
        "const",
        "const/high16",
        "const-wide/16",
        "const-wide/32",
        "const-wide",
        "const-wide/high16",
        "const-string",
        "const-string/jumbo",
        "const-class",
        "monitor-enter",
        "monitor-exit",
        "check-cast",
        "instance-of",
        "array-length",
        "new-instance",
        "new-array",
        "filled-new-array",
        "filled-new-array/range",
        "fill-array-data",
        "throw",
        "goto",
        "goto/16",
        "goto/32",
        "packed-switch",
        "sparse-switch",
        "cmpl-float",
        "cmpg-float",
        "cmpl-double",
        "cmpg-double",
        "cmp-long",
        "if-eq",
        "if-ne",
        "if-lt",
        "if-ge",
        "if-gt",
        "if-le",
        "if-eqz",
        "if-nez",
        "if-ltz",
        "if-gez",
        "if-gtz",
        "if-lez",
        "aget",
        "aget-wide",
        "aget-object",
        "aget-boolean",
        "aget-byte",
        "aget-char",
        "aget-short",
        "aput",
        "aput-wide",
        "aput-object",
        "aput-boolean",
        "aput-byte",
        "aput-char",
        "aput-short",
        "iget",
        "iget-wide",
        "iget-object",
        "iget-boolean",
        "iget-byte",
        "iget-char",
        "iget-short",
        "iput",
        "iput-wide",
        "iput-object",
        "iput-boolean",
        "iput-byte",
        "iput-char",
        "iput-short",
        "sget",
        "sget-wide",
        "sget-object",
        "sget-boolean",
        "sget-byte",
        "sget-char",
        "sget-short",
        "sput",
        "sput-wide",
        "sput-object",
        "sput-boolean",
        "sput-byte",
        "sput-char",
        "sput-short",
        "invoke-virtual",
        "invoke-super",
        "invoke-direct",
        "invoke-static",
        "invoke-interface",
        "invoke-virtual/range",
        "invoke-super/range",
        "invoke-direct/range",
        "invoke-static/range",
        "invoke-interface/range",
        "neg-int",
        "not-int",
        "neg-long",
        "not-long",
        "neg-float",
        "neg-double",
        "int-to-long",
        "int-to-float",
        "int-to-double",
        "long-to-int",
        "long-to-float",
        "long-to-double",
        "float-to-int",
        "float-to-long",
        "float-to-double",
        "double-to-int",
        "double-to-long",
        "double-to-float",
        "int-to-byte",
        "int-to-char",
        "int-to-short",
        "add-int",
        "sub-int",
        "mul-int",
        "div-int",
        "rem-int",
        "and-int",
        "or-int",
        "xor-int",
        "shl-int",
        "shr-int",
        "ushr-int",
        "add-long",
        "sub-long",
        "mul-long",
        "div-long",
        "rem-long",
        "and-long",
        "or-long",
        "xor-long",
        "shl-long",
        "shr-long",
        "ushr-long",
        "add-float",
        "sub-float",
        "mul-float",
        "div-float",
        "rem-float",
        "add-double",
        "sub-double",
        "mul-double",
        "div-double",
        "rem-double",
        "add-int/2addr",
        "sub-int/2addr",
        "mul-int/2addr",
        "div-int/2addr",
        "rem-int/2addr",
        "and-int/2addr",
        "or-int/2addr",
        "xor-int/2addr",
        "shl-int/2addr",
        "shr-int/2addr",
        "ushr-int/2addr",
        "add-long/2addr",
        "sub-long/2addr",
        "mul-long/2addr",
        "div-long/2addr",
        "rem-long/2addr",
        "and-long/2addr",
        "or-long/2addr",
        "xor-long/2addr",
        "shl-long/2addr",
        "shr-long/2addr",
        "ushr-long/2addr",
        "add-float/2addr",
        "sub-float/2addr",
        "mul-float/2addr",
        "div-float/2addr",
        "rem-float/2addr",
        "add-double/2addr",
        "sub-double/2addr",
        "mul-double/2addr",
        "div-double/2addr",
        "rem-double/2addr",
        "add-int/lit16",
        "rsub-int",
        "mul-int/lit16",
        "div-int/lit16",
        "rem-int/lit16",
        "and-int/lit16",
        "or-int/lit16",
        "xor-int/lit16",
        "add-int/lit8",
        "rsub-int/lit8",
        "mul-int/lit8",
        "div-int/lit8",
        "rem-int/lit8",
        "and-int/lit8",
        "or-int/lit8",
        "xor-int/lit8",
        "shl-int/lit8",
        "shr-int/lit8",
        "ushr-int/lit8",
        "packed-switch-payload",
        "sparse-switch-payload",
        "array-payload",
        "invoke-polymorphic",
        "invoke-polymorphic/range",
        "invoke-custom",
        "invoke-custom/range",
        "const-method-handle",
        "const-method-type",
    )

    internal val STATIC_COUNT: Int = STANDARD_NAMES.size

    private val staticIds: Map<String, Byte> = buildMap(STANDARD_NAMES.size * 2) {
        STANDARD_NAMES.forEachIndexed { index, op ->
            put(op, index.toByte())
        }
    }

    /** 固定 256 槽位原子数组：读路径完全无锁且保证跨线程立即可见。 */
    private val slotNames = AtomicReferenceArray<String>(256).apply {
        STANDARD_NAMES.forEachIndexed { index, op -> set(index, op) }
        set(UNKNOWN_SLOT, UNKNOWN_NAME)
    }

    private val dynamicIds = ConcurrentHashMap<String, Byte>()
    private val nextDynamicSlot = AtomicInteger(STATIC_COUNT)
    private val overflowUsed = AtomicBoolean(false)
    private val registerLock = Any()

    fun id(name: String): Byte {
        staticIds[name]?.let { return it }
        if (name == UNKNOWN_NAME) {
            overflowUsed.set(true)
            return UNKNOWN_ID
        }
        dynamicIds[name]?.let { return it }
        return synchronized(registerLock) {
            dynamicIds[name]?.let { return@synchronized it }
            val slot = nextDynamicSlot.get()
            if (slot >= UNKNOWN_SLOT) {
                overflowUsed.set(true)
                return@synchronized UNKNOWN_ID
            }
            // 先写槽位名称再更新游标和映射表，保证任意并发读者拿到编号后立即可见名称
            slotNames.set(slot, name)
            nextDynamicSlot.set(slot + 1)
            val id = slot.toByte()
            dynamicIds[name] = id
            id
        }
    }

    fun name(id: Byte): String = slotNames.get(id.toInt() and 0xff) ?: UNKNOWN_NAME

    /**
     * 导出当前一致的操作码表（下标即编号），写索引记录用。
     * 未触发哨兵槽时仅导出已占前缀；触及哨兵槽或显式要求时导出全部 256 项，确保下标 255 可精确反序列化。
     */
    fun snapshot(includeUnknownSlot: Boolean = false): List<String> {
        val (used, hasUnknown) = synchronized(registerLock) {
            nextDynamicSlot.get() to (includeUnknownSlot || overflowUsed.get())
        }
        val size = if (hasUnknown) 256 else used
        return List(size) { idx -> slotNames.get(idx) ?: UNKNOWN_NAME }
    }

    /** 仅用于单测清理动态扩展槽，避免用例之间相互影响。 */
    internal fun resetDynamicForTest() {
        synchronized(registerLock) {
            dynamicIds.clear()
            for (slot in STATIC_COUNT until UNKNOWN_SLOT) {
                slotNames.set(slot, null)
            }
            nextDynamicSlot.set(STATIC_COUNT)
            overflowUsed.set(false)
        }
    }
}
