package io.github.wzgrx.dexadapt.apk

import java.nio.ByteBuffer
import java.nio.ByteOrder

/** ARM64 小端指令解码。所有缓冲区偏移均以字节计。 */
object Arm64InsnDecoder {
    const val ADRP_WINDOW_INSNS = 4

    fun littleEndian(bytes: ByteArray): ByteBuffer = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)

    fun isBl(insn: Int) = insn and 0xFC000000.toInt() == 0x94000000.toInt()
    fun isB(insn: Int) = insn and 0xFC000000.toInt() == 0x14000000
    fun branchOffset(insn: Int): Long = ((insn shl 6) shr 6).toLong() * 4L

    // PACIASP / PACIBSP 与 BTI c / BTI jc。
    fun isPac(insn: Int) = insn == 0xD503233F.toInt() || insn == 0xD503237F.toInt()
    fun isBti(insn: Int) = insn == 0xD503245F.toInt() || insn == 0xD50324DF.toInt()

    fun isFrameSetup(buf: ByteBuffer, off: Int, limit: Int = buf.limit(), dartAot: Boolean = false): Boolean {
        val insn = buf.getInt(off)
        val pairMask = 0xFFC07FFF.toInt()
        // STP X29, X30, [SP, #-imm]!，Dart AOT 也使用 X15 作为栈指针。
        if (insn and 0x200000 != 0) {
            val pair = insn and pairMask
            if (pair == 0xA9807BFD.toInt() || dartAot && pair == 0xA98079FD.toInt()) return true
        }
        // SUB SP, SP, #imm 后四条内必须保存 FP/LR。
        if (insn and 0xFF8003FF.toInt() != 0xD10003FF.toInt() || insn and 0x3FFC00 == 0) return false
        for (i in 1..minOf(4, (limit - off) / 4 - 1)) {
            if (buf.getInt(off + i * 4) and pairMask == 0xA9007BFD.toInt()) return true
        }
        return false
    }

    /** 从 [queryOff] 回溯至 [minOff]，允许向前合并 [start] 以内的 BTI/PAC 前缀。 */
    fun findPrologue(
        buf: ByteBuffer, queryOff: Int, minOff: Int, start: Int = 0, limit: Int = buf.limit(), dartAot: Boolean = false,
    ): Int? {
        for (off in queryOff downTo minOff step 4) {
            val insn = buf.getInt(off)
            if (isBti(insn) && off <= limit - 8 &&
                (isPac(buf.getInt(off + 4)) || isFrameSetup(buf, off + 4, limit, dartAot))
            ) return off
            if (!isPac(insn) && !isFrameSetup(buf, off, limit, dartAot)) continue
            var entry = off
            if (!isPac(insn) && entry - 4 >= start && isPac(buf.getInt(entry - 4))) entry -= 4
            if (entry - 4 >= start && isBti(buf.getInt(entry - 4))) entry -= 4
            return entry
        }
        return null
    }

    /** ADD Xd, Xn, #imm12 的字节偏移，非匹配指令返回 -1。 */
    fun addOffset(insn: Int, allowShift: Boolean = true): Int {
        if (insn and 0xFF800000.toInt() != 0x91000000.toInt()) return -1
        val imm = (insn ushr 10) and 0xFFF
        if (insn and 0x400000 == 0) return imm
        return if (allowShift) imm shl 12 else -1
    }

    /** LDR 无符号偏移按访问宽度缩放，非匹配指令返回 -1。 */
    fun ldrOffset(insn: Int, allowNarrow: Boolean = true): Int {
        if (insn and 0x3FC00000 != 0x39400000) return -1
        val scale = insn ushr 30
        if (!allowNarrow && scale < 2) return -1
        return ((insn ushr 10) and 0xFFF) shl scale
    }

    /** 每个连续代码段独立追踪 ADRP，按地址递增送入指令，跨读取块保留窗口。 */
    class AddressTracker(private val dartAot: Boolean = false) {
        private val pages = LongArray(31)
        private val pcs = LongArray(31) { -1L }

        /** 最近一次成功解码对应的 ADRP 或 ADR 地址。 */
        var adrpPc: Long = 0
            private set

        fun decode(insn: Int, pc: Long): Long? {
            val rd = insn and 31
            // ADR 和 ADRP 共用有符号 immhi:immlo，ADRP 始终以 4 KiB 为单位。
            if (insn and 0x1F000000 == 0x10000000) {
                val imm = (((insn shl 8) shr 13) shl 2) or ((insn ushr 29) and 3)
                if (insn < 0) {
                    if (rd < 31) {
                        val page = (pc and -4096L) + (imm.toLong() shl 12)
                        pages[rd] = page
                        pcs[rd] = if (dartAot && page < 0) -1L else pc
                    }
                    return null
                }
                if (rd < 31) pcs[rd] = -1L
                adrpPc = pc
                return pc + imm
            }

            val add = addOffset(insn, allowShift = !dartAot)
            val offset = if (add >= 0) add else ldrOffset(insn, allowNarrow = !dartAot)
            if (offset < 0) return null
            val rn = (insn ushr 5) and 31
            val source = if (rn < 31) pcs[rn] else -1L
            if (rd < 31) pcs[rd] = -1L
            if (source < 0 || pc - source !in 4L..ADRP_WINDOW_INSNS * 4L) return null
            adrpPc = source
            return pages[rn] + offset
        }
    }
}
