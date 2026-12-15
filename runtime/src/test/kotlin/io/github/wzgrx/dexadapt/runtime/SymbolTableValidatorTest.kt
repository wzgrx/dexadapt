package io.github.wzgrx.dexadapt.runtime

import io.github.wzgrx.dexadapt.Catalog
import io.github.wzgrx.dexadapt.ClassQuery
import io.github.wzgrx.dexadapt.ClassSymbol
import io.github.wzgrx.dexadapt.MultiClassSymbol
import io.github.wzgrx.dexadapt.Resolved
import io.github.wzgrx.dexadapt.SymbolTable
import io.github.wzgrx.dexadapt.internal
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class SymbolTableValidatorTest {
    private val shaA = "a".repeat(64)
    private val shaB = "b".repeat(64)
    private val identity = HostCodeIdentity("com.example.host", 100L, shaA)
    private val catalogFp = "0123456789abcdef"

    private fun baseTable(
        packageName: String = identity.packageName,
        versionCode: Long = identity.versionCode,
        dexSha256: String = identity.dexSha256,
        catalog: String = catalogFp,
        partial: Boolean = false,
        staged: Boolean? = false,
        entries: Map<String, Resolved> = mapOf("sym.a" to Resolved.Class("a.A")),
        multiEntries: Map<String, List<Resolved>> = emptyMap(),
        missing: Map<String, String> = emptyMap(),
        absent: List<String> = emptyList(),
    ): SymbolTable = SymbolTable(
        versionCode = versionCode,
        dexSha256 = dexSha256,
        entries = entries,
        missing = missing,
        absent = absent,
        catalog = catalog,
        partial = partial,
        packageName = packageName,
        staged = staged,
        multiEntries = multiEntries,
    )

    private fun expectIllegalArgument(block: () -> Unit) {
        try {
            block()
            fail("预期抛出 IllegalArgumentException")
        } catch (_: IllegalArgumentException) {
            // 预期拦截
        }
    }

    @Test
    fun mixedStageFlags_rejected() {
        expectIllegalArgument {
            SymbolTableValidator.requireConsistent(baseTable(partial = false, staged = true))
        }
        assertFalse(SymbolTableValidator.isConsistent(baseTable(partial = false, staged = true)))

        // (partial=true, staged=false) 代表“全量扫描已完结但含可选缺失”，属于合法完整表而非阶段半成品
        val completeWithOptionalMiss = baseTable(
            partial = true,
            staged = false,
            missing = mapOf("opt.sym" to "no match"),
        )
        assertTrue(SymbolTableValidator.isConsistent(completeWithOptionalMiss))
        SymbolTableValidator.requireComplete(completeWithOptionalMiss, identity, catalogFp)
        expectIllegalArgument { SymbolTableValidator.requireStaged(completeWithOptionalMiss, identity, catalogFp) }
    }

    @Test
    fun validStageFlagMatrix_accepted() {
        val complete = baseTable(partial = false, staged = false)
        SymbolTableValidator.requireComplete(complete, identity, catalogFp)
        expectIllegalArgument { SymbolTableValidator.requireStaged(complete, identity, catalogFp) }

        val staged = baseTable(partial = true, staged = true)
        SymbolTableValidator.requireStaged(staged, identity, catalogFp)
        expectIllegalArgument { SymbolTableValidator.requireComplete(staged, identity, catalogFp) }

        val legacyComplete = baseTable(partial = false, staged = null)
        SymbolTableValidator.requireComplete(legacyComplete, identity, catalogFp)

        val legacyStaged = baseTable(partial = true, staged = null)
        SymbolTableValidator.requireStaged(legacyStaged, identity, catalogFp)
    }

    @Test
    fun allPairwiseSetConflicts_rejected() {
        // 枚举单个符号出现在四个集合任意 2 个及以上子集中的所有组合（11 种非法组合）
        for (mask in 1 until 16) {
            val inEntries = (mask and 1) != 0
            val inMulti = (mask and 2) != 0
            val inMissing = (mask and 4) != 0
            val inAbsent = (mask and 8) != 0
            val count = listOf(inEntries, inMulti, inMissing, inAbsent).count { it }
            val table = baseTable(
                entries = if (inEntries) mapOf("dup.sym" to Resolved.Class("a.A")) else emptyMap(),
                multiEntries = if (inMulti) mapOf("dup.sym" to listOf(Resolved.Class("a.B"))) else emptyMap(),
                missing = if (inMissing) mapOf("dup.sym" to "0 matches") else emptyMap(),
                absent = if (inAbsent) listOf("dup.sym") else emptyList(),
            )
            if (count <= 1) {
                SymbolTableValidator.requireConsistent(table)
            } else {
                expectIllegalArgument { SymbolTableValidator.requireConsistent(table) }
            }
        }
    }

    @Test
    fun multiAndMissingConflict_rejected() {
        val t = baseTable(
            entries = emptyMap(),
            multiEntries = mapOf("m.1" to listOf(Resolved.Class("a.M"))),
            missing = mapOf("m.1" to "conflict"),
        )
        expectIllegalArgument { SymbolTableValidator.requireComplete(t, identity, catalogFp) }
    }

    @Test
    fun absentAndMissingConflict_rejected() {
        val t = baseTable(
            entries = emptyMap(),
            missing = mapOf("a.1" to "conflict"),
            absent = listOf("a.1"),
        )
        expectIllegalArgument { SymbolTableValidator.requireComplete(t, identity, catalogFp) }
    }

    @Test
    fun blankSymbolIds_rejected() {
        expectIllegalArgument {
            SymbolTableValidator.requireConsistent(baseTable(entries = mapOf("  " to Resolved.Class("a.A"))))
        }
        expectIllegalArgument {
            SymbolTableValidator.requireConsistent(baseTable(absent = listOf("")))
        }
        expectIllegalArgument {
            SymbolTableValidator.requireConsistent(baseTable(missing = mapOf("\t" to "err")))
        }
        expectIllegalArgument {
            SymbolTableValidator.requireConsistent(
                baseTable(multiEntries = mapOf(" " to listOf(Resolved.Class("a.B")))),
            )
        }
    }

    @Test
    fun wrongPackageBeforeStamp_rejected() {
        val raw = baseTable(packageName = "com.other.pkg", catalog = "")
        expectIllegalArgument {
            SymbolTableValidator.requireRawScanMatches(raw, identity, catalogFp)
        }
    }

    @Test
    fun wrongDexBeforeStamp_rejected() {
        val raw = baseTable(packageName = "", dexSha256 = shaB, catalog = "")
        expectIllegalArgument {
            SymbolTableValidator.requireRawScanMatches(raw, identity, catalogFp)
        }
    }

    @Test
    fun optionalMissing_completeTableAccepted() {
        val complete = baseTable(
            entries = mapOf("req.a" to Resolved.Class("a.A")),
            missing = mapOf("opt.b" to "0 matches"),
            absent = listOf("legacy.c"),
            partial = false,
            staged = false,
        )
        SymbolTableValidator.requireComplete(complete, identity, catalogFp)
        assertTrue(AdaptPolicy.isCacheableComplete(complete))
    }

    @Test
    fun stagedTable_neverAcceptedAsComplete() {
        val staged = baseTable(partial = true, staged = true)
        expectIllegalArgument {
            SymbolTableValidator.requireComplete(staged, identity, catalogFp)
        }
        assertFalse(AdaptPolicy.isCacheableComplete(staged))
    }

    @Test
    fun internalSymbolLeakAndUndeclaredMulti_rejectedWithCatalog() {
        val internalAnchor = ClassSymbol("anchor.hidden", ClassQuery(strings = listOf("x"))).internal()
        val pub = ClassSymbol("pub.ok", ClassQuery(strings = listOf("y")))
        val multi = MultiClassSymbol("multi.ok", ClassQuery(strings = listOf("z")))
        val catalog = Catalog(symbols = listOf(internalAnchor, pub), multiSymbols = listOf(multi))

        val leaked = baseTable(
            packageName = "",
            catalog = "",
            entries = mapOf("anchor.hidden" to Resolved.Class("a.Hidden")),
        )
        expectIllegalArgument {
            SymbolTableValidator.requireRawScanMatches(leaked, identity, catalogFp, catalog)
        }

        val strayMulti = baseTable(
            packageName = "",
            catalog = "",
            entries = emptyMap(),
            multiEntries = mapOf("pub.ok" to listOf(Resolved.Class("a.Ok"))),
        )
        expectIllegalArgument {
            SymbolTableValidator.requireRawScanMatches(strayMulti, identity, catalogFp, catalog)
        }

        val validRaw = baseTable(
            packageName = "",
            catalog = "",
            entries = mapOf("pub.ok" to Resolved.Class("a.Ok")),
            multiEntries = mapOf("multi.ok" to listOf(Resolved.Class("a.M"))),
        )
        SymbolTableValidator.requireRawScanMatches(validRaw, identity, catalogFp, catalog)
    }

    @Test
    fun chooseVerified_rejectsInconsistentTable() {
        val inconsistent = baseTable(partial = false, staged = true)
        val choice = AdaptPolicy.chooseVerified(identity, inconsistent, null, catalogFp)
        assertTrue(choice.table == null && choice.needsAdaptation)
    }
}
