package io.github.wzgrx.dexadapt.runtime

import io.github.wzgrx.dexadapt.Catalog
import io.github.wzgrx.dexadapt.ClassQuery
import io.github.wzgrx.dexadapt.ClassSymbol
import io.github.wzgrx.dexadapt.CoupledGroup
import io.github.wzgrx.dexadapt.JointConstraint
import io.github.wzgrx.dexadapt.JointGroup
import io.github.wzgrx.dexadapt.MethodQuery
import io.github.wzgrx.dexadapt.MethodShape
import io.github.wzgrx.dexadapt.MethodSymbol
import io.github.wzgrx.dexadapt.MultiClassSymbol
import io.github.wzgrx.dexadapt.TypeRef
import io.github.wzgrx.dexadapt.absentInChannels
import io.github.wzgrx.dexadapt.isStagedPartial
import io.github.wzgrx.dexadapt.resolve.ClassView
import io.github.wzgrx.dexadapt.resolve.FieldView
import io.github.wzgrx.dexadapt.resolve.MethodView
import io.github.wzgrx.dexadapt.resolve.SymbolSource
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class StagedAdaptationTest {
    @Test
    fun `plan(Catalog) expands transitive dependencies, coupledGroups, and jointGroups into stage1 without tearing atomic groups`() {
        val dep = ClassSymbol("base.dep", ClassQuery(name = "pkg.Dep"))
        val prio = MethodSymbol("feat.prio", MethodQuery(owner = TypeRef.Of(dep), shape = MethodShape(name = "run")))
        val coupledMate = ClassSymbol("feat.coupled", ClassQuery(name = "pkg.Coupled"))
        val jointA = ClassSymbol("feat.jointA", ClassQuery(name = "pkg.JointA"))
        val jointB = ClassSymbol("feat.jointB", ClassQuery(name = "pkg.JointB"))
        val stage2Only = ClassSymbol("other.later", ClassQuery(name = "pkg.Later"))

        val catalog = Catalog(
            symbols = listOf(dep, prio, coupledMate, jointA, jointB, stage2Only),
            coupledGroups = listOf(CoupledGroup("cg1", listOf("feat.prio", "feat.coupled", "feat.jointA"))),
            jointGroups = listOf(
                JointGroup(
                    id = "jg1",
                    members = listOf(jointA, jointB),
                    constraints = listOf(JointConstraint.SamePackage(jointA, jointB)),
                ),
            ),
        )

        val stages = StagedAdaptation.plan(catalog, priority = setOf("feat.prio"))
        assertEquals(2, stages.size)
        val stage1Ids = stages[0].map { it.id }.toSet()
        assertEquals(
            "Stage 1 必须包含优先符号及其依赖、耦合组成员与联合组成员的完整传递闭包",
            setOf("base.dep", "feat.prio", "feat.coupled", "feat.jointA", "feat.jointB"),
            stage1Ids,
        )
        assertEquals(setOf("other.later"), stages[1].map { it.id }.toSet())
    }

    @Test
    fun `run(Catalog) produces staged partial stage1 then complete stage2 with multiSymbols, channel, and custom generator`() {
        val c1 = ClassSymbol("s.prio", ClassQuery(name = "pkg.One"))
        val c2 = ClassSymbol("s.later", ClassQuery(name = "pkg.Two")).absentInChannels("play")
        val multi = MultiClassSymbol("m.all", ClassQuery(packagePrefix = "pkg"))
        val catalog = Catalog(symbols = listOf(c1, c2), multiSymbols = listOf(multi))

        val cls1 = stubClass("pkg.One")
        val cls2 = stubClass("pkg.Two")
        val source = object : SymbolSource {
            override val dexSha256 = "a".repeat(64)
            override fun methodsUsingString(s: String) = emptyList<MethodView>()
            override fun classByName(name: String): ClassView? = when (name) {
                "pkg.One" -> cls1
                "pkg.Two" -> cls2
                else -> null
            }
            override fun classesInPackage(packagePrefix: String) = sequenceOf(cls1, cls2)
            override fun classesInExactPackage(pkg: String) = sequenceOf(cls1, cls2)
            override fun candidateClasses(q: ClassQuery, typeName: (TypeRef) -> String) = sequenceOf(cls1, cls2)
        }

        val req = UpgradeCoordinator.Request(
            identity = HostCodeIdentity("com.demo", 10L, "a".repeat(64)),
            catalog = catalog.fingerprint(),
            enabled = setOf(UpgradeCoordinator.Feature("f1", setOf("s.prio"))),
            trigger = UpgradeCoordinator.Trigger.HOST_FIRST_OPEN,
        )
        val partials = ArrayList<io.github.wzgrx.dexadapt.SymbolTable>()
        val complete = StagedAdaptation.run(
            request = req,
            source = source,
            catalog = catalog,
            checkpoint = UpgradeCoordinator.Checkpoint {},
            onPartial = { t -> partials += t },
            channel = "play",
            generator = "custom-gen",
        )
        assertEquals(1, partials.size)
        assertTrue(partials.single().isStagedPartial)
        assertEquals("custom-gen", partials.single().generator)
        assertFalse(complete.isStagedPartial)
        assertEquals("custom-gen", complete.generator)
        assertTrue("s.prio" in complete.entries)
        assertTrue("s.later" in complete.absent)
        assertEquals(2, complete.multiEntries["m.all"]?.size)
    }

    private fun stubClass(name: String): ClassView = object : ClassView {
        override val name = name
        override val superName = "java.lang.Object"
        override val interfaces = emptyList<String>()
        override val flags = 1
        override val methods = emptyList<MethodView>()
        override val fields = emptyList<FieldView>()
    }
}
