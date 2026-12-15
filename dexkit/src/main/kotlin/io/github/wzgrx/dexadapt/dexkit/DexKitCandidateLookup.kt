package io.github.wzgrx.dexadapt.dexkit

import io.github.wzgrx.dexadapt.Resolved
import io.github.wzgrx.dexadapt.resolve.CandidateLookup
import io.github.wzgrx.dexadapt.resolve.SymbolSource
import java.util.concurrent.CancellationException

/**
 * 面向 [SymbolSource] / [DexKitSource] 的 O(1) 类表候选存在性适配器（DA20-11）：
 * 复用数据源已有的 `classByName`（DexKit 原生 `getClassData(descriptor)` + 有界类缓存），
 * 不构建任何额外全量扫描索引即可为 [io.github.wzgrx.dexadapt.resolve.SymbolResolver.tableIncrementally]
 * 提供精确的三态候选存在性证明。
 */
internal class DexKitCandidateLookup(
    private val delegate: SymbolSource,
) : SymbolSource by delegate, CandidateLookup {
    override fun contains(candidate: Resolved): Boolean? = try {
        if (delegate is CandidateLookup) {
            delegate.contains(candidate)
        } else {
            when (candidate) {
                is Resolved.Class -> delegate.classByName(candidate.name) != null
                is Resolved.Method -> delegate.classByName(candidate.owner)?.methods?.any {
                    it.name == candidate.name && it.params == candidate.params && it.returns == candidate.returns
                } == true
                is Resolved.Field -> delegate.classByName(candidate.owner)?.fields?.any {
                    it.name == candidate.name && it.type == candidate.type
                } == true
            }
        }
    } catch (e: CancellationException) {
        throw e
    } catch (e: InterruptedException) {
        Thread.currentThread().interrupt()
        throw e
    } catch (e: VirtualMachineError) {
        throw e
    } catch (_: Exception) {
        null
    } catch (_: LinkageError) {
        null
    }
}
