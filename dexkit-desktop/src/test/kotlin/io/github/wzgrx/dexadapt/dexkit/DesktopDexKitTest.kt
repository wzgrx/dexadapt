package io.github.wzgrx.dexadapt.dexkit

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

/**
 * 桌面端 DexKit 跨平台原生库路径探测单测（覆盖 Windows / macOS / Linux）。
 */
class DesktopDexKitTest {
    @get:Rule
    val temp = TemporaryFolder()

    @Test
    fun `candidateLibraries 兼容 Windows、macOS、Linux 原生库命名与架构子目录`() {
        val base = temp.root
        val win = DesktopDexKit.candidateLibraries(base, "2.3.1", "Windows 11", "amd64")
        assertTrue(win.any { it == File(base, "2.3.1/dexkit.dll") })
        assertTrue(win.any { it == File(base, "2.3.1/libdexkit.dll") })
        assertTrue(win.any { it == File(base, "2.3.1/windows-x86_64/dexkit.dll") })

        val mac = DesktopDexKit.candidateLibraries(base, "2.3.1", "Mac OS X", "aarch64")
        assertEquals(
            listOf(
                File(base, "2.3.1/libdexkit.dylib"),
                File(base, "2.3.1/macos-arm64/libdexkit.dylib"),
            ),
            mac,
        )

        // 回归 DA-1 P1-24："Darwin" 含 "win" 绝不得误判为 Windows
        val darwin = DesktopDexKit.candidateLibraries(base, "2.3.1", "Darwin", "arm64")
        assertEquals(
            listOf(
                File(base, "2.3.1/libdexkit.dylib"),
                File(base, "2.3.1/macos-arm64/libdexkit.dylib"),
            ),
            darwin,
        )

        val linux = DesktopDexKit.candidateLibraries(base, "2.3.1", "Linux", "x86_64")
        assertEquals(
            listOf(
                File(base, "2.3.1/libdexkit.so"),
                File(base, "2.3.1/linux-x86_64/libdexkit.so"),
            ),
            linux,
        )

        // 验证当前运行平台库名与 System.mapLibraryName 一致
        val current = DesktopDexKit.candidateLibraries(base, "2.3.1")
        assertEquals(System.mapLibraryName("dexkit"), current.first().name)
    }
}
