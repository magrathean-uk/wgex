// SPDX-License-Identifier: MIT

import Testing
import WGEXCore
import WGEXUI
import WGEXUITesting

private struct ScreenPreviewShellTests {
    #if os(macOS)
        @Test
        func `the Edit sheet builds no shell`() {
            let screens: [MacScreenPreview.Screen] = [.editSheet, .editSheetErrors, .editSheetText, .editSheetFull, .editSheetLong]
            for screen in screens {
                #expect(MacScreenPreview.makeShell(screen) == nil)
            }
        }

        @Test
        func `the active window keeps its measurements`() throws {
            let model = try #require(MacScreenPreview.makeShell(.window))
            #expect(model.now == PreviewFixtures.referenceDate)
            let statistics = try #require(model.statistics)
            #expect(statistics.sampledAt == PreviewFixtures.referenceDate)
            #expect(statistics.peers.map(\.rxBytes) == [81_000_000])
            #expect(statistics.peers.map(\.txBytes) == [9_000_000])
        }
    #endif

    #if os(iOS)
        @Test
        func `only the editor screens build no shell`() {
            let editors: Set<IOSScreenPreview.Screen> = [
                .editor, .editorFull, .editorErrors, .editorLong, .editorLargeText, .editorSheet,
            ]
            for screen in IOSScreenPreview.Screen.allCases {
                #expect((IOSScreenPreview.makeShell(screen) == nil) == editors.contains(screen))
            }
        }
    #endif
}
