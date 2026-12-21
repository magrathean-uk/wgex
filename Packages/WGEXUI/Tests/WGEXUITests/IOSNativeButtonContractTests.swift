// SPDX-License-Identifier: MIT

import Foundation
import Testing

/// iOS views compile only in the app, so the native-controls rule is pinned in source: no custom ButtonStyle, system styles
/// at the call sites, and the error colour from the role or the token rather than a hard-coded red.
private struct IOSNativeButtonContractTests {
    private var root: URL {
        URL(filePath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
    }

    private var ui: URL {
        root.appending(path: "Packages/WGEXUI/Sources/WGEXUI")
    }

    private func source(_ path: String) throws -> String {
        try String(contentsOf: ui.appending(path: path), encoding: .utf8)
    }

    private func swiftFiles(under directory: URL) -> [URL] {
        let walker = FileManager.default.enumerator(at: directory, includingPropertiesForKeys: nil)
        return (walker?.allObjects as? [URL] ?? []).filter { $0.pathExtension == "swift" }
    }

    @Test func `iOS sheet parts declare no custom button style`() throws {
        let parts = swiftFiles(under: ui.appending(path: "Components")).filter { $0.lastPathComponent.hasPrefix("IOSSheetParts") }
        #expect(parts.count >= 3)
        for file in parts {
            let text = try String(contentsOf: file, encoding: .utf8)
            #expect(!text.contains(": ButtonStyle"), "\(file.lastPathComponent) declares a ButtonStyle")
            #expect(!text.contains("ButtonStyle where"), "\(file.lastPathComponent) extends ButtonStyle")
        }
    }

    @Test func `the custom iOS button style names are gone everywhere`() throws {
        let old = [
            ".iosPrimary", ".iosSecondary", ".iosDestructive", ".iosRowAction", ".iosRowLink", ".iosIcon", ".iosGlyph",
            "IOSSheetButtonStyle", "IOSRowButtonStyle", "IOSIconButtonStyle", "IOSGlyphButtonStyle",
        ]
        let files = swiftFiles(under: ui) + swiftFiles(under: root.appending(path: "Packages/WGEXUITesting/Sources"))
            + swiftFiles(under: root.appending(path: "Apps"))
        #expect(files.count > 50)
        for file in files {
            let text = try String(contentsOf: file, encoding: .utf8)
            for name in old {
                #expect(!text.contains(name), "\(file.lastPathComponent) still uses \(name)")
            }
        }
    }

    @Test func `call sites use the system styles and the destructive role`() throws {
        #expect(try source("Import/ImportReviewScreen.swift").contains("buttonStyle(.borderedProminent)"))
        #expect(try source("Screens/iOS/IOSAddTunnel.swift").contains(".buttonStyle(.borderedProminent)"))
        #expect(try source("Screens/iOS/IOSOnboardingScreen.swift").contains(".buttonStyle(.bordered)"))
        #expect(try source("Components/IOSSheetParts+Grid.swift").contains(".buttonStyle(.bordered)"))
        #expect(try source("Components/IOSSheetParts.swift").contains(".buttonStyle(.borderless)"))
        #expect(try source("Screens/iOS/IOSTunnelPage.swift").contains("Button(role: .destructive)"))
        #expect(try source("Fields/AddressFields.swift").contains("role: .destructive"))
        let toolbar = try source("Editor/ProfileEditorForm.swift")
        #expect(toolbar.contains(".glassProminent") && !toolbar.contains("sharedBackgroundVisibility"))
    }

    @Test func `failure colour comes from the token, not a hard-coded red`() throws {
        let section = try source("Screens/iOS/IOSArchiveExportSection.swift")
        #expect(section.contains("foregroundStyle(IOSDesign.error)"))
        let sheet = try source("Export/ExportSheet.swift")
        #expect(!sheet.contains("Color.red") && !sheet.contains("foregroundStyle(.red)"))
        #expect(sheet.contains("IOSDesign.error") && sheet.contains("MacDesign.error"))
    }
}
