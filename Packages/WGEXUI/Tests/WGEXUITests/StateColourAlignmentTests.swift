// SPDX-License-Identifier: MIT

import Foundation
import SwiftUI
import Testing
import WGEXUI

/// #54: shared status components, the app pages, the JSON sheet and the app catalogue agree on state colours.
private struct StateColourAlignmentTests {
    private struct Entry: Decodable {
        let colour: String
        let meaning: String
    }

    private struct States: Decodable {
        let protected, blocked, unprotected, transport, unknown: Entry
        let foreground: String
        let tvOS: String
    }

    private struct File: Decodable {
        let states: States
    }

    private func states() throws -> States {
        let root = URL(filePath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        let data = try Data(contentsOf: root.appending(path: "Sources/WGEXUI/Resources/design-sheet.json"))
        return try JSONDecoder().decode(File.self, from: data).states
    }

    private func resolved(_ colour: Color, dark: Bool) -> ContrastColour {
        var environment = EnvironmentValues()
        environment.colorScheme = dark ? .dark : .light
        let value = colour.resolve(in: environment)
        return ContrastColour(red: Double(value.red), green: Double(value.green), blue: Double(value.blue))
    }

    @Test func `each protection state maps to the sheet colour its pages use`() {
        #expect(StateColor.protected.sheetColourName == "success")
        #expect(StateColor.blocked.sheetColourName == "caution")
        #expect(StateColor.unprotected.sheetColourName == "error")
        #expect(StateColor.transport.sheetColourName == "accent")
        #expect(StateColor.unknown.sheetColourName == nil)
        for token in StateColor.allCases where token != .unknown {
            #expect(token.sheetColour != nil)
        }
    }

    @Test(arguments: [false, true])
    func `state fills and labels resolve to the sheet values in both appearances`(_ dark: Bool) {
        for token in StateColor.allCases {
            guard let pair = token.sheetColour else { continue }
            let expected = pair.value(dark: dark).hex
            #expect(resolved(token.color, dark: dark).hex == expected, "\(token) fill")
            #expect(resolved(token.labelColor(for: dark ? .dark : .light), dark: dark).hex == expected, "\(token) label")
        }
    }

    @Test func `the JSON states block names the same colours and meanings as the Swift tokens`() throws {
        let json = try states()
        let pairs: [(StateColor, Entry)] = [
            (.protected, json.protected), (.blocked, json.blocked), (.unprotected, json.unprotected),
            (.transport, json.transport),
        ]
        for (token, entry) in pairs {
            #expect(entry.colour == token.sheetColourName, "\(token)")
            #expect(entry.meaning == token.meaning, "\(token)")
            #expect(entry.colour != "" && DesignSheet.Colours.all[entry.colour] != nil)
        }
        #expect(json.unknown.meaning == StateColor.unknown.meaning)
        #expect(json.foreground == "onAccent")
        #expect(json.tvOS.contains("same colours"))
    }

    @Test func `the Mac catalogue accent equals the sheet accent in light and dark`() throws {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        let url = root.appendingPathComponent("Apps/WGEXMac/Assets.xcassets/AccentColor.colorset/Contents.json")
        guard let data = try? Data(contentsOf: url) else { return } // not present in a packaged checkout
        let object = try #require(JSONSerialization.jsonObject(with: data) as? [String: Any])
        let colors = try #require(object["colors"] as? [[String: Any]])
        var appearances: [Bool] = []
        for entry in colors {
            let isDark = (entry["appearances"] as? [[String: String]])?.contains { $0["value"] == "dark" } ?? false
            appearances.append(isDark)
            let components = try #require((entry["color"] as? [String: Any])?["components"] as? [String: String])
            let channel = { (key: String) -> Int in Int(components[key]?.dropFirst(2) ?? "", radix: 16) ?? -1 }
            let hex = String(format: "#%02X%02X%02X", channel("red"), channel("green"), channel("blue"))
            #expect(hex == DesignSheet.Colours.accent.value(dark: isDark).hex, "dark \(isDark)")
        }
        // One entry for light and one for dark, in either order.
        #expect(appearances.count(where: { $0 }) == 1)
        #expect(appearances.count(where: { !$0 }) == 1)
    }

    @Test func `the sheet's destructive and primary Mac kinds resolve to native styles`() {
        #if os(macOS)
            #expect(MacSheetButtonStyle.resolvedKind(.secondary, role: .destructive) == .destructive)
            #expect(MacSheetButtonStyle.resolvedKind(.primary, role: .destructive) == .primary)
            #expect(MacSheetButtonStyle.resolvedKind(.secondary, role: nil) == .secondary)
        #endif
    }
}
