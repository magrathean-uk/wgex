// SPDX-License-Identifier: MIT

import Foundation
import Testing
@testable import WGEX
import WGEXUI

/// The app links the Go engine and vendored WireGuard code, so it must carry their notices.
@MainActor
private struct IOSAcknowledgementsTests {
    @Test
    func `the app bundles the notices with the Go and WireGuard entries`() throws {
        let model = AppModel(arguments: ["WGEX", "-WGEXFakeBackend"], simulator: true, environment: [:], container: nil)
        let text = try #require(model.acknowledgements, "THIRD_PARTY_NOTICES.md is not in the app bundle")
        #expect(text.contains("wireguard-apple"))
        #expect(text.contains("golang.zx2c4.com/wireguard"))
        #expect(text.contains("Go standard library"))
    }

    @Test
    func `a bundle without the file gives nil, so About says so`() throws {
        let empty = FileManager.default.temporaryDirectory.appendingPathComponent("WGEX-empty-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: empty, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: empty) }
        let bundle = try #require(Bundle(url: empty))
        #expect(AcknowledgementsText.load(bundle: bundle) == nil)
    }
}
