// SPDX-License-Identifier: MIT

import Foundation
import Testing
import WGEXCore
import WGEXProfileStore

private struct HookPersistenceTests {
    @Test
    func `hook lines and the no-routes flag survive a save and load with the same consent hash`() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("wgex-hooks-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        var profile = try ProfileQuarantineTests.fixture(name: "Hooks")
        profile.interface.installsNoRoutes = true
        let text = "resolvectl dns %i 10.77.0.1"
        profile.hooks = [HookLine(
            phase: .postUp, text: text, line: 5,
            classification: HookClassifier.classify(text),
        )]
        let store = ProfileStore(container: directory)
        try await store.save(profile)
        let loaded = try await store.load(profile.id)
        #expect(loaded == profile)
        #expect(loaded.hooks.first?.text == text)
        #expect(loaded.interface.installsNoRoutes)
        #expect(loaded.hooksConsentHash == profile.hooksConsentHash)
        #expect(loaded.hooksConsentHash != nil)
    }
}
