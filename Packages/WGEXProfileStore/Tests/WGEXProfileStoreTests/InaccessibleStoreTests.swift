// SPDX-License-Identifier: MIT

import Foundation
import Testing
import WGEXCore
import WGEXProfileStore

/// A folder that may not be searched answers every lookup with "no". The store must not take that for "not there".
private struct InaccessibleStoreTests {
    @Test
    func `a store that cannot be looked up throws instead of reading as empty, and is whole once access is back`() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("wgex-denied-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: root) }
        let profile = try ProfileQuarantineTests.fixture(name: "Kept")
        let settings = SettingsDocument(app: AppSettings(selectedProfileID: profile.id))
        let writer = ProfileStore(container: root)
        try await writer.save(profile)
        try await writer.saveSettings(settings)

        let store = ProfileStore(container: root)
        try setMode(0, of: root)
        defer { try? setMode(0o755, of: root) }
        await #expect(throws: CocoaError.self) { try await store.list() }
        await #expect(throws: CocoaError.self) { try await store.load(profile.id) }
        await #expect(throws: CocoaError.self) { try await store.delete(profile.id) }
        await #expect(throws: CocoaError.self) { try await store.loadSettings() }
        await #expect(throws: CocoaError.self) { try await store.loadSettingsOrSetAside() }
        #expect(await store.takeQuarantinedProfiles().isEmpty)

        try setMode(0o755, of: root)
        #expect(try await store.list() == [profile])
        #expect(try await store.loadSettings() == settings)
        let kept = try await store.loadSettingsOrSetAside()
        #expect(kept.settings == settings && !kept.reset)
        #expect(!FileManager.default.fileExists(atPath: root.appendingPathComponent("settings.json.unreadable").path))
        try await store.delete(profile.id)
        await #expect(throws: ProfileStoreError.notFound) { try await store.delete(profile.id) }
    }

    @Test
    func `a missing folder and an empty one are both an empty store with default settings`() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("wgex-missing-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: root) }
        let store = ProfileStore(container: root)
        for exists in [false, true] {
            if exists {
                try FileManager.default.createDirectory(at: root.appendingPathComponent("profiles"), withIntermediateDirectories: true)
            }
            #expect(try await store.list().isEmpty)
            #expect(try await store.loadSettings() == SettingsDocument())
            let settings = try await store.loadSettingsOrSetAside()
            #expect(settings.settings == SettingsDocument() && !settings.reset)
            await #expect(throws: ProfileStoreError.notFound) { try await store.load(UUID()) }
            await #expect(throws: ProfileStoreError.notFound) { try await store.delete(UUID()) }
        }
    }

    private func setMode(_ mode: Int, of url: URL) throws {
        try FileManager.default.setAttributes([.posixPermissions: mode], ofItemAtPath: url.path)
    }
}
