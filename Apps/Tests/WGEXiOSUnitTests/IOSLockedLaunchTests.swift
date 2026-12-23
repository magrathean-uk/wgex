// SPDX-License-Identifier: MIT

import Foundation
import Synchronization
import Testing
@testable import WGEX
import WGEXAppComposition
import WGEXCore
import WGEXNEClient
import WGEXProfileStore
import WGEXUI

/// A device locked before first unlock cannot read the Keychain. A person with saved tunnels must not meet first-run
/// setup then, and nothing may be written until the stored state has been read.
@MainActor
private struct IOSLockedLaunchTests {
    private func model(_ root: URL, _ keychain: FakeKeychain) -> AppModel {
        AppModel(composition: IOSAppComposition(container: root, keychain: keychain, backend: nil, simulator: true))
    }

    @Test
    func `a locked launch leaves onboarding undecided, writes nothing and recovers once unlocked`() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("WGEX-locked-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let keychain = FakeKeychain()
        let first = model(root, keychain)
        await first.loadStoredState()
        first.prepareFixture()
        await first.confirmImport()
        first.onboardingComplete = true
        await first.savePreferences()
        let saved = try #require(first.profiles.first)

        let shell = root.appendingPathComponent("ios-shell.json")
        let before = try Data(contentsOf: shell)
        keychain.lock(true)
        let second = model(root, keychain)
        await second.loadStoredState()
        #expect(second.profilesUnavailable != nil)
        #expect(second.profiles.isEmpty)
        // Undecided: the shell shows the plain locked state, never first-run setup or an empty list.
        #expect(second.restorationPending)
        #expect(!second.onboardingComplete)
        await second.savePreferences()
        #expect(try Data(contentsOf: shell) == before)
        #expect(second.operationMessage == AppModel.profilesUnavailableMessage)

        keychain.lock(false)
        await second.loadStoredState()
        #expect(second.profilesUnavailable == nil)
        #expect(!second.restorationPending)
        #expect(second.onboardingComplete)
        #expect(second.profiles.map(\.id) == [saved.id])
    }

    /// One stored tunnel, setup complete, preferences written.
    private func seed(_ root: URL, _ keychain: FakeKeychain) async throws -> TunnelProfile {
        let first = model(root, keychain)
        await first.loadStoredState()
        first.prepareFixture()
        await first.confirmImport()
        first.onboardingComplete = true
        await first.savePreferences()
        return try #require(first.profiles.first)
    }

    @Test
    func `preferences that do not decode are reset with a message and never hide the tunnels`() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("WGEX-reset-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let keychain = FakeKeychain()
        let saved = try await seed(root, keychain)
        let files = ["ios-shell.json", "settings.json"].map { root.appendingPathComponent($0) }
        for file in files { try Data("{broken".utf8).write(to: file) }

        // While the device is locked nothing is decided and nothing is moved.
        let locked = model(root, keychain)
        locked.launchMarker = LaunchMarker(isSet: { true }, set: {}, protectedDataAvailable: { false })
        await locked.loadStoredState()
        #expect(locked.profilesUnavailable != nil)
        for file in files { #expect(try Data(contentsOf: file) == Data("{broken".utf8)) }

        let second = model(root, keychain)
        await second.loadStoredState()
        #expect(second.profilesUnavailable == nil && !second.restorationPending)
        #expect(second.profiles.map(\.id) == [saved.id] && second.selectedProfileID == saved.id)
        #expect(second.onboardingComplete)
        #expect(second.operationMessage == PlatformStrings.settingsWereReset)
        for file in files {
            #expect(try Data(contentsOf: file.appendingPathExtension("unreadable")) == Data("{broken".utf8))
        }
        // Said once: the next launch reads what this one wrote.
        let third = model(root, keychain)
        await third.loadStoredState()
        #expect(third.onboardingComplete && third.operationMessage != PlatformStrings.settingsWereReset)
    }

    @Test
    func `a tunnel this version cannot read is named, leaves the app usable and is deleted only on request`() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("WGEX-newer-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let keychain = FakeKeychain()
        let saved = try await seed(root, keychain)
        let document = root.appendingPathComponent("profiles/\(saved.id.uuidString).json")
        try ProfileDocument(profile: saved, schemaVersion: 99).encoded().write(to: document)

        let purged = Mutex([UUID]())
        let second = AppModel(composition: IOSAppComposition(
            container: root, keychain: keychain, backend: nil, simulator: true,
            purgeKeychain: { id in purged.withLock { $0.append(id) } },
        ))
        await second.loadStoredState()
        #expect(second.profilesUnavailable == nil && second.profiles.isEmpty && second.onboardingComplete)
        #expect(second.unreadableTunnels == [IOSUnreadableTunnel(id: saved.id, name: saved.name)])
        #expect(!second.listWasEmptyWhenRead && second.selectedProfileID == nil)
        second.prepareFixture()
        await second.confirmImport()
        #expect(second.profiles.count == 1 && second.unreadableTunnels.count == 1)
        #expect(FileManager.default.fileExists(atPath: document.path) && purged.withLock { $0.isEmpty })

        await second.deleteUnreadable(saved.id)
        #expect(second.unreadableTunnels.isEmpty && second.operationMessage == nil)
        #expect(purged.withLock { $0 } == [saved.id])
        #expect(!FileManager.default.fileExists(atPath: document.path))
        #expect(second.profiles.count == 1)
    }

    @Test
    func `nothing is written before the stored state has been read`() async {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("WGEX-unread-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let launch = model(root, FakeKeychain())
        await launch.savePreferences()
        #expect(!FileManager.default.fileExists(atPath: root.appendingPathComponent("ios-shell.json").path))
    }
}
