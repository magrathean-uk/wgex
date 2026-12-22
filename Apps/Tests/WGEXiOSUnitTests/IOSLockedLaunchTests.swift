// SPDX-License-Identifier: MIT

import Foundation
import Testing
@testable import WGEX
import WGEXAppComposition
import WGEXCore
import WGEXNEClient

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

    @Test
    func `nothing is written before the stored state has been read`() async {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("WGEX-unread-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let launch = model(root, FakeKeychain())
        await launch.savePreferences()
        #expect(!FileManager.default.fileExists(atPath: root.appendingPathComponent("ios-shell.json").path))
    }
}
