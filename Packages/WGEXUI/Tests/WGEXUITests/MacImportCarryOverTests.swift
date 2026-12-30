// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import Testing
    import WGEXCore
    import WGEXProfileStore
    import WGEXTesting
    import WGEXUI

    /// B3: a `.conf` cannot express the kill switch or always-on Lockdown, so an import that replaces a profile keeps the
    /// replaced profile's two flags, like its startup options and on-demand rules.
    @MainActor
    @Suite("Mac import replace carries protection", .timeLimit(.minutes(1)))
    private struct MacImportCarryOverTests {
        @Test
        func `replacing a profile by import keeps its kill switch and always-on Lockdown`() async throws {
            let rig = MacActiveEditRig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            var original = try await rig.saved()
            original.protection.killSwitch = true
            original.protection.alwaysOnLockdown = true
            try await rig.app.profileStore.save(original)
            rig.app.shell.profiles = [original]
            let fresh = try EditorFixtures.parsed("single-peer-full-tunnel").profile
            #expect(!fresh.protection.killSwitch && !fresh.protection.alwaysOnLockdown)
            let task = try await #require(rig.importReplacing(original, connect: false))
            await task.value
            let stored = try await rig.app.profileStore.load(original.id)
            // The original already has these flags: show first that the replacement was saved.
            #expect(rig.app.importErrorMessage == nil)
            try #require(stored.peers != original.peers)
            #expect(stored.protection.killSwitch)
            #expect(stored.protection.alwaysOnLockdown)
            #expect(rig.app.shell.profiles.first { $0.id == original.id }?.protection.killSwitch == true)
        }

        @Test
        func `replacing a profile whose flags are off leaves them off`() async throws {
            let rig = MacActiveEditRig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            let original = try await rig.saved()
            #expect(!original.protection.killSwitch)
            let task = try await #require(rig.importReplacing(original, connect: false))
            await task.value
            let stored = try await rig.app.profileStore.load(original.id)
            #expect(rig.app.importErrorMessage == nil)
            try #require(stored.peers != original.peers)
            #expect(!stored.protection.killSwitch && !stored.protection.alwaysOnLockdown)
        }
    }
#endif
