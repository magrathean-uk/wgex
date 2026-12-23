// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import Testing
    import WGEXCore
    import WGEXProfileStore
    import WGEXTesting
    import WGEXUI

    /// A `.conf` cannot hold on-demand rules, so replacing a tunnel that is down keeps them, whether or not it is armed.
    @MainActor
    @Suite("Mac import replace keeps on-demand rules", .timeLimit(.minutes(1)))
    private struct MacImportRuleCarryOverTests {
        @Test(arguments: [false, true])
        func `replacing a tunnel that is not connected keeps its on-demand rules`(armed: Bool) async throws {
            let rig = MacActiveEditRig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            let original = try await rig.saved(armed: true)
            rig.app.shell.receive(
                MacActiveEditRig.status(active: nil, phase: .idle, armed: armed ? original.id : nil), at: Date(),
            )
            try await rig.importReplacing(original, connect: false)?.value
            let stored = try await rig.app.profileStore.load(original.id)
            #expect(stored.peers != original.peers)
            #expect(stored.onDemand == MacActiveEditRig.rule)
            #expect(rig.app.shell.profiles.first?.onDemand == MacActiveEditRig.rule)
            #expect(rig.app.importErrorMessage == nil)
            // Nothing runs, so nothing is started, and the service keeps the arming it has.
            #expect(rig.backend.calls.isEmpty)
        }
    }

    /// The save ends before the restart or the connection that follows it, which can take minutes.
    @MainActor
    @Suite("Mac import while the tunnel starts", .timeLimit(.minutes(1)))
    private struct MacImportDuringStartTests {
        private let held = [FakeTunnelBackend.Step(phase: .preparing(Generation(rawValue: 5)), protection: .blocked, delay: .seconds(600))]

        private func started(_ rig: MacActiveEditRig) async throws {
            for _ in 0 ..< 500 where !rig.backend.calls.contains(where: MacActiveEditRig.tunnelCalls) {
                try await Task.sleep(for: .milliseconds(10))
            }
            #expect(rig.backend.calls.contains(where: MacActiveEditRig.tunnelCalls))
        }

        @Test func `another file is read while the replaced tunnel restarts`() async throws {
            let rig = MacActiveEditRig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            let original = try await rig.saved()
            rig.backend.scriptStart(held)
            let task = try await rig.importReplacing(original, connect: false)
            try await started(rig)
            #expect(!rig.app.importSaving)
            rig.app.importURLs([EditorFixtures.root.appendingPathComponent("conf/multi-peer-split.conf")])
            #expect(rig.app.importReviews.count == 1)
            #expect(rig.app.importErrorMessage == nil)
            task?.cancel()
            await task?.value
        }

        @Test func `Add All replaces a running tunnel and restarts it once everything is saved`() async throws {
            let rig = MacActiveEditRig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            let original = try await rig.saved()
            rig.backend.scriptStart(held)
            let changed = try ImportReviewModel(
                parsed: EditorFixtures.parsed("single-peer-full-tunnel"), existingProfiles: rig.app.shell.profiles,
            )
            changed.setReplacing(true)
            let other = try ImportReviewModel(parsed: EditorFixtures.parsed("server-two-peers"))
            other.name = "Office"
            rig.app.importReviews = [changed, other]
            let task = rig.app.confirmAllImports()
            try await started(rig)
            #expect(rig.app.shell.profiles.map(\.name) == ["Home", "Office"])
            #expect(!rig.app.importSaving)
            #expect(rig.backend.calls.filter(MacActiveEditRig.tunnelCalls) == [.start(original.id, transport: nil)])
            let stored = try await rig.app.profileStore.load(original.id)
            #expect(stored.peers != original.peers)
            task?.cancel()
            await task?.value
        }
    }
#endif
