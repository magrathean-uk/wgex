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
#endif
