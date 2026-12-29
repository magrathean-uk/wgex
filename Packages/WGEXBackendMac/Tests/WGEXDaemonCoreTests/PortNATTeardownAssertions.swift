// SPDX-License-Identifier: MIT
// swiftformat:disable redundantInternal
import Testing
import WGEXCore
@testable import WGEXDaemonCore

/// What the teardown rows of `PortNATDurableTeardownTests`, `PortNATTeardownGateTests` and `PortNATTeardownMediumTests`
/// require while a teardown is pending, and of the recovery that finishes it.
extension PortNATDisconnectTableTests {
    /// The gate held since call `start`: no release, the anchor never emptied, the blocking text under the held reference
    /// and A still journalled. A replacement controller passes its own journal's snapshot.
    internal static func expectHeld(_ rig: S.Rig, since start: Int, journal: DaemonJournalDocument? = nil, _ label: String) async {
        let calls = await Array(rig.system.calls[start...]), anchors = await Array(rig.system.anchorAfter[start...])
        let loaded = await rig.system.loaded, enabled = await rig.system.pfEnabled, held = await rig.system.referenceHeld
        let journal = journal ?? rig.harness.journal.snapshot()
        #expect(!calls.contains { $0.first == "-X" }, "\(label): no release while the teardown is pending")
        #expect(!anchors.contains(""), "\(label): the anchor is never emptied while the teardown is pending")
        #expect(PortNATFixture.isBlocking(loaded) && enabled && held, "\(label): the blocking text under the held reference")
        #expect(journal.pfToken != nil && journal.pfNATSources == [PortNATFixture.source], "\(label): the reference and A stay journalled")
    }

    /// Heals the faults, then ticks until the disconnect completes, at most three periodic retries.
    internal static func healed(_ rig: S.Rig, _ controller: TunnelController, _ label: String) async {
        await heal(rig)
        for _ in 0 ..< 3 where await !check(rig, controller, translated: true, label) {
            await tick(rig, controller)
        }
        #expect(await check(rig, controller, translated: true, label), "\(label): the retry completes the disconnect")
    }
}
