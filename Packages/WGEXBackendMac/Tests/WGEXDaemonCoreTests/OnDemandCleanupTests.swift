// SPDX-License-Identifier: MIT
import Testing
import WGEXCore
@testable import WGEXDaemonCore
import WGEXDaemonProtocol

/// What on-demand still owes after a release or a settle timer was interrupted.
@Suite(.timeLimit(.minutes(1)))
private struct OnDemandCleanupTests {
    @Test
    func `a disarm whose secret deletion fails reports it and keeps the release owed`() async throws {
        let rig = try await OnDemandRig(.interfaces(.ethernetOnly), underlay: OnDemandRig.wifi)
        try await rig.arm(); await rig.idle()
        rig.harness.trace.fail(at: "secrets.delete")
        #expect(await rig.send(.disarmOnDemand(profileID: rig.profile.id)) != .ok)
        #expect(await rig.controller.onDemandArmedProfileID == nil)
        #expect(try rig.record()?.releases == [OnDemandRelease(profileID: rig.profile.id, stopsIntent: true)])
        #expect(try await rig.secretsStored())
        #expect(await rig.send(.disarmOnDemand(profileID: rig.profile.id)) == .ok)
        #expect(try rig.record()?.releases == [])
        #expect(try await !rig.secretsStored())
    }

    @Test
    func `a manual connect of another profile leaves the armed one's cleanup owed until its hold ends`() async throws {
        let rig = try await OnDemandRig(.interfaces(.ethernetOnly), underlay: OnDemandRig.wifi)
        let other = try await rig.installOther()
        try await rig.arm(); await rig.idle()
        guard case .started = try await rig.connect(other.id) else { Issue.record("the manual connect failed"); return }
        await rig.idle()
        #expect(try rig.record()?.releases == [OnDemandRelease(profileID: rig.profile.id, stopsIntent: false)])
        #expect(try await rig.secretsStored())
        await rig.controller.scheduleReleaseReplay(); await rig.idle()
        #expect(try rig.record()?.releases == [])
        #expect(try await !rig.secretsStored())
    }

    @Test
    func `a cancelled settle timer leaves the scheduled table`() async throws {
        let rig = try await OnDemandRig(.interfaces(.wifiOrEthernet(.exceptSSIDs(["Home"]))), underlay: OnDemandRig.wifi)
        rig.reporters.withLock { $0 = 3 }
        try await rig.arm(); try await rig.settling()
        for remaining in [2, 1] {
            rig.reporters.withLock { $0 = remaining }
            await rig.controller.wifiReporterLost()
            try await rig.settling()
        }
        // Only the current timer stays, without the idle helper that would sweep the cancelled ones.
        try await waitForCondition { await rig.controller.onDemand.scheduled.count == 1 }
        await rig.report(.ssid("Home"))
        try await waitForCondition { await rig.controller.onDemand.scheduled.isEmpty }
    }
}
