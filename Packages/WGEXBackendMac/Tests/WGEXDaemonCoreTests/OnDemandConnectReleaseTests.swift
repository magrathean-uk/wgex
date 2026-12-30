// SPDX-License-Identifier: MIT
import Foundation
import Testing
import WGEXCore
@testable import WGEXDaemonCore
import WGEXDaemonProtocol

private extension TunnelController {
    /// A manual connect's override as it runs when its admission did not know of the armed profile, so does not hold it.
    func overrideOnDemandUnaware(_ id: UUID) async throws {
        onDemand.armed = nil
        try await withCommand(.manualStart, profile: id) { admission in
            try await manualConnectOverridesOnDemand(id, admission: admission)
        }
    }
}

@Suite(.timeLimit(.minutes(1)))
private struct OnDemandConnectReleaseTests {
    @Test
    func `a failed cleanup of the armed profile does not fail another profile's manual connect`() async throws {
        let rig = try await OnDemandRig(.interfaces(.ethernetOnly), underlay: OnDemandRig.wifi)
        let other = try await rig.installOther()
        try await rig.arm(); await rig.idle()
        rig.harness.trace.fail(at: "secrets.delete")
        try await rig.controller.overrideOnDemandUnaware(other.id)
        #expect(try rig.record()?.releases == [OnDemandRelease(profileID: rig.profile.id, stopsIntent: false)])
        #expect(try await rig.secretsStored())
    }
}
