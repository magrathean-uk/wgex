// SPDX-License-Identifier: MIT
// swiftformat:disable redundantInternal
import Foundation
import Testing
import WGEXCore
@testable import WGEXDaemonCore
import WGEXDaemonProtocol

/// Sequences in which on-demand rules, network changes, wake and the user's own actions meet (issue #10). Each step is one
/// input the daemon can really receive; the assertions are what the user would see after it.
@Suite(.timeLimit(.minutes(1)))
private struct OnDemandSequenceTests {
    @Test
    func `a sign-in window pauses a disconnect rule, warns through status, and the rule applies when it ends`() async throws {
        let rig = try await OnDemandRig(.interfaces(.ethernetOnly))
        try await rig.arm(); await rig.idle()
        #expect(rig.intent?.startedOnDemand == true)
        try await rig.controller.openCaptiveWindow(seconds: 60, connectionUID: OnDemandRig.uid)
        await rig.idle()
        #expect(await rig.onDemand?.decision == .paused(.captiveSignIn))
        // The portal's network is Wi-Fi: the rule says disconnect, but the user is signing in.
        try await rig.underlay(OnDemandRig.wifi)
        #expect(rig.intent?.startedOnDemand == true, "the rule cut the sign-in short")
        #expect(rig.harness.journal.snapshot().captiveWindow != nil)
        #expect(await rig.onDemand?.decision == .paused(.captiveSignIn))
        try await rig.controller.closeCaptiveWindow(); await rig.idle()
        #expect(rig.intent == nil, "the rule did not resume after the window")
        #expect(await rig.onDemand?.decision == .disconnect)
    }

    @Test
    func `after a manual disconnect no network change or wake reconnects the profile`() async throws {
        let rig = try await OnDemandRig(.interfaces(.wifiOrEthernet(.anySSID)))
        try await rig.arm(); await rig.idle()
        #expect(rig.intent?.startedOnDemand == true)
        #expect(await rig.send(.stop(profileID: rig.profile.id, reason: .userRequested)) == .ok)
        await rig.idle()
        #expect(rig.intent == nil)
        try await rig.underlay(OnDemandRig.wifi)
        try await rig.underlay(OnDemandRig.ethernet)
        try await rig.controller.powerChanged(.wake); await rig.idle()
        #expect(rig.intent == nil, "a rule the user disarmed brought the tunnel back")
        #expect(try await !rig.armedInRegistry())
        #expect(await rig.onDemand?.armedProfileID == nil)
    }
}
