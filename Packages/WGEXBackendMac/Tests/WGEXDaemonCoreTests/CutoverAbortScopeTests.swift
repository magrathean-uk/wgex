// SPDX-License-Identifier: MIT
import Foundation
import Testing
import WGEXCore
@testable import WGEXDaemonCore
import WGEXDaemonProtocol

/// An abort that names no trial ends a trial, never the tunnel or the Lockdown that came after one.
@Suite(.timeLimit(.minutes(1)))
private struct CutoverAbortScopeTests {
    private func confirmedTrial() async throws -> ControllerHarness {
        let harness = try ControllerHarness(); try await harness.install()
        _ = try await harness.controller.startCutover(
            profileID: harness.profile.id, connectionUID: ControllerHarness.uid, confirmWithin: 60, secrets: ControllerHarness.bundle(),
        )
        try await harness.controller.confirmCutover(connectionUID: ControllerHarness.uid)
        return harness
    }

    private func turnLockdownOn(_ harness: ControllerHarness) async throws {
        var settings = MacGlobalSettings.defaults
        settings.lockdown = true
        try await harness.controller.setGlobalSettings(settings)
    }

    private func context(visible: Set<UUID>) -> DaemonRequestContext {
        DaemonRequestContext(
            peer: VerifiedPeerIdentity(uid: ControllerHarness.uid, pid: 7, auditSessionID: 10, codeSigningVerdict: .requirementSatisfied),
            visibleProfileIDs: visible, clientBuild: 1,
        )
    }

    @Test
    func `an abort after the confirmation is refused and keeps the tunnel and a later Lockdown`() async throws {
        let harness = try await confirmedTrial()
        try await turnLockdownOn(harness)
        await #expect(throws: DaemonError.cutoverTrialChanged) {
            try await harness.controller.abortCutover(connectionUID: ControllerHarness.uid)
        }
        #expect(await harness.controller.status.protection == .protected)
        #expect(harness.journal.snapshot().intent?.profileID == harness.profile.id)

        try await harness.controller.stop(profileID: harness.profile.id, connectionUID: ControllerHarness.uid)
        await #expect(throws: DaemonError.cutoverTrialChanged) {
            try await harness.controller.abortCutover(connectionUID: ControllerHarness.uid)
        }
        #expect(harness.journal.snapshot().settings.lockdown)
        #expect(await harness.controller.settings.lockdown)
        #expect(await harness.ports.policy == .lockdown)
        #expect(await harness.controller.status.protection == .blocked)
    }

    /// `fromApp`: the app's `startIntent` request, which does not go through the controller's public `start`.
    @Test(arguments: [false, true])
    func `starting another tunnel ends the confirmed trial's record and an abort leaves that tunnel up`(_ fromApp: Bool) async throws {
        let harness = try await confirmedTrial()
        try await harness.controller.stop(profileID: harness.profile.id, connectionUID: ControllerHarness.uid)
        let other = try ControllerHarness.makeProfile()
        try await harness.registry.installProfile(other, expectedRevision: nil, connectionUID: ControllerHarness.uid)
        try await turnLockdownOn(harness)
        #expect(harness.journal.snapshot().cutover?.state == .confirmed)
        let generation: Generation
        if fromApp {
            let reply = try await harness.controller.handle(
                .startIntent(profileID: other.id, transport: nil, hasSecrets: true),
                context: context(visible: [harness.profile.id, other.id]), secrets: ControllerHarness.bundle(),
            )
            guard case let .started(started) = reply else { Issue.record("start failed: \(reply)"); return }
            generation = started
        } else {
            generation = try await harness.controller.start(
                profileID: other.id, connectionUID: ControllerHarness.uid, secrets: ControllerHarness.bundle(),
            )
        }
        #expect(harness.journal.snapshot().cutover == nil)
        #expect(await harness.controller.status.cutover == nil)
        #expect(await harness.controller.status.cutoverTrialID == nil)

        try await harness.controller.abortCutover(connectionUID: ControllerHarness.uid)
        #expect(await harness.controller.status.phase == .active(generation))
        #expect(await harness.controller.status.protection == .protected)
        #expect(harness.journal.snapshot().intent?.profileID == other.id)
        #expect(harness.journal.snapshot().settings.lockdown)
    }

    @Test
    func `an on-demand start ends the confirmed trial's record`() async throws {
        let rig = try await OnDemandRig(.interfaces(.ethernetOnly))
        _ = try await rig.controller.startCutover(
            profileID: rig.profile.id, connectionUID: OnDemandRig.uid, confirmWithin: 60, secrets: ControllerHarness.bundle(),
        )
        try await rig.controller.confirmCutover(connectionUID: OnDemandRig.uid)
        try await rig.controller.stop(profileID: rig.profile.id, connectionUID: OnDemandRig.uid)
        #expect(rig.harness.journal.snapshot().cutover?.state == .confirmed)
        #expect(try await rig.arm() == .ok)
        await rig.idle()
        #expect(rig.intent?.startedOnDemand == true)
        #expect(rig.harness.journal.snapshot().cutover == nil)
        #expect(await rig.controller.status.cutover == nil)
    }

    @Test
    func `an automatic restart of the confirmed trial's tunnel keeps its record`() async throws {
        let harness = try await confirmedTrial()
        let intent = try #require(harness.journal.snapshot().intent)
        let generation = try await harness.controller.restart(intent, expectedGeneration: harness.controller.currentGeneration)
        #expect(await harness.controller.status.phase == .active(generation))
        #expect(harness.journal.snapshot().cutover?.state == .confirmed)
        #expect(await harness.controller.status.cutover == .confirmed)
    }
}
