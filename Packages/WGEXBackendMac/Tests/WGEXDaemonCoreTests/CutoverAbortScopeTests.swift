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

    @Test
    func `starting another tunnel ends the confirmed trial's record and an abort leaves that tunnel up`() async throws {
        let harness = try await confirmedTrial()
        try await harness.controller.stop(profileID: harness.profile.id, connectionUID: ControllerHarness.uid)
        let other = try ControllerHarness.makeProfile()
        try await harness.registry.installProfile(other, expectedRevision: nil, connectionUID: ControllerHarness.uid)
        try await turnLockdownOn(harness)
        let generation = try await harness.controller.start(
            profileID: other.id, connectionUID: ControllerHarness.uid, secrets: ControllerHarness.bundle(),
        )
        #expect(harness.journal.snapshot().cutover == nil)
        #expect(await harness.controller.status.cutover == nil)

        try await harness.controller.abortCutover(connectionUID: ControllerHarness.uid)
        #expect(await harness.controller.status.phase == .active(generation))
        #expect(await harness.controller.status.protection == .protected)
        #expect(harness.journal.snapshot().intent?.profileID == other.id)
        #expect(harness.journal.snapshot().settings.lockdown)
    }
}
