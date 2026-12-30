// SPDX-License-Identifier: MIT
import Foundation
import Testing
import WGEXCore
@testable import WGEXDaemonCore
import WGEXDaemonProtocol

/// P5: every status sample kept reporting `rolledBack(aborted)` long after the trial, with no cutover running.
@Suite(.timeLimit(.minutes(1)))
private struct CutoverOutcomeTests {
    private func abortedTrial() async throws -> ControllerHarness {
        let harness = try ControllerHarness()
        try await harness.install()
        _ = try await harness.controller.startCutover(
            profileID: harness.profile.id, connectionUID: ControllerHarness.uid, confirmWithin: 60, secrets: ControllerHarness.bundle(),
        )
        try await harness.controller.abortCutover(connectionUID: ControllerHarness.uid)
        return harness
    }

    @Test
    func `the last trial outcome is reported until an ordinary start commits`() async throws {
        let harness = try await abortedTrial()
        #expect(await harness.controller.status.cutover == .rolledBack(reason: .aborted))
        let trial = try #require(harness.journal.snapshot().cutover?.id)
        // The outcome survives reads and ticks: it is the answer to "what happened to the trial".
        try await harness.controller.tick()
        #expect(await harness.controller.status.cutover == .rolledBack(reason: .aborted))
        #expect(await harness.controller.status.cutoverTrialID == trial)
        #expect(harness.journal.snapshot().cutover?.id == trial)
        #expect(harness.journal.snapshot().cutover?.state == .rolledBack(reason: .aborted))
        _ = try await harness.start()
        #expect(await harness.controller.status.cutover == nil)
        #expect(await harness.controller.status.cutoverTrialID == nil)
        #expect(harness.journal.snapshot().cutover == nil)
    }

    @Test
    func `a trial armed after the outcome is reported as itself, not dropped by the earlier start`() async throws {
        let harness = try await abortedTrial()
        _ = try await harness.start()
        try await harness.controller.stop(profileID: harness.profile.id, connectionUID: ControllerHarness.uid)
        _ = try await harness.controller.startCutover(
            profileID: harness.profile.id, connectionUID: ControllerHarness.uid, confirmWithin: 60, secrets: ControllerHarness.bundle(),
        )
        #expect(await harness.controller.cutoverIsArmed)
        guard case .armed? = await harness.controller.status.cutover else {
            Issue.record("armed trial not reported"); return
        }
    }

    @Test
    func `removing the tunnel ends the reported outcome`() async throws {
        let harness = try await abortedTrial()
        let context = DaemonRequestContext(
            peer: VerifiedPeerIdentity(uid: ControllerHarness.uid, pid: 7, auditSessionID: 10, codeSigningVerdict: .requirementSatisfied),
            visibleProfileIDs: [harness.profile.id], clientBuild: 1,
        )
        let reply = await harness.controller.handle(.removeProfile(harness.profile.id, purgeSecrets: false), context: context, secrets: nil)
        #expect(reply == .ok)
        #expect(await harness.controller.status.cutover == nil)
        #expect(harness.journal.snapshot().cutover == nil)
    }

    /// A rollback whose journal record shows it finished but that the controller still holds as unfinished (its teardown mark
    /// is not complete) must keep the trial's record: dropping it would end the retry of the bundle deletion and pf release.
    @Test
    func `the outcome is kept while the controller still holds an unfinished rollback`() async throws {
        let harness = try await abortedTrial()
        let trial = try #require(harness.journal.snapshot().cutover)
        #expect(!trial.rollbackPending)
        _ = await harness.controller.markTeardownPending(harness.profile.id, rollbackOf: trial.id)
        #expect(await harness.controller.cutoverRollbackUnfinished)
        await harness.controller.dropFinishedCutoverOutcome(of: harness.profile.id)
        #expect(harness.journal.snapshot().cutover?.id == trial.id)
        #expect(await harness.controller.status.cutover == .rolledBack(reason: .aborted))
    }
}
