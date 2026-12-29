// SPDX-License-Identifier: MIT
import Foundation
import WGEXCore
import WGEXDaemonProtocol
import WGEXEngineInterface

/// The stop teardown and its one disconnect ordering (M08-T19 R2, DEC-165): blocking text first, resources removed, the
/// empty anchor committed and read back, the PF reference released last; any failed step holds the blocking text.
package extension TunnelController {
    /// `failedBefore`: a step the caller ran before this stop failed (the recovery stop's resource removal).
    func performStop(
        profileID: UUID, reason: StopReason, explicit: Bool, generation: Generation, failedBefore: Bool = false,
    ) async throws {
        try check(generation)
        stoppingProfile = (profileID, generation)
        defer {
            if stoppingProfile?.generation == generation {
                stoppingProfile = nil
            }
        }
        // M08-T19c: the mark is in the journal before the first destructive step; only the finished teardown clears it.
        // M08-T19d: a mark whose write failed lives in this process only, so the stop holds the blocking text, removes
        // no resource and no bundle, and fails; its retry writes the mark again before it tears anything down. The engine
        // still goes down, so none is left live under the blocking text.
        let marked = markTeardownPending(profileID)
        transition(.stopping(generation, reason: reason), protection: .unknown)
        // PreDown runs while the tunnel is still up, before any teardown step.
        let hookBudget = makeHookBudget(); noteMissingHookSession(profileID)
        await runDownHooks(.preDown, budget: hookBudget)
        var failed = !marked || failedBefore
        do { try withdrawCaptiveException() } catch { failed = true }
        var blockingLoaded = false
        failed = await stopStep(.stopBlocking, generation: generation) {
            try await self.acquireToken(generation)
            let measured = try await self.applyStopBlocking(generation)
            blockingLoaded = true
            self.transition(.stopping(generation, reason: reason), protection: measured ? .blocked : .unknown)
        } || failed
        if marked {
            failed = await stopResources(generation) || failed
        } else {
            _ = await retireStopEngines(generation)
        }
        let finished = await finishStop(
            profileID: profileID, explicit: explicit && marked, generation: generation, holdBlocking: failed || !blockingLoaded,
            update: reason == .update,
        )
        failed = finished || failed
        // A stop that was replaced leaves PostDown to the operation that finishes the teardown.
        try check(generation)
        // Only the stop that still owns the generation forgets the endpoints: a late return must not clear the next tunnel's.
        rotation.clearEndpoints()
        await runDownHooks(.postDown, budget: hookBudget); try check(generation)
        maintenanceState.retryAt = nil
        if !failed {
            failed = try await clearFinishedTeardown(generation)
        }
        guard !failed else {
            try await publishFailedStop(generation)
            throw DaemonFailure.controllerOperationFailed
        }
        maintenanceState.retryAttempt = 0
        // The empty anchor claims nothing. A stop that leaves blocking rules (Lockdown, a switch) keeps what stands against them.
        needsRecovery = false; snapshot.recoveryFailureReason = nil; clearPolicyFailure(doubts: failurePolicy == .disconnected)
        transition(.idle, protection: failurePolicy == .disconnected ? .unprotected : .blocked)
    }

    /// M08-T19 R2 rule 2: the failed stop publishes failed with what the enforcer measured (blocked over the held blocking
    /// text, unprotected over a verified empty anchor, otherwise unknown) and arms the periodic retry, which runs the
    /// teardown again (`retryMaintenanceIfDue`), so it heals without a user action. The teardown mark stays, journalled since
    /// the stop began (M08-T19c).
    private func publishFailedStop(_ generation: Generation) async throws {
        snapshot.recoveryFailureReason = .reconciliationFailed
        scheduleMaintenanceRetry()
        let protection: ProtectionState = switch await ports.policy.verification() {
        case .blocked: .blocked
        case .unprotected: .unprotected
        default: .unknown
        }
        try check(generation)
        transition(.failed(.backendUnavailable, blockedByPolicy: false, needsSecrets: false), protection: protection)
    }

    /// The finished stop's last steps; returns whether one failed. A lockdown stop kept the NAT record past its blocking
    /// load until DNS was removed (M08-T19c); it may go now. M08-T19d: a record that could not shrink (here, or after the
    /// disconnect's release) keeps the mark and fails the stop, and the retry shrinks it. Only then does the mark go.
    private func clearFinishedTeardown(_ generation: Generation) async throws -> Bool {
        do { try await finishTeardownRecord() } catch { return true }
        try check(generation)
        do { try clearTeardownPending() } catch { return true }
        return false
    }

    /// Loads the teardown's blocking policy. A canary failure leaves those rules loaded but unmeasured: after a failed
    /// full-tunnel start the tunnel's /1 routes can remain without the scoped canary route, so the bound probe has no
    /// route (M1-19 D15). Teardown then continues and the measured final policy decides the stop's result.
    private func applyStopBlocking(_ generation: Generation) async throws -> Bool {
        do {
            try await applyPolicy(settings.lockdown ? .lockdown : (intended != nil ? .error : .disconnecting), generation: generation)
            return true
        } catch let failure as DaemonFailure where failure.kind == .pfCanaryFailed {
            #if WGEX_LAB_BUILD
                DaemonDiagnostics.stepFailed(.stop, step: .stopBlocking)
            #endif
            return false
        }
    }

    private func stopStep(_ step: DaemonStep, generation: Generation, action: () async throws -> Void) async -> Bool {
        guard generation == self.generation else { return true }
        var failed = false
        do { try await checkpoint(step, generation: generation) } catch { failed = true }
        guard generation == self.generation else { return true }
        // A journal/checkpoint error must not skip the actual teardown action.
        do { try await action(); try check(generation); try entry(step, .didApply, generation: generation) }
        catch { failed = true }
        return failed
    }

    private func stopResources(_ generation: Generation) async -> Bool {
        var failed = await removeStopNetworking(generation)
        failed = await retireStopEngines(generation) || failed
        if !failed {
            do { try journal.mutate(generation: generation) { $0.resources = [] } } catch { failed = true }
        }
        return failed
    }

    private func retireStopEngines(_ generation: Generation) async -> Bool {
        let retired = engines
        var failed = await stopStep(.engineDown, generation: generation) {
            var error: any Error?
            for engine in retired.values {
                do { try await engine.down() } catch EngineError.deviceClosed { /* Already down. */ }
                catch let cause { error = cause }
            }
            if let error {
                throw error
            }
        }
        failed = await stopStep(.engineShutdown, generation: generation) {
            for engine in retired.values {
                await engine.shutdown()
            }
            for key in retired.keys {
                self.engines.removeValue(forKey: key)
            }
        } || failed
        return failed
    }

    private func removeStopNetworking(_ generation: Generation) async -> Bool {
        let resources = journal.snapshot().resources
        var failed = await stopStep(.removeDNS, generation: generation) {
            var error: any Error?
            for resource in resources {
                do { try await self.ports.dns.remove(generation: resource.generation) } catch let cause { error = cause }
            }
            if let error {
                throw error
            }
        }
        failed = await stopStep(.removeRoutes, generation: generation) {
            var error: any Error?
            for resource in resources {
                do { try await self.ports.routes.removeRoutes(of: resource.generation) } catch let cause { error = cause }
            }
            if let error {
                throw error
            }
        } || failed
        return failed
    }

    /// The empty anchor is the final policy only when every earlier step succeeded (M08-T19 R1, R2): after a failed step
    /// (the blocking policy, DNS or route removal, the engine, a checkpoint) the final step reloads the stop's blocking
    /// policy and keeps the reference, so the failed stop publishes failed over the blocking text and the retry finishes.
    /// A finished stop for an update leaves what an orderly termination leaves (`terminationPolicy`): the service may stay
    /// away until macOS allows the new one.
    private func finishStop(
        profileID: UUID, explicit: Bool, generation: Generation, holdBlocking: Bool, update: Bool,
    ) async -> Bool {
        let final: PacketFilterPolicy = if holdBlocking, failurePolicy == .disconnected {
            .disconnecting
        } else if update, !holdBlocking, failurePolicy == .error {
            terminationPolicy
        } else {
            failurePolicy
        }
        let finalFailed = await stopStep(.finalPolicy, generation: generation) {
            try await self.applyPolicy(final, generation: generation)
        }
        var failed = finalFailed
        // Rule 1 (DEC-165): the reference goes only after the empty commit succeeded and was read back empty; a failed
        // final step leaves the anchor unproven, so the reference stays held for the retry.
        failed = await stopStep(.releaseToken, generation: generation) {
            if !finalFailed, final == .disconnected, let token = self.journal.snapshot().pfToken {
                try await self.ports.policy.releaseToken(token)
                try self.journal.mutate(generation: generation) { $0.pfToken = nil; $0.pfBootSession = nil; $0.pfTokenPID = nil }
            }
        } || failed
        // Section 7.4 forbids state kills on disconnect. Preserve the replay checkpoint only.
        failed = await stopStep(.stopKillStates, generation: generation) {} || failed
        failed = await stopStep(.deleteSecrets, generation: generation) {
            if explicit {
                try await self.deletePendingSecrets(profileID, generation: generation)
            }
        } || failed
        return failed
    }
}
