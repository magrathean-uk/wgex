// SPDX-License-Identifier: MIT
import Foundation
import WGEXCore
import WGEXDaemonProtocol
import WGEXEngineInterface
import WGEXPolicy

/// The periodic maintenance retry: a failed start re-driven from intent, a failed stop's teardown run again
/// (M08-T19 R2 rule 2), or the reassertion of an active tunnel or the failure policy.
package extension TunnelController {
    func retryMaintenanceIfDue() async throws -> Bool {
        guard let due = maintenanceState.retryAt else { return false }
        guard clock.now >= due else { return true }
        // A rollback whose record never reached the journal counts too (M08-T19b R1): its trial is still armed.
        let rollbackPending = cutoverRollbackUnfinished
        if engines[generation] == nil, let intent = intended, appliedPathSatisfied, !rollbackPending {
            try await restartFailedIntent(intent)
            return true
        }
        if engines[generation] == nil, intended == nil, let profileID = pendingTeardownProfileID, !rollbackPending {
            try await retryFailedStop(profileID)
            return true
        }
        // A cutover rollback whose resource or policy steps failed runs again whole (M08-T19b), never the plain failure
        // policy and never an ordinary stop, which would leave the trial armed. M08-T19d: whatever engine is still listed
        // (the generation write failed with the rollback's), never a reassertion either, which would publish protected.
        if intended == nil, rollbackPending {
            try await retryCutoverRollback()
            return true
        }
        try await maintenance { controller, epoch in try await controller.reassertAfterRetry(epoch) }
        return true
    }

    /// The periodic retry of a failed stop (M08-T19 R2 rule 2): its teardown runs again in the serial slot. A failure goes
    /// through the stop's own failure path (blocking text held, failed published, the retry re-armed), never through
    /// `maintenanceFailed`, whose empty failure policy would drop the held blocking text before the teardown finished.
    private func retryFailedStop(_ profileID: UUID) async throws {
        await drainLifecycle()
        guard !needsRecovery, !uninstallFenced, intended == nil, pendingTeardownProfileID == profileID, operation == nil else { return }
        let epoch = generation
        let task = Task { [self] in
            try check(epoch)
            try await performStop(profileID: profileID, reason: .userRequested, explicit: true, generation: epoch)
        }
        operation = task
        try await awaitOperation(task, generation: epoch)
        // The failed stop never got to say that its intent had ended, and an armed tunnel waits for exactly that.
        scheduleOnDemand(.intentEnded)
    }

    private func restartFailedIntent(_ intent: TunnelIntent) async throws {
        // A failed start has already rolled back its generation. Re-drive the persisted
        // intent through the normal start path, including resolution, resource fencing and secrets.
        let epoch = generation
        await ports.resolver.invalidate()
        guard generation == epoch, intended == intent, operation == nil else { return }
        maintenanceState.retryAt = nil
        transition(.reasserting(generation, reason: .pathChanged), protection: snapshot.protection)
        do {
            _ = try await restart(intent, expectedGeneration: epoch)
        } catch {
            if generation == epoch, intended == intent, maintenanceState.retryAt == nil {
                scheduleMaintenanceRetry()
            }
            throw error
        }
    }

    /// One maintenance retry inside the serial slot: reassert an active tunnel, or load the failure policy when no
    /// engine runs. The tunnel is active again only when a server answers; without a handshake it stays reasserting, under
    /// the connecting rules, and the next handshake (`restoreAfterHandshake`) or the rotation goes on from there.
    private func reassertAfterRetry(_ epoch: Generation) async throws {
        guard appliedPathSatisfied else { throw DaemonFailure.controllerOperationFailed }
        if let engine = engines[epoch], let identity = resource(epoch).identity {
            if let intent = intended {
                let registration = try await registry.profile(intent.profileID, connectionUID: intent.ownerUID)
                try check(epoch)
                try await configureChangedUnderlay(registration.profile, identity: identity)
            }
            let resources = resource(epoch)
            try await applyPolicy(.connecting(
                resolvers: underlay.resolvers,
                endpoints: endpointAddresses,
            ), generation: epoch)
            transition(.reasserting(epoch, reason: .pathChanged), protection: .blocked)
            try await ports.routes.install(resources.routes, generation: epoch)
            try check(epoch)
            if let dns = resources.dns {
                try await ports.dns.apply(dns, generation: epoch)
            }
            try check(epoch)
            try await reconcileLocalRoute(generation: epoch)
            try await finishReassert(engine: engine, identity: identity, generation: epoch)
        } else {
            // A held teardown gate (M08-T19b R1) is no recovery: maintenance's failure path publishes failed over it.
            guard try await applyGated(failurePolicy, generation: epoch) == failurePolicy else {
                throw DaemonFailure.controllerOperationFailed
            }
            snapshot.recoveryFailureReason = nil
            transition(.idle, protection: failurePolicy == .disconnected ? .unprotected : .blocked)
        }
        maintenanceState.retryAt = nil
        snapshot.recoveryFailureReason = nil
    }

    private func finishReassert(engine: any EngineControlling, identity: TunnelIdentity, generation epoch: Generation) async throws {
        guard !rotation.refreshPending else {
            // The endpoint refresh is the step that failed, or never ran: without it the tunnel may keep an address that does
            // not exist on this network. It publishes its own outcome.
            try await performRefreshEndpoints(generation: epoch)
            return
        }
        let answers = rotation.answered && !powerModel.awaitingHandshake
        if answers {
            try await applyPolicy(.connected(interfaceName: identity.name, endpoints: endpointAddresses), generation: epoch)
        }
        try await verifyOffActor(.init(resources: resource(epoch), policy: journal.snapshot().pfPolicy, engine: engine))
        if snapshot.protectionNote == .verificationFailed || snapshot.protectionNote == .canaryFailed {
            snapshot.protectionNote = nil
        }
        if answers {
            transition(.active(epoch), protection: .protected)
        } else {
            try await requestHandshakes(with: rotation.silentPeers.filter { !askedRecently($0) }, engine: engine, generation: epoch)
        }
    }
}
