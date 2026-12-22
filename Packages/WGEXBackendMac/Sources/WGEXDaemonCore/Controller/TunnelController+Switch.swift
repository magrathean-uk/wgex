// SPDX-License-Identifier: MIT
// swiftformat:disable redundantInternal
import Foundation
import WGEXCore
import WGEXDaemonProtocol

/// No gap when connecting or switching: a tunnel with its kill switch on is covered by a blocking rule set before the
/// service waits for keys or anything else, and a switch from one such tunnel to another keeps the blocking rules throughout.
internal extension TunnelController {
    /// How long a switch waits for the new tunnel's start before the new tunnel is in its ordinary failed state.
    static var switchStartDeadline: Duration {
        .seconds(30)
    }

    /// The first step of every start: the blocking rule set of the new tunnel's own kill switch (or Lockdown), before the
    /// secure-install undo, validation or the secrets wait. Without a kill switch nothing is blocked and nothing is loaded.
    func blockBeforeStart(_ profile: TunnelProfile, generation: Generation) async throws {
        guard profile.protection.killSwitchInForce || settings.lockdown else { return }
        try await ports.policy.configureProfile(profile)
        policyProfileID = profile.id; policyProfile = profile
        try await acquireToken(generation)
        try await applyPolicy(.error, generation: generation)
    }

    /// The tunnel a stop hands the intent to, when it may: a manual stop of the intended tunnel whose kill switch (or
    /// Lockdown) is in force, naming another installed tunnel of the same owner. Anything else is an ordinary stop, which is
    /// also what a service older than the field does.
    func switchTarget(
        _ requested: UUID?, from profileID: UUID, reason: StopReason, uid: UInt32, ticket: OnDemandTicket?,
    ) async throws -> UUID? {
        guard let requested, requested != profileID, reason == .userRequested, ticket == nil,
              try await registry.ownerUID(for: requested) == uid else { return nil }
        return requested
    }

    /// The intent a stop hands to the new tunnel, when it may hand over now (no suspension since the admission checks).
    func handOverIntent(from profileID: UUID, to target: UUID?, uid: UInt32) -> TunnelIntent? {
        guard let target, intended?.profileID == profileID, policyBlocksTraffic, !needsRecovery else { return nil }
        return TunnelIntent(profileID: target, ownerUID: uid, origin: .manual)
    }

    /// The new tunnel's start did not arrive in time: the new tunnel is in its ordinary failed state, with its own kill
    /// switch deciding whether that blocks (on) or releases (off), and the person leaves it with Deactivate or Retry.
    func scheduleSwitchDeadline(to profileID: UUID?, generation epoch: Generation) {
        switchTask?.cancel()
        guard let profileID else { return }
        switchTask = Task { [weak self, clock] in
            do {
                try await clock.sleep(for: Self.switchStartDeadline)
                try Task.checkCancellation()
                try await self?.switchStartMissed(profileID: profileID, generation: epoch)
            } catch { /* Cancelled by a start, a stop or a newer switch; a failed attempt is retried by the maintenance retry. */ }
        }
    }

    private func switchStartMissed(profileID: UUID, generation epoch: Generation) async throws {
        switchTask = nil
        try await maintenance { controller, current in
            guard current == epoch, controller.intended?.profileID == profileID, controller.engines.isEmpty else { return }
            let owner = controller.intended?.ownerUID ?? 0
            let registration = try await controller.registry.profile(profileID, connectionUID: owner)
            try await controller.ports.policy.configureProfile(registration.profile)
            controller.policyProfileID = profileID; controller.policyProfile = registration.profile
            controller.exclusionState = ExclusionResolutionState(
                profileID: profileID, literal: registration.profile.exclusions.effectiveRanges(),
                ports: registration.profile.exclusions.ports,
            )
            await controller.maintenanceFailed(generation: current)
        }
    }
}
