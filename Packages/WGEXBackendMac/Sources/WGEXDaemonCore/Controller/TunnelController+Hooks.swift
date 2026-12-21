// SPDX-License-Identifier: MIT
// swiftformat:disable redundantInternal
import Foundation
import WGEXCore
import WGEXDaemonProtocol
import WGEXPolicy

/// A connected tunnel whose hooks had consent at start: what the PreDown and PostDown runs need.
internal struct HookSession: Sendable {
    internal let profile: TunnelProfile
    internal let interface: String
}

/// The hooks one stop may still run: the session of the tunnel that had consent, and the stop's shared time budget.
internal struct DownHooks: Sendable {
    internal let session: HookSession?
    internal let budget: HookBudget
}

internal extension TunnelController {
    // MARK: Requests

    /// Grants or revokes hook consent. The caller's authority (owner, and admin right for a grant) was decided by the
    /// authorisation table; the owner is checked again here by the registry read.
    func setHooksConsent(_ id: UUID, hash: String?, uid: UInt32) async throws -> Reply {
        guard let hooks else { throw DaemonFailure.controllerInvalidConfiguration }
        let installed = try await registry.profile(id, connectionUID: uid).profile
        if let hash {
            // The text comes from the daemon's own installed copy and must hash to what the user was shown.
            try hooks.grant(profile: installed, hash: hash)
            operationLog("hooks consent granted")
        } else {
            try hooks.revoke(id)
            operationLog("hooks consent revoked")
        }
        return .ok
    }

    func hooksConsent(_ id: UUID, uid: UInt32) async throws -> Reply {
        guard let hooks else { return .hooksConsent(nil) }
        let installed = try await registry.profile(id, connectionUID: uid).profile
        return .hooksConsent(hooks.consentedHash(for: installed))
    }

    // MARK: Running

    /// The hooks of the operation under way may use what is left of the 60 s watchdog, less a margin for the rest of the
    /// operation (``HookBudget/allowance(elapsed:)``), counted from when the operation began.
    func makeHookBudget() -> HookBudget {
        let elapsed = operationStartedAt.map { operationClock.now - $0 } ?? .zero
        return HookBudget(HookBudget.allowance(elapsed: elapsed))
    }

    /// One line in the tunnel's own log, which the app shows to its user (redacted when read).
    func tunnelLog(_ profileID: UUID, _ line: String) {
        diagnostics.recordEngine(line, date: Date(), profileID: profileID)
    }

    /// PreUp. Throws (aborting the connect) when a consented hook fails, times out or cannot start.
    func runPreUpHooks(_ profile: TunnelProfile, interface: String, generation: Generation, budget: HookBudget) async throws {
        guard let hooks else { return }
        let outcome = await hooks.run(.preUp, profile: profile, interface: interface, budget: budget)
        try check(generation) // A cancelled start kills the hook; report the cancellation, not a hook failure.
        if outcome == .failed { throw DaemonFailure.controllerOperationFailed }
        if outcome == .refused {
            // The tunnel connects without its hooks; the user is told why in the tunnel log (the service logged the reason).
            tunnelLog(profile.id, "PreUp hooks were refused and did not run; the tunnel connected without them")
        }
    }

    /// PostUp. A failure is logged and does not take the tunnel down. A tunnel that had consent keeps a session so its
    /// PreDown and PostDown hooks run later.
    func runPostUpHooks(_ profile: TunnelProfile, interface: String, generation: Generation, budget: HookBudget) async {
        guard let hooks, hooks.consentedHash(for: profile) != nil else { return }
        hookSession = HookSession(profile: profile, interface: interface)
        _ = await hooks.run(.postUp, profile: profile, interface: interface, budget: budget)
    }

    /// The session of `profileID` (removed, so the down hooks run once) with the time budget of this stop.
    func takeDownHooks(for profileID: UUID) -> DownHooks {
        let budget = makeHookBudget()
        guard let session = hookSession, session.profile.id == profileID else {
            if hookSession == nil, hooks?.hasRecord(for: profileID) == true {
                tunnelLog(profileID, "Down hooks skipped: the daemon restarted since the tunnel came up, so it has no record of them")
            }
            return DownHooks(session: nil, budget: budget)
        }
        hookSession = nil
        return DownHooks(session: session, budget: budget)
    }

    func runDownHooks(_ phase: HookPhase, _ down: DownHooks) async {
        guard let hooks, let session = down.session else { return }
        guard hooks.hasRecord(for: session.profile.id) else {
            tunnelLog(session.profile.id, "\(phase.directive) skipped: consent revoked")
            return
        }
        _ = await hooks.run(phase, profile: session.profile, interface: session.interface, budget: down.budget)
    }
}
