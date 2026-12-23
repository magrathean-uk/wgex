// SPDX-License-Identifier: MIT
// swiftformat:disable redundantInternal
import Foundation
import WGEXCore
import WGEXDaemonProtocol
import WGEXPolicy

/// A connected tunnel whose hooks had consent at start: what the PreDown and PostDown runs need. It stays until the next
/// start, so an operation that takes over a teardown runs exactly the down hooks that have not begun.
internal struct HookSession: Sendable {
    internal let profile: TunnelProfile
    internal let interface: String
    /// The down phases already begun; each runs at most once.
    internal var begun: Set<HookPhase> = []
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

    /// Whether a tunnel that was up still has down hooks to run.
    var owesDownHooks: Bool {
        guard hooks != nil, let session = hookSession else { return false }
        return !session.begun.isSuperset(of: [.preDown, .postDown])
    }

    /// Says in the tunnel log why a stop runs no down hook for a tunnel with consent: this process did not bring it up.
    func noteMissingHookSession(_ profileID: UUID) {
        guard hookSession == nil, hooks?.hasRecord(for: profileID) == true else { return }
        tunnelLog(profileID, "Down hooks skipped: the daemon restarted since the tunnel came up, so it has no record of them")
    }

    /// PreDown or PostDown of the tunnel that was up, once. The hook runs in its own task: a second stop or a newer start
    /// cancels the operation it belongs to, and killing the hook half way would leave what PreUp and PostUp set up. The
    /// operation that takes over waits for it. Its limits are the time budget and the shutdown (`shutdownCleanly`).
    func runDownHooks(_ phase: HookPhase, budget: HookBudget) async {
        guard let hooks, let session = hookSession, !session.begun.contains(phase) else { return }
        hookSession?.begun.insert(phase)
        guard hooks.hasRecord(for: session.profile.id) else {
            tunnelLog(session.profile.id, "\(phase.directive) skipped: consent revoked")
            return
        }
        let run = Task { await hooks.run(phase, profile: session.profile, interface: session.interface, budget: budget) }
        downHookRun = run
        _ = await run.value
        downHookRun = nil
    }
}
