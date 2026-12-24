// SPDX-License-Identifier: MIT
import Foundation
import WGEXCore
import WGEXDaemonProtocol
import WGEXPolicy

package extension TunnelController {
    /// `measured` says the caller already derived `protection` from the enforcer (`measuredBlockingProtection`), which also
    /// knows the fail-safe block-all load, so the model-based correction below is skipped.
    func transition(_ phase: TunnelPhase, protection requested: ProtectionState, measured: Bool = false) {
        // `.blocked` is claimed only while the packet filter really blocks: with the tunnel's kill switch off (and no
        // Lockdown) the failure states render no blocking rules, so the honest word is unprotected.
        let protection = honest(requested == .blocked && !measured && !policyBlocksTraffic ? .unprotected : requested)
        if case .idle = phase {
            snapshot.protectionNote = nil
            snapshot.unresolvedExclusions = []
            snapshot.localNetworkOverlaps = []
            snapshot.resolvedExclusions = nil
            snapshot.unsupportedExclusionPorts = []
            snapshot.unsupportedIPv6ExclusionPorts = []
            snapshot.systemDNSRoute = nil
            rotation.awaitingIPv6 = false
        }
        if case .active = phase {
            if maintenanceState.stableActiveSince == nil {
                maintenanceState.stableActiveSince = clock.now
            }
            maintenanceState.retryAt = nil
            snapshot.recoveryFailureReason = nil
        } else {
            resetMaintenanceBackoffIfStable()
            maintenanceState.stableActiveSince = nil
        }
        if case .failed(_, _, false) = phase, intended != nil, maintenanceState.retryAt == nil {
            scheduleMaintenanceRetry()
        }
        snapshot.phase = phase; snapshot.protection = protectionFailureReason == nil ? protection : .unknown
        recordPhase(); publish()
    }

    /// The event of the phase just taken: a failure carries its cause, so the log names it.
    private func recordPhase() {
        let kind: TunnelEvent.Kind = if case let .failed(error, _, _) = snapshot.phase {
            .failed(error)
        } else {
            .phaseChanged
        }
        snapshot.record(TunnelEvent(date: clock.wallNow, kind: kind, generation: generation))
    }

    /// Table = off with the kill switch off installs no route and renders only the unbound blocks: part of the protection
    /// cannot be enforced, so a connected tunnel is never reported `.protected` (the UI says routes are not managed).
    func honest(_ state: ProtectionState) -> ProtectionState {
        state == .protected && routesUnmanaged ? .unprotected : state
    }

    var routesUnmanaged: Bool {
        !policyBlocksTraffic && policyProfile?.interface.installsNoRoutes == true
    }

    func resetMaintenanceBackoffIfStable() {
        if let stableActiveSince = maintenanceState.stableActiveSince, clock.now - stableActiveSince >= .seconds(60) {
            maintenanceState.retryAttempt = 0
        }
    }

    func publish() {
        if startup.secureInstallRegressed {
            snapshot.protection = .unknown
        }
        // Another program's rule ahead of WGEX's anchor (308), or a packet filter that does not evaluate it: nothing is claimed in
        // force while that stands.
        if PolicyDoubt.allCases.contains(where: { $0.message == protectionFailureReason }), snapshot.protection != .unprotected {
            snapshot.protection = .unknown
        }
        if snapshot.onDemand != nil {
            snapshot.onDemand?.activated = intended?.startedOnDemand == true
        }
        let profileID = intended?.profileID ?? lastProfileID
        let owner = intended?.ownerUID ?? journal.snapshot().protectionOwnerUID
        wireEvents.yield(DaemonServiceEvent(event: .status(snapshot), profileID: profileID, ownerUID: owner))
        if case .failed(_, _, true) = snapshot.phase, let profileID {
            wireEvents.yield(DaemonServiceEvent(
                event: .needsSecrets(profileID: profileID),
                profileID: profileID,
                ownerUID: owner,
            ))
        }
    }

    /// What stands against a claim over rules that were just loaded. Another program's earlier rule never fails an apply. A
    /// packet filter that does not evaluate WGEX's rules at all fails only an apply that lets something through under a claim (a
    /// start, a sign-in window): a text that only tightens is loaded and held, so a stop goes on and ends.
    func policyDoubt(_ policy: PacketFilterPolicy) async -> PolicyDoubt? {
        guard policy != .disconnected else { return nil }
        if await ports.policy.earlierPassRule() { return .earlierPass }
        if !PolicyEnforcer.claims(policy), await ports.policy.evaluationLost() { return .notEvaluated }
        return nil
    }

    /// A doubt changes what is claimed, never what was just loaded or released.
    private func verifyUnlessDoubted(_ policy: PacketFilterPolicy) async throws -> PolicyDoubt? {
        if let doubt = await policyDoubt(policy) { return doubt }
        if policy != .disconnected, await ports.policy.verification() != Self.expectedVerification(policy) {
            try await ports.policy.verifyEvaluation()
        }
        guard await ports.policy.verification() == Self.expectedVerification(policy) else { throw DaemonFailure.pfVerification }
        return nil
    }

    func applyPolicy(_ policy: PacketFilterPolicy, generation: Generation, recovery: Bool = false) async throws {
        guard !abandonedGenerations.contains(generation) else { throw DaemonFailure.journalStaleGeneration }
        if !recovery {
            try check(generation)
        }
        let document = journal.snapshot()
        var doubt: PolicyDoubt?
        do {
            try await ports.policy.setModifiers(PolicyModifiers(
                allowLAN: policyAllowsLAN, captiveWindow: Self.isCaptive(policy) ? document.captiveWindow : nil,
                consoleUID: intended?.ownerUID, underlay: underlay, exclusions: policyExclusions,
                exclusionPorts: policyExclusionPorts, lockdown: settings.lockdown, unroutedRanges: policyUnroutedRanges,
            ))
            guard !abandonedGenerations.contains(generation) else { throw DaemonFailure.journalStaleGeneration }
            // Record the target first; a crash must never restore a former tun pass.
            try journal.mutate(generation: recovery ? nil : generation) { $0.pfPolicy = policy }
            try await ports.policy.apply(policy)
            guard !abandonedGenerations.contains(generation) else { throw DaemonFailure.journalStaleGeneration }
            doubt = try await verifyUnlessDoubted(policy)
            if case let .connected(tunnel, _) = policy {
                // A custom pf.conf without the nat-anchor keeps listed ports bound-only; the existing note names them.
                snapshot.unsupportedExclusionPorts = await ports.policy.portTranslationUnavailable()
                    ? policyExclusionPorts.map(\.text) : []
                // IPv6 port exclusion is not supported yet (DEC-189): the status names the ports whose IPv6 stays in.
                snapshot.unsupportedIPv6ExclusionPorts = await ports.policy.ipv6PortTranslationHeld()
                    ? policyExclusionPorts.map(\.text) : []
                snapshot.systemDNSRoute = await connectedSystemDNSRoute(tunnel: tunnel)
            } else {
                snapshot.systemDNSRoute = nil
            }
        } catch {
            guard !abandonedGenerations.contains(generation) else { throw DaemonFailure.journalStaleGeneration }
            await recordApplyFailure(error, policy: policy)
            throw Self.policyFailure(error)
        }
        if let doubt {
            recordDoubt(doubt)
        } else {
            clearPolicyFailure(doubts: true)
        }
        if !recovery {
            try check(generation)
        }
        if doubt == nil {
            recordPolicyVerification()
        }
    }

    /// A doubt stands: protection is unknown and says why, and nothing else clears it but a clean run of the check.
    func recordDoubt(_ doubt: PolicyDoubt) {
        setPolicyFailure(DaemonFailure(code: doubt == .earlierPass ? .pfEarlierPass : .pfVerification), doubt: doubt)
        snapshot.protection = .unknown
        publish()
    }

    /// The protection the policy port measured, as the status words it.
    func publishMeasuredProtection() async {
        snapshot.protection = await measuredProtection()
        publish()
    }

    private func recordApplyFailure(_ error: any Error, policy: PacketFilterPolicy) async {
        await setPolicyFailure(error, doubt: ports.policy.evaluationLost() ? .notEvaluated : nil)
        snapshot.recoveryFailureReason = .blockingPolicyFailed
        snapshot.protection = .unknown
        if policy == .disconnected {
            disconnectFailed()
        } else {
            publish()
        }
    }

    /// A `.disconnected` apply that did not finish (M08-T19 R2 rule 2): the enforcer kept the reference, the pending
    /// disconnect and the sources, and left (b) or its last load. The controller publishes failed, never idle or a phase
    /// with the protection unknown, and arms the periodic retry, which applies the failure policy (or the stop) again.
    /// The startup recovery and the uninstall publish their own failure and own their retry.
    private func disconnectFailed() {
        guard !uninstallFenced, !needsRecovery else { publish(); return }
        if maintenanceState.retryAt == nil {
            scheduleMaintenanceRetry()
        }
        if case .failed = snapshot.phase {
            publish(); return
        }
        transition(.failed(.backendUnavailable, blockedByPolicy: false, needsSecrets: false), protection: .unknown)
    }

    /// The startup restore's own failure publication (M08-T19b): failed, blocked only as measured, otherwise unknown.
    /// No retry is armed here: the runtime's startup failure path classifies the error and owns the backoff. Its callers
    /// are the startup restore and, when the clean-shutdown marker cannot be cleared, the step before it (R1).
    func publishStartupBlockingFailure(controlID: UUID) async {
        guard startup.controlID == controlID else { return }
        let measured = await measuredBlockingProtection()
        // A control or an expiry that replaced this restore publishes its own outcome.
        guard startup.controlID == controlID else { return }
        let blocked = measured == .blocked && protectionFailureReason == nil
        let missing = if case .failed(_, _, true) = snapshot.phase {
            true
        } else {
            false
        }
        snapshot.recoveryFailureReason = .blockingPolicyFailed
        snapshot.phase = .failed(missing ? .secretsUnavailable : .backendUnavailable, blockedByPolicy: blocked, needsSecrets: missing)
        snapshot.protection = blocked ? .blocked : (measured == .unprotected && protectionFailureReason == nil ? .unprotected : .unknown)
        recordPhase(); publish()
    }

    func verifyNetwork(_ expectation: ProtectionExpectation) async throws {
        do { try await verifyOffActor(expectation) }
        catch {
            if expectation.resources.generation == generation, !(error is CancellationError), snapshot.protectionNote == nil {
                snapshot.protectionNote = .verificationFailed
            }
            throw error
        }
    }

    /// Measures the journalled policy, as the teardown gate allows it (M08-T19b R1): during a pending teardown a journalled
    /// `.connected` or `.disconnected` is measured, and repaired, as the blocking text, never replayed.
    func verifyPolicy(refresh: Bool = true) async throws {
        if !refresh, await ports.policy.verification() == Self.expectedVerification(gatedPolicy(journal.snapshot().pfPolicy)) {
            return
        }
        let epoch = generation, policy = gatedPolicy(journal.snapshot().pfPolicy)
        let previousReason = snapshot.recoveryFailureReason
        do {
            try await ports.policy.verifyEvaluation()
            guard await ports.policy.verification() == Self.expectedVerification(policy) else { throw DaemonFailure.pfVerification }
            recordPolicyVerification()
            if PolicyDoubt.allCases.contains(where: { $0.message == protectionFailureReason }) {
                // The check ran and found nothing: what stood against the claim is gone.
                clearPolicyFailure(doubts: true)
                await publishMeasuredProtection()
            }
        } catch let failure as DaemonFailure where failure.kind == .pfEarlierPass {
            // The rules are in force; a repair cannot remove another program's rule.
            recordDoubt(.earlierPass)
        } catch {
            await setPolicyFailure(error, doubt: ports.policy.evaluationLost() ? .notEvaluated : nil)
            snapshot.recoveryFailureReason = .blockingPolicyFailed
            snapshot.protection = .unknown; publish()
            try check(epoch)
            let token = try await ports.policy.repairLiveness(existingToken: journal.snapshot().pfToken, failure: error)
            try check(epoch)
            try journal.mutate(generation: generation) { $0.pfToken = token }
            try await applyGated(journal.snapshot().pfPolicy, generation: generation)
            clearPolicyFailure()
            snapshot.recoveryFailureReason = previousReason == .blockingPolicyFailed ? nil : previousReason
            await publishMeasuredProtection()
        }
    }

    private static func policyFailure(_ error: any Error) -> any Error {
        if (error as? DaemonFailure) == .portSystem(code: 5) || (error as? DaemonFailure) == .pfVerification {
            return DaemonFailure.controllerPolicyVerificationFailed
        }
        return error
    }

    static var policyFailureMessage: String {
        "WGEX cannot enforce protection. Restart your Mac and open WGEX."
    }

    /// Records why a policy is not verified. A doubt is kept until a clean check clears it: another failure does not replace it,
    /// and another program's rule outranks a packet filter that does not evaluate WGEX's.
    func setPolicyFailure(_ error: any Error, doubt: PolicyDoubt? = nil) {
        if snapshot.protectionNote != .ipv6Unavailable {
            snapshot.protectionNote = (error as? DaemonFailure)?.kind == .pfCanaryFailed ? .canaryFailed : .verificationFailed
        }
        let doubt = (error as? DaemonFailure)?.kind == .pfEarlierPass ? .earlierPass : doubt
        // Weakest first; a reason that is none of these (the network monitor's) is not a policy failure and stays.
        let ranked = [Self.policyFailureMessage, PolicyDoubt.notEvaluated.message, PolicyDoubt.earlierPass.message]
        let next = doubt?.message ?? Self.policyFailureMessage
        guard let current = protectionFailureReason else { protectionFailureReason = next; return }
        if let old = ranked.firstIndex(of: current), let new = ranked.firstIndex(of: next), new > old {
            protectionFailureReason = next
        }
    }

    /// Clears a recorded policy failure. A doubt goes only with `doubts`: by a run of the check that found nothing, or by a stop
    /// or a fresh start.
    func clearPolicyFailure(doubts: Bool = false) {
        if protectionFailureReason == Self.policyFailureMessage
            || (doubts && PolicyDoubt.allCases.contains { $0.message == protectionFailureReason })
        {
            protectionFailureReason = nil
            if snapshot.protectionNote == .canaryFailed || snapshot.protectionNote == .verificationFailed {
                snapshot.protectionNote = nil
            }
        }
    }

    /// LAN passes are profile-bound (M1-20). The renderer's tunnel-range block, which keeps a full-tunnel profile's
    /// LAN behind the tunnel, exists only once the intended profile reached the policy port. Until then, as after a
    /// crash before `preparing`, a LAN pass would precede no range block and open the underlay LAN, so the setting
    /// applies only to an intent whose profile the port already holds, or to no intent at all.
    var policyAllowsLAN: Bool {
        // Owner decision 20 Dec 2026: a kill switch blocks the local network and Lockdown allows nothing, so the global
        // "Allow local network" setting no longer opens the packet filter (the enforcer ignores it too).
        false
    }

    /// Whether a blocking policy really blocks (owner decision 20 Dec 2026): Lockdown always does; otherwise only the
    /// configured profile's kill switch (or lockdown option) does. No configured profile fails closed, as the renderer does.
    /// Lockdown is in force: the global setting (which an always-on tunnel arms once it is up) or the configured tunnel's
    /// own always-on lockdown, which holds from the start, before it has armed anything.
    var lockdownInForce: Bool {
        settings.lockdown || policyProfile?.protection.alwaysOnLockdown == true
    }

    var policyBlocksTraffic: Bool {
        settings.lockdown || (policyProfile?.protection.killSwitchInForce ?? true)
    }

    /// The protection a non-connected policy measures as: `.blocked` only when pf measured blocked and the loaded text really
    /// blocks (the fail-safe load always does), `.unprotected` when it measured a ruleset with no final `block all` (a
    /// kill-switch-off failure state), `.unknown` otherwise (S2).
    func measuredBlockingProtection() async -> ProtectionState {
        guard await ports.policy.verification() == .blocked else { return .unknown }
        return await ports.policy.blocksTraffic() ? .blocked : .unprotected
    }

    /// The one step from what the packet filter measured to the protection the status shows, for every path that reads the
    /// filter again outside a transition: a repair, a recovered network read, a finished rollback. Protected needs a tunnel
    /// that is up, a sign-in window needs its record, and while the monitor cannot vouch for the network nothing is claimed.
    func measuredProtection() async -> ProtectionState {
        let measured = await ports.policy.verification()
        guard protectionFailureReason == nil else { return .unknown }
        switch measured {
        case .protected:
            guard case .active = snapshot.phase else { return .unknown }
            return honest(.protected)
        case .captiveWindow:
            return journal.snapshot().captiveWindow.map { ProtectionState.captiveWindow(expires: $0.expiresAtWall) } ?? .unknown
        case .blocked: return await measuredBlockingProtection()
        case .unprotected: return .unprotected
        case .rulesVerified, .unknown: return .unknown
        }
    }

    static func isCaptive(_ policy: PacketFilterPolicy) -> Bool {
        if case .captiveWindow = policy {
            return true
        }
        return false
    }

    static func expectedVerification(_ policy: PacketFilterPolicy) -> PFVerificationStatus {
        switch policy {
        case .disconnected: .unprotected
        case .connected: .protected
        case .captiveWindow: .captiveWindow
        default: .blocked
        }
    }

    var failurePolicy: PacketFilterPolicy {
        if settings.lockdown { return .lockdown }
        guard intended != nil else { return .disconnected }
        return givesUpBlocking ? .disconnecting : .error
    }

    /// What an orderly termination leaves loaded. With the kill switch (or Lockdown) on, the blocking text stays. With it off,
    /// the failure text would go on blocking the lookups of every program with no process left to remove it, so only the
    /// canary and loopback stay; the next start loads the blocks again. Names can be looked up outside the tunnel meanwhile.
    var terminationPolicy: PacketFilterPolicy {
        // Lockdown with no tunnel intended leaves the Lockdown rules, never the failure rules of a former tunnel (whose profile
        // may have allowed IPv6 outside).
        guard intended != nil else { return settings.lockdown ? .lockdown : .disconnected }
        return policyBlocksTraffic ? .error : .disconnecting
    }

    /// A kill-switch-off tunnel that has failed for good: the state waits for the user (the secrets are missing, so no retry
    /// runs) and the tunnel is not trying to come back. Its failure text would keep blocking the app's DNS (and the tunnel
    /// ranges and IPv6) for a connection that is not being re-established, so it renders as disconnected: the canary and
    /// loopback only. While the tunnel is still reconnecting the intent holds and the failure text stays (owner decision,
    /// 20 Dec 2026). The status words are the unprotected ones, with `blockedByPolicy` false.
    var givesUpBlocking: Bool {
        guard !policyBlocksTraffic, case .failed(_, _, true) = snapshot.phase else { return false }
        return true
    }

    /// Applies that disconnected-looking text on entering the terminal failed state. A failed apply keeps the failure text,
    /// which blocks more, never less.
    func releaseFailureBlocks(generation epoch: Generation) async {
        guard intended != nil, !settings.lockdown, !policyBlocksTraffic else { return }
        _ = try? await applyGated(.disconnecting, generation: epoch)
    }

    /// The teardown gate (M08-T19b R1, M08-T19c). A stop, a recovery stop or a cutover rollback marks its teardown pending
    /// in the journal before its first destructive step and clears the mark only once the teardown has finished. While the
    /// mark stands and its disconnect is unfinished (the journal does not yet hold the verified empty anchor, the reference
    /// released and no NAT record), that teardown alone may empty the anchor, release the reference or clear the record:
    /// its own retry removes DNS and routes first and releases after. Nothing is intended meanwhile. The mark is read from
    /// the journal, so a watchdog, SIGTERM, an undo and the next process all see the same gate.
    var teardownGateHeld: Bool {
        guard intended == nil, pendingTeardown != nil else { return false }
        let document = journal.snapshot()
        return document.pfPolicy != .disconnected || document.pfToken != nil || document.pfEmptyPending == true
            || document.pfNATSources?.isEmpty == false
    }

    /// The one reader of the teardown mark (M08-T19c): this process's copy of a mark whose write failed, else the
    /// journal's. The copy wins (M08-T19d): it merged the journalled mark when it was made and is dropped by the next write
    /// that succeeds, so an older journalled mark never masks a newer rollback's.
    var pendingTeardown: PendingTeardownRecord? {
        unjournalledTeardown ?? journal.snapshot().pendingTeardown
    }

    /// The profile of the pending teardown; nil for none and for a legacy journal's, which names no profile: a stop command
    /// then sees no teardown target, as before the mark, and the startup reconciliation owns that teardown (M08-T19d).
    var pendingTeardownProfileID: UUID? {
        pendingTeardown?.profileID
    }

    /// A legacy journal's teardown (M08-T19d): pending, naming no profile and no trial. Only the startup reconciliation
    /// finishes it, so its retry is that reconciliation's.
    var legacyTeardownPending: Bool {
        guard let mark = pendingTeardown else { return false }
        return mark.profileID == nil && mark.rollbackOf == nil
    }

    /// Journals a mark this process holds only, or a legacy journal's (no intent and no mark while resources are owned),
    /// before the startup reconciliation removes anything (M08-T19d). A failed write keeps the mark in this process, so
    /// SIGTERM and every gated path hold the blocking text, and fails the recovery, whose retry writes it again.
    func journalStartupTeardown(_ persisted: DaemonJournalDocument) throws {
        guard intended == nil, journal.snapshot().pendingTeardown == nil,
              unjournalledTeardown != nil || !persisted.resources.isEmpty else { return }
        let record = unjournalledTeardown ?? teardownRecord(nil)
        do { try journal.mutate(generation: nil) { $0.pendingTeardown = record } }
        catch {
            unjournalledTeardown = record
            throw error
        }
        unjournalledTeardown = nil
    }

    /// The NAT record a finished teardown leaves (M08-T19d): the enforcer shrinks it (after a lockdown stop's DNS removal,
    /// or again after a disconnect whose post-release shrink failed), and the journal must then hold no record and no
    /// pending disconnect. Throws otherwise, so the mark stays and the caller's retry shrinks it again.
    func finishTeardownRecord() async throws {
        try await ports.policy.finishTeardown()
        let document = journal.snapshot()
        guard document.pfNATSources == nil, document.pfEmptyPending != true else { throw DaemonFailure.pfJournal }
    }

    /// Marks `profileID`'s teardown pending before its first destructive step (M08-T19c): every journalled generation (its
    /// DNS session and routes) and the NAT record, merged with a mark already pending so a later teardown keeps an earlier
    /// one's leftovers, and for a rollback its trial. Cancellation, a watchdog or SIGTERM never clear it. Returns false when
    /// the write failed: the mark then lives in this process only, and the caller holds the blocking text.
    @discardableResult
    func markTeardownPending(_ profileID: UUID, rollbackOf trial: UUID? = nil) -> Bool {
        let record = teardownRecord(profileID, rollbackOf: trial)
        do {
            try journal.mutate(generation: nil) { $0.pendingTeardown = record }
            unjournalledTeardown = nil
            return true
        } catch {
            unjournalledTeardown = record
            return false
        }
    }

    func teardownRecord(_ profileID: UUID?, rollbackOf trial: UUID? = nil) -> PendingTeardownRecord {
        let document = journal.snapshot(), previous = pendingTeardown
        let generations = Set(previous?.dnsGenerations ?? []).union(document.resources.map(\.generation)).sorted()
        let sources = Set(previous?.natSources ?? []).union(document.pfNATSources ?? []).sorted()
        let interfaces = Set(previous?.natInterfaces ?? []).union(document.pfNATInterfaces ?? []).sorted()
        return PendingTeardownRecord(
            profileID: profileID, dnsGenerations: generations, natSources: sources.isEmpty ? nil : sources,
            natInterfaces: interfaces.isEmpty ? nil : interfaces, rollbackOf: trial ?? previous?.rollbackOf,
        )
    }

    /// Clears the mark once its teardown has finished (M08-T19c): DNS and routes removed, the final policy verified, the
    /// NAT record clean and the reference released. A failed write keeps the mark, and the caller reports failed.
    func clearTeardownPending() throws {
        try journal.mutate(generation: nil) { $0.pendingTeardown = nil }
        unjournalledTeardown = nil
    }

    /// The policy a path outside the pending teardown may load: while the gate is held, the blocking text in place of the
    /// empty anchor, and in place of a tunnel pass no intent asks for any more (a journalled `.connected` replayed after the
    /// engine and routes are gone). Blocking policies pass unchanged.
    func gatedPolicy(_ policy: PacketFilterPolicy) -> PacketFilterPolicy {
        guard teardownGateHeld else { return policy }
        switch policy {
        case .disconnecting, .error, .lockdown: return policy
        default: return .disconnecting
        }
    }

    /// The one way the failure policy, a settings write, a liveness repair and SIGTERM reach the policy port (M08-T19b R1):
    /// the stop watchdog, maintenance failures, the secure-install policy, the authorised settings write, `verifyPolicy`'s
    /// repair and `shutdownCleanly` all apply through the gate. Returns the policy applied; one that differs from `policy`
    /// means the gate held the blocking text, and the caller publishes failed.
    @discardableResult
    func applyGated(_ policy: PacketFilterPolicy, generation: Generation, recovery: Bool = false) async throws -> PacketFilterPolicy {
        let applied = gatedPolicy(policy)
        try await applyPolicy(applied, generation: generation, recovery: recovery)
        return applied
    }

    func withdrawCaptiveException() throws {
        captiveTask?.cancel(); captiveTask = nil
        try journal.mutate(generation: generation) { $0.captiveWindow = nil }
    }

    /// Called only after the current generation's policy verification has succeeded.
    func recordPolicyVerification() {
        snapshot.verifiedAt = clock.wallNow
        snapshot.verifiedAtContinuous = clock.continuousNow
    }

    func acquireToken(_ generation: Generation) async throws {
        do {
            try await ports.policy.setModifiers(PolicyModifiers(
                allowLAN: policyAllowsLAN, captiveWindow: journal.snapshot().captiveWindow,
                consoleUID: intended?.ownerUID, underlay: underlay, exclusions: policyExclusions,
                exclusionPorts: policyExclusionPorts, lockdown: settings.lockdown, unroutedRanges: policyUnroutedRanges,
            ))
            let token = try await ports.policy.acquireToken(existing: journal.snapshot().pfToken)
            // Retain returned token even if superseded while the adapter was suspended.
            try journal.mutate(generation: nil) { $0.pfToken = token }
            try check(generation)
        } catch {
            if await ports.policy.verification() == .unknown {
                setPolicyFailure(error)
                snapshot.recoveryFailureReason = .blockingPolicyFailed
                snapshot.protection = .unknown; publish()
            }
            throw Self.policyFailure(error)
        }
    }
}

/// Keeps heartbeat observations out of the diagnostics ring without suppressing status delivery.
public struct DaemonDiagnosticChanges: Sendable {
    private struct Scope: Hashable { let profile: UUID?; let owner: UInt32? }
    private var statuses: [Scope: TunnelStatus] = [:]
    private var needsSecrets: Set<Scope> = []
    /// Creates an empty per-owner observation cache.
    public init() {}
    /// Returns true only for a changed snapshot or a new secrets request.
    public mutating func receive(_ event: DaemonServiceEvent) -> Bool {
        let scope = Scope(profile: event.profileID, owner: event.ownerUID)
        switch event.event {
        case let .status(status):
            if let previous = statuses[scope], previous.hasSameState(as: status) {
                return false
            }
            statuses[scope] = status; needsSecrets.remove(scope); return true
        case .needsSecrets: return needsSecrets.insert(scope).inserted
        default: return false
        }
    }
}

package extension TunnelController {
    /// Whether a tunnel that just came up arms the daemon's persisted Lockdown once a server answers it. Never while a cutover
    /// trial is armed: Lockdown and an armed trial exclude each other (`setGlobalSettings`).
    func armsLockdown(_ profile: TunnelProfile?) -> Bool {
        profile?.protection.alwaysOnLockdown == true && !settings.lockdown && !cutoverIsArmed
            && journal.snapshot().cutover?.rollbackPending != true
    }

    /// A tunnel with the always-on lockdown option arms the daemon's persisted Lockdown (owner decision 20 Dec 2026) on the
    /// first completed handshake of the generation that was committed, never while a cutover trial is armed. Only the first
    /// one: a later rekey must not switch Lockdown on again after the user switched it off. The status reports it
    /// (`TunnelStatus.lockdownActive`) so the app's settings cache learns it. From now
    /// on, until Lockdown is switched off, nothing leaves this Mac unless a WGEX tunnel is up, across a stop, a logout, a
    /// reboot and a daemon restart (the startup reconciliation loads the `.lockdown` text from the journalled settings). The
    /// existing global Lockdown switch is the only way off; turning the option off on a tunnel does not release it.
    func armAwaitedLockdown(generation: Generation) {
        guard lockdownAwaitsHandshake == generation else { return }
        if armsLockdown(policyProfile) {
            var armed = settings
            armed.lockdown = true
            do { try journal.mutate(generation: generation) { $0.settings = armed } }
            catch { return /* A failed write arms nothing, and the next handshake tries again. */ }
            settings = armed
        }
        lockdownAwaitsHandshake = nil
    }
}

/// Why nothing may be claimed although WGEX's rules are loaded.
package enum PolicyDoubt: CaseIterable, Sendable {
    /// Another rule passes traffic ahead of WGEX's anchor (308).
    case earlierPass
    /// The main rule set no longer calls the anchors WGEX's rules hang from, or packet filtering is off.
    case notEvaluated

    package var message: String {
        switch self {
        case .earlierPass:
            "Another program has loaded a packet filter rule that lets traffic through before WGEX's rules. "
                + "WGEX cannot enforce protection until that rule is removed."
        case .notEvaluated:
            "This Mac's packet filter is off or no longer includes Apple's rules, so WGEX cannot enforce protection. "
                + "Restart your Mac. If you changed /etc/pf.conf, restore it first."
        }
    }
}
