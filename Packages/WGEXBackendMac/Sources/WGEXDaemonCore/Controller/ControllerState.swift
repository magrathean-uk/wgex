// SPDX-License-Identifier: MIT
// Explicit module access keeps mutable bookkeeping out of the package interface.
// swiftformat:disable redundantInternal
import Foundation
import WGEXCore
import WGEXDaemonProtocol

/// Endpoint candidates, peer handshakes and rotation retries; never encoded into the resource journal.
internal struct EndpointRotationState {
    internal var candidates: [PublicKey: [Endpoint]] = [:]
    internal var hosts: [PublicKey: String] = [:]
    internal var indices: [PublicKey: Int] = [:]
    /// Peers that completed a handshake with their selected endpoint and have not fallen silent since.
    internal var handshakePeers: Set<PublicKey> = []
    /// When the daemon last asked a peer for a handshake, or found it unanswered: the start of that peer's ten seconds.
    internal var askedAt: [PublicKey: Duration] = [:]
    /// Peers that did not answer at any of their addresses; the pending retry starts them again.
    internal var exhausted: Set<PublicKey> = []
    /// When the tunnel came up: the start for a peer nothing was asked of while no server answers at all.
    internal var attemptStarted: Duration?
    /// A path change's endpoint refresh has not finished yet, so a maintenance retry, or the close of a sign-in window, runs it.
    internal var refreshPending = false
    /// When an unanswered first txWithoutRx window becomes a lost peer unless a handshake arrives first.
    internal var peerLossCheckAt: Duration?
    /// Runs the check at its due time; the maintenance tick is the backstop.
    internal var peerLossTask: Task<Void, Never>?
    internal var backoffSeconds: Int = 5
    internal var awaitingIPv6 = false
    internal var retryTask: Task<Void, Never>?

    /// Whether a server answers. A tunnel whose peers all dial in has none to ask, and their silence is normal.
    internal var answered: Bool {
        candidates.isEmpty || !handshakePeers.isEmpty
    }

    /// Peers the daemon selected an address for that do not answer there.
    internal var silentPeers: [PublicKey] {
        candidates.keys.filter { !handshakePeers.contains($0) }
    }

    /// A stopped tunnel's endpoints and handshakes; the retry tasks are cancelled where the background work is.
    internal mutating func clearEndpoints() {
        candidates = [:]; hosts = [:]; indices = [:]
        forgetHandshakes()
        attemptStarted = nil; peerLossCheckAt = nil; refreshPending = false
    }

    internal mutating func forgetHandshakes() {
        handshakePeers = []; askedAt = [:]; exhausted = []
    }
}

/// The addresses of an excluded name's previous answer, kept excluded for one more refresh period after a different answer.
package struct HeldExclusionAnswer {
    package var addresses: [IPAddressRange]
    package var until: Duration
}

/// The intended tunnel's exclusions (DEC-087): literal ranges and the addresses its host names last resolved to; never
/// encoded into the resource journal (the routes it shaped are). A restarted daemon passes none until the next start.
package struct ExclusionResolutionState {
    package var profileID: UUID?
    package var literal: [IPAddressRange] = []
    package var resolved: [IPAddressRange] = []
    package var unresolved: [String] = []
    /// The profile's excluded local ports (DEC-126); literal, nothing to resolve.
    package var ports: [PortExclusion] = []
    /// Who resolves this profile's names: the tunnel's DNS when it sets one, else the local network (DEC-087).
    package var source: ExclusionResolution.Source = .network
    /// The applied answer of each resolved name, for the status.
    package var answers: [ExclusionResolution] = []
    /// A tunnel-DNS profile only: when the next lookup through the tunnel is due (zero = as soon as it is up). Nil when no
    /// lookup is wanted. Names are excluded only after the first answer through the tunnel.
    package var tunnelLookupAt: Duration?
    /// A tunnel-DNS profile only: when the last lookup through the tunnel ran, which bounds how often a network change may ask.
    package var lastTunnelLookup: Duration?
    /// The addresses each name's last lookup answered (after the usual filters), without the ones still held.
    package var fresh: [String: [IPAddressRange]] = [:]
    /// Addresses of a previous answer that stay excluded until `until` (one more refresh period), per name.
    package var held: [String: HeldExclusionAnswer] = [:]
    /// The next lookup follows a reconnect or a network change: the old answers may belong to another network, so none is held.
    package var noGrace = false

    /// Literal and resolved ranges, canonical and sorted.
    package var ranges: [IPAddressRange] {
        Array(Set(literal + resolved)).sorted()
    }

    /// Drops every answer that touches one of the tunnel's server addresses; false when there was none.
    package mutating func release(_ endpoints: [IPAddressRange]) -> Bool {
        func kept(_ addresses: [IPAddressRange]) -> [IPAddressRange] {
            addresses.filter { address in !endpoints.contains { $0.overlaps(address) } }
        }
        guard kept(resolved).count < resolved.count else { return false }
        resolved = kept(resolved)
        fresh = fresh.mapValues(kept)
        // An answer with nothing left to hold goes: it would keep the name's next change from being held.
        held = held.compactMapValues { answer in
            let addresses = kept(answer.addresses)
            return addresses.isEmpty ? nil : HeldExclusionAnswer(addresses: addresses, until: answer.until)
        }
        answers = answers.compactMap { answer in
            let addresses = answer.addresses.filter { text in (try? IPAddressRange(text)).map { resolved.contains($0) } ?? false }
            guard !addresses.isEmpty else {
                if !unresolved.contains(answer.name) { unresolved.append(answer.name) }
                return nil
            }
            return ExclusionResolution(name: answer.name, addresses: addresses, source: answer.source)
        }
        return true
    }
}

/// Maintenance deadlines and stable-active retry history; never encoded into the resource journal.
internal struct MaintenanceState {
    internal var retryAt: Duration?
    internal var retryAttempt: Int = 0
    internal var stableActiveSince: Duration?
    internal var securePolicyPending: Bool = false
}

/// Startup retry ownership, secure-install observations and recovery controls.
internal struct StartupState {
    internal var tickRetryAt: Duration?
    internal var tickRetryAttempt: Int = 0
    internal var failurePublishedFor: UUID?
    internal var controlID: UUID = .init()
    /// The control identity the operation watchdog rotated away: its stage ended by expiry, not by a user control.
    internal var expiredControlID: UUID?
    /// The reserved boot-intent start, from its reservation until its own stage ends. While it is set the serial slot is
    /// never empty: reconciliation creates the start's task and assigns the slot before it returns.
    internal var bootStart: PendingBootStart?
    /// The boot start's stage as stage 1 handed it over, kept until the next startup begins: stage 2's own cleanup clears
    /// `bootStart`, so a stage 2 that ends before the stage-1 waiter resumes must still be found, and observed, from here
    /// (M1-30 NF1). `slot` is also the serial slot stage 1 itself held before the hand-over moved it to the start's task:
    /// a stage-1 deadline that reaches the controller afterwards finds that slot and ends no stage (M1-29 R1).
    internal var handedOver: HandedOverStage?
    internal var retry: (@Sendable () async -> Void)?
    /// Re-enters the runtime's startup sequence after the uninstall fence lifts (M05-T18); nil without a runtime.
    internal var resume: (@Sendable () async -> Void)?
    internal var bootSelectionSuppressed: Bool = false
    internal var reconciliationPending: Bool = false
    internal var installWasVerified: Bool = false
    /// When the bundle was last found verified; nil after any other answer.
    internal var installVerifiedAt: Duration?
    internal var secureInstallRegressed: Bool = false
}

internal struct HandedOverStage {
    internal let controlID: UUID
    internal let stage: PendingBootStart.Stage
    /// The slot stage 1 held, which the hand-over replaced.
    internal let stage1Slot: UUID
}

/// Reconciliation's output for the boot intent: the registration to start and the generation already reserved for it,
/// with the control identity of the stage that reserved it (a stale stage's reservation is never handed over).
internal struct PendingBootStart {
    internal let registration: DaemonProfile
    internal let generation: Generation
    internal let controlID: UUID
    /// The start's own task and the slot identity it was assigned, set by the hand-over inside reconciliation.
    internal var stage: Stage?

    internal struct Stage {
        internal let task: Task<Void, any Error>
        internal let slot: UUID
    }
}

/// Launch identity retained by a live cutover across recovery.
internal struct CutoverBookkeeping {
    internal let launchID: UUID = .init()
    /// M04-T37: the end (operation clock) of the unregister lease `quiesceForUnregister` granted; `startCutover` is refused
    /// until then. In this process only, so a restart never inherits it.
    internal var unregisterLeaseEnds: Duration?
    /// M04-T37 fix round 1: requests sent "unless a cutover trial is armed" in flight. Each passed its trial check, so a
    /// trial is not armed under it until it ends (`startCutover` is refused meanwhile). In this process only: a restart ends
    /// the requests too.
    internal var guardedRequests = 0
    /// A self-test is waiting on its probes (one at a time; a second is refused).
    internal var selfTestRunning = false
}

/// A bounded startup stage ran out of its own budget. The controller has already published the measured state and
/// rotated its control identity; unlike a fence cancellation, the runtime answers this with backoff and no instant requeue.
package struct StartupOperationExpired: Error, Sendable {}
