// SPDX-License-Identifier: MIT
// swiftformat:disable redundantInternal
import Foundation
import WGEXCore
import WGEXDaemonProtocol

/// A proposed rule text with what the load's bookkeeping reads from it, so that it is normalised once.
internal struct PFProposedRules: Sendable {
    internal let text: String
    internal let filter: [String]
    internal let statefulPasses: Set<String>

    internal init(_ text: String) {
        self.text = text
        filter = PacketFilterReadback.canonicalFilter(text)
        statefulPasses = PolicyEnforcer.statefulPasses(filter: filter)
    }
}

/// No state outlives the rule that allowed it. Every stateful pass on the physical interface binds its state to that
/// interface, so the interface flush removes it. A state pf made floating (a rule set of an older service, loaded before an
/// update) is not matched by that flush, so whenever the loaded rules get stricter the states sourced from the physical
/// interface's own addresses are killed as well, on any interface.
internal extension PolicyEnforcer {
    /// The stateful passes of a rule text that other programs can use on the physical interface, as pfctl reads them back. Left
    /// out are a pass on the tunnel's own interface, whose states neither the flush nor the kill touches, and a pass for the
    /// service alone (`user 0`: the engine's packets to its server, the service's own lookups). Those come and go with every
    /// reconnect, and ending every connection for them would cut the IPv6 traffic a person allowed outside. For the same reason
    /// the passes to the resolvers asked while connected are left out: the states of a withdrawn resolver are killed by its
    /// address (`PFDNSStateLedger`).
    static func statefulPasses(_ text: String) -> Set<String> {
        statefulPasses(filter: PacketFilterReadback.canonicalFilter(text))
    }

    static func statefulPasses(filter: [String]) -> Set<String> {
        Set(filter.filter {
            $0.hasPrefix("pass ") && $0.contains("keep state") && !$0.contains(" on utun")
                && !$0.contains(" user 0 ") && !$0.contains(" user = 0 ")
                && !(($0.contains(" port 53 ") || $0.contains(" port 853 ")) && !$0.contains(" user "))
        })
    }

    /// Called right before a load: passes the text adds may be installed even if the load later fails.
    func attemptStatefulPasses(_ rules: PFProposedRules) {
        let passes = rules.statefulPasses
        if let committed = committedStatefulPasses {
            committedStatefulPasses = committed.union(passes)
        }
        latestStatefulPasses = latestStatefulPasses.map { $0.union(passes) }
    }

    /// Called once a text is committed. The rules got stricter when a stateful pass of the previous text is gone, and when
    /// this process does not know what was loaded before (a restart after an update, or the empty anchor, under which every
    /// flow passed and made no state worth keeping): the kill is then pending until it has run.
    func commitStatefulPasses(_ rules: PFProposedRules) {
        guard !rules.text.isEmpty else {
            committedStatefulPasses = nil; latestStatefulPasses = nil
            return
        }
        let next = rules.statefulPasses
        // The interface flush is owed whenever the rules got stricter than the last load, whatever is known about addresses.
        let stricter = latestStatefulPasses.map { !$0.isSubset(of: next) } ?? true
        if committedStatefulPasses.map({ !$0.isSubset(of: next) }) ?? true {
            sourceKillPending = true
            sourceKillAddresses.formUnion(underlayAddresses)
        }
        if stricter { pendingFlushDone = false }
        // While a kill is pending, what was loaded before stays unknown: it is known again only after a kill that named addresses.
        latestStatefulPasses = next
        committedStatefulPasses = sourceKillPending ? nil : next
    }

    /// A kill is pending and the addresses it needs are known: it can run now.
    var sourceKillRunnable: Bool {
        sourceKillPending && !(sourceKillAddresses.union(underlayAddresses)).isEmpty
    }

    /// Kills, on every interface, the states sourced from the physical interface's addresses. Retried at once; a kill that
    /// keeps failing stays pending, fails the apply (protection is not reported as in force) and is retried by the next
    /// apply or the fail-closed blocking load. The tunnel's own flow to its server loses its state with the others: the
    /// next packet of the tunnel makes a new one.
    func killPendingSourceStates() async throws {
        guard sourceKillPending else { return }
        let addresses = sourceKillAddresses.union(underlayAddresses)
        // No address is known yet (the first load before the underlay, or a network that is down): nothing was killed, so the
        // kill stays pending and the next load, with the addresses, runs it.
        guard !addresses.isEmpty else { return }
        var failure: any Error?
        for _ in 0 ..< Self.stateKillAttempts {
            do {
                try await runner.killStates(.sources(Array(addresses)))
                failure = nil; break
            } catch { failure = error }
        }
        if let failure {
            throw failure
        }
        sourceKillPending = false; sourceKillAddresses = []; pendingFlushDone = false
        committedStatefulPasses = latestStatefulPasses ?? []
    }
}
