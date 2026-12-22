// SPDX-License-Identifier: MIT
// swiftformat:disable redundantInternal
import Foundation
import WGEXCore
import WGEXDaemonProtocol

/// No state outlives the rule that allowed it. Every stateful pass on the physical interface binds its state to that
/// interface, so the interface flush removes it. A state pf made floating (a rule set of an older service, loaded before an
/// update) is not matched by that flush, so whenever the loaded rules get stricter the states sourced from the physical
/// interface's own addresses are killed as well, on any interface.
internal extension PolicyEnforcer {
    /// The stateful passes of a rule text, as pfctl reads them back.
    static func statefulPasses(_ text: String) -> Set<String> {
        Set(PacketFilterReadback.canonicalFilter(text).filter { $0.hasPrefix("pass ") && $0.contains("keep state") })
    }

    /// Called right before a load: passes the text adds may be installed even if the load later fails.
    func attemptStatefulPasses(_ text: String) {
        if let committed = committedStatefulPasses {
            committedStatefulPasses = committed.union(Self.statefulPasses(text))
        }
    }

    /// Called once a text is committed. The rules got stricter when a stateful pass of the previous text is gone, and when
    /// this process does not know what was loaded before (a restart after an update, or the empty anchor, under which every
    /// flow passed and made no state worth keeping): the kill is then pending until it has run.
    func commitStatefulPasses(_ text: String) {
        guard !text.isEmpty else {
            committedStatefulPasses = nil
            return
        }
        let next = Self.statefulPasses(text)
        if committedStatefulPasses.map({ !$0.isSubset(of: next) }) ?? true {
            sourceKillPending = true
            sourceKillAddresses.formUnion(underlayAddresses)
        }
        committedStatefulPasses = next
    }

    /// Kills, on every interface, the states sourced from the physical interface's addresses. Retried at once; a kill that
    /// keeps failing stays pending, fails the apply (protection is not reported as in force) and is retried by the next
    /// apply or the fail-closed blocking load. The tunnel's own flow to its server loses its state with the others: the
    /// next packet of the tunnel makes a new one.
    func killPendingSourceStates() async throws {
        guard sourceKillPending else { return }
        let addresses = sourceKillAddresses.union(underlayAddresses)
        var failure: any Error?
        for _ in 0 ..< Self.stateKillAttempts {
            do {
                if !addresses.isEmpty {
                    try await runner.killStates(.sources(Array(addresses)))
                }
                failure = nil; break
            } catch { failure = error }
        }
        if let failure {
            throw failure
        }
        sourceKillPending = false; sourceKillAddresses = []
    }
}
