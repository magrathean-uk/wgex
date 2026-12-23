// SPDX-License-Identifier: MIT

import Foundation

/// The system-resolver exception's state bookkeeping (dnsfree review High 1). A connected DNS-free profile passes its
/// system resolvers on ports 53 and 853 on the physical link with `keep state`; pf binds those states floating, so they
/// outlive the rule and an interface flush misses them. Whenever a load withdraws a resolver from the exception (another
/// profile, a resolver change, lockdown, idle, the blocking recovery), every state to that resolver is killed on all
/// interfaces. The resolvers the anchor may pass, or whose states may remain, are journalled so a restart kills them too.
package struct PFDNSStateLedger: Sendable {
    /// Resolvers the last committed text passes on the physical link.
    package private(set) var installed: Set<PFResolver> = []
    /// Resolvers of a text being committed, counted as installed from right before the load until it is recorded.
    package private(set) var attempted: Set<PFResolver> = []
    /// Resolvers whose states are still to be killed.
    package private(set) var pending: Set<PFResolver> = []

    /// Every resolver whose physical states may exist: what the journal holds before a load can install it.
    package var journalled: [PFAddress] {
        Array(Set(installed.union(attempted).union(pending).map(\.address))).sorted()
    }

    /// A previous process journalled these resolvers: their states are pending until a kill succeeds.
    package mutating func restore(_ resolvers: [PFAddress]) {
        pending.formUnion(resolvers.map { PFResolver(address: $0, interface: nil) })
    }

    /// Called right before a commit: from here on a failed or ambiguous load counts these resolvers as installed.
    package mutating func attempt(_ resolvers: [PFResolver]) {
        attempted.formUnion(resolvers)
    }

    /// A committed load passes these address-interface pairs. Any withdrawn pair needs a destination-wide state kill,
    /// even when the same address remains allowed on a different interface. Restored pending kills are never cancelled.
    package mutating func record(_ resolvers: [PFResolver]) {
        let next = Set(resolvers)
        pending.formUnion(installed.union(attempted).subtracting(next))
        installed = next; attempted = []
    }

    package mutating func markClean() {
        pending = []
    }
}

/// The "allow IPv6 outside" pass as a text holds it: its interface and the tunnel ranges blocked before it. The same pass over
/// other ranges lets other destinations out, so it counts as another pass.
package struct PFOutsideIPv6Pass: Sendable, Hashable {
    package let interface: PFInterface
    package let blockedRanges: String

    package init(interface: PFInterface, blockedRanges: String) {
        self.interface = interface; self.blockedRanges = blockedRanges
    }
}

/// The states of the "allow IPv6 outside" pass, bound to its interface. pf passes a packet with a state before it reads a rule,
/// so a load that withdraws the pass (a stop under Lockdown, a saved edit that blocks IPv6) must also end the connections it
/// had let out. A load that keeps the pass keeps them.
package struct PFOutsideIPv6Ledger: Sendable {
    /// The passes the anchor holds, or may hold after a load whose outcome is not known.
    package private(set) var installed: Set<PFOutsideIPv6Pass> = []
    /// Interfaces whose states are still to be ended.
    package private(set) var pending: Set<PFInterface> = []

    /// Called right before a commit, which can install the pass even if its read-back fails.
    package mutating func attempt(_ pass: PFOutsideIPv6Pass?) {
        if let pass { installed.insert(pass) }
    }

    /// A committed load holds `pass`, or none: every other pass is withdrawn.
    package mutating func record(_ pass: PFOutsideIPv6Pass?) {
        let next = Set([pass].compactMap(\.self))
        pending.formUnion(installed.subtracting(next).map(\.interface))
        installed = next
    }

    package mutating func markClean(_ interface: PFInterface) {
        pending.remove(interface)
    }
}
