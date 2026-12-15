// SPDX-License-Identifier: MIT

import Foundation

/// The enforcer's translation bookkeeping (M08-T18): the nat section the anchor was last verified to hold, the tunnel
/// addresses whose translation states may still exist, and the interfaces those states live on.
package struct PFNATLedger: Sendable {
    /// The last verified nat section and its tunnel addresses; states sourced from them are killed once it changes.
    package private(set) var section: [Substring] = []
    package private(set) var sources: [PFAddress] = []
    /// Tunnel addresses whose states are still to be killed.
    package private(set) var pending: Set<PFAddress> = []
    /// Tunnel addresses of a nat section being committed, recorded before the load: a failed or ambiguous load counts
    /// them as installed (R1).
    package private(set) var attempted: Set<PFAddress> = []
    /// The physical IPv4 address the verified section translated to: the rule names `(en0:0)`, so a same-subnet
    /// renumbering leaves the text equal while the states keep the old address (M08-T19, T18 review Medium 2).
    package private(set) var address: String?
    /// Interfaces of every nat section loaded or attempted since the states were last clean (R2).
    package private(set) var interfaces: Set<PFInterface> = []

    /// Translation may be installed, or states may still name a tunnel address.
    package var involved: Bool {
        !section.isEmpty || !attempted.isEmpty || !pending.isEmpty
    }

    /// Every tunnel address whose states may exist: what the journal must hold before a load can install it, so a
    /// restart can kill it (M08-T19). It shrinks only once a clean-up is verified.
    package var journalled: [PFAddress] {
        attempted.union(sources).union(pending).sorted()
    }

    /// The translation would now go to another physical address than the verified section's.
    package func addressChanged(_ next: String?) -> Bool {
        !section.isEmpty && next != address
    }

    /// A previous process journalled these sources (M08-T19): their states are pending until a clean-up succeeds, which
    /// flushes and reads the interfaces they translated on (R1).
    package mutating func restore(_ sources: [PFAddress], interfaces: [PFInterface]) {
        pending.formUnion(sources)
        self.interfaces.formUnion(interfaces)
    }

    /// A load reads `-sn` back whenever the text, the last verified section or an attempt has translation.
    package func needsNATReadBack(_ text: String) -> Bool {
        !PacketFilterReadback.natSection(text).isEmpty || !section.isEmpty || !attempted.isEmpty
    }

    package mutating func use(_ rules: [PFNATRule]) {
        interfaces.formUnion(rules.map(\.interface))
    }

    /// Called right before a commit: from here on a failure counts these sources as installed.
    package mutating func attempt(_ sources: [PFAddress]) {
        attempted.formUnion(sources)
    }

    /// A verified load's nat section. Per family, when that family's rules changed, or (IPv4 only, whose rule names
    /// `(en0:0)`) translate to another physical address, the previous section's sources of that family are pending a
    /// state kill, and so is every attempted source the new section does not carry. An IPv6-only change leaves the IPv4
    /// states alone (M08-T20 R1).
    package mutating func record(_ text: String, sources: [PFAddress], address: String? = nil) {
        let next = PacketFilterReadback.natSection(text)
        for ipv6 in [false, true] {
            let moved = !ipv6 && !section.isEmpty && address != self.address
            if Self.rules(section, ipv6: ipv6) != Self.rules(next, ipv6: ipv6) || moved {
                pending.formUnion(self.sources.filter { $0.isIPv6 == ipv6 })
            }
        }
        pending.formUnion(attempted.subtracting(sources))
        attempted = []
        section = next; self.sources = sources; self.address = next.isEmpty ? nil : address
    }

    /// Leaving translation (the blocking load, R4): every source that may be installed is pending until a clean-up
    /// succeeds.
    package mutating func failed() {
        pending.formUnion(attempted.union(sources))
    }

    private static func rules(_ section: [Substring], ipv6: Bool) -> [Substring] {
        section.filter { $0.contains(" inet6 ") == ipv6 }
    }

    package mutating func markClean() {
        pending = []
        if section.isEmpty {
            interfaces = []
        }
    }
}
