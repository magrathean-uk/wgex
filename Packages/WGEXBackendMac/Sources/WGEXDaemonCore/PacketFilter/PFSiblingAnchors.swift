// SPDX-License-Identifier: MIT
import Foundation

/// The diagnostics export's account of the anchors under `com.apple` that pf evaluates before WGEX's: they sort before
/// `com.apple/wgex`, so a quick pass in one of them decides traffic first. It changes no status; the lab reads it to measure
/// what the system's own anchors hold.
package enum PFSiblingAnchors {
    /// The most anchors whose rules are read, so a hostile ruleset cannot make the export unbounded.
    package static let limit = 32

    /// The anchors named by `pfctl -a com.apple -s Anchors`, in pf's evaluation order, that sort before WGEX's.
    package static func before(_ listing: String) -> [String] {
        let ours = Array(PacketFilterRenderer.anchor.utf8)
        return listing.split(separator: "\n").map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { $0.hasPrefix("com.apple/") && Array($0.utf8).lexicographicallyPrecedes(ours) }
            .sorted { Array($0.utf8).lexicographicallyPrecedes(Array($1.utf8)) }
    }

    /// Whether an anchor's rules (`pfctl -a <name> -sr`) hold a pass rule, and whether any rule is quick.
    package static func holdsPass(_ rules: String) -> (pass: Bool, quick: Bool) {
        var pass = false, quick = false
        for line in rules.split(separator: "\n") {
            var words = line.split(whereSeparator: \.isWhitespace).map(String.init)
            if words.first?.hasPrefix("@") == true { words.removeFirst() }
            guard let first = words.first, ["pass", "block", "match", "anchor"].contains(first) else { continue }
            pass = pass || first == "pass"
            quick = quick || words.contains("quick")
        }
        return (pass, quick)
    }

    package static func report(_ entries: [(name: String, rules: String?)]) -> String {
        var lines = ["# sibling anchors under com.apple that sort before \(PacketFilterRenderer.anchor)"]
        if entries.isEmpty {
            lines.append("none")
        }
        for entry in entries {
            guard let rules = entry.rules else {
                lines.append("\(entry.name): rules unreadable"); continue
            }
            let held = holdsPass(rules)
            lines.append("\(entry.name): " + (held.pass ? "holds pass rules" : "no pass rules") + (held.quick ? ", has quick rules" : ""))
        }
        return lines.joined(separator: "\n") + "\n"
    }

    /// Reads the listing and each earlier anchor's rules through `run` (a pfctl call). Never throws: a failed read is named
    /// in the report, and the export goes on.
    package static func collect(run: (_ arguments: [String]) async throws -> PFCommandResult) async -> String {
        guard let listing = try? await run(["-a", "com.apple", "-s", "Anchors", "-v"]), listing.status == 0 else {
            return "# sibling anchors: listing unreadable\n"
        }
        var entries: [(name: String, rules: String?)] = []
        for name in before(listing.stdout).prefix(limit) {
            let rules = try? await run(["-a", name, "-sr"])
            entries.append((name, rules?.status == 0 ? rules?.stdout : nil))
        }
        return report(entries)
    }
}
