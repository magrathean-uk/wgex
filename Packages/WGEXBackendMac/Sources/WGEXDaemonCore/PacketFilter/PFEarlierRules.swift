// SPDX-License-Identifier: MIT
import Foundation
import WGEXDaemonProtocol

/// What pf evaluates before WGEX's anchor and could let traffic leave without WGEX's rules seeing it: a pass or quick
/// filter rule of the main rule set, the rules of an anchor the main rule set calls first (read with a bounded walk), and
/// a `nat pass`, `rdr pass` or `binat pass` rule of the main translation rule set. Anchors under `com.apple` are the
/// system's own (Internet Sharing, the application firewall): never a reason, and listed in the diagnostics export only.
package enum PFEarlierRules {
    /// How deep the walk goes into anchors that call anchors, and how many anchors it reads at most.
    package static let maxDepth = 3
    package static let maxAnchors = 16

    package struct Finding: Sendable, Equatable {
        /// Something ahead of WGEX's anchor can pass traffic: protection cannot be claimed.
        package var passes = false
        /// Diagnostics only: what the walk could not inspect, the anchors it read, and the rule that passes.
        package var notes: [String] = []
        package var walked: [String] = []
        package var rule: String?
    }

    private static func words(_ line: Substring) -> [String] {
        var words = line.split(whereSeparator: \.isWhitespace).map(String.init)
        if words.first?.hasPrefix("@") == true { words.removeFirst() }
        return words
    }

    /// The anchor name of an `anchor "name" ...` line.
    private static func anchorName(_ words: [String]) -> String? {
        guard words.first == "anchor", words.count > 1 else { return nil }
        return words[1].trimmingCharacters(in: CharacterSet(charactersIn: "\""))
    }

    private static func isSystemAnchor(_ name: String) -> Bool {
        name.hasPrefix("com.apple")
    }

    /// The main rule set up to the stock anchor: whether a filter rule passes or is quick, and the anchors it calls that are
    /// not the system's own.
    package static func scanMain(_ text: String) -> (passes: Bool, anchors: [String], rule: String?) {
        var passes = false
        var anchors: [String] = []
        var rule: String?
        for line in text.split(separator: "\n") {
            let words = words(line)
            guard let first = words.first else { continue }
            if let name = anchorName(words) {
                if name == "com.apple/*" { break }
                if isSystemAnchor(name) { continue }
                anchors.append(name)
                if words.contains("quick"), rule == nil { rule = String(line) }
                passes = passes || words.contains("quick")
            } else if first == "pass" || (["block", "match"].contains(first) && words.contains("quick")) {
                if rule == nil { rule = String(line) }
                passes = true
            }
        }
        return (passes, anchors, rule)
    }

    /// The translation rule of the main rule set that skips filtering (`nat pass`, `rdr pass`, `binat pass`), if any.
    package static func translationPass(_ text: String) -> String? {
        text.split(separator: "\n").first { line in
            let words = words(line)
            return ["nat", "rdr", "binat"].contains(words.first ?? "") && words.contains("pass")
        }.map(String.init)
    }

    /// Reads the main rule sets and the anchors the main rules call first. `run` is a pfctl call; a failed read of an
    /// anchor is noted for the diagnostics and never throws, a failed read of the main rule sets throws.
    package static func inspect(
        mainRules: String, run: (_ arguments: [String]) async throws -> PFCommandResult,
    ) async throws -> Finding {
        var finding = Finding()
        let main = scanMain(mainRules)
        finding.passes = main.passes
        finding.rule = main.rule.map { "main rule set: \($0)" }
        let translation = try await run(["-s", "nat"])
        guard translation.status == 0 else { throw DaemonFailure.pfVerification }
        if !finding.passes, let line = translationPass(translation.stdout) {
            finding.passes = true; finding.rule = "main translation rules: \(line)"
        }
        var read = 0
        for name in main.anchors where !finding.passes {
            await walk(name, depth: 1, read: &read, finding: &finding, run: run)
        }
        return finding
    }

    private static func walk(
        _ name: String, depth: Int, read: inout Int, finding: inout Finding,
        run: (_ arguments: [String]) async throws -> PFCommandResult,
    ) async {
        guard !finding.passes else { return }
        guard depth <= maxDepth, read < maxAnchors else {
            finding.notes.append("\(name): could not inspect (limit of \(maxDepth) levels and \(maxAnchors) anchors)"); return
        }
        if name.hasSuffix("/*") {
            // A wildcard calls the anchors below the name, not the name's own rules.
            let base = String(name.dropLast(2))
            read += 1
            guard let listing = try? await run(["-a", base, "-s", "Anchors"]), listing.status == 0 else {
                finding.notes.append("\(name): could not inspect (listing unreadable)"); return
            }
            for child in listing.stdout.split(separator: "\n").map({ $0.trimmingCharacters(in: .whitespaces) })
                where !child.isEmpty && !isSystemAnchor(child) && child != base
            {
                await walk(child, depth: depth + 1, read: &read, finding: &finding, run: run)
            }
            return
        }
        read += 1
        finding.walked.append(name)
        guard let rules = try? await run(["-a", name, "-sr"]), rules.status == 0 else {
            finding.notes.append("\(name): could not inspect (rules unreadable)"); return
        }
        let held = PFSiblingAnchors.holdsPass(rules.stdout)
        if held.pass || held.quick {
            finding.passes = true
            finding.rule = "anchor \(name) holds " + (held.pass ? "a pass rule" : "a quick rule"); return
        }
        for line in rules.stdout.split(separator: "\n") {
            if let child = anchorName(words(line)), !isSystemAnchor(child) {
                await walk(
                    child.hasPrefix(name + "/") ? child : name + "/" + child,
                    depth: depth + 1,
                    read: &read,
                    finding: &finding,
                    run: run,
                )
            }
        }
    }

    /// The diagnostics lines: the rule that passes, the anchors the walk read, and what it could not read.
    package static func report(_ finding: Finding) -> String {
        var lines = ["# earlier rules (before com.apple/*): " + (finding.rule.map { "passes: \($0)" } ?? "nothing passes")]
        lines.append("# earlier rules, anchors walked: " + (finding.walked.isEmpty ? "none" : finding.walked.joined(separator: ", ")))
        lines += finding.notes.map { "# earlier rules, could not inspect: \($0)" }
        return lines.joined(separator: "\n") + "\n"
    }

    /// Reads the main rule sets through `run` (a pfctl call) and reports what `inspect` finds. Never throws: an unreadable main
    /// rule set is named in the report, and the export goes on.
    package static func collect(run: (_ arguments: [String]) async throws -> PFCommandResult) async -> String {
        guard let main = try? await run(["-s", "rules"]), main.status == 0 else {
            return "# earlier rules: could not inspect (main rule set unreadable)\n"
        }
        guard PacketFilterReadback.stockAnchorPresent(main.stdout) else {
            return "# earlier rules: could not inspect (the main rule set no longer calls com.apple/*)\n"
        }
        guard let finding = try? await inspect(mainRules: main.stdout, run: run) else {
            return "# earlier rules: could not inspect (main translation rules unreadable)\n"
        }
        return report(finding)
    }
}
