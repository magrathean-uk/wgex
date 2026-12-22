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
        /// Diagnostics only: what the walk could not inspect.
        package var notes: [String] = []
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
    package static func scanMain(_ text: String) -> (passes: Bool, anchors: [String]) {
        var passes = false
        var anchors: [String] = []
        for line in text.split(separator: "\n") {
            let words = words(line)
            guard let first = words.first else { continue }
            if let name = anchorName(words) {
                if name == "com.apple/*" { break }
                if isSystemAnchor(name) { continue }
                anchors.append(name)
                passes = passes || words.contains("quick")
            } else if first == "pass" || (["block", "match"].contains(first) && words.contains("quick")) {
                passes = true
            }
        }
        return (passes, anchors)
    }

    /// A translation rule of the main rule set that skips filtering (`nat pass`, `rdr pass`, `binat pass`).
    package static func translationPass(_ text: String) -> Bool {
        text.split(separator: "\n").contains { line in
            let words = words(line)
            return ["nat", "rdr", "binat"].contains(words.first ?? "") && words.contains("pass")
        }
    }

    /// Reads the main rule sets and the anchors the main rules call first. `run` is a pfctl call; a failed read of an
    /// anchor is noted for the diagnostics and never throws, a failed read of the main rule sets throws.
    package static func inspect(
        mainRules: String, run: (_ arguments: [String]) async throws -> PFCommandResult,
    ) async throws -> Finding {
        var finding = Finding()
        let main = scanMain(mainRules)
        finding.passes = main.passes
        let translation = try await run(["-s", "nat"])
        guard translation.status == 0 else { throw DaemonFailure.pfVerification }
        finding.passes = finding.passes || translationPass(translation.stdout)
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
        guard let rules = try? await run(["-a", name, "-sr"]), rules.status == 0 else {
            finding.notes.append("\(name): could not inspect (rules unreadable)"); return
        }
        let held = PFSiblingAnchors.holdsPass(rules.stdout)
        if held.pass || held.quick {
            finding.passes = true; return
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

    /// The diagnostics lines for what the walk could not read.
    package static func report(_ finding: Finding) -> String {
        finding.notes.isEmpty ? "" : finding.notes.map { "# main rule set, anchors called before com.apple/*: \($0)\n" }.joined()
    }
}
