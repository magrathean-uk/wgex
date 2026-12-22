// SPDX-License-Identifier: MIT

import Foundation
import WGEXCore
import WGEXDaemonProtocol

/// Conservative parsing: unknown tokens, rules, changed ordering and missing counters fail closed.
public enum PacketFilterReadback {
    /// Filter read-back (`-sr`) against the rendered text's filter section.
    public static func matches(_ actual: String, rendered: String) -> Bool {
        canonical(actual) == canonicalFilter(rendered)
    }

    /// Translation read-back (`-sn`) against the rendered text's nat section; an empty section expects an empty ruleset.
    public static func matchesNAT(_ actual: String, rendered: String) -> Bool {
        canonical(actual) == canonicalNAT(rendered)
    }

    /// The filter section only: what `-sr` and `-vsr` print, and what the canary measurement compares.
    package static func canonicalFilter(_ text: String) -> [String] {
        canonical(text).filter { !isNAT($0) }
    }

    package static func canonicalNAT(_ text: String) -> [String] {
        canonical(text).filter(isNAT)
    }

    /// The rendered nat section's lines, verbatim; equal sections need no state kill.
    package static func natSection(_ text: String) -> [Substring] {
        text.split(separator: "\n").filter { isNAT(String($0)) }
    }

    /// State lines naming one of the hosts as `host:port`, `host[port]` or the bare host, inside or outside parentheses.
    package static func stateLines(_ text: String, naming hosts: [String]) -> [Substring] {
        text.split(separator: "\n").filter { line in
            line.split(whereSeparator: { $0.isWhitespace || $0 == "(" || $0 == ")" || $0 == "," }).contains { token in
                hosts.contains { token == $0 || token.hasPrefix($0 + ":") || token.hasPrefix($0 + "[") }
            }
        }
    }

    /// NAT state lines naming one of the hosts (M08-T18 R4): translated (pfctl prints a translated state's other address
    /// in parentheses) or bound to a translating interface. An untranslated tunnel state also has the tunnel address as
    /// its source, but it is not a NAT state, and a disconnect leaves inbound ones that `-k` does not kill.
    package static func natStateLines(_ text: String, naming hosts: [String], interfaces: [String]) -> [Substring] {
        stateLines(text, naming: hosts).filter { line in
            line.contains("(") || line.split(whereSeparator: \.isWhitespace).first.map { interfaces.contains(String($0)) } == true
        }
    }

    private static func isNAT(_ line: String) -> Bool {
        line.hasPrefix("nat ")
    }

    package static func canonical(_ text: String) -> [String] {
        text.split(separator: "\n").compactMap { line -> String? in
            var value = line.trimmingCharacters(in: .whitespaces)
            if value.hasPrefix("table <wgex_"), value.contains("> const { "), value.hasSuffix(" }") {
                return nil
            }
            if value.hasSuffix("]"), value.hasPrefix("[ Evaluations:") || value.hasPrefix("[ Inserted:") {
                return nil
            }
            if value.hasPrefix("@"), let space = value.firstIndex(of: " ") {
                value = String(value[value.index(after: space)...])
            }
            value = value.replacingOccurrences(of: "from any to any", with: "all")
            value = value.replacingOccurrences(of: "port = ", with: "port ")
            value = value.replacingOccurrences(of: "user = ", with: "user ")
                .replacingOccurrences(of: "group = ", with: "group ")
            value = value.replacingOccurrences(of: "user root", with: "user 0")
            value = value.replacingOccurrences(of: "proto ipv6-icmp", with: "proto icmp6")
            // PF prints host masks without /32 or /128; neither changes the host selector.
            value = value.split(whereSeparator: \.isWhitespace).map { token in
                let token = Self.canonicalCIDR(String(token))
                if token.contains(":"), token.hasSuffix("/128") {
                    return String(token.dropLast(4))
                }
                if token.contains("."), !token.contains(":"), token.hasSuffix("/32") {
                    return String(token.dropLast(3))
                }
                return String(token)
            }.joined(separator: " ")
            for (name, number) in [
                // MLD (S6): pfctl may print either historic name of types 130-132; type 143 has none and prints numerically.
                ("groupqry", "130"), ("listqry", "130"), ("grouprep", "131"), ("listenrep", "131"),
                ("groupterm", "132"), ("listendone", "132"),
                ("routersol", "133"),
                ("routeradv", "134"),
                ("neighbrsol", "135"),
                ("neighbradv", "136"),
                ("toobig", "2"),
                ("unreach", "3"),
            ] {
                value = value.replacingOccurrences(of: "icmp6-type \(name)", with: "icmp6-type \(number)")
                value = value.replacingOccurrences(of: "icmp-type \(name)", with: "icmp-type \(number)")
            }
            value = value.replacingOccurrences(of: "code needfrag", with: "code 4")
            return Self.tagsLast(value.split(whereSeparator: \.isWhitespace).map(String.init)).joined(separator: " ")
        }.filter { !$0.isEmpty }
    }

    /// pfctl prints `keep state (if-bound) tagged X` for a rule written `tagged X keep state (if-bound)`; the tag
    /// options move to the end on both sides, keeping their own order.
    private static func tagsLast(_ words: [String]) -> [String] {
        var rest: [String] = [], tags: [String] = []
        var index = 0
        while index < words.count {
            if ["tag", "tagged"].contains(words[index]), index + 1 < words.count, words.first != "nat" {
                tags += words[index ... index + 1]; index += 2
            } else {
                rest.append(words[index]); index += 1
            }
        }
        return rest + tags
    }

    private static func canonicalCIDR(_ token: String) -> String {
        guard token.contains("/"), let range = try? IPAddressRange(token) else { return token }
        return range.network.stringRepresentation
    }

    public static func token(_ output: String) throws -> String {
        // `pfctl -E` prints "Token: N" up to macOS 15 and "Token : N" on macOS 26 (lab guest, 26 Oct 2026).
        let tokens = output.split(separator: "\n").compactMap { line -> String? in
            let words = line.replacingOccurrences(of: ":", with: " : ").split(whereSeparator: \.isWhitespace)
            guard words.count == 3, words[0] == "Token", words[1] == ":", validToken(String(words[2])) else { return nil }
            return String(words[2])
        }
        guard tokens.count == 1, let token = tokens.first else { throw DaemonFailure.pfToken }
        return token
    }

    public static func validToken(_ token: String) -> Bool {
        !token.isEmpty && token.utf8.allSatisfy { (48 ... 57).contains($0) } && UInt64(token) != nil
    }

    /// A macOS reference row. Ownership compensation requires both PID and process name.
    public struct Reference: Sendable, Equatable {
        /// Child PID recorded by the kernel.
        public let pid: Int32
        /// Kernel process name; only pfctl is eligible for attempt compensation.
        public let process: String
        /// Numeric enable reference.
        public let token: String
        /// Reference age in seconds when the kernel prints an elapsed timestamp.
        public let age: TimeInterval?
        /// Absolute timestamp when the kernel prints epoch time instead.
        public let createdAt: Date?

        /// A rounded elapsed timestamp must describe a reference acquired after the write-ahead attempt.
        public func matchesAttempt(at: Date, now: Date, maximumDelay: TimeInterval = 10) -> Bool {
            guard let created = createdAt ?? age.map({ now.addingTimeInterval(-$0) }) else { return false }
            return maximumDelay > 0 && maximumDelay.isFinite && at <= now.addingTimeInterval(2)
                && created >= at.addingTimeInterval(-2) && created <= at.addingTimeInterval(maximumDelay + 2)
                && created <= now.addingTimeInterval(2)
        }
    }

    /// Parses recognised rows from the right; unrelated warnings and unknown layouts never abort recovery.
    public static func references(_ text: String) throws -> [Reference] {
        text.split(separator: "\n").compactMap { line in
            let words = line.split(whereSeparator: \.isWhitespace).map(String.init)
            guard words.count >= 4, let pid = Int32(words[0]), pid > 0 else { return nil }
            for index in stride(from: words.count - 2, through: 2, by: -1) where validToken(words[index]) {
                guard let stamp = referenceTimestamp(Array(words[(index + 1)...])) else { continue }
                return Reference(
                    pid: pid,
                    process: words[1 ..< index].joined(separator: " "),
                    token: words[index],
                    age: stamp.age,
                    createdAt: stamp.date,
                )
            }
            return nil
        }
    }

    private static func referenceTimestamp(_ words: [String]) -> (age: TimeInterval?, date: Date?)? {
        if words.count == 3, ["day", "days"].contains(words[1]), let days = Double(words[0]),
           let time = elapsedTime(words[2])
        {
            return (days * 86400 + time, nil)
        }
        if words.count == 1 {
            if let time = elapsedTime(words[0]) {
                return (time, nil)
            }
            if let age = Double(words[0]), age.isFinite, age >= 0 {
                return (age, nil)
            }
            if let date = ISO8601DateFormatter().date(from: words[0]) {
                return (nil, date)
            }
            // Unknown single-column timestamps still permit PID/name/token ownership checks,
            // but never authorise attempt compensation without a measurable age.
            return (nil, nil)
        }
        return nil
    }

    private static func elapsedTime(_ value: String) -> TimeInterval? {
        let parts = value.split(separator: ":").compactMap { Double($0) }
        guard parts.count == 3, parts.allSatisfy({ $0 >= 0 }), parts[1] < 60, parts[2] < 60 else { return nil }
        return parts[0] * 3600 + parts[1] * 60 + parts[2]
    }

    /// Compatibility parser for read-only consumers of legacy labelled output and current tables.
    public static func referenceTokens(_ text: String) -> Set<String> {
        if let rows = try? references(text), !rows.isEmpty {
            return Set(rows.map(\.token))
        }
        return Set(text.split(separator: "\n").compactMap { line in
            let words = line.replacingOccurrences(of: ":", with: " : ").split(whereSeparator: \.isWhitespace)
            guard let index = words.firstIndex(of: "Token"), index + 2 < words.count,
                  words[index + 1] == ":", validToken(String(words[index + 2])) else { return nil }
            return String(words[index + 2])
        })
    }

    /// The main ruleset's translation anchor (`pfctl -s nat`) that evaluates the daemon's nat ruleset.
    public static func natAnchorPresent(_ text: String) -> Bool {
        text.split(separator: "\n").contains { line in
            let words = line.split(whereSeparator: \.isWhitespace)
            return Array(words) == ["nat-anchor", "\"com.apple/*\""] || Array(words) == ["nat-anchor", "\"com.apple/*\"", "all"]
        }
    }

    public static func stockAnchorPresent(_ text: String) -> Bool {
        text.split(separator: "\n").contains { line in
            let words = line.split(whereSeparator: \.isWhitespace)
            return Array(words) == ["anchor", "\"com.apple/*\""] || Array(words) == ["anchor", "\"com.apple/*\"", "all"]
        }
    }

    /// Whether a filter rule of the main ruleset that pf evaluates before `anchor "com.apple/*"` passes traffic or is quick.
    /// pf stops at a quick rule and lets a pass through unless a later rule blocks it, so such a rule can let traffic leave
    /// before WGEX's anchor sees it: enforcement cannot be verified. Translation, scrub and table lines are not filter rules.
    public static func filterRuleBeforeStockAnchor(_ text: String) -> Bool {
        for line in text.split(separator: "\n") {
            var words = line.split(whereSeparator: \.isWhitespace).map(String.init)
            if words.first?.hasPrefix("@") == true { words.removeFirst() }
            guard let first = words.first else { continue }
            if first == "anchor", words.dropFirst().first == "\"com.apple/*\"" { return false }
            if first == "pass" || (["block", "match", "anchor"].contains(first) && words.contains("quick")) { return true }
        }
        return false
    }

    /// PF's per-rule Evaluations field, never the packet or byte counter.
    public static func canaryEvaluations(_ text: String) throws -> UInt64 {
        var found: UInt64?
        var isCanary = false
        for line in text.split(separator: "\n") {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.hasPrefix("@") || trimmed.hasPrefix("pass ") || trimmed.hasPrefix("block ") {
                isCanary = trimmed.contains("label \"\(PacketFilterRenderer.canaryLabel)\"")
            }
            if isCanary, let range = trimmed.range(of: "Evaluations:") {
                let tail = trimmed[range.upperBound...].split(whereSeparator: \.isWhitespace)
                guard found == nil, let first = tail.first, let count = UInt64(first) else { throw DaemonFailure.pfVerification }
                found = count
                isCanary = false
            }
        }
        guard let found else { throw DaemonFailure.pfVerification }
        return found
    }
}
