// SPDX-License-Identifier: MIT
import CryptoKit
import Foundation

/// Which wg-quick hook directive a line came from.
public enum HookPhase: String, Codable, Sendable, Hashable, CaseIterable {
    case preUp, postUp, preDown, postDown

    package init?(key: String) {
        switch key.lowercased() {
        case "preup": self = .preUp
        case "postup": self = .postUp
        case "predown": self = .preDown
        case "postdown": self = .postDown
        default: return nil
        }
    }

    /// The directive name as wg-quick spells it.
    public var directive: String {
        switch self {
        case .preUp: "PreUp"
        case .postUp: "PostUp"
        case .preDown: "PreDown"
        case .postDown: "PostDown"
        }
    }

    /// Whether the line runs when the tunnel stops.
    package var isStop: Bool {
        self == .preDown || self == .postDown
    }
}

/// What WGEX can do with a hook line. Hooks are never executed by the importer.
public enum HookCategory: String, Codable, Sendable, Hashable {
    /// The line only sets DNS or routes; a native setting does the same job.
    case convertible
    /// Nothing in WGEX replaces this line.
    case notConvertible
    /// The line uses a Linux-only tool and would fail on macOS.
    case linuxOnly
}

/// A native setting that replaces what a hook line did. Values are validated and canonical, never raw hook text.
public enum NativeSettingProposal: Codable, Sendable, Hashable {
    case dnsServers([String])
    case searchDomains([String])
    /// A CIDR to add to the peer `AllowedIPs`.
    case route(String)

    /// Plain-English description for diagnostics.
    public var summary: String {
        switch self {
        case let .dnsServers(servers): "set DNS to \(servers.joined(separator: ", "))"
        case let .searchDomains(domains): "add search domains \(domains.joined(separator: ", "))"
        case let .route(cidr): "add \(cidr) to AllowedIPs"
        }
    }
}

/// The classification of one hook line.
public struct HookClassification: Codable, Sendable, Hashable {
    public var category: HookCategory
    /// Native settings that replace the line. Empty for non-convertible lines and for pure clean-up lines.
    public var proposals: [NativeSettingProposal]
    /// The Linux-only tool that was recognised, for `.linuxOnly`.
    public var tool: String?

    public init(category: HookCategory, proposals: [NativeSettingProposal] = [], tool: String? = nil) {
        self.category = category; self.proposals = proposals; self.tool = tool
    }
}

/// One retained hook line. The text is kept verbatim so a later, explicit "run anyway" feature can use it;
/// nothing in the parser, store or model executes it.
public struct HookLine: Codable, Sendable, Hashable {
    public var phase: HookPhase
    /// The directive value with surrounding whitespace and any trailing comment removed. Empty when `retained` is false.
    public var text: String
    /// False when the text held key-shaped material and was therefore not stored.
    public var retained: Bool
    public var line: Int?
    public var classification: HookClassification

    public init(phase: HookPhase, text: String, retained: Bool = true, line: Int? = nil, classification: HookClassification) {
        self.phase = phase; self.text = text; self.retained = retained; self.line = line; self.classification = classification
    }

    /// Lowercase hex SHA-256 of the phase and text, with length framing so lines cannot be re-split.
    public var textHash: String {
        HookLine.hex(SHA256.hash(data: HookLine.frame(phase, text)))
    }

    fileprivate static func frame(_ phase: HookPhase, _ text: String) -> Data {
        Data("\(phase.rawValue):\(text.utf8.count):\(text)\n".utf8)
    }

    fileprivate static func hex(_ digest: SHA256.Digest) -> String {
        digest.map { String(format: "%02x", $0) }.joined()
    }
}

public extension HookLine {
    /// True when the text holds a control character (NUL, CR, LF and the rest of Cc, but not a plain tab) or a Unicode format
    /// character (bidi overrides, zero-width characters) or a line or paragraph separator (U+2028, U+2029): the class the `.conf` parser
    /// rejects in any file. A hook is one
    /// line that root will run and the user must be able to read in full, so such text is never consentable.
    var hasUnsafeCharacters: Bool {
        text.unicodeScalars.contains { scalar in
            let category = scalar.properties.generalCategory
            return (category == .control && scalar != "\t") || category == .format
                || category == .lineSeparator || category == .paragraphSeparator
        }
    }

    /// Stable pin for "run hooks" consent: a SHA-256 over every retained hook in phase order (file order within a phase).
    /// Nil when no hook is retained. The app, the daemon's consent record and the runner all use this one function, so
    /// a hook text that differs by one byte has a different pin.
    static func consentHash(of hooks: [HookLine]) -> String? {
        let kept = HookPhase.allCases.flatMap { phase in hooks.filter { $0.phase == phase && $0.retained } }
        guard !kept.isEmpty else { return nil }
        var hasher = SHA256()
        for hook in kept {
            hasher.update(data: frame(hook.phase, hook.text))
        }
        return hex(hasher.finalize())
    }
}

public extension TunnelProfile {
    /// The consent pin of this profile's retained hooks (``HookLine/consentHash(of:)``). Consent is asked once per tunnel
    /// and again when this value changes.
    var hooksConsentHash: String? {
        HookLine.consentHash(of: hooks)
    }
}

// MARK: - Classifier

/// Classifies one hook line without running it.
public enum HookClassifier {
    private static let linuxTools: Set<String> = [
        "iptables", "ip6tables", "iptables-restore", "ip6tables-restore", "iptables-save", "nft", "ipset", "ebtables",
        "ip", "resolvconf", "resolvectl", "systemd-resolve", "sysctl", "tc", "conntrack", "modprobe", "systemctl",
        "ufw", "firewall-cmd", "brctl", "wg-quick",
    ]
    private static let wgLinuxSubcommands: Set<String> = ["set", "setconf", "addconf", "syncconf"]

    /// A longer line is no DNS or route command; it is kept and shown, and only its start is read, for a Linux-only tool.
    private static let maximumClassifiedBytes = 4096

    /// `phase` decides what a line means: when the tunnel stops, a DNS or route line only cleans up; when it starts, a deletion
    /// changes what the tunnel carries.
    public static func classify(_ text: String, phase: HookPhase = .postUp) -> HookClassification {
        guard text.utf8.count <= maximumClassifiedBytes else {
            let start = String(decoding: text.utf8.prefix(maximumClassifiedBytes), as: UTF8.self)
            let tool = linuxTool(in: start, isCut: true)
            return HookClassification(category: tool == nil ? .notConvertible : .linuxOnly, tool: tool)
        }
        if let groups = parse(text) {
            var proposals: [NativeSettingProposal] = []
            var all = true
            for group in groups {
                if let found = convert(group, phase: phase) { proposals += found } else { all = false; break }
            }
            if all, !groups.isEmpty { return HookClassification(category: .convertible, proposals: proposals) }
        }
        if let tool = linuxTool(in: text) {
            return HookClassification(category: .linuxOnly, tool: tool)
        }
        return HookClassification(category: .notConvertible)
    }

    // MARK: Shell splitting

    /// Groups separated by `;` or `&&`; each group is a pipeline of pieces. Returns nil for any shell feature
    /// that cannot be translated (substitution, redirection, variables, globbing, `||`, background `&`).
    private static func parse(_ text: String) -> [[String]]? {
        var groups: [[String]] = [[]]
        var piece = ""
        var quote: Character?
        let chars = Array(text)
        var index = 0
        func endPiece() { groups[groups.count - 1].append(piece); piece = "" }
        while index < chars.count {
            let c = chars[index]
            if let open = quote {
                guard consumeQuoted(c, open: open, next: chars.dropFirst(index + 1).first, quote: &quote, piece: &piece) else {
                    return nil
                }
                index += 1; continue
            }
            switch c {
            case "'", "\"": quote = c; piece.append(c)
            case "\\", "`", "$", ">", "<", "(", ")", "{", "}", "*", "?", "!": return nil
            case ";": endPiece(); groups.append([])
            case "&", "|":
                guard isSupportedOperator(c, next: chars.dropFirst(index + 1).first) else { return nil }
                if c == "&" { index += 1; endPiece(); groups.append([]) } else { endPiece() }
            default: piece.append(c)
            }
            index += 1
        }
        endPiece()
        return quote == nil ? withoutEmptyGroups(groups) : nil
    }

    /// Groups that hold only blank pieces are dropped; a blank piece inside a kept group (`a | | b`) is not translatable.
    private static func withoutEmptyGroups(_ groups: [[String]]) -> [[String]]? {
        let isBlank = { (piece: String) in piece.trimmingCharacters(in: .whitespaces).isEmpty }
        let result = groups.filter { !$0.allSatisfy(isBlank) }
        guard result.allSatisfy({ !$0.contains(where: isBlank) }) else { return nil }
        return result
    }

    /// `&&` (and a single `|`) are translatable; a lone `&` (background) and `||` are not.
    private static func isSupportedOperator(_ c: Character, next: Character?) -> Bool {
        c == "&" ? next == "&" : next != "|"
    }

    /// Takes one character inside quotes; false when the shell would expand it.
    private static func consumeQuoted(
        _ c: Character, open: Character, next: Character?, quote: inout Character?, piece: inout String,
    ) -> Bool {
        if expandsInsideDoubleQuotes(open, c, next: next) { return false }
        if c == open { quote = nil }
        piece.append(c)
        return true
    }

    /// Inside double quotes the shell still expands `$`, backticks and backslash escapes (other than the literal `\n` text).
    private static func expandsInsideDoubleQuotes(_ open: Character, _ c: Character, next: Character?) -> Bool {
        open == "\"" && (c == "$" || c == "`" || c == "\\" && next != "n")
    }

    /// `isCut`: the piece ends where a long line was cut, perhaps inside quotes, so only the words before the last are whole.
    private static func words(_ piece: String, isCut: Bool = false) -> [String]? {
        var result: [String] = []
        var current = ""
        var started = false
        var quote: Character?
        for c in piece {
            if let open = quote {
                if c == open { quote = nil } else { current.append(c) }
            } else if c == "'" || c == "\"" {
                quote = c; started = true
            } else if c == " " || c == "\t" {
                if started || !current.isEmpty { result.append(current) }
                current = ""; started = false
            } else {
                current.append(c)
            }
        }
        if quote != nil { return isCut ? result : nil }
        if !isCut, started || !current.isEmpty { result.append(current) }
        return result
    }

    private static func command(_ piece: String) -> (tool: String, args: [String])? {
        guard let parts = words(piece)?.drop(while: { $0 == "sudo" || $0 == "env" }), let first = parts.first else { return nil }
        return (String(first.split(separator: "/").last ?? Substring(first)), Array(parts.dropFirst()))
    }

    // MARK: Conversion

    /// Proposals for one pipeline in its phase, or nil when it is not convertible. WGEX removes its own settings when the tunnel
    /// stops, so there a line proposes nothing; a deletion when it starts has no native setting.
    private static func convert(_ pipeline: [String], phase: HookPhase) -> [NativeSettingProposal]? {
        guard let found = convert(pipeline) else { return nil }
        if phase.isStop { return [] }
        return found.isEmpty ? nil : found
    }

    /// Proposals for one pipeline, or nil when it is not convertible. Empty proposals mean pure clean-up.
    private static func convert(_ pipeline: [String]) -> [NativeSettingProposal]? {
        if pipeline.count == 2 { return convertEchoToResolvconf(pipeline[0], pipeline[1]) }
        guard pipeline.count == 1, let (tool, args) = command(pipeline[0]) else { return nil }
        switch tool {
        case "resolvectl", "systemd-resolve": return convertResolvectl(args)
        case "resolvconf": return args.first == "-d" ? [] : nil
        case "networksetup": return convertNetworksetup(args)
        case "ip": return convertIPRoute(args)
        case "route": return convertRoute(args)
        default: return nil
        }
    }

    private static func dnsProposal(_ values: [String]) -> NativeSettingProposal? {
        guard !values.isEmpty else { return nil }
        var servers: [String] = []
        for value in values {
            guard let server = try? DNSServer(value) else { return nil }
            servers.append(server.stringRepresentation)
        }
        return .dnsServers(servers)
    }

    private static func domainProposal(_ values: [String]) -> NativeSettingProposal? {
        let domains = values.filter { !$0.hasPrefix("~") }
        guard !domains.isEmpty, domains.allSatisfy(PublicFieldSafety.isSearchDomain) else { return nil }
        return .searchDomains(domains.map { $0.lowercased() })
    }

    private static func convertEchoToResolvconf(_ left: String, _ right: String) -> [NativeSettingProposal]? {
        guard let echo = command(left), echo.tool == "echo" || echo.tool == "printf",
              let sink = command(right), sink.tool == "resolvconf", sink.args.first == "-a" else { return nil }
        let body = echo.args.filter { $0 != "-e" && $0 != "-n" }.joined(separator: " ")
        var servers: [String] = []
        var domains: [String] = []
        for rawLine in body.replacingOccurrences(of: "\\n", with: "\n").split(separator: "\n") {
            let parts = rawLine.split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
            switch parts.first {
            case "nameserver" where parts.count == 2: servers.append(parts[1])
            case "search" where parts.count > 1: domains += parts.dropFirst()
            default: return nil
            }
        }
        var result: [NativeSettingProposal] = []
        if !servers.isEmpty { guard let proposal = dnsProposal(servers) else { return nil }; result.append(proposal) }
        if !domains.isEmpty { guard let proposal = domainProposal(domains) else { return nil }; result.append(proposal) }
        return result.isEmpty ? nil : result
    }

    private static func convertResolvectl(_ args: [String]) -> [NativeSettingProposal]? {
        if args.first == "revert" { return [] }
        if args.first == "dns", args.count >= 3 { return dnsProposal(Array(args.dropFirst(2))).map { [$0] } }
        if args.first == "domain", args.count >= 3 { return domainProposal(Array(args.dropFirst(2))).map { [$0] } }
        return nil
    }

    private static func convertNetworksetup(_ args: [String]) -> [NativeSettingProposal]? {
        guard args.count >= 3 else { return nil }
        let values = Array(args.dropFirst(2))
        if values.count == 1, values[0].lowercased() == "empty",
           args[0] == "-setdnsservers" || args[0] == "-setsearchdomains" { return [] }
        switch args[0] {
        case "-setdnsservers": return dnsProposal(values).map { [$0] }
        case "-setsearchdomains": return domainProposal(values).map { [$0] }
        default: return nil
        }
    }

    private static func routeTarget(_ value: String, ipv6: Bool) -> String? {
        if value == "default" { return ipv6 ? "::/0" : "0.0.0.0/0" }
        guard let range = try? IPAddressRange(value) else { return nil }
        return range.stringRepresentation
    }

    private static func convertIPRoute(_ args: [String]) -> [NativeSettingProposal]? {
        var rest = args[...]
        var ipv6 = false
        while let first = rest.first, first.hasPrefix("-") {
            if first == "-6" { ipv6 = true }
            guard ["-4", "-6", "-d", "-detail"].contains(first) else { return nil }
            rest = rest.dropFirst()
        }
        guard let object = rest.first, object == "route" || object == "r" else { return nil }
        rest = rest.dropFirst()
        guard let verb = rest.first else { return nil }
        rest = rest.dropFirst()
        if ["del", "delete"].contains(verb) { return [] }
        guard ["add", "replace", "append"].contains(verb), let target = rest.first,
              let cidr = routeTarget(target, ipv6: ipv6) else { return nil }
        let tail = Array(rest.dropFirst())
        guard tail == ["dev", "%i"] || (tail.count == 4 && tail[0 ... 1] == ["dev", "%i"] && tail[2] == "metric"
            && UInt32(tail[3]) != nil) else { return nil }
        return [.route(cidr)]
    }

    private static func convertRoute(_ args: [String]) -> [NativeSettingProposal]? {
        var rest = args[...]
        var ipv6 = false
        while let first = rest.first, ["-n", "-q"].contains(first) {
            rest = rest.dropFirst()
        }
        guard let verb = rest.first else { return nil }
        rest = rest.dropFirst()
        if ["delete", "del"].contains(verb) { return [] }
        guard verb == "add" else { return nil }
        while let first = rest.first, ["-net", "-inet", "-inet6"].contains(first) {
            if first == "-inet6" { ipv6 = true }
            rest = rest.dropFirst()
        }
        guard let target = rest.first, let cidr = routeTarget(target, ipv6: ipv6) else { return nil }
        let tail = Array(rest.dropFirst())
        guard tail == ["-interface", "%i"] || tail == ["dev", "%i"] else { return nil }
        return [.route(cidr)]
    }

    // MARK: Tools

    /// Looks at the first word of every command-like chunk, however the line is built. `isCut`: `text` is only the start of a line.
    private static func linuxTool(in text: String, isCut: Bool = false) -> String? {
        for (tool, args) in commands(in: text, isCut: isCut) {
            if linuxTools.contains(tool) { return tool }
            if tool == "wg", let sub = args.first, wgLinuxSubcommands.contains(sub) { return "wg set" }
        }
        return nil
    }

    /// The name of every tool a line calls, as far as that can be read without a shell.
    package static func tools(in text: String) -> Set<String> {
        Set(commands(in: text).map(\.tool))
    }

    private static func commands(in text: String, isCut: Bool = false) -> [(tool: String, args: [String])] {
        let separators: Set<Character> = [";", "&", "|", "(", ")", "`", "{", "}", "\n"]
        return text.split(whereSeparator: { separators.contains($0) }).compactMap { chunk in
            let piece = String(chunk).replacingOccurrences(of: "$(", with: " ")
            guard let all = words(piece, isCut: isCut && chunk.endIndex == text.endIndex) else { return nil }
            let parts = all.drop { ["sudo", "env", "exec", "nohup"].contains($0) }
            guard let first = parts.first else { return nil }
            return (String(first.split(separator: "/").last ?? Substring(first)), Array(parts.dropFirst()))
        }
    }
}
