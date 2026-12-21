// SPDX-License-Identifier: MIT
import Foundation

/// Connection state words printed by `scutil --nc list` and `scutil --nc status`.
public enum NCConnectionState: Sendable, Hashable {
    case disconnected, connecting, connected, disconnecting, invalid
    /// A state word this parser does not know. Detectors treat it as possibly active.
    case unknown(String)

    public init(word: Substring) {
        switch word.lowercased() {
        case "disconnected": self = .disconnected
        case "connecting": self = .connecting
        case "connected": self = .connected
        case "disconnecting": self = .disconnecting
        case "invalid": self = .invalid
        default: self = .unknown(String(word))
        }
    }

    /// Connecting, connected, disconnecting and unknown words all count as "may be carrying traffic".
    public var mayBeActive: Bool {
        switch self {
        case .disconnected, .invalid: false
        case .connecting, .connected, .disconnecting, .unknown: true
        }
    }
}

/// On-demand state of one network service, from `scutil --nc show`.
public enum NCOnDemandState: Sendable, Hashable {
    /// `scutil --nc show` was not read, or it carried no on-demand key.
    case unknown
    case off
    /// The service re-connects by itself on network change.
    case armed
}

/// One entry of `scutil --nc list`.
public struct NCService: Sendable, Hashable {
    public enum Kind: Sendable, Hashable {
        /// A Network Extension VPN: `VPN (<app bundle id>) "<name>" [VPN:<provider bundle id>]`.
        case vpn
        /// Built-in IPSec or IKEv2 service.
        case ipsec
        /// PPP-family service (L2TP and similar).
        case ppp
        case other(String)
    }

    public var id: String
    public var name: String
    public var kind: Kind
    /// True when the line starts with `*` (enabled in the current set).
    public var isEnabled: Bool
    public var state: NCConnectionState
    /// The bundle id in parentheses after `VPN`: the app that owns the configuration.
    public var appBundleID: String?
    /// The id inside `[VPN:...]` on the list line. macOS 27.2 prints the app id here, not the extension id.
    public var listTag: String?
    /// `NEProviderBundleIdentifier` from `scutil --nc show`; nil until `applying(show:)` has read one.
    public var providerBundleID: String?
    public var onDemand: NCOnDemandState

    public init(
        id: String, name: String, kind: Kind, isEnabled: Bool, state: NCConnectionState,
        appBundleID: String? = nil, listTag: String? = nil, providerBundleID: String? = nil, onDemand: NCOnDemandState = .unknown,
    ) {
        self.id = id; self.name = name; self.kind = kind; self.isEnabled = isEnabled; self.state = state
        self.appBundleID = appBundleID; self.listTag = listTag; self.providerBundleID = providerBundleID; self.onDemand = onDemand
    }
}

/// Result of parsing `scutil --nc list`.
public struct NCList: Sendable, Hashable {
    public var services: [NCService]
    /// Non-empty lines other than the header that matched no known shape. A non-zero count means the format may have
    /// changed; callers should not treat the list as complete evidence of "clear".
    public var unrecognisedLineCount: Int

    public init(services: [NCService], unrecognisedLineCount: Int = 0) {
        self.services = services; self.unrecognisedLineCount = unrecognisedLineCount
    }
}

/// Parser for the text of `scutil --nc list`, `--nc status <service>` and `--nc show <service>`.
///
/// Pure, total and tolerant: unknown lines are counted or skipped, never thrown on. Never run here: the caller runs
/// `/usr/sbin/scutil` (see docs/design/migration.md) and passes the output. Input is capped at `maximumInputBytes`.
public enum ScutilNCParser {
    public static let maximumInputBytes = 1 << 20

    public static func parseList(_ text: String) -> NCList {
        var services: [NCService] = []
        var unrecognised = 0
        for line in bounded(text).split(whereSeparator: \.isNewline) {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.isEmpty || trimmed.hasPrefix("Available network connection services") { continue }
            if let service = parseListLine(line) { services.append(service) } else { unrecognised += 1 }
        }
        return NCList(services: services, unrecognisedLineCount: unrecognised)
    }

    /// First non-empty line of `scutil --nc status <service>` is the state word.
    public static func parseStatus(_ text: String) -> NCConnectionState? {
        guard let first = bounded(text).split(whereSeparator: \.isNewline)
            .map({ $0.trimmingCharacters(in: .whitespaces) }).first(where: { !$0.isEmpty }),
            !first.contains(" "), !first.contains("<") else { return nil }
        return NCConnectionState(word: Substring(first))
    }

    /// Looks for an `OnDemandEnabled : <value>` line at any depth of `scutil --nc show <service>`.
    /// macOS 27.2 prints `TRUE`/`FALSE`; `1`/`0` (and `yes`/`no`) are accepted too. Any truthy value is `.armed`;
    /// otherwise a key whose values are all recognised falsy is `.off`. No key, or a value that is neither, is
    /// `.unknown`, so it can never read as "off".
    public static func parseOnDemand(show text: String) -> NCOnDemandState {
        var sawFalse = false, sawOther = false
        for (key, value) in keyValues(text) where key == "OnDemandEnabled" {
            switch value.lowercased() {
            case "1", "true", "yes": return .armed
            case "0", "false", "no": sawFalse = true
            default: sawOther = true
            }
        }
        return sawFalse && !sawOther ? .off : .unknown
    }

    /// `NEProviderBundleIdentifier` from `scutil --nc show <service>`, if present and non-empty.
    public static func parseProviderBundleID(show text: String) -> String? {
        for (key, value) in keyValues(text) where key == "NEProviderBundleIdentifier" && !value.isEmpty { return value }
        return nil
    }

    // MARK: Private

    private static func keyValues(_ text: String) -> [(key: String, value: String)] {
        bounded(text).split(whereSeparator: \.isNewline).compactMap { line in
            let parts = line.split(separator: ":", maxSplits: 1).map { $0.trimmingCharacters(in: .whitespaces) }
            return parts.count == 2 ? (parts[0], parts[1]) : nil
        }
    }

    private static func bounded(_ text: String) -> Substring {
        text.utf8.count <= maximumInputBytes ? text[...] : String(decoding: text.utf8.prefix(maximumInputBytes), as: UTF8.self)[...]
    }

    /// `* (Connected)      <UUID> VPN (com.example.app) "Name"      [VPN:com.example.app]` (name padded after the quote)
    private static func parseListLine(_ line: Substring) -> NCService? {
        var rest = line.drop(while: { $0 == " " })
        var enabled = false
        if rest.first == "*" { enabled = true; rest = rest.dropFirst().drop(while: { $0 == " " }) }
        guard rest.first == "(", let close = rest.firstIndex(of: ")") else { return nil }
        let state = NCConnectionState(word: rest[rest.index(after: rest.startIndex) ..< close])
        rest = rest[rest.index(after: close)...].drop(while: { $0 == " " || $0 == "\t" })
        guard let space = rest.firstIndex(where: { $0 == " " || $0 == "\t" }) else { return nil }
        let id = String(rest[..<space])
        guard isUUID(id) else { return nil }
        rest = rest[space...].drop(while: { $0 == " " || $0 == "\t" })
        guard let open = rest.firstIndex(of: "\""), let last = rest.lastIndex(of: "\""), open < last else { return nil }
        let typePart = rest[..<open].trimmingCharacters(in: .whitespaces)
        let name = String(rest[rest.index(after: open) ..< last])
        let tail = rest[rest.index(after: last)...].trimmingCharacters(in: .whitespaces)
        let (kind, app) = kindAndApp(typePart)
        return NCService(
            id: id, name: name, kind: kind, isEnabled: enabled, state: state,
            appBundleID: app, listTag: listTag(tail),
        )
    }

    /// The `[VPN:com.example.app]` tag at the end of a list line, when there is one.
    private static func listTag(_ tail: String) -> String? {
        guard tail.hasPrefix("["), tail.hasSuffix("]") else { return nil }
        let inner = tail.dropFirst().dropLast()
        return inner.hasPrefix("VPN:") ? nonEmpty(String(inner.dropFirst(4))) : nil
    }

    /// The service kind and the bundle id in `VPN (com.example.app)`.
    private static func kindAndApp(_ typePart: String) -> (NCService.Kind, String?) {
        let head = typePart.split(separator: " ", maxSplits: 1).first.map(String.init) ?? ""
        var app: String?
        if let open = typePart.firstIndex(of: "("), let close = typePart.lastIndex(of: ")"), open < close {
            app = nonEmpty(String(typePart[typePart.index(after: open) ..< close]))
        }
        let kind: NCService.Kind = switch head {
        case "VPN": .vpn
        case "IPSec": .ipsec
        case "PPP": .ppp
        default: .other(head)
        }
        return (kind, app)
    }

    private static func nonEmpty(_ value: String) -> String? { value.isEmpty ? nil : value }

    private static func isUUID(_ text: String) -> Bool { UUID(uuidString: text) != nil }
}

public extension NCService {
    /// Returns a copy with the state word from `--nc status` and the on-demand state and provider id from `--nc show` applied.
    func applying(status: String? = nil, show: String? = nil) -> NCService {
        var copy = self
        if let status, let state = ScutilNCParser.parseStatus(status) { copy.state = state }
        if let show {
            copy.onDemand = ScutilNCParser.parseOnDemand(show: show)
            copy.providerBundleID = ScutilNCParser.parseProviderBundleID(show: show)
        }
        return copy
    }
}
