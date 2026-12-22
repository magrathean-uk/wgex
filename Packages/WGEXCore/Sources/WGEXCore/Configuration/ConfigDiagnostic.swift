// SPDX-License-Identifier: MIT

public struct ConfigDiagnostic: Sendable, Hashable, Codable {
    public enum Severity: String, Codable, Sendable, Hashable { case error, warning }
    public enum Code: String, Codable, Sendable, Hashable, CaseIterable {
        case unsupportedSetting, invalidDNS, invalidKeepalive
        case unknownKey, ignoredHook, amneziaField, duplicateKey, duplicatePeer, invalidCIDR
        case invalidKey, invalidEndpoint, invalidPort, invalidMTU, limitExceeded, controlCharacter, dnsOutsideAllowedIPs
        case noAddresses, noPeers, ipv6PolicyRequired, keyInUseElsewhere, carrierRequiresSinglePeer, keepaliveClampedByCarrier
        case exclusionPortEphemeral, missingDNS, noAllowedIPs
        case unusualMTU, adjustedMTU, ipv6BlockedIPv4Only, unreadableComment, notUTF8Text, exclusionsInComment
    }

    /// A non-standard WireGuard variant that is refused.
    public enum Variant: String, Codable, Sendable, Hashable {
        case amneziaWG
        public var displayName: String {
            switch self { case .amneziaWG: "AmneziaWG" }
        }
    }

    /// What happened to a hook line's text on import.
    public enum HookOutcome: String, Codable, Sendable, Hashable {
        /// Stored verbatim in `TunnelProfile.hooks`; never run.
        case retained
        /// Not stored: the value contained key-shaped material.
        case removedKeyMaterial
        /// Not stored: the directive had no command.
        case removedEmpty
    }

    public var severity: Severity
    public var code: Code
    public var line: Int?
    public var message: String
    /// Set for `.ignoredHook` diagnostics: how the line was classified and what native setting could replace it.
    public var hook: HookClassification?
    /// Set for `.ignoredHook` diagnostics: whether the line's text was stored. Nil reads as retained.
    public var hookOutcome: HookOutcome?
    /// False only for a hook line whose text was not stored (key material or empty).
    public var hookRetained: Bool { hookOutcome == nil || hookOutcome == .retained }
    /// Set when the file is refused because it belongs to a non-standard variant.
    public var variant: Variant?

    public init(
        severity: Severity, code: Code, line: Int? = nil, message: String? = nil,
        hook: HookClassification? = nil, hookOutcome: HookOutcome? = nil, variant: Variant? = nil,
    ) {
        self.severity = severity; self.code = code; self.line = line
        self.message = message ?? UserStrings.diagnostic(code)
        self.hook = hook; self.hookOutcome = hookOutcome; self.variant = variant
    }
}

/// Parser resource bounds. Callers may tighten, never raise, the canonical caps.
public struct ParseLimits: Sendable, Hashable {
    public static let `default` = ParseLimits()
    public let maximumBytes: Int
    public let maximumLines: Int
    public let maximumPeers: Int
    public let maximumAllowedIPs: Int
    public let maximumDNS: Int
    public let maximumAddresses: Int
    public let maximumNameCharacters: Int

    public init() {
        maximumBytes = 256 * 1024; maximumLines = 4096; maximumPeers = 1024
        maximumAllowedIPs = 4096; maximumDNS = 64; maximumAddresses = 256; maximumNameCharacters = 128
    }

    public init(
        maximumBytes: Int, maximumLines: Int, maximumPeers: Int, maximumAllowedIPs: Int,
        maximumDNS: Int, maximumNameCharacters: Int, maximumAddresses: Int = 256,
    ) throws(ConfigurationError) {
        guard (1 ... 256 * 1024).contains(maximumBytes), (1 ... 4096).contains(maximumLines),
              (1 ... 1024).contains(maximumPeers), (1 ... 4096).contains(maximumAllowedIPs),
              (1 ... 64).contains(maximumDNS), (1 ... 128).contains(maximumNameCharacters),
              (1 ... 256).contains(maximumAddresses)
        else { throw .invalidLimits }
        self.maximumBytes = maximumBytes; self.maximumLines = maximumLines; self.maximumPeers = maximumPeers
        self.maximumAllowedIPs = maximumAllowedIPs; self.maximumDNS = maximumDNS; self.maximumNameCharacters = maximumNameCharacters
        self.maximumAddresses = maximumAddresses
    }
}
