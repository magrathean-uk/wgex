// SPDX-License-Identifier: MIT

public struct ProtectionPolicy: Codable, Sendable, Hashable {
    public var ios: IOSProtection // includeAllNetworks, excludeLocalNetworks, excludeCellularServices, excludeAPNs,
    // excludeDeviceCommunication (all explicit; applied on NEVPNProtocol)
    public var tv: TVProtection // enforceRoutes (true), allowLAN (true; excludedRoutes for LAN prefixes)
    public var dnsPolicy: DNSPolicy // .tunnelAll | .split([String]) | .systemDefault (warns)
    public var ipv6Policy: IPv6Policy // .tunnel | .blockOutside | .allowOutside (see `effectiveIPv6Policy`)
    /// Kill switch (owner decision 20 Dec 2026): off by default. On, traffic outside the tunnel is blocked while the tunnel
    /// is connecting, up or failed, and the local network is blocked too. macOS: pf; iPhone and iPad: `includeAllNetworks`
    /// with `excludeLocalNetworks` off. Apple TV cannot enforce it.
    public var killSwitch: Bool
    /// Always-on lockdown (advanced, off by default): no traffic at all unless this tunnel is up, across reboots. macOS: the
    /// daemon's persisted Lockdown; iPhone and iPad: `includeAllNetworks` and a connect-on-any-interface on-demand rule.
    public var alwaysOnLockdown: Bool

    public init(
        ios: IOSProtection = .defaults, tv: TVProtection = .defaults, dnsPolicy: DNSPolicy = .tunnelAll, ipv6Policy: IPv6Policy,
        killSwitch: Bool = false, alwaysOnLockdown: Bool = false,
    ) {
        self.ios = ios; self.tv = tv; self.dnsPolicy = dnsPolicy; self.ipv6Policy = ipv6Policy
        self.killSwitch = killSwitch; self.alwaysOnLockdown = alwaysOnLockdown
    }

    private enum CodingKeys: String, CodingKey { case ios, tv, dnsPolicy, ipv6Policy, killSwitch, alwaysOnLockdown }

    /// What a document written before the kill switch existed decodes to (lead decision, B3). The Mac build always blocked
    /// outside the tunnel, so an existing Mac profile keeps the kill switch ON and nothing changes for its user. iPhone,
    /// iPad and Apple TV never blocked (Force all traffic was off unless the user chose it), so there an absent key means
    /// off: a migration must not switch on `includeAllNetworks` and drop the local network behind the user's back. Only
    /// a new tunnel (import, create) starts with the kill switch off, through the initializer.
    public static var legacyKillSwitch: Bool {
        #if os(macOS)
            true
        #else
            false
        #endif
    }

    /// Documents written before the kill switch and lockdown options decode with the kill switch as `legacyKillSwitch`
    /// and lockdown off.
    public init(from decoder: any Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        ios = try values.decode(IOSProtection.self, forKey: .ios)
        tv = try values.decode(TVProtection.self, forKey: .tv)
        dnsPolicy = try values.decode(DNSPolicy.self, forKey: .dnsPolicy)
        ipv6Policy = try values.decode(IPv6Policy.self, forKey: .ipv6Policy)
        killSwitch = try values.decodeIfPresent(Bool.self, forKey: .killSwitch) ?? Self.legacyKillSwitch
        alwaysOnLockdown = try values.decodeIfPresent(Bool.self, forKey: .alwaysOnLockdown) ?? false
    }

    /// The kill switch is always written: an absent key means a pre-existing profile, which decodes as `legacyKillSwitch`, so
    /// an explicit off must survive a round trip. Lockdown is written only when on.
    public func encode(to encoder: any Encoder) throws {
        var values = encoder.container(keyedBy: CodingKeys.self)
        try values.encode(ios, forKey: .ios)
        try values.encode(tv, forKey: .tv)
        try values.encode(dnsPolicy, forKey: .dnsPolicy)
        try values.encode(ipv6Policy, forKey: .ipv6Policy)
        try values.encode(killSwitch, forKey: .killSwitch)
        if alwaysOnLockdown { try values.encode(true, forKey: .alwaysOnLockdown) }
    }

    /// The kill switch as the platform backends apply it: the explicit option, or lockdown, which implies it.
    public var killSwitchInForce: Bool {
        killSwitch || alwaysOnLockdown
    }

    /// The iOS flags the provider applies (owner decision 20 Dec 2026): the kill switch, lockdown or the older explicit
    /// Force all traffic flag turn on `includeAllNetworks`, and with it on the local network is blocked as well, so
    /// `excludeLocalNetworks` is off. With `includeAllNetworks` off the stored flags apply unchanged.
    public var effectiveIOS: IOSProtection {
        var flags = ios
        if killSwitchInForce { flags.includeAllNetworks = true }
        if flags.includeAllNetworks { flags.excludeLocalNetworks = false }
        return flags
    }
}

public extension TunnelProfile {
    /// The profile as a device takes it from outside (pairing, a file): the sender's kill switch and always-on Lockdown are not
    /// carried. A Mac profile with the kill switch on would otherwise switch on Force all traffic on an iPhone and cut its
    /// local network. The receiving device starts from the defaults (off); the user turns them on there, per device.
    func droppingSenderProtection() -> TunnelProfile {
        var copy = self
        copy.protection.killSwitch = false
        copy.protection.alwaysOnLockdown = false
        return copy
    }

    /// True when AllowedIPs route all IPv4 and do not cover the IPv6 default, whatever addresses the interface has (S4): a
    /// profile with an IPv6 address but only `0.0.0.0/0` routed leaks IPv6 just as one without. A split IPv4 tunnel is not
    /// full, so its IPv6 stays untouched.
    var isIPv4OnlyFullTunnel: Bool {
        let allowed = peers.flatMap(\.allowedIPs)
        return IPAddressRange.merged(allowed.filter { !$0.isIPv6 }).contains(.allIPv4)
            && !IPAddressRange.merged(allowed.filter(\.isIPv6)).contains(.allIPv6)
    }

    /// IPv6 handling while connected (owner decision 20 Dec 2026): a full IPv4-only tunnel blocks IPv6 outside the tunnel,
    /// kill switch on or off. Only an explicit `.allowOutside` keeps IPv6 flowing. Any other profile keeps its stored policy.
    /// The parser stores `.blockOutside` for such a file, and validation says so in one line (`ipv6BlockedIPv4Only`) instead of
    /// asking; a profile made in the editor reaches this remap with the stored `.tunnel`. A stored block is a setting like any
    /// other: it stays when AllowedIPs are narrowed, and so does the line that names it.
    var effectiveIPv6Policy: IPv6Policy {
        guard isIPv4OnlyFullTunnel, protection.ipv6Policy == .tunnel else { return protection.ipv6Policy }
        return .blockOutside
    }

    /// True when `::/0` must be routed into the tunnel (and dropped there) so IPv6 cannot leave outside it: the effective
    /// policy blocks IPv6 and AllowedIPs do not already carry the IPv6 default.
    var routesIPv6DefaultIntoTunnel: Bool {
        effectiveIPv6Policy == .blockOutside
            && !IPAddressRange.merged(peers.flatMap(\.allowedIPs).filter(\.isIPv6)).contains(.allIPv6)
    }
}

/// Every NEVPNProtocol flag is explicit, including the flags whose SDK defaults change.
public struct IOSProtection: Codable, Sendable, Hashable {
    /// Force all traffic is opt-in. System service exclusions and local sharing are enabled initially.
    public static let defaults = IOSProtection(
        includeAllNetworks: false, excludeLocalNetworks: true, excludeCellularServices: true,
        excludeAPNs: true, excludeDeviceCommunication: true,
    )
    public var includeAllNetworks: Bool
    public var excludeLocalNetworks: Bool
    public var excludeCellularServices: Bool
    public var excludeAPNs: Bool
    public var excludeDeviceCommunication: Bool

    public init(
        includeAllNetworks: Bool, excludeLocalNetworks: Bool, excludeCellularServices: Bool,
        excludeAPNs: Bool, excludeDeviceCommunication: Bool,
    ) {
        self.includeAllNetworks = includeAllNetworks; self.excludeLocalNetworks = excludeLocalNetworks
        self.excludeCellularServices = excludeCellularServices; self.excludeAPNs = excludeAPNs
        self.excludeDeviceCommunication = excludeDeviceCommunication
    }
}

public struct TVProtection: Codable, Sendable, Hashable {
    public static let defaults = TVProtection(enforceRoutes: true, allowLAN: true)
    public var enforceRoutes: Bool
    public var allowLAN: Bool

    public init(enforceRoutes: Bool, allowLAN: Bool) {
        self.enforceRoutes = enforceRoutes; self.allowLAN = allowLAN
    }
}

public enum DNSPolicy: Codable, Sendable, Hashable { case tunnelAll, split([String]), systemDefault }
public enum IPv6Policy: String, Codable, Sendable, Hashable { case tunnel, blockOutside, allowOutside }

public enum OnDemandPolicy: Codable, Sendable, Hashable {
    case off
    /// interfaceTypeMatch `.any`; tvOS ignores the SSID list.
    case always(exceptSSIDs: [String])
    case wifiOnly(exceptSSIDs: [String])
    /// iOS only.
    case cellularOnly
    /// macOS only (ADR-030): the Mac editor writes only `.off` or this case.
    case interfaces(OnDemandInterfaces)
    /// iOS only: the Cellular and Wi-Fi option set of the official WireGuard iOS app.
    case iosInterfaces(OnDemandIOSInterfaces)
}

/// The iOS on-demand option set of the official WireGuard iOS app: Cellular on or off and Wi-Fi on or off, with any
/// SSID, only listed SSIDs or every SSID except listed ones. Both off is `OnDemandPolicy.off`.
public enum OnDemandIOSInterfaces: Codable, Sendable, Hashable {
    /// Cellular on, Wi-Fi off.
    case cellularOnly
    /// Wi-Fi on, Cellular off.
    case wifiOnly(OnDemandSSIDMatch)
    /// Wi-Fi and Cellular on; every non-Wi-Fi interface connects.
    case wifiOrCellular(OnDemandSSIDMatch)

    /// The SSID match, absent for Cellular only.
    public var ssidMatch: OnDemandSSIDMatch? {
        switch self {
        case .cellularOnly: nil
        case let .wifiOnly(match), let .wifiOrCellular(match): match
        }
    }
}

/// The macOS on-demand option set of the official WireGuard Mac app (ADR-030 section 2).
public enum OnDemandInterfaces: Codable, Sendable, Hashable {
    /// Official "Ethernet only": every non-Wi-Fi primary interface.
    case ethernetOnly
    /// Official "Wi-Fi only".
    case wifiOnly(OnDemandSSIDMatch)
    /// Official "Wi-Fi or ethernet".
    case wifiOrEthernet(OnDemandSSIDMatch)

    /// The SSID match, absent for Ethernet only.
    public var ssidMatch: OnDemandSSIDMatch? {
        switch self {
        case .ethernetOnly: nil
        case let .wifiOnly(match), let .wifiOrEthernet(match): match
        }
    }
}

/// SSID condition of a macOS or iOS Wi-Fi option; SSIDs compare by exact, case-sensitive string equality.
public enum OnDemandSSIDMatch: Codable, Sendable, Hashable {
    case anySSID
    /// Include list.
    case onlySSIDs([String])
    /// Exclude list.
    case exceptSSIDs([String])

    /// The listed SSIDs, empty for `anySSID`.
    public var ssids: [String] {
        switch self {
        case .anySSID: []
        case let .onlySSIDs(list), let .exceptSSIDs(list): list
        }
    }
}

public extension OnDemandPolicy {
    /// Every SSID the policy names, for public-field checks.
    var namedSSIDs: [String] {
        switch self {
        case let .always(ssids), let .wifiOnly(ssids): ssids
        case let .interfaces(interfaces): interfaces.ssidMatch?.ssids ?? []
        case let .iosInterfaces(interfaces): interfaces.ssidMatch?.ssids ?? []
        case .off, .cellularOnly: []
        }
    }

    /// True when evaluation on macOS needs the current SSID (an include or exclude list).
    var requiresSSID: Bool {
        switch self {
        case let .always(ssids), let .wifiOnly(ssids): !ssids.isEmpty
        case let .interfaces(interfaces): !(interfaces.ssidMatch?.ssids.isEmpty ?? true)
        // macOS emits no rules for the iOS option set, so it never needs the SSID there.
        case .off, .cellularOnly, .iosInterfaces: false
        }
    }
}

public struct MacProfileOptions: Codable, Sendable, Hashable {
    public var startBeforeLogin: Bool
    public var autoConnectAtLogin: Bool

    public init(startBeforeLogin: Bool = false, autoConnectAtLogin: Bool = false) {
        self.startBeforeLogin = startBeforeLogin; self.autoConnectAtLogin = autoConnectAtLogin
    }
}

public enum ProfilePlatform: Sendable {
    case macOS, iOS, tvOS

    public static var current: ProfilePlatform {
        #if os(macOS)
            .macOS
        #elseif os(tvOS)
            .tvOS
        #else
            .iOS
        #endif
    }
}

public extension OnDemandPolicy {
    /// macOS starts off; on-demand is opt-in there (ADR-030).
    static func defaults(for platform: ProfilePlatform) -> OnDemandPolicy {
        switch platform { case .macOS: .off; case .iOS, .tvOS: .always(exceptSSIDs: []) }
    }
}
