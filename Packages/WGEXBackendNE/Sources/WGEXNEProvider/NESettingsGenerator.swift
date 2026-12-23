// SPDX-License-Identifier: MIT

import Foundation
import WGEXCore

/// Value representation of the settings applied by the untested NE adapter.
public struct NESettings: Codable, Sendable, Hashable {
    public struct IP: Codable, Sendable, Hashable {
        public var addresses: [IPAddressRange]
        public var includedRoutes: [IPAddressRange]
        public var excludedRoutes: [IPAddressRange]
    }

    public struct DNS: Codable, Sendable, Hashable {
        public let servers: [String]
        public let searchDomains: [String]
        public let matchDomains: [String]
        public let allowFailover: Bool
    }

    public let tunnelRemoteAddress: String
    public let ipv4: IP?
    public let ipv6: IP?
    public let dns: DNS?
    public let mtu: UInt16
}

public enum NESettingsGenerator {
    /// Whether the profile's address and host-name exclusions take effect here. On iPhone and iPad, Force all traffic
    /// (`includeAllNetworks`) makes NE ignore excluded routes, so none are emitted and the provider reports them instead
    /// (M08-R01 F2). The user's Force all traffic setting is never changed.
    public static func appliesExclusions(_ profile: TunnelProfile, platform: ProfilePlatform) -> Bool {
        !(platform == .iOS && profile.protection.effectiveIOS.includeAllNetworks)
    }

    /// The entries NE does not apply, for the status: every port exclusion (DEC-126), and the address and host-name
    /// entries that Force all traffic keeps from applying (empty where they apply).
    public static func ignored(_ profile: TunnelProfile, platform: ProfilePlatform) -> (ports: [String], forceAll: [String]) {
        let ports = profile.exclusions.ports.map(\.text)
        guard !appliesExclusions(profile, platform: platform) else { return (ports, []) }
        let forceAll = profile.exclusions.entries.compactMap { entry -> String? in
            if case .port = entry {
                return nil
            }
            return entry.text
        }
        return (ports, forceAll)
    }

    /// The addresses of an excluded host name that can be excluded: any that touch the tunnel's own addresses or DNS servers
    /// have to stay in the tunnel.
    package static func usable(_ resolved: [IPAddressRange], in profile: TunnelProfile) -> [IPAddressRange] {
        let own = profile.interface.addresses.map(\.network) + profile.interface.dns.map(\.address)
        return resolved.filter { address in !own.contains { $0.overlaps(address) } }
    }

    /// What "allow local network" on Apple TV leaves outside the tunnel.
    private static let localNetworks = [
        "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "224.0.0.0/4", "fe80::/10", "fc00::/7", "ff00::/8",
    ]

    /// `resolvedExclusions` are the addresses the profile's excluded host names resolved to (DEC-087); with the literal
    /// exclusions they become excluded routes, except those that are not `usable`.
    /// None are emitted where `appliesExclusions` is false.
    public static func generate(
        _ profile: TunnelProfile, platform: ProfilePlatform, carrier: Bool = false, resolvedExclusions: [IPAddressRange] = [],
    ) throws -> NESettings {
        var v4 = profile.interface.addresses.filter { !$0.isIPv6 }
        var v6 = profile.interface.addresses.filter(\.isIPv6)
        // AllowedIPs keep their host bits as written (`10.8.0.1/24`); the system takes each route as its network.
        let routes = profile.peers.flatMap(\.allowedIPs).map(\.network)
        let routes4 = routes.filter { !$0.isIPv6 }
        var routes6 = routes.filter(\.isIPv6)
        // A full IPv4-only tunnel (by AllowedIPs, whatever addresses it has) always drops IPv6 (owner decision 20 Dec 2026),
        // kill switch on or off: `::/0` goes into the tunnel and the engine has no IPv6 peer to carry it, so it is dropped.
        // With no IPv6 address a placeholder carries the route; with one, the real address does. Only an explicit
        // `.allowOutside` keeps IPv6 outside the tunnel.
        if profile.effectiveIPv6Policy == .blockOutside {
            if v6.isEmpty {
                v6 = try [IPAddressRange("fdf0:7765:7800::1/128")]
                routes6 = try [IPAddressRange("::/0")]
            } else if profile.routesIPv6DefaultIntoTunnel {
                routes6 += try [IPAddressRange("::/0")]
            }
        }
        // AllowedIPs of a family the interface has no address for still belong in the tunnel: without an address the system
        // takes no routes of that family, and its traffic would leave outside. A placeholder carries them. Only an explicit
        // `.allowOutside` leaves IPv6 out.
        if v6.isEmpty, !routes6.isEmpty, profile.effectiveIPv6Policy != .allowOutside {
            v6 = try [IPAddressRange("fdf0:7765:7800::1/128")]
        }
        if v4.isEmpty, !routes4.isEmpty {
            v4 = try [IPAddressRange("192.0.0.8/32")] // The IPv4 dummy address (RFC 7600).
        }
        let excluded = appliesExclusions(profile, platform: platform)
            ? profile.exclusions.effectiveRanges(resolved: usable(resolvedExclusions, in: profile)) : []
        let lan = platform == .tvOS && profile.protection.tv.allowLAN
            ? try localNetworks.map(IPAddressRange.init) : []
        let exclusions = (lan + excluded.filter { !lan.contains($0) }).map(\.network)
        // Keep the supplied interface prefixes, including /64; NE owns address application.
        v4 = Array(Set(v4)).sorted { $0.stringRepresentation < $1.stringRepresentation }
        // "System default" leaves DNS to the network: no tunnel resolver is installed, so none can answer for every name.
        let domains: [String]? = switch profile.protection.dnsPolicy {
        case .tunnelAll: [""]
        case let .split(domains): domains
        case .systemDefault: nil
        }
        let mtu = carrier ? min(profile.interface.mtu ?? 1280, 1420) : profile.interface.mtu ?? 1280
        return NESettings(
            tunnelRemoteAddress: "127.0.0.1",
            ipv4: v4.isEmpty ? nil : NESettings.IP(
                addresses: v4, includedRoutes: routes4, excludedRoutes: exclusions.filter { !$0.isIPv6 },
            ),
            ipv6: v6.isEmpty ? nil : NESettings.IP(addresses: v6, includedRoutes: routes6, excludedRoutes: exclusions.filter(\.isIPv6)),
            dns: profile.interface.dns.isEmpty ? nil : domains.map { domains in NESettings.DNS(
                servers: profile.interface.dns.map(\.stringRepresentation), searchDomains: profile.interface.searchDomains,
                matchDomains: domains, allowFailover: false,
            ) },
            // A placeholder IPv6 address needs the IPv6 minimum too; the import checked only the profile's own addresses.
            mtu: max(mtu, TunnelMTU.floor(hasIPv6Address: !v6.isEmpty)),
        )
    }
}
