// SPDX-License-Identifier: MIT
import WGEXCore

/// The one description of what a profile routes into the tunnel, used by the import review, the editor and the tunnel page.
/// "All traffic" is said only when both IPv4 and IPv6 defaults are covered, or when IPv4 is fully routed and IPv6 is blocked
/// by the IPv4-only-tunnel rule (the daemon then routes `::/0` into the tunnel and drops it). Otherwise it names what is routed.
/// A tunnel with exclusions never reads as carrying everything.
package nonisolated enum RouteSummary {
    package static func text(_ profile: TunnelProfile, maxListed: Int? = nil) -> String {
        text(
            allowedIPs: profile.peers.flatMap(\.allowedIPs), installsNoRoutes: profile.interface.installsNoRoutes,
            ipv6Blocked: profile.effectiveIPv6Policy == .blockOutside, hasExclusions: !profile.exclusions.isEmpty,
            maxListed: maxListed,
        )
    }

    /// - Parameters:
    ///   - ipv6Blocked: IPv6 outside the tunnel is blocked by policy (`TunnelProfile.effectiveIPv6Policy`).
    ///   - hasExclusions: the profile sends some traffic outside the tunnel on purpose (`TunnelProfile.exclusions`).
    ///   - maxListed: ranges named per address family before "and N more"; nil names every range.
    package static func text(
        allowedIPs: [IPAddressRange], installsNoRoutes: Bool, ipv6Blocked: Bool, hasExclusions: Bool = false, maxListed: Int? = nil,
    ) -> String {
        func whole(_ traffic: String) -> String { hasExclusions ? MacStrings.exceptExclusions(traffic) : traffic }
        if installsNoRoutes { return MacStrings.noRoutesInstalled }
        guard !allowedIPs.isEmpty else { return MacStrings.unavailable }
        let v4 = allowedIPs.filter { !$0.isIPv6 }, v6 = allowedIPs.filter(\.isIPv6)
        let v4Default = IPAddressRange.merged(v4).contains(.allIPv4)
        let v6Default = IPAddressRange.merged(v6).contains(.allIPv6)
        if v4Default, v6Default || ipv6Blocked { return whole(MacStrings.allTraffic) }
        var parts: [String] = []
        for (isDefault, ranges, all) in [(v4Default, v4, MacStrings.allIPv4Traffic), (v6Default, v6, MacStrings.allIPv6Traffic)] {
            if isDefault {
                parts.append(whole(all))
            } else if !ranges.isEmpty {
                parts.append(list(ranges, maxListed))
            }
        }
        if v4Default, v6.isEmpty { parts.append(MacStrings.ipv6NotRouted) }
        return parts.joined(separator: ", ")
    }

    private static func list(_ ranges: [IPAddressRange], _ limit: Int?) -> String {
        var seen = Set<String>()
        let names = ranges.map(\.stringRepresentation).filter { seen.insert($0).inserted }
        guard let limit, limit > 0, names.count > limit else { return names.joined(separator: ", ") }
        return PhaseStrings.andMore(names.prefix(limit).joined(separator: ", "), names.count - limit)
    }
}
