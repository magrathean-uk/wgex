// SPDX-License-Identifier: MIT
import Foundation
import WGEXCore

/// The route that name lookups take when they need not use the tunnel: to the system resolvers (a profile without DNS
/// servers, System DNS, the other names of Split DNS), which the connected policy passes on the underlay and the tunnel, and
/// to a DNS server that AllowedIPs do not cover. The kernel's route selection decides; the claim rests on that selection
/// alone, never on the routes the daemon planned (dnsfree review Medium 3).
package extension TunnelController {
    /// Evaluated whenever the connected policy applies, so a resolver, LAN or exclusion change re-evaluates it.
    func connectedSystemDNSRoute(tunnel: String) async -> SystemDNSRoute? {
        guard let profile = policyProfile, profile.id == policyProfileID else { return nil }
        let own = profile.installsTunnelDNS ? profile.dnsServersOutsideTunnel.map(\.stringRepresentation) : []
        // Supplemental resolvers answer for their match domains, so they count beside the primary ones.
        let supplemental = profile.asksSystemResolvers ? underlay.supplementalResolvers : []
        let resolvers = (profile.asksSystemResolvers ? underlay.resolvers : []) + supplemental + own
        var selected: [String: String] = [:]
        for resolver in resolvers where !resolver.contains("%") {
            if let name = await ports.routes.selectedInterface(for: resolver) {
                selected[resolver] = name
            }
        }
        let physical = Set(underlay.interfaceNames + [underlay.interfaceV4Name, underlay.interfaceV6Name].compactMap(\.self))
        // A secondary service's interface is no primary one; the monitor attached it to that service's resolvers.
        let scopes = Set(supplemental.compactMap { $0.split(separator: "%", maxSplits: 1).dropFirst().first.map(String.init) })
        return SystemDNSRouting.route(resolvers: resolvers, tunnel: tunnel, physical: physical, selected: selected, scopes: scopes)
    }
}

package enum SystemDNSRouting {
    private static let ipv6LinkLocal = try? IPAddressRange("fe80::/10")
    private static let ipv4LinkLocal = try? IPAddressRange("169.254.0.0/16")

    /// Per resolver: `tunnel` only when the kernel's lookup selected the tunnel interface; `outsideTunnel` when it selected
    /// a physical interface, or the resolver is link-local or scoped to a physical link or to one of `scopes` (never the
    /// tunnel); anything else (no lookup, another interface, an unreadable address) is unknown. One unknown resolver makes no claim; all through the tunnel claims
    /// `tunnel`; otherwise some queries leave outside it.
    package static func route(
        resolvers: [String], tunnel: String, physical: Set<String>, selected: [String: String], scopes: Set<String> = [],
    ) -> SystemDNSRoute? {
        guard !resolvers.isEmpty else { return nil }
        var found = Set<SystemDNSRoute>()
        for text in resolvers {
            if let scope = text.split(separator: "%", maxSplits: 1).dropFirst().first {
                let link = String(scope)
                guard link != tunnel, physical.contains(link) || scopes.contains(link) else { return nil }
                found.insert(.outsideTunnel); continue
            }
            guard let address = try? IPAddressRange(text) else { return nil }
            if [ipv6LinkLocal, ipv4LinkLocal].contains(where: { $0?.contains(address) == true }) {
                found.insert(.outsideTunnel); continue
            }
            switch selected[text] {
            case tunnel?: found.insert(.tunnel)
            case let name? where physical.contains(name): found.insert(.outsideTunnel)
            default: return nil
            }
        }
        return found.contains(.outsideTunnel) ? .outsideTunnel : .tunnel
    }
}
