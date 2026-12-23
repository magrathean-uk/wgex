// SPDX-License-Identifier: MIT
import Foundation

/// What "Convert" does with a tunnel's hook lines, worked out once for the import review and the editor. Nothing is executed.
public struct HookConversionPlan: Sendable, Equatable {
    public private(set) var dnsServers: [String] = []
    public private(set) var searchDomains: [String] = []
    /// Ranges to add to the `AllowedIPs` of the tunnel's only server; empty with any other number of servers.
    public private(set) var routes: [IPAddressRange] = []
    /// The lines that stay, and stay off, classified afresh.
    public private(set) var remaining: [HookLine] = []
    /// How many lines are replaced or, for pure clean-up, removed.
    public private(set) var converted = 0
    /// Why a line that adds a route stays.
    public private(set) var notes: [ConfigDiagnostic] = []

    /// - Parameter allowedIPs: the ranges of each server, one list per server.
    public init(hooks: [HookLine], allowedIPs: [[IPAddressRange]], installsNoRoutes: Bool) {
        for var hook in hooks {
            guard hook.retained else { remaining.append(hook); continue }
            // The classification is stored with the tunnel and may come from an earlier version.
            hook.classification = HookClassifier.classify(hook.text, phase: hook.phase)
            guard hook.classification.category == .convertible else { remaining.append(hook); continue }
            let ranges = Self.ranges(hook.classification.proposals)
            if let refusal = Self.refusal(ranges, allowedIPs: allowedIPs, installsNoRoutes: installsNoRoutes) {
                remaining.append(hook)
                notes.append(ConfigDiagnostic(severity: .warning, code: .unsupportedSetting, line: hook.line, message: refusal))
                continue
            }
            converted += 1
            for proposal in hook.classification.proposals {
                switch proposal {
                case let .dnsServers(servers): dnsServers += servers
                case let .searchDomains(domains): searchDomains += domains
                case .route: break
                }
            }
            // Listed also when a wider range covers it: only its own route wins over a local network's.
            if allowedIPs.count == 1 {
                for range in ranges where !allowedIPs[0].contains(range) && !routes.contains(range) {
                    routes.append(range)
                }
            }
        }
    }

    private static func ranges(_ proposals: [NativeSettingProposal]) -> [IPAddressRange] {
        proposals.compactMap { proposal in
            guard case let .route(cidr) = proposal else { return nil }
            return try? IPAddressRange(cidr)
        }
    }

    /// One server owns a range. With several, a range no server covers has no known owner, and giving it to each would hand its
    /// traffic to the last one.
    private static func refusal(_ ranges: [IPAddressRange], allowedIPs: [[IPAddressRange]], installsNoRoutes: Bool) -> String? {
        if ranges.isEmpty { return nil }
        if installsNoRoutes { return ImportMessages.hookRouteTableOff }
        if allowedIPs.count == 1 { return nil }
        let covered = ranges.allSatisfy { range in allowedIPs.joined().contains { $0.contains(range) } }
        return covered ? nil : ImportMessages.hookRouteNeedsOneServer
    }
}

public extension TunnelProfile {
    /// What "Convert" does: every hook line the classifier finds convertible is replaced by the native setting it stood for
    /// (DNS servers, search domains, a route in the only server's `AllowedIPs`) and removed from the hooks. Clean-up lines
    /// (`resolvconf -d`, `ip route del` when the tunnel stops) are simply removed. Lines that are not convertible stay, and
    /// stay off; `notes` says why a route line stayed. Nothing is executed. `converted` counts the removed lines.
    func convertingHooks() -> (profile: TunnelProfile, converted: Int, notes: [ConfigDiagnostic]) {
        let plan = HookConversionPlan(
            hooks: hooks, allowedIPs: peers.map(\.allowedIPs), installsNoRoutes: interface.installsNoRoutes,
        )
        var result = self
        result.hooks = plan.remaining
        for server in plan.dnsServers.compactMap({ try? DNSServer($0) }) where !result.interface.dns.contains(server) {
            result.interface.dns.append(server)
        }
        for domain in plan.searchDomains where !result.interface.searchDomains.contains(domain) {
            result.interface.searchDomains.append(domain)
        }
        if !plan.routes.isEmpty { result.peers[0].allowedIPs += plan.routes }
        return (result, plan.converted, plan.notes)
    }
}
