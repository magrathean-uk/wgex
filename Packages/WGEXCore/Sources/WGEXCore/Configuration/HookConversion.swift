// SPDX-License-Identifier: MIT
import Foundation

/// What "Convert" does with a tunnel's hook lines, worked out once for the import review and the editor. Nothing is executed.
public struct HookConversionPlan: Sendable, Equatable {
    /// A range to add to the `AllowedIPs` of one server, by its position in the tunnel.
    public struct Route: Sendable, Equatable {
        public let server: Int
        public let range: IPAddressRange
    }

    public private(set) var dnsServers: [String] = []
    public private(set) var searchDomains: [String] = []
    public private(set) var routes: [Route] = []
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
            let servers = ranges.map { Self.server(for: $0, allowedIPs: allowedIPs) }
            if let refusal = Self.refusal(servers, installsNoRoutes: installsNoRoutes) {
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
            for case let (range, server?) in zip(ranges, servers) {
                add(Route(server: server, range: range), allowedIPs: allowedIPs)
            }
        }
    }

    /// Listed also when a wider range covers it: only its own route wins over a local network's.
    private mutating func add(_ route: Route, allowedIPs: [[IPAddressRange]]) {
        guard !allowedIPs[route.server].contains(route.range), !routes.contains(route) else { return }
        routes.append(route)
    }

    private static func ranges(_ proposals: [NativeSettingProposal]) -> [IPAddressRange] {
        proposals.compactMap { proposal in
            guard case let .route(cidr) = proposal else { return nil }
            return try? IPAddressRange(cidr)
        }
    }

    /// The one server a range belongs to: the only one, or with several the one whose narrowest covering range already takes
    /// that traffic (the later one on a tie, as in WireGuard). Nil when no server covers it: giving it to each would hand its
    /// traffic to the last one.
    private static func server(for range: IPAddressRange, allowedIPs: [[IPAddressRange]]) -> Int? {
        if allowedIPs.count == 1 { return 0 }
        var best: (server: Int, prefix: Int)?
        for (server, own) in allowedIPs.enumerated() {
            guard let prefix = own.filter({ $0.contains(range) }).map(\.prefixLength).max() else { continue }
            if prefix >= best?.prefix ?? 0 { best = (server, prefix) }
        }
        return best?.server
    }

    private static func refusal(_ servers: [Int?], installsNoRoutes: Bool) -> String? {
        if servers.isEmpty { return nil }
        if installsNoRoutes { return ImportMessages.hookRouteTableOff }
        return servers.contains(nil) ? ImportMessages.hookRouteNeedsOneServer : nil
    }
}

public extension TunnelProfile {
    /// What "Convert" does: every hook line the classifier finds convertible is replaced by the native setting it stood for
    /// (DNS servers, search domains, a route in its server's `AllowedIPs`) and removed from the hooks. Clean-up lines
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
        for route in plan.routes {
            result.peers[route.server].allowedIPs.append(route.range)
        }
        return (result, plan.converted, plan.notes)
    }
}
