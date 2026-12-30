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

    private enum Outcome {
        case stays(note: String?)
        case converts([Route])
    }

    /// - Parameter allowedIPs: the ranges of each server, one list per server.
    public init(hooks: [HookLine], allowedIPs: [[IPAddressRange]], installsNoRoutes: Bool) {
        let hooks = hooks.map(Self.classifiedAfresh)
        // Repeated proposals ask for the same range; its server, or that it has none, is looked up once.
        var owners: [IPAddressRange: Int?] = [:]
        let outcomes = hooks.map { hook in
            Self.outcome(of: hook, installsNoRoutes: installsNoRoutes) { range in
                if let known = owners[range] { return known }
                let server = Self.server(for: range, allowedIPs: allowedIPs)
                owners.updateValue(server, forKey: range)
                return server
            }
        }
        let startTools = Self.startTools(hooks, outcomes)
        var listed = allowedIPs.map(Set.init)
        for (hook, outcome) in zip(hooks, outcomes) {
            switch outcome {
            case let .stays(note):
                remaining.append(hook)
                guard let note else { continue }
                notes.append(ConfigDiagnostic(severity: .warning, code: .unsupportedSetting, line: hook.line, message: note))
            case .converts where hook.phase.isStop && !startTools.isDisjoint(with: HookClassifier.tools(in: hook.text)):
                remaining.append(hook)
            case let .converts(new):
                converted += 1
                addNames(hook.classification.proposals)
                // Listed also when a wider range covers it: only its own route wins over a local network's.
                routes += new.filter { listed[$0.server].insert($0.range).inserted }
            }
        }
    }

    /// The classification is stored with the tunnel and may come from an earlier version.
    private static func classifiedAfresh(_ hook: HookLine) -> HookLine {
        guard hook.retained else { return hook }
        var hook = hook
        hook.classification = HookClassifier.classify(hook.text, phase: hook.phase)
        return hook
    }

    private static func outcome(of hook: HookLine, installsNoRoutes: Bool, owner: (IPAddressRange) -> Int?) -> Outcome {
        guard hook.retained, hook.classification.category == .convertible else { return .stays(note: nil) }
        let ranges = Self.ranges(hook.classification.proposals)
        if installsNoRoutes, !ranges.isEmpty { return .stays(note: ImportMessages.hookRouteTableOff) }
        var routes: [Route] = []
        for range in ranges {
            guard let server = owner(range) else {
                return .stays(note: ImportMessages.hookRouteNeedsOneServer)
            }
            routes.append(Route(server: server, range: range))
        }
        return .converts(routes)
    }

    /// The tools of the start lines that stay. A stop line that uses one of them may undo what such a line does once the person
    /// lets it run, so it stays as well.
    private static func startTools(_ hooks: [HookLine], _ outcomes: [Outcome]) -> Set<String> {
        zip(hooks, outcomes).reduce(into: []) { tools, line in
            guard case .stays = line.1, line.0.retained, !line.0.phase.isStop else { return }
            tools.formUnion(HookClassifier.tools(in: line.0.text))
        }
    }

    private mutating func addNames(_ proposals: [NativeSettingProposal]) {
        for proposal in proposals {
            switch proposal {
            case let .dnsServers(servers): dnsServers += servers
            case let .searchDomains(domains): searchDomains += domains
            case .route: break
            }
        }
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
}

public extension TunnelProfile {
    /// What "Convert" does: every hook line the classifier finds convertible is replaced by the native setting it stood for
    /// (DNS servers, search domains, a route in its server's `AllowedIPs`) and removed from the hooks. Clean-up lines
    /// (`resolvconf -d`, `ip route del` when the tunnel stops) are simply removed, unless a start line with the same tool stays.
    /// Lines that are not convertible stay, and stay off; `notes` says why a route line stayed. Nothing is executed. `converted` counts the
    /// removed lines.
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
