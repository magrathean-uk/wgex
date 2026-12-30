// SPDX-License-Identifier: MIT
import Foundation
import WGEXCore
import WGEXDaemonProtocol
import WGEXPolicy

/// Tunnel exclusions (DEC-087). Excluded ranges are carved out of the tunnel's routes, so their traffic follows the
/// system's default route on the physical interface, and the packet filter passes them there as it passes LAN ranges.
/// Host names resolve through the tunnel's own DNS servers once the tunnel is up (a hostile network must not choose what
/// leaves the tunnel), and again on reconnect, network change and a timer. Only a tunnel that sets no DNS server resolves
/// them on the physical network's resolver, and the status says so. A name that does not resolve stays in the tunnel and is
/// reported in `TunnelStatus.unresolvedExclusions`; `resolvedExclusions` says what each other name became and who answered.
package extension TunnelController {
    /// The whole lookup of every excluded name shares this much awake time; it never fails a start.
    static let exclusionResolutionSeconds = 5
    /// Through the tunnel: the soonest a network change may trigger another lookup, the wait after a lookup that left a name
    /// unresolved, and the wait after one that resolved every name.
    static let exclusionMinimumGapSeconds = 10
    static let exclusionRetrySeconds = 30
    static let exclusionRefreshSeconds = 300

    /// The ranges the packet filter passes: only for the intended tunnel whose profile the policy port holds (as
    /// `policyAllowsLAN`), so a lockdown with no intended tunnel never passes a former tunnel's exclusions. The journalled
    /// intent does not count: a logout keeps it there while no tunnel is intended.
    var policyExclusions: [IPAddressRange] {
        guard let profileID = intended?.profileID,
              policyProfileID == profileID, exclusionState.profileID == profileID else { return [] }
        return exclusionState.ranges
    }

    /// The local ports the packet filter passes (DEC-126), bound to the intended tunnel's profile as `policyExclusions`.
    var policyExclusionPorts: [PortExclusion] {
        guard let profileID = intended?.profileID,
              policyProfileID == profileID, exclusionState.profileID == profileID else { return [] }
        return exclusionState.ports
    }

    /// The tunnel's routes: AllowedIPs (plus ::/0 for blockOutside without IPv6 routes) less the excluded ranges
    /// (DEC-087), with a default route split into halves. Excluded destinations then follow the system's own default route
    /// on the physical interface; no route names the physical gateway, so a gateway change needs no route change.
    /// A profile with `Table = off` installs no routes at all: the interface and its addresses come up and nothing is routed.
    static func routes(_ profile: TunnelProfile, interfaceName: String, excluding exclusions: [IPAddressRange] = []) -> [RouteSpec] {
        guard !profile.interface.installsNoRoutes else { return [] }
        var ranges = profile.peers.flatMap(\.allowedIPs)
        if profile.routesIPv6DefaultIntoTunnel {
            ranges.append(.allIPv6)
        }
        var routes: [RouteSpec] = []
        for range in TunnelExclusions.carve(ranges, excluding: exclusions) {
            if range.networkPrefixLength == 0 {
                let addresses = range.isIPv6 ? ["::", "8000::"] : ["0.0.0.0", "128.0.0.0"]
                routes += addresses.map { RouteSpec(destination: $0, prefixLength: 1, interfaceName: interfaceName) }
            } else {
                routes.append(RouteSpec(
                    destination: range.network.address,
                    prefixLength: range.networkPrefixLength,
                    interfaceName: interfaceName,
                ))
            }
        }
        return Array(Set(routes)).sorted { ($0.destination, $0.prefixLength) < ($1.destination, $1.prefixLength) }
    }

    /// The ranges a route plan for `profile` removes: the resolved state when it belongs to this profile, else the literals.
    func exclusionRanges(for profile: TunnelProfile) -> [IPAddressRange] {
        exclusionState.profileID == profile.id ? exclusionState.ranges : profile.exclusions.effectiveRanges()
    }

    /// The profile's DNS servers inside the tunnel. A server that no AllowedIPs entry carries, on the local network or not, is
    /// asked on the physical interface: a lookup bound to the tunnel would be dropped by WireGuard.
    static func tunnelDNSServers(_ profile: TunnelProfile) -> [String] {
        let outside = Set(profile.dnsServersOutsideTunnel.map(\.stringRepresentation))
        return profile.interface.dns.map(\.stringRepresentation).filter { !outside.contains($0) }
    }

    /// True when some of the tunnel's DNS servers are inside the tunnel: its excluded names then resolve only through those,
    /// once the tunnel is up. A tunnel whose servers are all outside it resolves them as one without DNS does, on the local
    /// network, and the status says so.
    func resolvesThroughTunnel(_ profile: TunnelProfile) -> Bool {
        !profile.exclusions.hostNames.isEmpty && !Self.tunnelDNSServers(profile).isEmpty
    }

    /// Records the state for `profile` and its excluded host names for the policy, routes and status. A tunnel that sets
    /// DNS servers excludes no name here (nothing leaves the tunnel for a name until the tunnel's own DNS has answered);
    /// one that sets none resolves on the local network, the only resolver it has. `candidates` are the server addresses the
    /// tunnel is about to use, which no name may exclude.
    func resolveExclusions(_ profile: TunnelProfile, candidates: [PublicKey: [Endpoint]], generation: Generation) async throws {
        let endpoints = Self.exclusionEndpoints(profile, candidates: candidates)
        let names = profile.exclusions.hostNames
        if resolvesThroughTunnel(profile) {
            var state = Self.exclusionState(profile, found: [:], source: .tunnel, endpoints: endpoints)
            state.tunnelLookupAt = .zero
            exclusionState = state
        } else {
            let found: ExclusionLookup = names.isEmpty ? .init() : await lookUpExclusions(names) { [ports, underlay] host in
                try await ports.resolver.answer(host: host, underlay: underlay)
            }
            try check(generation)
            exclusionState = Self.exclusionState(
                profile, found: found.ranges, partial: found.partial, source: .network, endpoints: endpoints,
            )
        }
        publishExclusionReport()
    }

    func publishExclusionReport() {
        snapshot.unresolvedExclusions = exclusionState.unresolved
        snapshot.resolvedExclusions = exclusionState.answers.isEmpty ? nil : exclusionState.answers
    }

    /// Network change and reconnect. A tunnel with DNS servers keeps what the tunnel last answered and asks again through
    /// the tunnel once it is up (never on the local network); one without them looks up on the local network again and
    /// replaces the tunnel routes that changed. Skipped during a captive window, which keeps its withdrawn routes, and
    /// before the tunnel interface exists. `candidates` as in `resolveExclusions`: the new ones, before they are adopted.
    func refreshExclusions(_ profile: TunnelProfile, candidates: [PublicKey: [Endpoint]], generation: Generation) async throws {
        guard !profile.exclusions.hostNames.isEmpty, journal.snapshot().captiveWindow == nil,
              let identity = resource(generation).identity else { return }
        if resolvesThroughTunnel(profile), exclusionState.profileID == profile.id, exclusionState.source == .tunnel {
            exclusionState.tunnelLookupAt = exclusionState.lastTunnelLookup.map { $0 + .seconds(Self.exclusionMinimumGapSeconds) } ?? .zero
            // The next answer may come from another network: nothing of the old answers is held.
            exclusionState.noGrace = true
            return
        }
        try await resolveExclusions(profile, candidates: candidates, generation: generation)
        let planned = Self.routes(profile, interfaceName: identity.name, excluding: exclusionState.ranges)
        let next = await withoutLocalNetwork(planned, identity: identity)
        try check(generation)
        try await replaceTunnelRoutes(next, generation: generation)
        exclusionRoutesOwed = nil
        publish()
    }

    /// Answers kept from an earlier lookup meet the server's new addresses: one that is now a server address of the tunnel is no
    /// exclusion any more, and a name with nothing left is unresolved and asked again soon. The caller applies the policy.
    func releaseServerAnswers(_ profile: TunnelProfile, candidates: [PublicKey: [Endpoint]], generation: Generation) async throws {
        guard exclusionState.profileID == profile.id else { return }
        let ranges = exclusionState.ranges, unresolved = exclusionState.unresolved.count
        if exclusionState.release(Self.exclusionEndpoints(profile, candidates: candidates)) {
            publishExclusionReport()
            if exclusionState.unresolved.count > unresolved, let due = exclusionState.tunnelLookupAt {
                exclusionState.tunnelLookupAt = min(due, clock.now + .seconds(Self.exclusionRetrySeconds))
            }
            // The same address can be excluded as a number too: then only the report changed.
            if exclusionState.ranges != ranges {
                exclusionRoutesOwed = generation
            }
        }
        // Also reached by a retry after a failed replacement, which finds nothing left to release.
        guard exclusionRoutesOwed == generation else { return }
        // A captive window keeps its withdrawn routes, and a start plans its own once the interface exists.
        guard journal.snapshot().captiveWindow == nil, let identity = resource(generation).identity else { return }
        let planned = Self.routes(profile, interfaceName: identity.name, excluding: exclusionState.ranges)
        let next = await withoutLocalNetwork(planned, identity: identity)
        try check(generation)
        try await replaceTunnelRoutes(next, generation: generation)
        exclusionRoutesOwed = nil
    }

    /// The tick's step for a tunnel that sets DNS servers: once the tunnel is active and a lookup is due, asks the tunnel's
    /// DNS for every excluded name, applies what changed (routes first, then the packet filter) and schedules the next lookup
    /// between `exclusionRetrySeconds` (a name unresolved) and `exclusionRefreshSeconds` (all resolved). A failed lookup leaves
    /// the name unresolved, so its traffic stays in the tunnel; the local network's resolver is never asked.
    func refreshTunnelExclusions(generation: Generation) async throws {
        guard case .active = snapshot.phase, let due = exclusionState.tunnelLookupAt, clock.now >= due,
              let profile = policyProfile, exclusionState.profileID == profile.id, resolvesThroughTunnel(profile),
              journal.snapshot().captiveWindow == nil, let identity = resource(generation).identity else { return }
        let servers = Self.tunnelDNSServers(profile)
        let index = identity.interfaceIndex
        let found = await lookUpExclusions(profile.exclusions.hostNames) { [ports] host in
            try await ports.resolver.answer(host: host, throughTunnel: index, servers: servers)
        }
        try check(generation)
        let endpoints = Self.exclusionEndpoints(profile, candidates: rotation.candidates)
        let answered = Self.exclusionState(
            profile, found: found.ranges, partial: found.partial, source: .tunnel, endpoints: endpoints,
        )
        let held = heldAnswers(after: answered.fresh, hostNames: profile.exclusions.hostNames)
        var next = held.isEmpty ? answered : Self.exclusionState(
            profile, found: Self.withHeld(answered.fresh, held), partial: found.partial, source: .tunnel, endpoints: endpoints,
        )
        next.fresh = answered.fresh; next.held = held
        next.lastTunnelLookup = clock.now
        // A name that is only held still counts as unanswered for the schedule: it is asked again soon.
        let seconds = answered.unresolved.isEmpty ? Self.exclusionRefreshSeconds : Self.exclusionRetrySeconds
        var nextLookup = clock.now + .seconds(seconds)
        // A held address leaves on time even when the next ordinary lookup is later.
        if let expiry = held.values.map(\.until).min() {
            nextLookup = min(nextLookup, max(expiry, clock.now + .seconds(Self.exclusionMinimumGapSeconds)))
        }
        next.tunnelLookupAt = nextLookup
        // Routes still owed from a lookup that failed to apply count as a change.
        let changed = next.ranges != exclusionState.ranges || exclusionRoutesOwed == generation
        guard changed else {
            exclusionState = next
            publishExclusionReport(); publish()
            return
        }
        exclusionState = next
        exclusionRoutesOwed = generation
        publishExclusionReport()
        let planned = Self.routes(profile, interfaceName: identity.name, excluding: next.ranges)
        let routes = await withoutLocalNetwork(planned, identity: identity)
        try check(generation)
        try await replaceTunnelRoutes(routes, generation: generation)
        try await applyPolicy(.connected(interfaceName: identity.name, endpoints: endpointAddresses), generation: generation)
        exclusionRoutesOwed = nil
        publish()
    }

    /// The previous answers that stay excluded for one more refresh period (decision of the review, finding 4). A name whose
    /// answer differs from the last one keeps the last one's addresses until the next refresh; a name whose lookup failed keeps
    /// them for the same period and then returns to the tunnel. A held entry is never extended by a later refresh. After a
    /// reconnect or a network change (`noGrace`) nothing is held: the old answers may belong to another network.
    private func heldAnswers(after answers: [String: [IPAddressRange]], hostNames: [String]) -> [String: HeldExclusionAnswer] {
        let now = clock.now
        guard !exclusionState.noGrace else { return [:] }
        var held = exclusionState.held.filter { $0.value.until > now }
        for name in hostNames {
            let current = exclusionState.fresh[name] ?? [], next = answers[name] ?? []
            guard !current.isEmpty, held[name] == nil, Set(current) != Set(next) else { continue }
            held[name] = HeldExclusionAnswer(addresses: current, until: now + .seconds(Self.exclusionRefreshSeconds))
        }
        return held
    }

    /// Each name's new answer, newest first, then the addresses held from the previous one; at most the per-name limit.
    private static func withHeld(
        _ fresh: [String: [IPAddressRange]], _ held: [String: HeldExclusionAnswer],
    ) -> [String: [IPAddressRange]] {
        var merged = fresh
        for (name, answer) in held {
            let new = fresh[name] ?? []
            merged[name] = Array((new + answer.addresses.filter { !new.contains($0) }).prefix(TunnelExclusions.maximumAddressesPerHost))
        }
        return merged
    }

    /// The tunnel's server addresses: the resolved candidates and the literal ones of the profile.
    private static func exclusionEndpoints(_ profile: TunnelProfile, candidates: [PublicKey: [Endpoint]]) -> [IPAddressRange] {
        let hosts = candidates.values.flatMap { $0.map(\.host) } + profile.peers.compactMap(\.endpoint?.host)
        return Set(hosts).compactMap { try? IPAddressRange($0) }
    }

    /// Installs the new routes before removing the stale ones, so no destination is ever without a tunnel route between
    /// the two (every route is a utun route with its own destination and prefix). The canary route is kept as it is. The
    /// journal names an added route before it is installed, so a repeat after a failure installs them all, not the difference.
    func replaceTunnelRoutes(_ next: [RouteSpec], generation: Generation) async throws {
        var resources = resource(generation)
        let canary = resources.canaryRoute?.routes ?? []
        let current = resources.routes.filter { !canary.contains($0) }
        // Sets, as a plan may hold thousands of routes; the lists keep their order.
        let installed = Set(current), wanted = Set(next)
        let added = next.filter { !installed.contains($0) }
        let stale = current.filter { !wanted.contains($0) }
        let owed = exclusionRoutesOwed == generation
        guard owed || !added.isEmpty || !stale.isEmpty else { return }
        exclusionRoutesOwed = generation
        resources.routes = canary + current + added
        try updateResource(resources, generation: generation)
        try await ports.routes.install(owed ? next : added, generation: generation)
        try check(generation)
        if !stale.isEmpty {
            try await ports.routes.removeRoutes(stale, of: generation)
            try check(generation)
        }
        resources = resource(generation)
        resources.routes = canary + next
        try updateResource(resources, generation: generation)
    }

    /// Answers that are never an exclusion, whoever gave them: this host, multicast, broadcast and link-local addresses.
    static let unusableAnswers: [IPAddressRange] = [
        "0.0.0.0/8",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "224.0.0.0/4",
        "255.255.255.255/32",
        "::/128",
        "::1/128",
        "fe80::/10",
        "ff00::/8",
    ]
    .compactMap { try? IPAddressRange($0) }

    /// The state for `profile` given the addresses each name resolved to, answered by `source`. Resolved addresses that touch the
    /// tunnel's own addresses or DNS servers, one of the tunnel's server addresses (`endpoints`) or an unusable address
    /// (`unusableAnswers`) are dropped, so neither resolver can make the tunnel's own traffic or a special address an exclusion;
    /// when the carved plan would exceed the route limit, only the literals apply and every name is reported unresolved. A
    /// `partial` name keeps the addresses it has and is reported too: its traffic in the family that could not be looked up
    /// stays in the tunnel.
    static func exclusionState(
        _ profile: TunnelProfile, found: [String: [IPAddressRange]], partial: Set<String> = [],
        source: ExclusionResolution.Source = .network, endpoints: [IPAddressRange] = [],
    ) -> ExclusionResolutionState {
        let own = profile.interface.addresses.map(\.network) + profile.interface.dns.map(\.address) + endpoints + unusableAnswers
        var state = ExclusionResolutionState(
            profileID: profile.id, literal: profile.exclusions.effectiveRanges(), ports: profile.exclusions.ports, source: source,
        )
        for name in profile.exclusions.hostNames {
            let usable = (found[name] ?? []).filter { address in !own.contains { $0.overlaps(address) } }
            if usable.isEmpty || partial.contains(name) {
                state.unresolved.append(name)
            }
            state.resolved += usable
            state.fresh[name] = usable
            if !usable.isEmpty {
                state.answers.append(ExclusionResolution(name: name, addresses: usable.map(\.address), source: source))
            }
        }
        state.resolved = Array(Set(state.resolved)).sorted()
        // The limit only drops what names resolved to, so a profile without names needs no plan here.
        if !profile.exclusions.hostNames.isEmpty, routes(profile, interfaceName: "utun0", excluding: state.ranges).count > 4096 {
            state.resolved = []; state.answers = []; state.unresolved = profile.exclusions.hostNames
        }
        return state
    }

    /// Looks every name up concurrently within `exclusionResolutionSeconds`; on the deadline every name counts as
    /// unresolved. At most `TunnelExclusions.maximumAddressesPerHost` literal addresses per name.
    private func lookUpExclusions(
        _ names: [String], using resolve: @escaping @Sendable (String) async throws -> UnderlayAnswer,
    ) async -> ExclusionLookup {
        let task = Task<ExclusionLookup, any Error> { await Self.lookUp(names, resolve: resolve) }
        let result = await boundedLookup(task, seconds: Self.exclusionResolutionSeconds)
        return (try? result.get()) ?? .init()
    }

    private static func lookUp(
        _ names: [String], resolve: @escaping @Sendable (String) async throws -> UnderlayAnswer,
    ) async -> ExclusionLookup {
        await withTaskGroup(of: (String, UnderlayAnswer?).self) { group in
            for name in names {
                group.addTask {
                    await (name, try? resolve(name))
                }
            }
            var found = ExclusionLookup()
            for await (name, answer) in group {
                guard let answer else { continue }
                let ranges = UnderlayResolver.validLiterals(answer.addresses).compactMap { try? IPAddressRange($0) }
                found.ranges[name] = Array(ranges.prefix(TunnelExclusions.maximumAddressesPerHost))
                if !answer.complete {
                    found.partial.insert(name)
                }
            }
            return found
        }
    }
}

/// What the excluded host names resolved to, and the names one address family could not be looked up for.
private struct ExclusionLookup: Sendable {
    var ranges: [String: [IPAddressRange]] = [:]
    var partial: Set<String> = []
}
