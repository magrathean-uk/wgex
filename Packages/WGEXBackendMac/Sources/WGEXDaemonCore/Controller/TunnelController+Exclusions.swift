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
    /// `policyAllowsLAN`), so a lockdown with no intended tunnel never passes a former tunnel's exclusions.
    var policyExclusions: [IPAddressRange] {
        guard let profileID = intended?.profileID ?? journal.snapshot().intent?.profileID,
              policyProfileID == profileID, exclusionState.profileID == profileID else { return [] }
        return exclusionState.ranges
    }

    /// The local ports the packet filter passes (DEC-126), bound to the intended tunnel's profile as `policyExclusions`.
    var policyExclusionPorts: [PortExclusion] {
        guard let profileID = intended?.profileID ?? journal.snapshot().intent?.profileID,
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

    /// True when the tunnel sets DNS servers: its excluded names then resolve only through them, once the tunnel is up.
    static func resolvesThroughTunnel(_ profile: TunnelProfile) -> Bool {
        !profile.interface.dns.isEmpty && !profile.exclusions.hostNames.isEmpty
    }

    /// Records the state for `profile` and its excluded host names for the policy, routes and status. A tunnel that sets
    /// DNS servers excludes no name here (nothing leaves the tunnel for a name until the tunnel's own DNS has answered);
    /// one that sets none resolves on the local network, the only resolver it has.
    func resolveExclusions(_ profile: TunnelProfile, generation: Generation) async throws {
        let names = profile.exclusions.hostNames
        if Self.resolvesThroughTunnel(profile) {
            var state = Self.exclusionState(profile, found: [:], source: .tunnel)
            state.tunnelLookupAt = .zero
            exclusionState = state
        } else {
            let found: [String: [IPAddressRange]] = names.isEmpty ? [:] : await lookUpExclusions(names) { [ports, underlay] host in
                try await ports.resolver.resolve(host: host, underlay: underlay)
            }
            try check(generation)
            exclusionState = Self.exclusionState(profile, found: found, source: .network)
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
    /// before the tunnel interface exists.
    func refreshExclusions(_ profile: TunnelProfile, generation: Generation) async throws {
        guard !profile.exclusions.hostNames.isEmpty, journal.snapshot().captiveWindow == nil,
              let identity = resource(generation).identity else { return }
        if Self.resolvesThroughTunnel(profile), exclusionState.profileID == profile.id, exclusionState.source == .tunnel {
            exclusionState.tunnelLookupAt = exclusionState.lastTunnelLookup.map { $0 + .seconds(Self.exclusionMinimumGapSeconds) } ?? .zero
            return
        }
        try await resolveExclusions(profile, generation: generation)
        let next = Self.routes(profile, interfaceName: identity.name, excluding: exclusionState.ranges)
        try await replaceTunnelRoutes(next, generation: generation)
        publish()
    }

    /// The tick's step for a tunnel that sets DNS servers: once the tunnel is active and a lookup is due, asks the tunnel's
    /// DNS for every excluded name, applies what changed (routes first, then the packet filter) and schedules the next lookup
    /// between `exclusionRetrySeconds` (a name unresolved) and `exclusionRefreshSeconds` (all resolved). A failed lookup leaves
    /// the name unresolved, so its traffic stays in the tunnel; the local network's resolver is never asked.
    func refreshTunnelExclusions(generation: Generation) async throws {
        guard case .active = snapshot.phase, let due = exclusionState.tunnelLookupAt, clock.now >= due,
              let profile = policyProfile, exclusionState.profileID == profile.id, Self.resolvesThroughTunnel(profile),
              journal.snapshot().captiveWindow == nil, let identity = resource(generation).identity else { return }
        let servers = profile.interface.dns.map(\.stringRepresentation)
        let index = identity.interfaceIndex
        let found = await lookUpExclusions(profile.exclusions.hostNames) { [ports] host in
            try await ports.resolver.resolve(host: host, throughTunnel: index, servers: servers)
        }
        try check(generation)
        var next = Self.exclusionState(profile, found: found, source: .tunnel)
        next.lastTunnelLookup = clock.now
        let seconds = next.unresolved.isEmpty ? Self.exclusionRefreshSeconds : Self.exclusionRetrySeconds
        next.tunnelLookupAt = clock.now + .seconds(seconds)
        let changed = next.ranges != exclusionState.ranges
        guard changed else {
            exclusionState = next
            publishExclusionReport(); publish()
            return
        }
        exclusionState = next
        publishExclusionReport()
        try await replaceTunnelRoutes(Self.routes(profile, interfaceName: identity.name, excluding: next.ranges), generation: generation)
        try await applyPolicy(.connected(interfaceName: identity.name, endpoints: endpointAddresses), generation: generation)
        publish()
    }

    /// Installs the new routes before removing the stale ones, so no destination is ever without a tunnel route between
    /// the two (every route is a utun route with its own destination and prefix). The canary route is kept as it is.
    func replaceTunnelRoutes(_ next: [RouteSpec], generation: Generation) async throws {
        var resources = resource(generation)
        let canary = resources.canaryRoute?.routes ?? []
        let current = resources.routes.filter { !canary.contains($0) }
        let added = next.filter { !current.contains($0) }
        let stale = current.filter { !next.contains($0) }
        guard !added.isEmpty || !stale.isEmpty else { return }
        resources.routes = canary + current + added
        try updateResource(resources, generation: generation)
        try await ports.routes.install(added, generation: generation)
        try check(generation)
        if !stale.isEmpty {
            try await ports.routes.removeRoutes(stale, of: generation)
            try check(generation)
        }
        resources = resource(generation)
        resources.routes = canary + next
        try updateResource(resources, generation: generation)
    }

    /// The state for `profile` given the addresses each name resolved to, answered by `source`. Resolved addresses that touch the tunnel's
    /// own
    /// addresses or DNS servers are dropped; when the carved plan would exceed the route limit, only the literals apply
    /// and every name is reported unresolved.
    static func exclusionState(
        _ profile: TunnelProfile, found: [String: [IPAddressRange]], source: ExclusionResolution.Source = .network,
    ) -> ExclusionResolutionState {
        let own = profile.interface.addresses.map(\.network) + profile.interface.dns.map(\.address)
        var state = ExclusionResolutionState(
            profileID: profile.id, literal: profile.exclusions.effectiveRanges(), ports: profile.exclusions.ports, source: source,
        )
        for name in profile.exclusions.hostNames {
            let usable = (found[name] ?? []).filter { address in !own.contains { $0.overlaps(address) } }
            if usable.isEmpty {
                state.unresolved.append(name)
            }
            state.resolved += usable
            if !usable.isEmpty {
                state.answers.append(ExclusionResolution(name: name, addresses: usable.map(\.address), source: source))
            }
        }
        state.resolved = Array(Set(state.resolved)).sorted()
        if routes(profile, interfaceName: "utun0", excluding: state.ranges).count > 4096 {
            state.resolved = []; state.answers = []; state.unresolved = profile.exclusions.hostNames
        }
        return state
    }

    /// Looks every name up concurrently within `exclusionResolutionSeconds`; on the deadline every name counts as
    /// unresolved. At most `TunnelExclusions.maximumAddressesPerHost` literal addresses per name.
    private func lookUpExclusions(
        _ names: [String], using resolve: @escaping @Sendable (String) async throws -> [String],
    ) async -> [String: [IPAddressRange]] {
        let task = Task { await Self.lookUp(names, resolve: resolve) }
        let result: Result<[String: [IPAddressRange]], any Error> = await withCheckedContinuation { continuation in
            let completion = ControllerCompletion(continuation)
            let deadline = Task { [operationClock] in
                do {
                    try await operationClock.sleep(for: .seconds(Self.exclusionResolutionSeconds)); try Task.checkCancellation()
                    guard let waiter = completion.take() else { return }
                    task.cancel(); waiter.resume(returning: .failure(DaemonFailure.portTimedOut))
                } catch { /* A completed lookup cancels this deadline. */ }
            }
            Task {
                let found = await task.value
                guard let waiter = completion.take() else { return }
                deadline.cancel(); waiter.resume(returning: .success(found))
            }
        }
        return (try? result.get()) ?? [:]
    }

    private static func lookUp(
        _ names: [String], resolve: @escaping @Sendable (String) async throws -> [String],
    ) async -> [String: [IPAddressRange]] {
        await withTaskGroup(of: (String, [IPAddressRange]).self) { group in
            for name in names {
                group.addTask {
                    let answers = await (try? resolve(name)) ?? []
                    let ranges = UnderlayResolver.validLiterals(answers).compactMap { try? IPAddressRange($0) }
                    return (name, Array(ranges.prefix(TunnelExclusions.maximumAddressesPerHost)))
                }
            }
            var found: [String: [IPAddressRange]] = [:]
            for await (name, ranges) in group {
                found[name] = ranges
            }
            return found
        }
    }
}
