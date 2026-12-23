// SPDX-License-Identifier: MIT
import Foundation
import WGEXCore
import WGEXDaemonProtocol

/// The routes that depend on the network this Mac is on: a tunnel route whose place that network holds, and the scoped
/// IPv6 halves for an endpoint under the tunnel's own routes.
package extension TunnelController {
    // MARK: A local network with one of the tunnel's own ranges

    /// `routes` without those whose exact place the Mac's own local network holds. Both cannot stand in the routing table,
    /// and refusing the whole start would name another VPN that does not exist. The rest is installed; the packet filter
    /// blocks the tunnel's ranges on the physical interface, so what is left out reaches nothing, not even in the clear, and
    /// the status names it.
    func withoutLocalNetwork(_ routes: [RouteSpec], identity: TunnelIdentity) async -> [RouteSpec] {
        let local = Set(underlay.lanSubnets.map {
            RouteSpec(destination: $0.network.address, prefixLength: $0.networkPrefixLength, interfaceName: identity.name)
        })
        let candidates = routes.filter(local.contains)
        let held = candidates.isEmpty
            ? [] : await ports.routes.localNetworkRoutes(candidates, identity: identity, underlay: underlay)
        snapshot.localNetworkOverlaps = held.map { "\($0.destination)/\($0.prefixLength)" }.sorted()
        return held.isEmpty ? routes : routes.filter { !held.contains($0) }
    }

    /// Before the journalled routes are installed again on a network that may have changed: a route the new local network
    /// holds leaves the record, and one the old network held comes back. The caller installs the record.
    func settleLocalNetworkRoutes(generation: Generation) async throws {
        guard let identity = resource(generation).identity else { return }
        let canary = resource(generation).canaryRoute?.routes ?? []
        let current = resource(generation).routes.filter { !canary.contains($0) }
        let left = snapshot.localNetworkOverlaps.compactMap { try? IPAddressRange($0) }.map {
            RouteSpec(destination: $0.address, prefixLength: $0.networkPrefixLength, interfaceName: identity.name)
        }
        let next = await withoutLocalNetwork(current + left.filter { !current.contains($0) }, identity: identity)
        try check(generation)
        guard next != current else { return }
        var resources = resource(generation)
        resources.routes = canary + next
        try updateResource(resources, generation: generation)
    }

    // MARK: Scoped IPv6 halves

    /// Whether one of `routes` covers an IPv6 endpoint: the IPv6 half of `needsScopedHalves`.
    static func needsScopedIPv6Halves(routes: [RouteSpec], endpoints: [Endpoint]) -> Bool {
        let covering = routes.compactMap { try? IPAddressRange("\($0.destination)/\($0.prefixLength)") }.filter(\.isIPv6)
        return endpoints.contains { endpoint in
            guard let address = try? IPAddressRange(endpoint.host), address.isIPv6 else { return false }
            return covering.contains { $0.contains(address) }
        }
    }

    /// Brings the scoped ::/1 and 8000::/1 halves on the physical interface to what the current endpoints and router need,
    /// after the canary and the tunnel's routes are in place. The engine's IPv6 socket is bound to that interface, and under
    /// the tunnel's own routes a bound socket has a route only when one is scoped there (`needsScopedHalves`; XNU's scoped
    /// lookup is the same code for both families). The halves live in the canary's record, so they need an IPv4 underlay on
    /// the same interface. They are an addition: when the system does not take them, the record drops them, the tunnel log
    /// says so and the tunnel goes on as it would without them.
    func reconcileIPv6Halves(_ profile: TunnelProfile, identity: TunnelIdentity, generation: Generation) async throws {
        guard journal.snapshot().captiveWindow == nil, let canary = resource(generation).canaryRoute else { return }
        let routes = Self.routes(profile, interfaceName: identity.name, excluding: exclusionRanges(for: profile))
        let endpoints = rotation.candidates.values.flatMap(\.self)
        let wanted = underlay.v6 == canary.identity.interfaceIndex && Self.needsScopedIPv6Halves(routes: routes, endpoints: endpoints)
        let next = canary.withIPv6Router(wanted ? underlay.ipv6Router : nil)
        guard next != canary else { return }
        if !canary.ipv6Halves.isEmpty {
            try await ports.routes.removeRoutes(canary.ipv6Halves, of: generation)
            try check(generation)
        }
        try recordIPv6Halves(next, generation: generation)
        guard !next.ipv6Halves.isEmpty else { return }
        do {
            try await ports.routes.install(next.ipv6Halves, generation: generation)
            let owned = await ports.routes.ownedRoutes()
            guard next.ipv6Halves.allSatisfy(owned.contains) else { throw DaemonFailure.portNotOwned }
        } catch {
            try check(generation)
            try await ports.routes.removeRoutes(next.ipv6Halves, of: generation)
            try check(generation)
            try recordIPv6Halves(next.withIPv6Router(nil), generation: generation)
            tunnelLog(profile.id, "The IPv6 route for the tunnel's own packets could not be added; an IPv6 server may not answer")
        }
        try check(generation)
    }

    /// Journals `canary` in place of the current record, its routes before the tunnel's.
    private func recordIPv6Halves(_ canary: OwnedCanaryRoute, generation: Generation) throws {
        var resources = resource(generation)
        let old = resources.canaryRoute?.routes ?? []
        resources.routes = canary.routes + resources.routes.filter { !old.contains($0) }
        resources.canaryRoute = canary
        try updateResource(resources, generation: generation)
    }
}
