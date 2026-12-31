// SPDX-License-Identifier: MIT
import Foundation
import WGEXCore
import WGEXDaemonProtocol

/// The routes that depend on the network this Mac is on: a tunnel route whose place that network holds, the scoped route
/// for the local network itself, and the scoped IPv6 halves for an endpoint under the tunnel's own routes.
package extension TunnelController {
    // MARK: A local network with one of the tunnel's own ranges

    /// `routes` without those whose exact place a local network of this Mac holds, on the primary interface or on another one
    /// (Wi-Fi beside Ethernet). Both cannot stand in the routing table, and refusing the whole start would name another VPN
    /// that does not exist. The rest is installed; the packet filter blocks what is left out on every interface but the
    /// tunnel (`policyUnroutedRanges`), so it reaches nothing, not even in the clear, and the status names it.
    func withoutLocalNetwork(_ routes: [RouteSpec], identity: TunnelIdentity) async -> [RouteSpec] {
        let held = routes.isEmpty ? [] : await ports.routes.localNetworkRoutes(routes, identity: identity, underlay: underlay)
        let overlaps = held.map { "\($0.destination)/\($0.prefixLength)" }.sorted()
        if overlaps != snapshot.localNetworkOverlaps {
            snapshot.localNetworkOverlaps = overlaps
            noteLostDNS()
        }
        return held.isEmpty ? routes : routes.filter { !held.contains($0) }
    }

    /// Port 53 stays shut on the physical interface, where the same address is another machine's, so with every DNS server in a
    /// left-out range no lookup gets through. The status names the range; this says what it costs.
    private func noteLostDNS() {
        let ranges = snapshot.localNetworkOverlaps.compactMap { try? IPAddressRange($0) }
        guard let profile = policyProfile, profile.installsTunnelDNS,
              profile.interface.dns.allSatisfy({ server in ranges.contains { $0.contains(server.address) } }) else { return }
        tunnelLog(profile.id, "The tunnel's DNS server is in a range this network uses too, so it cannot look up names here")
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

    /// The left-out ranges for the packet filter, bound to the intended tunnel's profile as `policyExclusions`.
    var policyUnroutedRanges: [IPAddressRange] {
        guard let profileID = intended?.profileID, policyProfileID == profileID else { return [] }
        return snapshot.localNetworkOverlaps.compactMap { try? IPAddressRange($0) }
    }

    /// A network on another interface than the primary one can end without a path change; a route change is its only sign.
    /// The routes it held then join the record again, which the caller installs.
    func revisitLocalNetworkRoutes(generation: Generation) async throws {
        let before = snapshot.localNetworkOverlaps
        guard !before.isEmpty else { return }
        try await settleLocalNetworkRoutes(generation: generation)
        guard snapshot.localNetworkOverlaps != before else { return }
        try await applyPolicy(journal.snapshot().pfPolicy, generation: generation)
    }

    // MARK: The local network's own route

    /// Brings the scoped link-level route for the local network (`OwnedCanaryRoute.localRoute`) to what the underlay needs,
    /// and adds it again when it is gone although the record holds it: the kernel removes it when the interface goes down.
    /// It is an addition like the IPv6 halves: when the system does not take it, or holds its own scoped route there, the
    /// record drops it and the tunnel goes on. A refusal is said once in the tunnel log; the system's own route does the
    /// same job, so nothing is said about it.
    func reconcileLocalRoute(generation: Generation) async throws {
        guard journal.snapshot().captiveWindow == nil, let canary = resource(generation).canaryRoute else { return }
        let network = underlay.v4 == canary.identity.interfaceIndex
            ? OwnedCanaryRoute.localNetwork(router: canary.router, subnets: underlay.localSubnets) : nil
        let next = canary.withLocalNetwork(network)
        if next == canary {
            guard let route = canary.localRoute else { return }
            let owned = await ports.routes.ownedRoutes()
            try check(generation)
            guard !owned.contains(route) else { return }
        } else {
            if let old = canary.localRoute {
                try await ports.routes.removeRoutes([old], of: generation)
                try check(generation)
            }
            try recordUnderlayRoutes(next, generation: generation)
        }
        guard let route = next.localRoute else { return }
        do {
            try await ports.routes.install([route], generation: generation)
            guard await ports.routes.ownedRoutes().contains(route) else { throw DaemonFailure.portNotOwned }
            refusedLocalNetwork = nil
        } catch {
            try check(generation)
            try await ports.routes.removeRoutes([route], of: generation)
            try check(generation)
            try recordUnderlayRoutes(next.withLocalNetwork(nil), generation: generation)
            // Every route change tries again; the log says it once for each tunnel and network.
            let refused = "\(generation.rawValue) \(next.localNetwork ?? "")"
            if error as? DaemonFailure != .foreignRoute, refusedLocalNetwork != refused, let profileID = intended?.profileID {
                tunnelLog(profileID, "The route to the local network was not added; the tunnel may stop if the router is forgotten")
                refusedLocalNetwork = refused
            }
        }
        try check(generation)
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
        try recordUnderlayRoutes(next, generation: generation)
        guard !next.ipv6Halves.isEmpty else { return }
        do {
            try await ports.routes.install(next.ipv6Halves, generation: generation)
            let owned = await ports.routes.ownedRoutes()
            guard next.ipv6Halves.allSatisfy(owned.contains) else { throw DaemonFailure.portNotOwned }
        } catch {
            try check(generation)
            try await ports.routes.removeRoutes(next.ipv6Halves, of: generation)
            try check(generation)
            try recordUnderlayRoutes(next.withIPv6Router(nil), generation: generation)
            tunnelLog(profile.id, "The IPv6 route for the tunnel's own packets could not be added; an IPv6 server may not answer")
        }
        try check(generation)
    }

    /// Journals `canary` in place of the current record, its routes before the tunnel's.
    private func recordUnderlayRoutes(_ canary: OwnedCanaryRoute, generation: Generation) throws {
        var resources = resource(generation)
        let old = resources.canaryRoute?.routes ?? []
        resources.routes = canary.routes + resources.routes.filter { !old.contains($0) }
        resources.canaryRoute = canary
        try updateResource(resources, generation: generation)
    }
}
