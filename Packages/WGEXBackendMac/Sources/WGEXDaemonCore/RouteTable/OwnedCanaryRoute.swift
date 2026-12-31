// SPDX-License-Identifier: MIT
import Foundation
import WGEXCore
import WGEXDaemonProtocol

/// The scoped underlay routes the daemon owns on the physical interface: through its IPv4 router the blocked evaluation
/// destination (the canary), and for a tunnel that lists local ports (DEC-126) or whose routes cover an IPv4 endpoint
/// (M04-T43, the engine's own bound sockets) the two scoped /1 halves; through its IPv6 router the two IPv6 halves, for a
/// tunnel whose routes cover an IPv6 endpoint. Beside the IPv4 halves, a scoped link-level route for the local network.
/// Never an endpoint escape: a scoped route is used only by a socket bound to that interface (IP_BOUND_IF), never by
/// unbound traffic, and the packet filter still decides what such a socket may send.
public struct OwnedCanaryRoute: Codable, Sendable, Hashable {
    public let identity: TunnelIdentity
    public let router: String
    /// The scoped 0.0.0.0/1 and 128.0.0.0/1 halves on the physical interface. Under the tunnel's /1 routes XNU finds no
    /// route for a socket bound to en0 unless one is scoped to en0 (M1-05 D4), so without them an app bound to the
    /// physical interface on a listed port fails with EHOSTUNREACH before pf sees it (M08-T12, lab EXCL-PORT). Halves,
    /// not a scoped default: configd may own a scoped default on the same interface, and these never collide with it.
    public let portRoutes: Bool
    /// The router of the scoped ::/1 and 8000::/1 halves on the same interface, without a scope; nil when there are none.
    public let ipv6Router: String?
    /// The IPv4 network around the router that `localRoute` covers, in CIDR form; nil when there is no such route.
    public let localNetwork: String?

    public var route: RouteSpec {
        RouteSpec(destination: "192.0.2.1", prefixLength: 32, interfaceName: identity.name)
    }

    /// The scoped halves, empty unless `portRoutes` (the journal key keeps its M08-T12 name).
    public var scopedHalves: [RouteSpec] {
        portRoutes ? ["0.0.0.0", "128.0.0.0"].map { RouteSpec(destination: $0, prefixLength: 1, interfaceName: identity.name) } : []
    }

    /// The scoped IPv6 halves, empty without an IPv6 router. Under the tunnel's own ::/1 and 8000::/1 the engine's bound
    /// IPv6 socket needs them for the same reason as the IPv4 ones.
    public var ipv6Halves: [RouteSpec] {
        ipv6Router == nil ? [] : ["::", "8000::"].map { RouteSpec(destination: $0, prefixLength: 1, interfaceName: identity.name) }
    }

    /// The scoped, link-level route for the local network. XNU resolves an address on the primary interface through scoped
    /// routes first, so the halves also catch the router's own address: once its ARP entry is gone, the router would be
    /// looked up through the router, and the tunnel would stay dead. This route keeps the local network on the link.
    public var localRoute: RouteSpec? {
        guard portRoutes, let localNetwork, let range = try? IPAddressRange(localNetwork), !range.isIPv6, !range.hasHostBits,
              Self.localPrefixes.contains(range.prefixLength) else { return nil }
        return RouteSpec(destination: range.address, prefixLength: range.networkPrefixLength, interfaceName: identity.name)
    }

    /// The prefix lengths a local route may have: no wider than the /16 the packet filter allows a local subnet, and no
    /// single host.
    package static let localPrefixes = Int(UnderlaySnapshot.widestIPv4LocalSubnet) ... 31

    /// The network the local route covers: the most specific IPv4 subnet of `subnets` that contains `router`, narrowed to
    /// the /16 around the router when it is wider; nil without such a subnet or for a /32.
    package static func localNetwork(router: String, subnets: [IPAddressRange]) -> String? {
        guard let gateway = try? IPAddressRange(router), !gateway.isIPv6,
              let subnet = subnets.filter({ !$0.isIPv6 && $0.contains(gateway) }).map(\.networkPrefixLength).max() else { return nil }
        let prefix = max(Int(subnet), localPrefixes.lowerBound)
        guard localPrefixes.contains(prefix),
              let range = try? IPAddressRange(validatingBytes: gateway.bytes, prefixLength: prefix) else { return nil }
        return range.network.stringRepresentation
    }

    /// Every underlay route this record owns, the canary first: it is installed first and removed last.
    public var routes: [RouteSpec] {
        [route] + scopedHalves + [localRoute].compactMap(\.self) + ipv6Halves
    }

    /// The router `route` goes through; nil for the local route and for a route this record does not own.
    package func router(for route: RouteSpec) -> String? {
        if route == localRoute {
            return nil
        }
        return ipv6Halves.contains(route) ? ipv6Router : (routes.contains(route) ? router : nil)
    }

    public init(identity: TunnelIdentity, router: String, portRoutes: Bool = false) throws {
        guard let address = try? IPAddressRange(router), !address.isIPv6, !router.contains("/"),
              address.bytes.contains(where: { $0 != 0 }), identity.interfaceIndex > 0 else { throw DaemonFailure.routeInvalidRoute }
        self.identity = identity; self.router = address.address; self.portRoutes = portRoutes; ipv6Router = nil; localNetwork = nil
    }

    /// The same canary with or without the scoped halves; the local route goes with them.
    public func withPortRoutes(_ enabled: Bool) -> OwnedCanaryRoute {
        Self(
            unchecked: identity, router: router, portRoutes: enabled, ipv6Router: ipv6Router,
            localNetwork: enabled ? localNetwork : nil,
        )
    }

    /// The same canary with the local route for `network`, or without it (nil, or no IPv4 halves).
    public func withLocalNetwork(_ network: String?) -> OwnedCanaryRoute {
        Self(
            unchecked: identity, router: router, portRoutes: portRoutes, ipv6Router: ipv6Router,
            localNetwork: portRoutes ? network : nil,
        )
    }

    /// The same canary with the IPv6 halves through `router`, or without them (nil, or no usable IPv6 address).
    public func withIPv6Router(_ router: String?) -> OwnedCanaryRoute {
        let address = router.flatMap { try? IPAddressRange($0) }
            .flatMap { $0.isIPv6 && $0.prefixLength == 128 && $0.bytes.contains(where: { $0 != 0 }) ? $0.address : nil }
        return Self(unchecked: identity, router: self.router, portRoutes: portRoutes, ipv6Router: address, localNetwork: localNetwork)
    }

    private init(unchecked identity: TunnelIdentity, router: String, portRoutes: Bool, ipv6Router: String?, localNetwork: String?) {
        self.identity = identity; self.router = router; self.portRoutes = portRoutes; self.ipv6Router = ipv6Router
        self.localNetwork = localNetwork
    }

    private enum CodingKeys: String, CodingKey { case identity, router, portRoutes, ipv6Router, localNetwork }

    /// A journal written before M08-T12 has no `portRoutes`: that canary owns its host route alone. One written before the
    /// IPv6 halves existed has no `ipv6Router`: there were none. The same holds for `localNetwork`.
    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        try self.init(
            unchecked: container.decode(TunnelIdentity.self, forKey: .identity),
            router: container.decode(String.self, forKey: .router),
            portRoutes: container.decodeIfPresent(Bool.self, forKey: .portRoutes) ?? false,
            ipv6Router: container.decodeIfPresent(String.self, forKey: .ipv6Router),
            localNetwork: container.decodeIfPresent(String.self, forKey: .localNetwork),
        )
    }
}
