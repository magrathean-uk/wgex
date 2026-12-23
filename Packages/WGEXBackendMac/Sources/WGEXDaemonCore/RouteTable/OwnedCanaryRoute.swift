// SPDX-License-Identifier: MIT
import Foundation
import WGEXCore
import WGEXDaemonProtocol

/// The scoped underlay routes the daemon owns on the physical interface: through its IPv4 router the blocked evaluation
/// destination (the canary), and for a tunnel that lists local ports (DEC-126) or whose routes cover an IPv4 endpoint
/// (M04-T43, the engine's own bound sockets) the two scoped /1 halves; through its IPv6 router the two IPv6 halves, for a
/// tunnel whose routes cover an IPv6 endpoint.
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

    /// Every underlay route this record owns, the canary first: it is installed first and removed last.
    public var routes: [RouteSpec] {
        [route] + scopedHalves + ipv6Halves
    }

    /// The router `route` goes through; nil for a route this record does not own.
    package func router(for route: RouteSpec) -> String? {
        ipv6Halves.contains(route) ? ipv6Router : (routes.contains(route) ? router : nil)
    }

    public init(identity: TunnelIdentity, router: String, portRoutes: Bool = false) throws {
        guard let address = try? IPAddressRange(router), !address.isIPv6, !router.contains("/"),
              address.bytes.contains(where: { $0 != 0 }), identity.interfaceIndex > 0 else { throw DaemonFailure.routeInvalidRoute }
        self.identity = identity; self.router = address.address; self.portRoutes = portRoutes; ipv6Router = nil
    }

    /// The same canary with or without the scoped halves.
    public func withPortRoutes(_ enabled: Bool) -> OwnedCanaryRoute {
        Self(unchecked: identity, router: router, portRoutes: enabled, ipv6Router: ipv6Router)
    }

    /// The same canary with the IPv6 halves through `router`, or without them (nil, or no usable IPv6 address).
    public func withIPv6Router(_ router: String?) -> OwnedCanaryRoute {
        let address = router.flatMap { try? IPAddressRange($0) }
            .flatMap { $0.isIPv6 && $0.prefixLength == 128 && $0.bytes.contains(where: { $0 != 0 }) ? $0.address : nil }
        return Self(unchecked: identity, router: self.router, portRoutes: portRoutes, ipv6Router: address)
    }

    private init(unchecked identity: TunnelIdentity, router: String, portRoutes: Bool, ipv6Router: String?) {
        self.identity = identity; self.router = router; self.portRoutes = portRoutes; self.ipv6Router = ipv6Router
    }

    private enum CodingKeys: String, CodingKey { case identity, router, portRoutes, ipv6Router }

    /// A journal written before M08-T12 has no `portRoutes`: that canary owns its host route alone. One written before the
    /// IPv6 halves existed has no `ipv6Router`: there were none.
    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        try self.init(
            unchecked: container.decode(TunnelIdentity.self, forKey: .identity),
            router: container.decode(String.self, forKey: .router),
            portRoutes: container.decodeIfPresent(Bool.self, forKey: .portRoutes) ?? false,
            ipv6Router: container.decodeIfPresent(String.self, forKey: .ipv6Router),
        )
    }
}
