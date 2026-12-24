// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal

import Foundation
import WGEXCore
import WGEXDaemonProtocol

/// Only validated, literal values may enter the renderer or process argv.
public struct PFInterface: Sendable, Hashable {
    public let name: String

    public init(_ name: String) throws {
        guard !name.isEmpty, name.utf8.count < 16,
              name.utf8.allSatisfy({ (48 ... 57).contains($0) || (65 ... 90).contains($0) || (97 ... 122).contains($0) }),
              name.first?.isLetter == true
        else { throw DaemonFailure.pfInvalidInput("interface") }
        self.name = name
    }
}

public struct PFAddress: Sendable, Hashable, Comparable {
    public let range: IPAddressRange
    public var text: String {
        range.address
    }

    public var isIPv6: Bool {
        range.isIPv6
    }

    public init(_ text: String) throws {
        guard !text.contains("/") else { throw DaemonFailure.pfInvalidInput("host address") }
        range = try IPAddressRange(text)
    }

    public static func < (lhs: Self, rhs: Self) -> Bool {
        lhs.text < rhs.text
    }
}

/// A resolver's optional interface scope is kept separate from its literal address for pf.
public struct PFResolver: Sendable, Hashable {
    internal let address: PFAddress
    internal let interface: PFInterface?

    internal init(_ text: String) throws {
        let parts = text.split(separator: "%", omittingEmptySubsequences: false)
        guard parts.count <= 2, let first = parts.first else { throw DaemonFailure.pfInvalidInput("resolver scope") }
        address = try PFAddress(String(first))
        if parts.count == 2 {
            interface = try PFInterface(String(parts[1]))
        } else { interface = nil }
    }

    internal init(address: PFAddress, interface: PFInterface?) {
        self.address = address; self.interface = interface
    }
}

public struct PFEndpoint: Sendable, Hashable, Comparable {
    public enum Transport: String, Sendable, Hashable { case udp, tcp }
    public let address: PFAddress
    public let port: UInt16
    public let transport: Transport

    public init(address: PFAddress, port: UInt16, transport: Transport = .udp) throws {
        guard port > 0 else { throw DaemonFailure.pfInvalidInput("endpoint port") }
        self.address = address
        self.port = port
        self.transport = transport
    }

    /// Seam endpoint spelling: IPv4:port or [IPv6]:port, never a hostname.
    public init(_ text: String) throws {
        let host: String
        let portText: String
        if text.hasPrefix("["), let end = text.firstIndex(of: "]"), text[text.index(after: end)...].hasPrefix(":") {
            host = String(text[text.index(after: text.startIndex) ..< end])
            portText = String(text[text.index(end, offsetBy: 2)...])
        } else {
            let parts = text.split(separator: ":", omittingEmptySubsequences: false)
            guard parts.count == 2 else { throw DaemonFailure.pfInvalidInput("endpoint") }
            host = String(parts[0]); portText = String(parts[1])
        }
        guard let port = UInt16(portText), portText.allSatisfy(\.isNumber) else {
            throw DaemonFailure.pfInvalidInput("endpoint port")
        }
        try self.init(address: PFAddress(host), port: port)
    }

    public static func < (lhs: Self, rhs: Self) -> Bool {
        "\(lhs.address.text):\(lhs.port):\(lhs.transport.rawValue)" < "\(rhs.address.text):\(rhs.port):\(rhs.transport.rawValue)"
    }
}

public enum PFPhase: String, Sendable, CaseIterable {
    case disconnected, connecting, connected, disconnecting, error, lockdown
}

/// Canary target follows the available underlay family; loopback verifies an early-boot blocking anchor.
public enum PFCanaryFamily: Sendable, Equatable {
    /// TEST-NET IPv4 target.
    case ipv4
    /// Documentation IPv6 target.
    case ipv6
    /// No physical primary exists yet.
    case loopback
    /// Literal destination used by both the renderer and the sender.
    public var address: String {
        switch self { case .ipv4: "192.0.2.1"; case .ipv6: "2001:db8::1"; case .loopback: "127.0.0.2" }
    }

    /// Selects the first available physical family without substituting one family's interface for another.
    public static func choose(_ underlay: UnderlaySnapshot) -> Self {
        underlay.v4 != nil ? .ipv4 : (underlay.v6 != nil ? .ipv6 : .loopback)
    }
}

public struct PFModifiers: Sendable, Equatable {
    /// Family selected for the evaluation canary.
    public let canary: PFCanaryFamily
    public let allowLAN: Bool
    public let captiveWindow: Bool
    public let ipv6Policy: IPv6Policy
    /// The profile's peer routes leave some IPv4 destinations outside the tunnel (DEC-225).
    public let allowOutsideIPv4: Bool
    public let appleServices: AppleServiceRouteTo?
    public let ipv6Underlay: PFInterface?
    /// The intended tunnel's excluded destinations (DEC-087): canonical, sorted, never a default route. Passed on the
    /// physical interface like the "Allow local network" ranges.
    public let exclusions: [IPAddressRange]
    /// The intended tunnel's excluded local ports (DEC-126), sorted and deduplicated: passed on the physical interface
    /// only to and from that interface's own addresses, for apps bound to it.
    public let exclusionPorts: [PortExclusion]
    /// IPv4 translation of the listed ports for any app (M08-T18, DEC-131): rendered only while connected, outside a
    /// captive window, on an IPv4 underlay; nil keeps the DEC-126 bound-only form.
    public let portNAT: PFPortNAT?
    /// IPv6 translation of the listed ports (M08-T20): rendered under the same conditions on the IPv6 underlay
    /// (`ipv6Underlay`, else the primary), only with an IPv6 router and NAT address; nil keeps IPv6 listed-port traffic
    /// of unbound apps in the tunnel.
    public let portNAT6: PFPortNAT?
    /// The tunnel's kill switch (owner decision 20 Dec 2026), with the global Lockdown folded in by `configuredProfile`. On, every
    /// blocking state ends in `block all` and no local network pass is rendered. Off, no state ends in a final block (the DNS
    /// blocks, tunnel-range block and IPv6 block still apply while the intent to be connected holds, S3); only
    /// `.disconnecting` renders just the canary and loopback pass. `.lockdown` always blocks. The default is on: a caller that
    /// does not know fails closed.
    public let killSwitch: Bool
    /// Table = off with the kill switch off: no route sends anything into the tunnel, so the tunnel-range and outside-IPv6
    /// blocks cannot rely on a route (the `::/0` blackhole is gone) or on the primary underlay alone. They render without an
    /// interface binding, so they hold on every interface; the tunnel's own pass precedes them.
    public let routesUnmanaged: Bool
    /// The global Lockdown or the tunnel's always-on lockdown is in force. The kill switch already covers it (`killSwitch`);
    /// this says why it blocks, so the outside-IPv6 pass renders only while the tunnel is connected and no sign-in window
    /// renders at all.
    public let lockdown: Bool
    /// Ranges of the tunnel that have no route, because a local network of this Mac holds their place. That network may be on
    /// another interface than the primary one, so they are blocked on every interface but the tunnel.
    public let unroutedRanges: [IPAddressRange]

    public init(
        allowLAN: Bool = false, captiveWindow: Bool = false, ipv6Policy: IPv6Policy = .tunnel,
        appleServices: AppleServiceRouteTo? = nil,
        ipv6Underlay: PFInterface? = nil, canary: PFCanaryFamily = .ipv4, exclusions: [IPAddressRange] = [],
        exclusionPorts: [PortExclusion] = [], portNAT: PFPortNAT? = nil, portNAT6: PFPortNAT? = nil,
        allowOutsideIPv4: Bool = false, killSwitch: Bool = true, routesUnmanaged: Bool = false, lockdown: Bool = false,
        unroutedRanges: [IPAddressRange] = [],
    ) {
        self.killSwitch = killSwitch
        self.lockdown = lockdown
        self.unroutedRanges = Array(Set(unroutedRanges.map(\.network))).sorted()
        self.routesUnmanaged = routesUnmanaged
        self.canary = canary
        self.portNAT = portNAT; self.portNAT6 = portNAT6
        self.exclusions = Array(Set(exclusions.filter { $0.prefixLength > 0 }.map(\.network))).sorted()
        self.exclusionPorts = Array(Set(exclusionPorts)).sorted()
        self.allowLAN = allowLAN
        self.captiveWindow = captiveWindow
        self.allowOutsideIPv4 = allowOutsideIPv4
        self.ipv6Policy = ipv6Policy; self.appleServices = appleServices
        self.ipv6Underlay = ipv6Underlay
    }
}

/// The values of one family's port translation (M08-T15 section 1): the tunnel's own addresses of that family (the NAT
/// sources), their Address networks (kept in the tunnel) and the physical interface's on-link router, which `route-to`
/// needs as a literal next hop. The tunnel and physical interfaces come from the context.
public struct PFPortNAT: Sendable, Equatable {
    /// Tag set by the nat rule and required by the stateful pass, so only translated packets create state.
    public static let tag = "WGEX_PX"
    /// Where the stateful pass sends the replies: `net.inet.ip.check_interface=1` drops a reply addressed to the tunnel
    /// address that arrives on the physical interface, while lo0 accepts any local address (DEC-139, variant v1).
    public static let replyGateway = "127.0.0.1"
    /// The IPv6 form of `replyGateway` (`net.inet6.ip6.check_interface=1` applies the same way, M08-T16 round 3).
    public static let replyGateway6 = "::1"
    public let addresses: [PFAddress]
    public let networks: [IPAddressRange]
    public let router: PFAddress
    /// The IPv6 translation's target literal, the underlay's preferred global address (M08-T20); nil for IPv4, whose
    /// nat rule names `(U:0)`.
    public let target: PFAddress?

    public var family: PFRule.Family {
        target == nil ? .ipv4 : .ipv6
    }

    /// The pass that keeps the translated flow's state delivers its replies through lo0 to this next hop.
    public var replyTo: String {
        family == .ipv6 ? Self.replyGateway6 : Self.replyGateway
    }

    /// Nil without an IPv4 tunnel address or an IPv4 router literal: listed-port traffic then stays in the tunnel.
    public init?(addresses: [IPAddressRange], router: String?) {
        let v4 = addresses.filter { !$0.isIPv6 }
        guard let router, let gateway = try? PFAddress(router), !gateway.isIPv6, !v4.isEmpty,
              let hosts = try? v4.map({ try PFAddress($0.address) })
        else { return nil }
        self.addresses = Array(Set(hosts)).sorted()
        networks = Array(Set(v4.map(\.network))).sorted()
        self.router = gateway; target = nil
    }

    /// The IPv6 translation of `profile` on `underlay` (M08-T20): only with an IPv6 default router on the primary IPv6
    /// service, an IPv6 underlay interface, its router and NAT address; otherwise IPv6 listed ports stay in the tunnel.
    public static func ipv6(_ profile: TunnelProfile?, underlay: UnderlaySnapshot) -> PFPortNAT? {
        guard underlay.ipv6DefaultRouteAvailable, underlay.interfaceV6Name != nil else { return nil }
        return PFPortNAT(ipv6Sources: ipv6Sources(profile), router: underlay.ipv6Router, target: underlay.ipv6NATAddress)
    }

    /// The tunnel's IPv6 sources (M08-T20): the profile's own IPv6 addresses only. The placeholder the daemon assigns
    /// when the profile routes IPv6 without one (`TunnelController.ipv6RouteAddress`) is never a source, so such a
    /// tunnel gets no IPv6 translation and its listed IPv6 traffic stays in the tunnel (M08-T20 R1).
    public static func ipv6Sources(_ profile: TunnelProfile?) -> [IPAddressRange] {
        profile?.interface.addresses.filter(\.isIPv6) ?? []
    }

    /// The IPv6 translation (M08-T20): nil without an IPv6 tunnel source, an IPv6 router literal or a global unicast
    /// (2000::/3) NAT address, so IPv6 listed-port traffic then stays in the tunnel (not blocked, not leaked).
    public init?(ipv6Sources addresses: [IPAddressRange], router: String?, target: String?) {
        let v6 = addresses.filter(\.isIPv6)
        guard let router, let gateway = try? PFAddress(router), gateway.isIPv6,
              let target, let literal = try? PFAddress(target), literal.isIPv6, literal.range.bytes[0] & 0xE0 == 0x20, !v6.isEmpty,
              let hosts = try? v6.map({ try PFAddress($0.address) })
        else { return nil }
        self.addresses = Array(Set(hosts)).sorted()
        networks = Array(Set(v6.map(\.network))).sorted()
        self.router = gateway; self.target = literal
    }
}

/// One translation rule of the anchor's nat ruleset: `nat on U inet proto P from A port N to any tag T -> (U:0)
/// static-port`, or for IPv6 `nat on U6 inet6 ... -> T6 static-port` with the literal target (M08-T20). The port is
/// kept, so peers see the physical address with the listed port.
public struct PFNATRule: Sendable, Equatable {
    public let interface: PFInterface
    public let proto: PFRule.ProtocolName
    public let source: PFAddress
    public let port: UInt16
    public let portEnd: UInt16
    public let tag: String
    /// The IPv6 target literal; nil translates to `(U:0)` (IPv4).
    public var target: PFAddress?
}

/// Values supplied by the underlay/controller, never discovered by the renderer.
public struct PFContext: Sendable {
    public let underlay: PFInterface
    public let tunnel: PFInterface?
    public let endpoints: [PFEndpoint]
    public let resolvers: [PFAddress]
    package let scopedResolvers: [PFResolver]
    public let tunnelDNS: [PFAddress]
    public let lanTunnelDNS: [PFAddress]
    /// The profile's DNS servers that no AllowedIPs entry carries: their route is the physical one, so port 53 passes there.
    package let outsideDNS: [PFAddress]
    /// The profile's ListenPort, passed inbound to the interface's own address so a peer without an Endpoint can connect.
    package let listenPort: UInt16?
    public let useSystemDNS: Bool
    public let lanSubnets: [IPAddressRange]
    public let tunnelRanges: [IPAddressRange]
    public let consoleUID: UInt32
    #if WGEX_LAB_BUILD
        /// Host-only SSH exception for guest automation; absent from production builds.
        public var labEscapeHatch: PFAddress?
    #endif

    public init(
        underlay: PFInterface, tunnel: PFInterface? = nil, endpoints: [PFEndpoint] = [],
        resolvers: [PFAddress] = [], tunnelDNS: [PFAddress] = [], lanTunnelDNS: [PFAddress] = [],
        lanSubnets: [IPAddressRange] = [], tunnelRanges: [IPAddressRange] = [], useSystemDNS: Bool = false, consoleUID: UInt32,
        scopedResolvers: [PFResolver] = [], outsideDNS: [PFAddress] = [], listenPort: UInt16? = nil,
        localSubnets: [IPAddressRange]? = nil,
    ) throws {
        // A LAN DNS server is judged against the real subnets; `lanSubnets` may be narrowed to the gateway for the passes.
        guard lanSubnets.allSatisfy({ $0.networkPrefixLength > 0 }),
              lanTunnelDNS.allSatisfy({ address in (localSubnets ?? lanSubnets).contains { $0.contains(address.range) } })
        else { throw DaemonFailure.pfInvalidInput("LAN subnet") }
        self.underlay = underlay; self.tunnel = tunnel
        self.endpoints = Array(Set(endpoints)).sorted()
        self.resolvers = Array(Set(resolvers)).sorted()
        self.scopedResolvers = Array(Set(scopedResolvers)).sorted {
            ($0.address.text, $0.interface?.name ?? "") < ($1.address.text, $1.interface?.name ?? "")
        }
        self.tunnelDNS = Array(Set(tunnelDNS)).sorted()
        self.lanTunnelDNS = Array(Set(lanTunnelDNS)).sorted()
        self.outsideDNS = Array(Set(outsideDNS)).sorted(); self.listenPort = listenPort
        self.useSystemDNS = useSystemDNS
        self.lanSubnets = Array(Set(lanSubnets.map(\.network))).sorted()
        self.tunnelRanges = Array(Set(tunnelRanges.filter { $0.networkPrefixLength > 0 }.map(\.network) + tunnelDNS.map(\.range))).sorted()
        self.consoleUID = consoleUID
        #if WGEX_LAB_BUILD
            labEscapeHatch = nil
        #endif
    }
}

public struct PFRule: Sendable, Equatable {
    public enum Action: String, Sendable { case pass, block = "block drop" }
    public enum Direction: String, Sendable { case inbound = "in", outbound = "out" }
    public enum Family: String, Sendable { case ipv4 = "inet", ipv6 = "inet6" }
    public enum ProtocolName: String, Sendable { case udp, tcp, icmp, icmp6 }
    public enum Address: Sendable, Equatable {
        /// `interfaceAddress` is the interface's own addresses, `(en0)`, followed by pf as they change.
        case any, literal(String), interfaceNetwork(PFInterface), interfaceAddress(PFInterface)
        public var text: String {
            switch self {
            case .any: "any"
            case let .literal(value): value
            case let .interfaceNetwork(interface): "(\(interface.name):network)"
            case let .interfaceAddress(interface): "(\(interface.name))"
            }
        }
    }

    public let action: Action
    public var direction: Direction?
    public var interface: PFInterface?
    /// Explicitly scoped resolver rules must not be copied to another underlay.
    package var preserveInterface = false
    public var family: Family?
    public var proto: ProtocolName?
    public var source: Address = .any
    public var sourcePort: UInt16?
    public var destination: Address = .any
    public var destinationPort: UInt16?
    /// Inclusive upper bound when the port selector is a range (`port 6881:6889`); nil for a single port.
    public var sourcePortEnd: UInt16?
    public var destinationPortEnd: UInt16?
    public var uid: UInt32?
    public var icmpType: UInt8?
    public var keepState = false
    public var label: String?
    public var routeTo: PFInterface?
    /// Next hop of `routeTo`, rendered `route-to (en0 192.168.64.1)`; nil renders `route-to (utun4)`.
    public var routeToGateway: PFAddress?
    /// `reply-to (lo0 127.0.0.1)`: where the replies matching this rule's state are delivered.
    public var replyTo: PFInterface?
    public var replyToGateway: PFAddress?
    /// `tag X` marks matching packets; `tagged X` matches only packets carrying the tag.
    public var tag: String?
    public var tagged: String?
    /// `keep state (if-bound)`: the state matches only on this rule's interface.
    public var ifBound = false

    package init(_ action: Action) {
        self.action = action
    }
}
