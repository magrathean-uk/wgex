// SPDX-License-Identifier: MIT
// swiftformat:disable redundantInternal
import Foundation
import Testing
import WGEXCore
@testable import WGEXDaemonCore
import WGEXDaemonProtocol

/// M08-T20 (design M08-T15 section 1, IPv6): the dual-stack tunnel A=10.77.0.2/24 and A6=fd77::2/64, the IPv6 underlay
/// router R6=fe80::1 and its preferred global address T6=2001:db8:1::5, the NAT66 target.
internal enum PortNAT6Fixture {
    internal static let source6 = "fd77::2"
    internal static let router6 = "fe80::1"
    internal static let target6 = "2001:db8:1::5"
    internal static let placeholder = "fdf0:7765:7800::1"
    /// pfctl prints an IPv6 host as `addr[port]`; the translated state names A6 in parentheses.
    internal static let natState6 = "en1 udp 2001:db8:1::5[1911] (fd77::2[1911]) -> 2001:db8::99[3478]       MULTIPLE:SINGLE"

    internal enum Shape: Sendable { case split, shared, ipv6Only }

    /// `split`: IPv4 on en0 and IPv6 on `ipv6Name` (en1); `shared`: both on en0; `ipv6Only`: IPv6 on en0 and no IPv4.
    /// No IPv6 router means no IPv6 default route, as the configd reader reports it.
    internal static func underlay(
        _ shape: Shape = .split, router6: String? = router6, target6: String? = target6, ipv6Name: String = "en1",
    ) -> UnderlaySnapshot {
        let name6 = shape == .split ? ipv6Name : "en0"
        let names = Array(Set(shape == .ipv6Only ? [name6] : ["en0", name6])).sorted()
        return UnderlaySnapshot(
            v4: shape == .ipv6Only ? nil : 4, v6: shape == .split ? 5 : 4, resolvers: ["192.168.64.1"], interfaceNames: names,
            interfaceV4Name: shape == .ipv6Only ? nil : "en0", interfaceV6Name: name6, lanSubnets: [],
            ipv6DefaultRouteAvailable: router6 != nil,
            ipv4Router: shape == .ipv6Only ? nil : "192.168.64.1", ipv4Address: shape == .ipv6Only ? nil : "192.168.64.2",
            ipv6Router: router6, ipv6NATAddress: target6,
        )
    }

    internal static func modifiers(
        _ ports: [String] = ["6881-6889/udp", "1911"], underlay: UnderlaySnapshot = underlay(),
    ) throws -> PolicyModifiers {
        try PolicyModifiers(
            allowLAN: false, captiveWindow: nil, consoleUID: 501, underlay: underlay, exclusionPorts: ports.map(PortExclusion.init),
        )
    }

    /// The dual-stack tunnel; `ipv6Address: false` leaves the IPv4-only fixture, whose blockOutside routes IPv6 into the
    /// tunnel over the placeholder address.
    internal static func profile(ipv6Address: Bool = true, ports: [String] = []) throws -> TunnelProfile {
        var profile = try PortNATFixture.profile(ports: ports)
        if ipv6Address {
            profile.interface.addresses = try [IPAddressRange("10.77.0.2/24"), IPAddressRange("fd77::2/64")]
            profile.interface.dns = try [DNSServer("10.77.0.1"), DNSServer("fd77::1")]
            profile.peers[0].allowedIPs = try [IPAddressRange("0.0.0.0/0"), IPAddressRange("::/0")]
        }
        return profile
    }

    /// `ipv6Translation` is the seam that enables the inert IPv6 translation (DEC-189); nil leaves the initialiser's
    /// production default in place, so a test of the default fails if that default ever flips (M08-T19d).
    internal static func enforcer(
        _ system: PFNATSystem, journal: PFMemoryJournal = PFMemoryJournal(), underlay: UnderlaySnapshot = underlay(),
        profile: TunnelProfile? = nil, ipv6Translation: Bool? = true,
    ) async throws -> PolicyEnforcer {
        let runner = PFCtl(system: system)
        let context = try PFContext(underlay: PFInterface(underlay.interfaceV4Name ?? "en0"), consoleUID: 501)
        let probe: @Sendable () async throws -> Void = { await system.probe() }
        let enforcer = if let ipv6Translation {
            try PolicyEnforcer(
                runner: runner, journal: journal, context: context, canaryProbe: probe, ipv6PortTranslation: ipv6Translation,
            )
        } else {
            try PolicyEnforcer(runner: runner, journal: journal, context: context, canaryProbe: probe)
        }
        try await enforcer.configureProfile(profile ?? Self.profile())
        try await enforcer.setModifiers(Self.modifiers(underlay: underlay))
        return enforcer
    }

    internal static func namesSource6(_ states: [String]) -> Bool {
        states.contains { $0.contains(source6 + "[") }
    }
}

// MARK: Render

/// The inet6 branch of the renderer: the nat rules on the IPv6 underlay with the literal target, block A on the tunnel
/// with route-to the IPv6 router, block B on the IPv6 underlay with replies through lo0 to ::1.
@Suite(.timeLimit(.minutes(1)))
private struct PortNATIPv6RenderTests {
    typealias F = PortNAT6Fixture

    static func context(ipv6Only: Bool = false) throws -> PFContext {
        if ipv6Only {
            return try PFContext(
                underlay: PFInterface("en0"), tunnel: PFInterface("utun4"),
                endpoints: [PFEndpoint("[2001:db8::51]:51820")], resolvers: [PFAddress("2001:db8:1::1")],
                tunnelDNS: [PFAddress("fd77::1")], lanSubnets: [IPAddressRange("2001:db8:1::/64")],
                tunnelRanges: [IPAddressRange("::/0"), IPAddressRange("fd77::/64")], consoleUID: 501,
            )
        }
        return try PFContext(
            underlay: PFInterface("en0"), tunnel: PFInterface("utun4"),
            endpoints: [PFEndpoint("192.168.64.3:51820")], resolvers: [PFAddress("192.168.64.1")],
            tunnelDNS: [PFAddress("10.77.0.1"), PFAddress("fd77::1")], lanSubnets: [IPAddressRange("192.168.64.0/24")],
            tunnelRanges: [
                IPAddressRange("0.0.0.0/0"), IPAddressRange("::/0"), IPAddressRange("10.77.0.0/24"), IPAddressRange("fd77::/64"),
            ],
            consoleUID: 501,
        )
    }

    static func nat4() throws -> PFPortNAT {
        try #require(PFPortNAT(addresses: [IPAddressRange("10.77.0.2/24")], router: "192.168.64.1"))
    }

    static func nat6(_ sources: [String] = ["fd77::2/64"]) throws -> PFPortNAT {
        try #require(PFPortNAT(ipv6Sources: sources.map(IPAddressRange.init), router: F.router6, target: F.target6))
    }

    static func modifiers(
        nat: PFPortNAT? = nil, nat6: PFPortNAT? = nil, ipv6Underlay: String? = "en1", captive: Bool = false,
        canary: PFCanaryFamily = .ipv4, ipv6Policy: IPv6Policy = .tunnel,
    ) throws -> PFModifiers {
        try PFModifiers(
            captiveWindow: captive, ipv6Policy: ipv6Policy, ipv6Underlay: ipv6Underlay.map(PFInterface.init), canary: canary,
            exclusionPorts: [PortExclusion("6881-6889/udp"), PortExclusion("1911")], portNAT: nat, portNAT6: nat6,
        )
    }

    static func lines(_ phase: PFPhase, _ modifiers: PFModifiers, ipv6Only: Bool = false) throws -> [String] {
        try PacketFilterRenderer.render(phase: phase, modifiers: modifiers, context: context(ipv6Only: ipv6Only))
            .split(separator: "\n").map(String.init)
    }

    static let selectors = [("tcp", "1911"), ("udp", "1911"), ("udp", "6881:6889")]

    static func natLines(_ u6: String, source: String = "fd77::2") -> [String] {
        selectors.map { proto, port in
            "nat on \(u6) inet6 proto \(proto) from \(source) port \(port) to any tag WGEX_PX -> 2001:db8:1::5 static-port"
        }
    }

    /// Block A for IPv6: the IPv6 tunnel network and DNS stay, DNS ports stay, the rest goes to the IPv6 router.
    static func blockA(_ u6: String) -> [String] {
        selectors.flatMap { proto, port in
            ["fd77::2", "(\(u6))"].flatMap { address in
                let head = "pass out quick on utun4", source = "inet6 proto \(proto) from \(address) port \(port)"
                return [
                    "\(head) \(source) to fd77::/64 no state",
                    "\(head) \(source) to fd77::1 no state",
                    "\(head) \(source) to any port 53 no state",
                    "\(head) \(source) to any port 853 no state",
                    "\(head) route-to (\(u6) fe80::1) \(source) to any no state",
                ]
            }
        }
    }

    /// Block B for IPv6 on the IPv6 underlay, replies through lo0 to ::1 (DEC-139 variant v1, IPv6 form).
    static func blockB(_ u6: String) -> [String] {
        [
            "block drop out quick on \(u6) inet6 proto tcp from any to any port 53 tagged WGEX_PX",
            "block drop out quick on \(u6) inet6 proto tcp from any to any port 853 tagged WGEX_PX",
            "block drop out quick on \(u6) inet6 proto udp from any to any port 53 tagged WGEX_PX",
            "block drop out quick on \(u6) inet6 proto udp from any to any port 853 tagged WGEX_PX",
            "block drop out quick on \(u6) inet6 from any to fd77::/64 tagged WGEX_PX",
            "block drop out quick on \(u6) inet6 from any to fd77::1 tagged WGEX_PX",
            "pass out quick on \(u6) reply-to (lo0 ::1) inet6 proto tcp from (\(u6)) port 1911 to any flags S/SA tagged WGEX_PX keep state (if-bound)",
            "pass out quick on \(u6) reply-to (lo0 ::1) inet6 proto udp from (\(u6)) port 1911 to any tagged WGEX_PX keep state (if-bound)",
            "pass out quick on \(u6) reply-to (lo0 ::1) inet6 proto udp from (\(u6)) port 6881:6889 to any tagged WGEX_PX keep state (if-bound)",
            "block drop out quick on \(u6) inet6 all tagged WGEX_PX",
        ]
    }

    @Test
    func `a split IPv6 underlay translates on en1 after the IPv4 section, and adds nothing else`() throws {
        let with = try Self.lines(.connected, Self.modifiers(nat: Self.nat4(), nat6: Self.nat6()))
        let without = try Self.lines(.connected, Self.modifiers(nat: Self.nat4()))
        #expect(with[0].hasPrefix("table <wgex_"))
        #expect(with[1 ... 3].allSatisfy { $0.hasPrefix("nat on en0 inet proto ") && $0.hasSuffix("-> (en0:0) static-port") })
        #expect(Array(with[4 ... 6]) == Self.natLines("en1"))
        #expect(!with[7...].contains { $0.hasPrefix("nat ") })
        let tunnelPass = try #require(with.firstIndex(of: "pass out quick on utun4 all no state"))
        #expect(Array(with[(tunnelPass - Self.blockA("en1").count) ..< tunnelPass]) == Self.blockA("en1"))
        let end4 = try #require(with.firstIndex(of: "block drop out quick on en0 inet all tagged WGEX_PX"))
        #expect(Array(with[(end4 + 1) ... (end4 + Self.blockB("en1").count)]) == Self.blockB("en1"))
        let added = Set(Self.natLines("en1") + Self.blockA("en1") + Self.blockB("en1"))
        #expect(with.filter { !added.contains($0) } == without, "the IPv4 render is unchanged")
        #expect(with.last == "block drop quick all")
    }

    @Test
    func `one shared underlay translates both families on en0`() throws {
        let with = try Self.lines(.connected, Self.modifiers(nat: Self.nat4(), nat6: Self.nat6(), ipv6Underlay: "en0"))
        let without = try Self.lines(.connected, Self.modifiers(nat: Self.nat4(), ipv6Underlay: "en0"))
        #expect(Array(with[4 ... 6]) == Self.natLines("en0"))
        let added = Set(Self.natLines("en0") + Self.blockA("en0") + Self.blockB("en0"))
        #expect(with.filter { !added.contains($0) } == without)
    }

    @Test
    func `an IPv6-only underlay translates IPv6 only, block B right after the canary`() throws {
        let with = try Self.lines(.connected, Self.modifiers(nat6: Self.nat6(), ipv6Underlay: "en0", canary: .ipv6), ipv6Only: true)
        let without = try Self.lines(.connected, Self.modifiers(ipv6Underlay: "en0", canary: .ipv6), ipv6Only: true)
        #expect(Array(with[1 ... 3]) == Self.natLines("en0"))
        #expect(!with.contains { $0.contains(" inet proto ") && ($0.hasPrefix("nat ") || $0.contains("route-to")) })
        let canary = try #require(with.firstIndex { $0.contains("label \"wgex-canary\"") })
        #expect(with[canary].contains("2001:db8::1"))
        #expect(Array(with[(canary + 1) ... (canary + Self.blockB("en0").count)]) == Self.blockB("en0"))
        let added = Set(Self.natLines("en0") + Self.blockA("en0") + Self.blockB("en0"))
        #expect(with.filter { !added.contains($0) } == without)
    }

    /// No router, no target, no IPv6 source: no IPv6 translation, so IPv6 listed-port traffic stays in the tunnel.
    @Test
    func `without an IPv6 router, target or source nothing is translated for IPv6`() throws {
        let sources = try [IPAddressRange("fd77::2/64")]
        #expect(PFPortNAT(ipv6Sources: sources, router: nil, target: F.target6) == nil)
        #expect(PFPortNAT(ipv6Sources: sources, router: F.router6, target: nil) == nil)
        #expect(PFPortNAT(ipv6Sources: sources, router: "192.168.64.1", target: F.target6) == nil)
        #expect(PFPortNAT(ipv6Sources: sources, router: F.router6, target: "192.168.64.2") == nil)
        #expect(try PFPortNAT(ipv6Sources: [IPAddressRange("10.77.0.2/24")], router: F.router6, target: F.target6) == nil)
        for local in ["fd5c:4882::1", "fe80::5", "::1"] {
            #expect(PFPortNAT(ipv6Sources: sources, router: F.router6, target: local) == nil, "not global unicast: \(local)")
        }
        let rules = try PacketFilterRenderer.rules(phase: .connected, modifiers: Self.modifiers(nat: Self.nat4()), context: Self.context())
        let packet = Packet6(on: "utun4", proto: .udp, source: "fd77::2", sport: 1911)
        let first = try #require(rules.first { $0.matches(packet) })
        #expect(first.action == .pass && first.routeTo == nil && first.interface?.name == "utun4", "stays in the tunnel")
    }

    @Test(arguments: [PFPhase.connecting, .error, .lockdown, .disconnecting])
    func `outside the connected phase nothing is translated for IPv6`(phase: PFPhase) throws {
        #expect(try Self.lines(phase, Self.modifiers(nat6: Self.nat6())) == Self.lines(phase, Self.modifiers()))
    }

    @Test
    func `a captive window or a loopback canary translates nothing for IPv6`() throws {
        let captive = try Self.lines(.error, Self.modifiers(nat6: Self.nat6(), captive: true))
        #expect(try captive == Self.lines(.error, Self.modifiers(captive: true)))
        // The error phase alone translates nothing, so the window is also checked against a connected tunnel.
        let open = try Self.lines(.connected, Self.modifiers(nat6: Self.nat6()))
        #expect(open.contains { $0.hasPrefix("nat ") })
        let shut = try Self.lines(.connected, Self.modifiers(nat6: Self.nat6(), captive: true))
        #expect(!shut.contains { $0.hasPrefix("nat ") || $0.contains("route-to") || $0.contains("tagged") })
        let loopback = try Self.lines(.connected, Self.modifiers(nat6: Self.nat6(), canary: .loopback))
        #expect(!loopback.contains { $0.hasPrefix("nat ") || $0.contains("route-to") || $0.contains("tagged") })
    }

    /// R1 blocker 2: the placeholder the daemon assigns when the profile routes IPv6 without an IPv6 address is never a
    /// source, so such a tunnel gets no redirect and no NAT66 rule and its listed IPv6 traffic stays in the tunnel.
    @Test
    func `a tunnel without an IPv6 address gets no IPv6 translation, not even for the placeholder`() throws {
        let blockOutside = try F.profile(ipv6Address: false)
        #expect(blockOutside.protection.ipv6Policy == .blockOutside)
        #expect(PFPortNAT.ipv6Sources(blockOutside).isEmpty)
        var allowed = blockOutside
        allowed.protection.ipv6Policy = .tunnel
        allowed.peers[0].allowedIPs = try [IPAddressRange("0.0.0.0/0"), IPAddressRange("::/0")]
        #expect(PFPortNAT.ipv6Sources(allowed).isEmpty, "IPv6 routed without an address: no placeholder source")
        #expect(try PFPortNAT.ipv6Sources(F.profile()) == [IPAddressRange("fd77::2/64")], "a real address is the source")
        #expect(PFPortNAT.ipv6Sources(nil).isEmpty)
        for profile in [blockOutside, allowed] {
            #expect(PFPortNAT.ipv6(profile, underlay: F.underlay()) == nil)
        }
        #expect(try PFPortNAT.ipv6(F.profile(), underlay: F.underlay()) != nil)
        let lines = try Self.lines(.connected, Self.modifiers(nat: Self.nat4(), nat6: PFPortNAT.ipv6(blockOutside, underlay: F.underlay())))
        #expect(!lines.contains { $0.contains(F.placeholder) || ($0.contains("inet6 proto") && $0.contains("route-to")) })
        #expect(!lines.contains { $0.hasPrefix("nat ") && $0.contains("inet6") })
    }

    /// pfctl's print forms applied to the inet6 rules (`port = N`, the state options before `tagged`, no /128): item i of
    /// M08-T16 is notMeasured, so this uses the IPv4 forms recorded in the guest.
    @Test
    func `the pfctl print forms of the inet6 rules match the render section by section`() throws {
        let rendered = try PacketFilterRenderer.render(
            phase: .connected, modifiers: Self.modifiers(nat: Self.nat4(), nat6: Self.nat6()), context: Self.context(),
        )
        let printed = rendered.split(separator: "\n").filter { !$0.hasPrefix("table ") }.map { line in
            line.replacingOccurrences(of: "port 1911", with: "port = 1911")
                .replacingOccurrences(of: "port 53 ", with: "port = 53 ")
                .replacingOccurrences(of: "port 853 ", with: "port = 853 ")
                .replacingOccurrences(of: "port 53 tagged", with: "port = 53 tagged")
                .replacingOccurrences(of: "port 853 tagged", with: "port = 853 tagged")
                .replacingOccurrences(of: " tagged WGEX_PX keep state (if-bound)", with: " keep state (if-bound) tagged WGEX_PX")
                .replacingOccurrences(of: "fd77::1 ", with: "fd77::1/128 ")
        }
        let nat = printed.filter { $0.hasPrefix("nat ") }.joined(separator: "\n") + "\n"
        let filter = printed.filter { !$0.hasPrefix("nat ") }.joined(separator: "\n") + "\n"
        #expect(nat.contains("nat on en1 inet6 proto udp from fd77::2 port = 1911 to any tag WGEX_PX -> 2001:db8:1::5 static-port"))
        #expect(PacketFilterReadback.matchesNAT(nat, rendered: rendered))
        #expect(!PacketFilterReadback.matchesNAT(nat.replacingOccurrences(of: "2001:db8:1::5", with: "2001:db8:1::6"), rendered: rendered))
        #expect(PacketFilterReadback.matches(filter, rendered: rendered))
        #expect(!PacketFilterReadback.matches(filter.replacingOccurrences(of: "(lo0 ::1)", with: "(lo0 127.0.0.1)"), rendered: rendered))
    }

    /// Render-level first match on the split underlay: the translated IPv6 packet passes on en1 with if-bound state and
    /// replies through lo0; an untranslated A6-sourced one is dropped; on the tunnel a listed port is redirected to the
    /// IPv6 router while DNS, tunnel-only destinations and unlisted ports stay.
    @Test
    func `first match decides translated, untranslated and tunnel-side IPv6 packets`() throws {
        let modifiers = try Self.modifiers(nat: Self.nat4(), nat6: Self.nat6())
        let rules = try PacketFilterRenderer.rules(phase: .connected, modifiers: modifiers, context: Self.context())
        func first(_ packet: Packet6) -> PFRule? {
            rules.first { $0.matches(packet) }
        }
        for proto in [PFRule.ProtocolName.tcp, .udp] {
            let tagged = try #require(first(Packet6(on: "en1", proto: proto, source: F.target6, sport: 1911, tag: "WGEX_PX")))
            #expect(tagged.action == .pass && tagged.keepState && tagged.ifBound && tagged.replyTo?.name == "lo0")
            #expect(tagged.replyToGateway?.text == "::1" && tagged.family == .ipv6)
            #expect(first(Packet6(on: "en1", proto: proto, source: F.source6, sport: 1911))?.action == .block)
            #expect(first(Packet6(on: "en1", proto: proto, source: F.source6, sport: 1911, tag: "WGEX_PX"))?.action == .block)
            for packet in [
                Packet6(on: "en1", proto: proto, source: F.target6, sport: 1911, port: 53, tag: "WGEX_PX"),
                Packet6(on: "en1", proto: proto, source: F.target6, sport: 1911, destination: "fd77::9", tag: "WGEX_PX"),
                Packet6(on: "en1", proto: proto, source: F.target6, sport: 1912, tag: "WGEX_PX"),
            ] {
                #expect(first(packet)?.action == .block && first(packet)?.tagged == "WGEX_PX")
            }
            let bound = try #require(first(Packet6(on: "en1", proto: proto, source: F.target6, sport: 1911)))
            #expect(bound.action == .pass && !bound.keepState && bound.tagged == nil, "DEC-126 bound app")
            let redirected = try #require(first(Packet6(on: "utun4", proto: proto, source: F.source6, sport: 1911)))
            #expect(redirected.routeTo?.name == "en1" && redirected.routeToGateway?.text == F.router6)
            #expect(first(Packet6(on: "utun4", proto: proto, source: F.target6, sport: 1911))?.routeTo?.name == "en1")
            for packet in [
                Packet6(on: "utun4", proto: proto, source: F.source6, sport: 1911, port: 53),
                Packet6(on: "utun4", proto: proto, source: F.source6, sport: 1911, port: 853),
                Packet6(on: "utun4", proto: proto, source: F.source6, sport: 1911, destination: "fd77::9"),
                Packet6(on: "utun4", proto: proto, source: F.source6, sport: 1911, destination: "fd77::1"),
                Packet6(on: "utun4", proto: proto, source: F.source6, sport: 1912),
            ] {
                let rule = try #require(first(packet))
                #expect(rule.action == .pass && rule.interface?.name == "utun4" && rule.routeTo == nil)
            }
        }
        let tcp = try #require(first(Packet6(on: "utun4", proto: .tcp, source: F.source6, sport: 6885)))
        #expect(tcp.action == .pass && tcp.interface?.name == "utun4" && tcp.routeTo == nil, "6881-6889 is UDP only")
    }
}

// MARK: Enforcer

/// DEC-189 and the R1 findings at the enforcer: IPv6 translation is inert by default; with the seam a mismatched inet6
/// read-back fails closed; an IPv6-only nat change leaves the IPv4 states alone.
@Suite(.timeLimit(.minutes(1)))
private struct PortNATIPv6EnforcerTests {
    typealias F = PortNAT6Fixture
    typealias L = PortNATFixture

    /// R1 blocker 1: nothing is emitted for IPv6 by default, the loaded text is byte-for-byte the one without an IPv6
    /// NAT address (the IPv4 translation of M08-T18), and the enforcer reports the listed ports held back. M08-T19d: the
    /// production default itself (no switch passed), and held back too when macOS omits the address flags (no NAT66
    /// target), since that IPv6 traffic stays in the tunnel as well; not without an IPv6 router or listed ports.
    @Test
    func `IPv6 port translation is inert by default and reported held back`() async throws {
        let system = PFNATSystem(), reference = PFNATSystem()
        let enforcer = try await F.enforcer(system, ipv6Translation: nil)
        try await enforcer.apply(L.connected)
        let ipv4 = try await F.enforcer(reference, underlay: F.underlay(target6: nil), ipv6Translation: nil)
        try await ipv4.apply(L.connected)
        let loaded = await system.loaded
        #expect(await loaded == reference.loaded)
        #expect(!loaded.contains("inet6 proto tcp from fd77::2") && !loaded.contains("route-to (en1") && !loaded.contains("(lo0 ::1)"))
        #expect(loaded.contains("nat on en0 inet proto udp from 10.77.0.2 port 1911"))
        #expect(await enforcer.verification() == .protected)
        #expect(await enforcer.ipv6PortTranslationHeld())
        #expect(await ipv4.ipv6PortTranslationHeld(), "no NAT66 target (flags omitted): the IPv6 traffic still stays in")
        try await ipv4.setModifiers(F.modifiers(underlay: F.underlay(router6: nil, target6: nil)))
        #expect(await !ipv4.ipv6PortTranslationHeld(), "no IPv6 router: no IPv6 traffic to hold back")
        try await enforcer.setModifiers(F.modifiers([]))
        #expect(await !enforcer.ipv6PortTranslationHeld(), "no listed ports")
    }

    /// DEC-192 note (M08-T19d): with the switch at its production default, modifiers that carry `portNAT6` directly (the
    /// initialiser or `configure(context:modifiers:)`) translate nothing for IPv6 either.
    @Test
    func `PFModifiers carrying the IPv6 translation cannot bypass the switch`() async throws {
        let system = PFNATSystem()
        let modifiers = try PortNATIPv6RenderTests.modifiers(
            nat: PortNATIPv6RenderTests.nat4(), nat6: PortNATIPv6RenderTests.nat6(),
        )
        let context = try PortNATIPv6RenderTests.context()
        let enforcer = try PolicyEnforcer(
            runner: PFCtl(system: system), journal: PFMemoryJournal(), context: context, modifiers: modifiers,
            canaryProbe: { @Sendable in await system.probe() },
        )
        try await enforcer.apply(L.connected)
        #expect(await system.loaded.contains("nat on en0 inet proto udp from 10.77.0.2 port 1911"), "IPv4 translates")
        #expect(await !system.loaded.contains("inet6 proto tcp from fd77::2"), "the initialiser's modifiers: no IPv6 translation")
        try await enforcer.configure(context: context, modifiers: modifiers)
        try await enforcer.apply(L.connected)
        #expect(await !system.loaded.contains("inet6 proto tcp from fd77::2"), "configure's modifiers: no IPv6 translation")
        #expect(await system.violations == [])
    }

    /// R1 low 6: a mismatched inet6 nat read-back (another NAT66 target) fails the apply, and the anchor ends in the
    /// verified blocking replacement with both tunnel sources killed, never in the connected text.
    @Test
    func `an inet6 nat read-back mismatch leaves the anchor blocked, not connected`() async throws {
        let system = PFNATSystem()
        let enforcer = try PolicyEnforcer(
            runner: PFCtl(system: NAT6PrintMismatch(inner: system)), journal: PFMemoryJournal(),
            context: PFContext(underlay: PFInterface("en0"), consoleUID: 501),
            canaryProbe: { @Sendable in await system.probe() }, ipv6PortTranslation: true,
        )
        try await enforcer.configureProfile(F.profile())
        try await enforcer.setModifiers(F.modifiers())
        await #expect(throws: DaemonFailure.self) {
            try await enforcer.apply(L.connected)
        }
        #expect(await enforcer.verification() == .unknown)
        let loaded = await system.loaded
        #expect(!loaded.contains("nat on") && !loaded.contains("route-to") && !loaded.contains("tagged"))
        #expect(!loaded.contains("on utun4") && loaded.hasSuffix(PFNATSystem.finalDrop + "\n"))
        let calls = await system.calls
        let load = try #require(calls.lastIndex(of: ["-o", "none", "-a", "com.apple/wgex", "-f", "-"]))
        #expect(calls[load...].contains(["-a", "com.apple/wgex", "-sn"]) && calls[load...].contains(["-a", "com.apple/wgex", "-sr"]))
        #expect(calls[load...].contains(["-k", L.source]) && calls[load...].contains(["-k", F.source6]))
        #expect(await system.violations == [])
    }

    /// R1 medium 5: a change of only the IPv6 nat rules (the NAT66 target) queues the IPv6 source alone; the IPv4
    /// source's rules are byte-for-byte the same, so its states stay. An IPv4 change still queues the IPv4 source.
    @Test
    func `an IPv6-only nat change queues only the IPv6 source for removal`() throws {
        let v4 = try PFAddress(L.source), v6 = try PFAddress(F.source6)
        let ipv4Rule = "nat on en0 inet proto udp from 10.77.0.2 port 1911 to any tag WGEX_PX -> (en0:0) static-port"
        func ipv6Rule(_ target: String) -> String {
            "nat on en1 inet6 proto udp from fd77::2 port 1911 to any tag WGEX_PX -> \(target) static-port"
        }
        var ledger = PFNATLedger()
        ledger.record([ipv4Rule, ipv6Rule(F.target6)].joined(separator: "\n"), sources: [v4, v6], address: "192.168.64.2")
        #expect(ledger.pending.isEmpty)
        ledger.record([ipv4Rule, ipv6Rule("2001:db8:1::6")].joined(separator: "\n"), sources: [v4, v6], address: "192.168.64.2")
        #expect(ledger.pending == [v6], "IPv4 states stay")
        ledger.markClean()
        ledger.record([ipv4Rule, ipv6Rule("2001:db8:1::6")].joined(separator: "\n"), sources: [v4, v6], address: "192.168.64.9")
        #expect(ledger.pending == [v4], "an IPv4 address change names IPv4 states only")
        ledger.markClean()
        ledger.record(ipv6Rule("2001:db8:1::6"), sources: [v6], address: nil)
        #expect(ledger.pending == [v4], "the IPv4 rules left")
    }
}

/// pfctl printing the inet6 nat rules with another NAT66 target than the one loaded: an inet6 read-back mismatch.
private struct NAT6PrintMismatch: PacketFilterSystem {
    let inner: PFNATSystem

    func enable(deadline: TimeInterval, beforeExec: @escaping @Sendable (Int32) throws -> Void) async throws -> PFCommandResult {
        try await inner.enable(deadline: deadline, beforeExec: beforeExec)
    }

    func run(arguments: [String], input: Data, deadline: TimeInterval) async throws -> PFCommandResult {
        let result = try await inner.run(arguments: arguments, input: input, deadline: deadline)
        guard arguments == ["-a", "com.apple/wgex", "-sn"] else { return result }
        let printed = result.stdout.replacingOccurrences(of: "-> \(PortNAT6Fixture.target6) ", with: "-> 2001:db8:1::6 ")
        return PFCommandResult(status: result.status, stdout: printed, stderr: result.stderr)
    }
}

// MARK: configd keys

@Suite(.timeLimit(.minutes(1)))
private struct PortNATIPv6ReaderTests {
    /// A `State:/Network/Service/<id>/IPv6` entity as configd publishes it (`Addresses`, `Flags`, `PrefixLength`).
    @Test
    func `the NAT66 target is the stable global address that may be a source`() {
        let entity: [String: Any] = [
            "Addresses": ["fe80::1c2b:3cff:fe4d:5e6f", "2001:db8:1::abcd", "fd5c:4882::1", "2001:db8:1::dead", "2001:db8:1::5"],
            "Flags": [0, 0x00C0, 0x0440, 0x0050, 0x0440],
            "PrefixLength": [64, 64, 64, 64, 64],
            "InterfaceName": "en1",
        ]
        #expect(UnderlayMonitorModel.ipv6NATAddress(entity) == "2001:db8:1::5", "stable global before temporary, deprecated never")
        let temporaryOnly: [String: Any] = ["Addresses": ["fe80::1", "2001:db8:1::abcd"], "Flags": [0, 0x00C0]]
        #expect(UnderlayMonitorModel.ipv6NATAddress(temporaryOnly) == "2001:db8:1::abcd")
        let deprecatedFirst: [String: Any] = ["Addresses": ["2001:db8:1::dead", "2001:db8:2::5"], "Flags": [0x0050, 0]]
        #expect(UnderlayMonitorModel.ipv6NATAddress(deprecatedFirst) == "2001:db8:2::5", "renumbering: the stable new prefix")
        for flag in [0x0002, 0x0004, 0x0008, 0x0010, 0x0200, 0x1000, 0x0001] {
            #expect(UnderlayMonitorModel.ipv6NATAddress(["Addresses": ["2001:db8:1::5"], "Flags": [flag]]) == nil, "\(flag)")
        }
        #expect(UnderlayMonitorModel.ipv6NATAddress(["Addresses": ["2001:DB8:1:0::5"], "Flags": [0]]) == "2001:db8:1::5", "canonical")
        let unusable: [String: Any] = ["Addresses": ["fe80::1", "::1", "ff02::1", "2001:db8::5%en1"], "Flags": [0, 0, 0, 0]]
        #expect(UnderlayMonitorModel.ipv6NATAddress(unusable) == nil)
        #expect(UnderlayMonitorModel.ipv6NATAddress([:]) == nil)
    }

    /// R1 medium 3: Apple's IPv6 service publisher may omit `Flags`, so nothing tells a deprecated address apart; with no
    /// flag word per address there is no target and the translation stays off.
    @Test
    func `without one flag word per address there is no NAT66 target`() {
        #expect(UnderlayMonitorModel.ipv6NATAddress(["Addresses": ["2001:db8:1::dead", "2001:db8:2::5"]]) == nil, "no Flags")
        #expect(UnderlayMonitorModel.ipv6NATAddress(["Addresses": ["2001:db8:1::dead", "2001:db8:2::5"], "Flags": [0]]) == nil)
        #expect(UnderlayMonitorModel.ipv6NATAddress(["Addresses": ["2001:db8:2::5"], "Flags": ["0"]]) == nil, "not flag words")
    }

    /// R1 medium 4: translation needs a global unicast source (2000::/3); a unique-local or link-local-only underlay has
    /// no public route for it, so there is no target.
    @Test
    func `a unique-local or link-local-only underlay has no NAT66 target`() {
        let uniqueLocal: [String: Any] = ["Addresses": ["fd5c:4882::1", "fe80::1"], "Flags": [0x0440, 0]]
        #expect(UnderlayMonitorModel.ipv6NATAddress(uniqueLocal) == nil)
        #expect(UnderlayMonitorModel.ipv6NATAddress(["Addresses": ["fe80::1c2b:3cff:fe4d:5e6f"], "Flags": [0]]) == nil)
        #expect(UnderlayMonitorModel.ipv6NATAddress(["Addresses": ["fc00::1", "4000::1", "3fff::1"], "Flags": [0, 0, 0]]) == "3fff::1")
    }

    @Test
    func `the snapshot carries the IPv6 router without its scope and the NAT address, only with an IPv6 router`() {
        let ipv4 = ["PrimaryInterface": "en0", "Router": "192.168.64.1", "Address": "192.168.64.2"]
        let ipv6 = ["PrimaryInterface": "en1", "PrimaryService": "S6", "Router": "fe80::1%en1", "NATAddress": "2001:db8:1::5"]
        let read = UnderlayMonitorModel.snapshot(ipv4: ipv4, ipv6: ipv6, indexes: ["en0": 4, "en1": 5], resolvers: [])
        #expect(read.ipv6Router == "fe80::1" && read.ipv6NATAddress == "2001:db8:1::5" && read.ipv6DefaultRouteAvailable)
        #expect(read.ipv4Router == "192.168.64.1" && read.ipv4Address == "192.168.64.2" && read.interfaceV6Name == "en1")
        var noRouter = ipv6; noRouter["Router"] = nil
        let routerless = UnderlayMonitorModel.snapshot(ipv4: ipv4, ipv6: noRouter, indexes: ["en0": 4, "en1": 5], resolvers: [])
        #expect(routerless.ipv6Router == nil && routerless.ipv6NATAddress == nil && !routerless.ipv6DefaultRouteAvailable)
        var bad = ipv6; bad["NATAddress"] = "192.168.64.2"
        #expect(UnderlayMonitorModel.snapshot(ipv4: ipv4, ipv6: bad, indexes: ["en0": 4, "en1": 5], resolvers: []).ipv6NATAddress == nil)
        var renumbered = ipv6; renumbered["NATAddress"] = "2001:db8:1::6"
        let next = UnderlayMonitorModel.snapshot(ipv4: ipv4, ipv6: renumbered, indexes: ["en0": 4, "en1": 5], resolvers: [])
        #expect(next != read && next.replacingTranslationTargets(from: read) == read, "a translation-only change")
    }
}

/// One outbound IPv6 packet for the render-level first-match check.
private struct Packet6 {
    let on: String
    let proto: PFRule.ProtocolName
    let source: String
    let sport: UInt16
    var destination = "2001:db8:99::9"
    var port: UInt16 = 40000
    var tag: String?
    init(
        on: String, proto: PFRule.ProtocolName, source: String, sport: UInt16, destination: String = "2001:db8:99::9",
        port: UInt16 = 40000, tag: String? = nil,
    ) {
        self.on = on; self.proto = proto; self.source = source; self.sport = sport
        self.destination = destination; self.port = port; self.tag = tag
    }
}

private extension PFRule {
    /// en1's addresses are 2001:db8:1::5 (and en0's 192.168.64.2); the tunnel table is ::/0 and fd77::/64. Fields the
    /// check does not model (uid, group label, ICMP type) never match, which only makes a pass harder to reach.
    func matches(_ packet: Packet6) -> Bool {
        guard uid == nil, icmpType == nil, label != "wgex-resolver", direction != .inbound else { return false }
        if let interface, interface.name != packet.on {
            return false
        }
        if family == .ipv4 || (proto != nil && proto != packet.proto) || (tagged != nil && tagged != packet.tag) {
            return false
        }
        return Self.port(sourcePort, sourcePortEnd, packet.sport) && Self.port(destinationPort, destinationPortEnd, packet.port)
            && Self.address(source, packet.source) && Self.address(destination, packet.destination)
    }

    private static func port(_ lower: UInt16?, _ upper: UInt16?, _ value: UInt16) -> Bool {
        guard let lower else { return true }
        return (lower ... (upper ?? lower)).contains(value)
    }

    private static func address(_ address: Address, _ host: String) -> Bool {
        guard let target = try? IPAddressRange(host) else { return false }
        switch address {
        case .any: return true
        case let .interfaceAddress(interface): return interface.name == "en1" && host == PortNAT6Fixture.target6
        case let .literal(text):
            if text.hasPrefix("<") {
                return [try? IPAddressRange("::/0")].compactMap(\.self).contains { $0.contains(target) }
            }
            return (try? IPAddressRange(text))?.contains(target) == true
        }
    }
}
