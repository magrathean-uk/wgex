// SPDX-License-Identifier: MIT
import Foundation
import Testing
import WGEXCore
@testable import WGEXDaemonCore
import WGEXDaemonProtocol

/// M08-T18 (DEC-131, DEC-139): IPv4 full port exclusion. Listed local ports of any app leave the physical interface
/// through route-to on the tunnel and NAT on the physical interface; replies come back through lo0 (`reply-to`).
@Suite(.timeLimit(.minutes(1)))
private struct PortNATRenderTests {
    /// The lab's values (M08-T16): U=en0, R=192.168.64.1, N=utun4, A=10.77.0.2.
    static func context(tunnel: String? = "utun4") throws -> PFContext {
        try PFContext(
            underlay: PFInterface("en0"), tunnel: tunnel.map(PFInterface.init),
            endpoints: [PFEndpoint("192.168.64.3:51820")],
            resolvers: [PFAddress("192.168.64.1")], tunnelDNS: [PFAddress("10.77.0.1")],
            lanSubnets: [IPAddressRange("192.168.64.0/24")],
            tunnelRanges: [IPAddressRange("0.0.0.0/0"), IPAddressRange("10.77.0.0/24")],
            consoleUID: 501,
        )
    }

    static func ports() throws -> [PortExclusion] {
        try [PortExclusion("6881-6889/udp"), PortExclusion("1911")]
    }

    static func nat() throws -> PFPortNAT {
        try #require(PFPortNAT(addresses: [IPAddressRange("10.77.0.2/24")], router: "192.168.64.1"))
    }

    static func modifiers(
        nat: PFPortNAT? = nil, captive: Bool = false, canary: PFCanaryFamily = .ipv4, ports: [PortExclusion]? = nil,
        exclusions: [IPAddressRange] = [],
    ) throws -> PFModifiers {
        try PFModifiers(
            captiveWindow: captive, canary: canary, exclusions: exclusions, exclusionPorts: ports ?? Self.ports(), portNAT: nat,
        )
    }

    static func lines(_ phase: PFPhase, _ modifiers: PFModifiers, tunnel: String? = "utun4") throws -> [String] {
        try PacketFilterRenderer.render(phase: phase, modifiers: modifiers, context: context(tunnel: tunnel))
            .split(separator: "\n").map(String.init)
    }

    /// Translation section (M08-T15 section 1), by port then transport.
    static let natLines = [
        "nat on en0 inet proto tcp from 10.77.0.2 port 1911 to any tag WGEX_PX -> (en0:0) static-port",
        "nat on en0 inet proto udp from 10.77.0.2 port 1911 to any tag WGEX_PX -> (en0:0) static-port",
        "nat on en0 inet proto udp from 10.77.0.2 port 6881:6889 to any tag WGEX_PX -> (en0:0) static-port",
    ]

    /// Block A: tunnel-only destinations and DNS stay in the tunnel, everything else is routed to the physical router;
    /// the keeps apply to the tunnel source and to the physical source alike (M08-T18 R1, Medium 1).
    static let blockA = [("tcp", "1911"), ("udp", "1911"), ("udp", "6881:6889")].flatMap { proto, port in
        ["10.77.0.2", "(en0)"].flatMap { address in
            let head = "pass out quick on utun4", source = "inet proto \(proto) from \(address) port \(port)"
            return [
                "\(head) \(source) to 10.77.0.0/24 no state",
                "\(head) \(source) to 10.77.0.1 no state",
                "\(head) \(source) to any port 53 no state",
                "\(head) \(source) to any port 853 no state",
                "\(head) route-to (en0 192.168.64.1) \(source) to any no state",
            ]
        }
    }

    /// Block B (DEC-139 variant v1), right after the canary: tagged DNS and tunnel destinations dropped, the tagged
    /// if-bound passes, then every other tagged packet dropped (M08-T18 R1, High 2).
    static let blockB = [
        "block drop out quick on en0 inet proto tcp from any to any port 53 tagged WGEX_PX",
        "block drop out quick on en0 inet proto tcp from any to any port 853 tagged WGEX_PX",
        "block drop out quick on en0 inet proto udp from any to any port 53 tagged WGEX_PX",
        "block drop out quick on en0 inet proto udp from any to any port 853 tagged WGEX_PX",
        "block drop out quick on en0 inet from any to 10.77.0.0/24 tagged WGEX_PX",
        "block drop out quick on en0 inet from any to 10.77.0.1 tagged WGEX_PX",
        "pass out quick on en0 reply-to (lo0 127.0.0.1) inet proto tcp from (en0) port 1911 to any flags S/SA tagged WGEX_PX keep state (if-bound)",
        "pass out quick on en0 reply-to (lo0 127.0.0.1) inet proto udp from (en0) port 1911 to any tagged WGEX_PX keep state (if-bound)",
        "pass out quick on en0 reply-to (lo0 127.0.0.1) inet proto udp from (en0) port 6881:6889 to any tagged WGEX_PX keep state (if-bound)",
        "block drop out quick on en0 inet all tagged WGEX_PX",
    ]

    @Test
    func `connected renders the translation section first, block A before the tunnel pass and block B after the canary`() throws {
        let with = try Self.lines(.connected, Self.modifiers(nat: Self.nat()))
        let without = try Self.lines(.connected, Self.modifiers())
        #expect(with[0].hasPrefix("table <wgex_"))
        #expect(Array(with[1 ... 3]) == Self.natLines)
        #expect(!with[4...].contains { $0.hasPrefix("nat ") })
        let tunnelPass = try #require(with.firstIndex(of: "pass out quick on utun4 all no state"))
        #expect(Array(with[(tunnelPass - Self.blockA.count) ..< tunnelPass]) == Self.blockA)
        let start = try #require(with.firstIndex(of: Self.blockB[0]))
        #expect(Array(with[start ..< start + Self.blockB.count]) == Self.blockB)
        #expect(with[start - 1].contains("label \"wgex-canary\""))
        // Everything else is the DEC-126 render: the new lines are pure additions in place.
        let added = Set(Self.natLines + Self.blockA + Self.blockB)
        #expect(with.filter { !added.contains($0) } == without)
        #expect(with.last == "block drop quick all")
    }

    @Test(arguments: [PFPhase.connecting, .error, .lockdown, .disconnecting])
    func `outside the connected phase nothing is translated or redirected`(phase: PFPhase) throws {
        #expect(try Self.lines(phase, Self.modifiers(nat: Self.nat())) == Self.lines(phase, Self.modifiers()))
    }

    @Test
    func `no translation in a captive window, without a router, without ports or on a loopback canary`() throws {
        let captive = try Self.lines(.error, Self.modifiers(nat: Self.nat(), captive: true))
        #expect(try captive == Self.lines(.error, Self.modifiers(captive: true)))
        // The error phase alone translates nothing, so the window is also checked against a connected tunnel.
        let open = try Self.lines(.connected, Self.modifiers(nat: Self.nat()))
        #expect(open.contains { $0.hasPrefix("nat ") })
        let shut = try Self.lines(.connected, Self.modifiers(nat: Self.nat(), captive: true))
        #expect(!shut.contains { $0.hasPrefix("nat ") || $0.contains("route-to") || $0.contains("tagged") })
        #expect(try PFPortNAT(addresses: [IPAddressRange("10.77.0.2/24")], router: nil) == nil)
        #expect(try PFPortNAT(addresses: [IPAddressRange("10.77.0.2/24")], router: "fe80::1") == nil)
        #expect(try PFPortNAT(addresses: [IPAddressRange("fd00::2/64")], router: "192.168.64.1") == nil)
        let empty = try Self.lines(.connected, Self.modifiers(nat: Self.nat(), ports: []))
        #expect(!empty.contains { $0.hasPrefix("nat ") || $0.contains("route-to") || $0.contains("tagged") })
        let loopback = try Self.lines(.connected, Self.modifiers(nat: Self.nat(), canary: .loopback))
        #expect(!loopback.contains { $0.hasPrefix("nat ") || $0.contains("route-to") || $0.contains("tagged") })
    }

    /// Only the translation half is recorded pfctl output. The filter half is the renderer's own text, rewritten the way pfctl
    /// was seen to print it, so a rule that pfctl refuses or prints in another form still passes here:
    /// `Tests/Fixtures/pfctl/macos26/README.md` says how to record a loaded rule set.
    @Test
    func `recorded translation rules and a rewritten filter section match the render section by section`() throws {
        let rendered = try PacketFilterRenderer.render(
            phase: .connected,
            modifiers: Self.modifiers(nat: Self.nat()),
            context: Self.context(),
        )
        // pfctl -sn as recorded in the guest (M08-T16 item e).
        let printedNAT = """
        nat on en0 inet proto tcp from 10.77.0.2 port = 1911 to any tag WGEX_PX -> (en0:0) static-port
        nat on en0 inet proto udp from 10.77.0.2 port = 1911 to any tag WGEX_PX -> (en0:0) static-port
        nat on en0 inet proto udp from 10.77.0.2 port 6881:6889 to any tag WGEX_PX -> (en0:0) static-port

        """
        #expect(PacketFilterReadback.matchesNAT(printedNAT, rendered: rendered))
        #expect(!PacketFilterReadback.matchesNAT("", rendered: rendered))
        #expect(!PacketFilterReadback.matchesNAT(printedNAT.replacingOccurrences(of: "static-port", with: ""), rendered: rendered))
        // pfctl -sr prints `port = N` and the state options before `tagged` (M08-T16 item e).
        let printedFilter = rendered.split(separator: "\n").filter { !$0.hasPrefix("nat ") && !$0.hasPrefix("table ") }
            .map { line in
                line.replacingOccurrences(of: "port 1911", with: "port = 1911")
                    .replacingOccurrences(of: "port 53 ", with: "port = 53 ")
                    .replacingOccurrences(of: "port 853 ", with: "port = 853 ")
                    .replacingOccurrences(of: "port 53 tagged", with: "port = 53 tagged")
                    .replacingOccurrences(of: "port 853 tagged", with: "port = 853 tagged")
                    .replacingOccurrences(of: " tagged WGEX_PX keep state (if-bound)", with: " keep state (if-bound) tagged WGEX_PX")
            }.joined(separator: "\n") + "\n"
        #expect(printedFilter.contains(
            "pass out quick on en0 reply-to (lo0 127.0.0.1) inet proto udp from (en0) port = 1911 to any keep state (if-bound) tagged WGEX_PX",
        ))
        #expect(PacketFilterReadback.matches(printedFilter, rendered: rendered))
        // A filter read-back that lost the tag (an untagged stateful pass) is a mismatch.
        #expect(!PacketFilterReadback.matches(printedFilter.replacingOccurrences(of: " tagged WGEX_PX", with: ""), rendered: rendered))
        // The canary's measurement compares the filter section only.
        #expect(PacketFilterReadback.canonicalFilter(rendered) == PacketFilterReadback.canonical(printedFilter))
        #expect(PacketFilterReadback.natAnchorPresent("nat-anchor \"com.apple/*\" all\nrdr-anchor \"com.apple/*\" all\n"))
        #expect(!PacketFilterReadback.natAnchorPresent("rdr-anchor \"com.apple/*\" all\n"))
    }

    /// Render-level first match: the translated (tagged) packet passes on en0, an untagged tunnel-sourced one is dropped,
    /// and on the tunnel a listed port is redirected while its DNS and tunnel-only destinations stay.
    @Test
    func `first match decides translated, untranslated and tunnel-side packets`() throws {
        let rules = try PacketFilterRenderer.rules(phase: .connected, modifiers: Self.modifiers(nat: Self.nat()), context: Self.context())
        func first(_ packet: Packet) -> PFRule? {
            rules.first { $0.matches(packet) }
        }
        // After NAT the packet is U:1911 with the tag: the stateful if-bound pass with reply-to through lo0.
        let tagged = try #require(first(Packet(on: "en0", proto: .udp, source: "192.168.64.2", sport: 1911, tag: "WGEX_PX")))
        #expect(tagged.action == .pass && tagged.keepState && tagged.ifBound && tagged.replyTo?.name == "lo0")
        // Without translation (nat ruleset missing): the tunnel address never leaves en0.
        #expect(first(Packet(on: "en0", proto: .udp, source: "10.77.0.2", sport: 1911))?.action == .block)
        #expect(first(Packet(on: "en0", proto: .tcp, source: "10.77.0.2", sport: 1911, tag: "WGEX_PX"))?.action == .block)
        // An en0-bound app (DEC-126) still passes without state.
        let bound = try #require(first(Packet(on: "en0", proto: .tcp, source: "192.168.64.2", sport: 1911)))
        #expect(bound.action == .pass && !bound.keepState)
        // On the tunnel: redirected, but DNS and the tunnel network stay; unlisted ports and TCP 6885 use the tunnel pass.
        #expect(first(Packet(on: "utun4", proto: .udp, source: "10.77.0.2", sport: 6885))?.routeToGateway?.text == "192.168.64.1")
        for packet in [
            Packet(on: "utun4", proto: .udp, source: "10.77.0.2", sport: 1911, port: 53),
            Packet(on: "utun4", proto: .tcp, source: "10.77.0.2", sport: 1911, destination: "10.77.0.9"),
            Packet(on: "utun4", proto: .tcp, source: "10.77.0.2", sport: 6885),
            Packet(on: "utun4", proto: .udp, source: "10.77.0.2", sport: 1912),
        ] {
            let kept = try #require(first(packet))
            #expect(kept.action == .pass && kept.interface?.name == "utun4" && kept.routeTo == nil)
        }
    }

    /// High 2: a translated packet is decided by block B before any broader pass. With an address exclusion covering
    /// its destination it still meets the if-bound tagged pass first; a tagged packet block B does not list (DNS, the
    /// tunnel network, an unlisted port) is dropped, never left to the address-exclusion or bound-port pass.
    @Test
    func `a tagged packet never reaches the address-exclusion or bound-port pass`() throws {
        let modifiers = try Self.modifiers(nat: Self.nat(), exclusions: [IPAddressRange("203.0.113.0/24"), IPAddressRange("10.77.0.0/24")])
        let rules = try PacketFilterRenderer.rules(phase: .connected, modifiers: modifiers, context: Self.context())
        func first(_ packet: Packet) -> PFRule? {
            rules.first { $0.matches(packet) }
        }
        let broad = rules.filter { $0.action == .pass && $0.interface?.name == "en0" && $0.tagged == nil }
        #expect(broad.contains { $0.destination == .literal("203.0.113.0/24") })
        for proto in [PFRule.ProtocolName.tcp, .udp] {
            let pass = try #require(first(Packet(on: "en0", proto: proto, source: "192.168.64.2", sport: 1911, tag: "WGEX_PX")))
            #expect(pass.action == .pass && pass.tagged == "WGEX_PX" && pass.keepState && pass.ifBound)
            for packet in [
                Packet(on: "en0", proto: proto, source: "192.168.64.2", sport: 1911, port: 53, tag: "WGEX_PX"),
                Packet(on: "en0", proto: proto, source: "192.168.64.2", sport: 1911, port: 853, tag: "WGEX_PX"),
                Packet(on: "en0", proto: proto, source: "192.168.64.2", sport: 1911, destination: "10.77.0.9", tag: "WGEX_PX"),
                Packet(on: "en0", proto: proto, source: "192.168.64.2", sport: 1911, destination: "10.77.0.1", tag: "WGEX_PX"),
                Packet(on: "en0", proto: proto, source: "192.168.64.2", sport: 1912, tag: "WGEX_PX"),
            ] {
                #expect(first(packet)?.action == .block && first(packet)?.tagged == "WGEX_PX")
            }
        }
        // The UDP range: the first rule a translated packet meets is the if-bound tagged pass with replies through lo0.
        let ranged = try #require(first(Packet(on: "en0", proto: .udp, source: "192.168.64.2", sport: 6885, tag: "WGEX_PX")))
        #expect(ranged.action == .pass && ranged.tagged == "WGEX_PX" && ranged.interface?.name == "en0")
        #expect(ranged.keepState && ranged.ifBound && ranged.replyTo?.name == "lo0")
        // Untagged traffic still uses the address exclusion and the DEC-126 bound-port pass.
        #expect(first(Packet(on: "en0", proto: .udp, source: "192.168.64.2", sport: 40001))?.destination == .literal("203.0.113.0/24"))
        let bound = try #require(first(Packet(on: "en0", proto: .udp, source: "192.168.64.2", sport: 1911, destination: "198.51.100.1")))
        #expect(bound.action == .pass && !bound.keepState && bound.tagged == nil)
    }

    /// Medium 1: the tunnel-destination and DNS keeps apply to the physical source too.
    @Test
    func `a physical-sourced listed port to a tunnel destination or DNS stays in the tunnel`() throws {
        let rules = try PacketFilterRenderer.rules(phase: .connected, modifiers: Self.modifiers(nat: Self.nat()), context: Self.context())
        func first(_ packet: Packet) -> PFRule? {
            rules.first { $0.matches(packet) }
        }
        for proto in [PFRule.ProtocolName.tcp, .udp] {
            for packet in [
                Packet(on: "utun4", proto: proto, source: "192.168.64.2", sport: 1911, destination: "10.77.0.9"),
                Packet(on: "utun4", proto: proto, source: "192.168.64.2", sport: 1911, destination: "10.77.0.1"),
                Packet(on: "utun4", proto: proto, source: "192.168.64.2", sport: 1911, port: 53),
                Packet(on: "utun4", proto: proto, source: "192.168.64.2", sport: 1911, port: 853),
            ] {
                let rule = try #require(first(packet))
                #expect(rule.action == .pass && rule.routeTo == nil)
            }
            #expect(first(Packet(on: "utun4", proto: proto, source: "192.168.64.2", sport: 1911))?.routeTo?.name == "en0")
        }
    }
}

/// One packet for the render-level first-match check (IPv4, outbound).
private struct Packet {
    let on: String
    let proto: PFRule.ProtocolName
    let source: String
    let sport: UInt16
    var destination = "203.0.113.9"
    var port: UInt16 = 40000
    var tag: String?
    init(
        on: String,
        proto: PFRule.ProtocolName,
        source: String,
        sport: UInt16,
        destination: String = "203.0.113.9",
        port: UInt16 = 40000,
        tag: String? = nil,
    ) {
        self.on = on; self.proto = proto; self.source = source; self.sport = sport
        self.destination = destination; self.port = port; self.tag = tag
    }
}

private extension PFRule {
    /// The physical interface's address is 192.168.64.2; the tunnel table is 0.0.0.0/0 and 10.77.0.0/24. Fields the
    /// check does not model (uid, group label, ICMP type) never match, which only makes a pass harder to reach.
    func matches(_ packet: Packet) -> Bool {
        guard uid == nil, icmpType == nil, label != "wgex-resolver", direction != .inbound else { return false }
        if let interface, interface.name != packet.on {
            return false
        }
        if family == .ipv6 || (proto != nil && proto != packet.proto) || (tagged != nil && tagged != packet.tag) {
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
        case let .interfaceAddress(interface): return interface.name == "en0" && host == "192.168.64.2"
        case let .literal(text):
            if text.hasPrefix("<") {
                return [try? IPAddressRange("0.0.0.0/0")].compactMap(\.self).contains { $0.contains(target) }
            }
            return (try? IPAddressRange(text))?.contains(target) == true
        }
    }
}
