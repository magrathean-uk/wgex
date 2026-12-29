// SPDX-License-Identifier: MIT

import Foundation
import Testing
import WGEXCore
@testable import WGEXDaemonCore
import WGEXDaemonCoreTesting
import WGEXDaemonProtocol

/// Owner decisions of 20 Dec 2026 on the Mac: kill switch off by default, a kill switch blocks the local network, a full
/// IPv4-only tunnel blocks IPv6 while connected, always-on lockdown arms the persisted Lockdown. Compiled pf rulesets only;
/// nothing is loaded into pf.
private struct KillSwitchPolicyTests {
    private static func standardUnderlay() throws -> UnderlaySnapshot {
        try UnderlaySnapshot(
            v4: 4, v6: 6, resolvers: ["192.168.20.1"], interfaceNames: ["en0"],
            interfaceV4Name: "en0", interfaceV6Name: "en0", lanSubnets: [IPAddressRange("192.168.20.0/24")],
        )
    }

    private enum Tunnel { case v4Only, dualStack }

    private func profile(_ kind: Tunnel = .v4Only, killSwitch: Bool = false, policy: IPv6Policy = .tunnel) throws -> TunnelProfile {
        var profile = try ControllerHarness.makeProfile()
        profile.protection.ipv6Policy = policy
        profile.protection.killSwitch = killSwitch
        if kind == .dualStack {
            try profile.interface.addresses.append(IPAddressRange("fd00::2/128"))
            try profile.peers[0].allowedIPs.append(IPAddressRange("::/0"))
        }
        return profile
    }

    /// The lines the daemon would load for `policy`'s phase, built through the production profile-to-modifiers path.
    private func lines(
        _ phase: PFPhase, _ profile: TunnelProfile?, allowLAN: Bool = true, captive: Bool = false, lockdown: Bool = false,
        underlay: UnderlaySnapshot? = nil,
    ) throws -> [String] {
        let input = try PolicyModifiers(
            allowLAN: allowLAN, captiveWindow: nil, consoleUID: 501, underlay: underlay ?? Self.standardUnderlay(), lockdown: lockdown,
        )
        var (context, modifiers) = try PFPolicyModel.configuredProfile(
            profile, input, underlayName: "en0", consoleUID: 501, portNAT6: nil,
        )
        if phase == .connected { context = try withTunnel(context) }
        if captive {
            modifiers = PFModifiers(
                allowLAN: modifiers.allowLAN, captiveWindow: true, ipv6Policy: modifiers.ipv6Policy,
                ipv6Underlay: modifiers.ipv6Underlay, canary: modifiers.canary, killSwitch: modifiers.killSwitch,
                lockdown: modifiers.lockdown,
            )
        }
        return try PacketFilterRenderer.render(phase: phase, modifiers: modifiers, context: context)
            .split(separator: "\n").map(String.init)
    }

    private func withTunnel(_ context: PFContext) throws -> PFContext {
        try PFContext(
            underlay: context.underlay, tunnel: PFInterface("utun7"), endpoints: [PFEndpoint("198.51.100.8:51820")],
            resolvers: context.resolvers, tunnelDNS: context.tunnelDNS, lanTunnelDNS: context.lanTunnelDNS,
            lanSubnets: context.lanSubnets, tunnelRanges: context.tunnelRanges, useSystemDNS: context.useSystemDNS,
            consoleUID: context.consoleUID, scopedResolvers: context.scopedResolvers,
            outsideDNS: context.outsideDNS, listenPort: context.listenPort,
        )
    }

    private static let blockAll = "block drop quick all"
    private static let v6Block = "block drop out quick on en0 inet6 all"

    // MARK: 1. Default

    @Test
    func `a new tunnel has the kill switch off and the modifiers say so`() throws {
        // The shared fixture runs the suite's blocking invariants with the kill switch on; the skeleton is a new tunnel.
        var fresh = try ControllerHarness.makeProfile()
        fresh.protection = TunnelProfile(name: "New").protection
        #expect(fresh.protection.killSwitch == false)
        #expect(fresh.protection.alwaysOnLockdown == false)
        let input = try PolicyModifiers(allowLAN: true, captiveWindow: nil, consoleUID: 501, underlay: Self.standardUnderlay())
        #expect(try PFPolicyModel.configuredProfile(fresh, input, underlayName: "en0", consoleUID: 501, portNAT6: nil).1
            .killSwitch == false)
        var on = fresh; on.protection.killSwitch = true
        #expect(try PFPolicyModel.configuredProfile(on, input, underlayName: "en0", consoleUID: 501, portNAT6: nil).1.killSwitch)
        // No profile fails closed.
        #expect(try PFPolicyModel.configuredProfile(nil, input, underlayName: "en0", consoleUID: 501, portNAT6: nil).1.killSwitch)
    }

    @Test
    func `kill switch off renders nothing but the canary and loopback once the user has left the tunnel`() throws {
        let rules = try lines(.disconnecting, profile())
        #expect(!rules.contains(Self.blockAll))
        #expect(rules.count == 2, "\(rules)")
        #expect(rules.contains { $0.contains("label \"wgex-canary\"") })
        #expect(rules.contains("pass quick on lo0 all no state"))
    }

    /// S3: while the intent to be connected holds, a kill-switch-off tunnel keeps its IPv6, DNS and tunnel-range protections
    /// through a roam or a wake: the full ruleset, without the final `block all`.
    @Test(arguments: [PFPhase.connecting, .error])
    func `kill switch off keeps the IPv6 and DNS blocks while connecting, reasserting and failed, without block all`(phase: PFPhase) throws {
        let rules = try lines(phase, profile())
        #expect(!rules.contains(Self.blockAll))
        #expect(rules.contains(Self.v6Block), "\(rules)")
        for port in ["53", "853"] {
            #expect(rules.contains { $0.hasPrefix("block drop out quick proto udp") && $0.hasSuffix("port \(port)") })
            #expect(rules.contains { $0.hasPrefix("block drop out quick proto tcp") && $0.hasSuffix("port \(port)") })
        }
        #expect(rules.contains { $0.hasPrefix("block drop out quick on en0") && $0.contains("<wgex_") })
        #expect(rules.contains { $0.contains("label \"wgex-canary\"") })
    }

    @Test
    func `kill switch off keeps the sign-in window unblocked but with the DNS and IPv6 protections`() throws {
        let rules = try lines(.error, profile(), captive: true)
        #expect(!rules.contains(Self.blockAll))
        #expect(rules.contains(Self.v6Block))
    }

    /// B1: Lockdown on forces blocking whatever the tunnel's kill switch says, in every phase the daemon can apply.
    @Test(arguments: [PFPhase.connecting, .connected, .error, .lockdown, .disconnecting])
    func `lockdown on blocks even when the tunnel has the kill switch off`(phase: PFPhase) throws {
        #expect(try lines(phase, profile(), lockdown: true).last == Self.blockAll)
        #expect(try lines(phase, nil, lockdown: true).last == Self.blockAll)
    }

    @Test
    func `lockdown on refuses the sign-in window, so no text opens one`() throws {
        #expect(throws: DaemonFailure.pfInvalidInput("sign-in window under Lockdown")) {
            try lines(.error, profile(), captive: true, lockdown: true)
        }
    }

    @Test
    func `the modifiers carry the lockdown into the kill switch`() throws {
        let off = try PolicyModifiers(allowLAN: false, captiveWindow: nil, consoleUID: 501, underlay: Self.standardUnderlay())
        let on = try PolicyModifiers(
            allowLAN: false,
            captiveWindow: nil,
            consoleUID: 501,
            underlay: Self.standardUnderlay(),
            lockdown: true,
        )
        let tunnel = try profile()
        #expect(try PFPolicyModel.configuredProfile(tunnel, off, underlayName: "en0", consoleUID: 501, portNAT6: nil).1.killSwitch == false)
        #expect(try PFPolicyModel.configuredProfile(tunnel, on, underlayName: "en0", consoleUID: 501, portNAT6: nil).1.killSwitch)
    }

    /// N2: Lockdown never lets IPv6 out, even with a former profile that allowed it outside.
    @Test
    func `lockdown does not render the allow-outside IPv6 pass`() throws {
        let rules = try lines(.lockdown, profile(.v4Only, policy: .allowOutside))
        #expect(!rules.contains { $0.hasPrefix("pass") && $0.contains("inet6 all") })
    }

    /// B2: the profile's own LAN resolver answers inbound on the underlay; no LAN pass admits that reply any more.
    @Test
    func `a LAN DNS server of the profile keeps a stateful pass so its reply is admitted`() throws {
        var lanDNS = try profile(killSwitch: true)
        lanDNS.interface.dns = try [DNSServer("192.168.20.53")]
        // A LAN resolver is "the profile's own" only where AllowedIPs do not already route it into the tunnel.
        lanDNS.peers[0].allowedIPs = try [IPAddressRange("10.0.0.0/8")]
        let rules = try lines(.connected, lanDNS)
        for proto in ["udp", "tcp"] {
            let pass = try #require(rules
                .first { $0.hasPrefix("pass out quick on en0") && $0.contains("proto \(proto)") && $0.contains("to 192.168.20.53 port 53")
                })
            #expect(pass.contains("keep state"), "\(pass)")
        }
        // The reply (inbound, from port 53) matches that state, and there is no stateless inbound pass to rely on.
        #expect(rules.last == Self.blockAll)
    }

    /// S5: while a sign-in window is open with the kill switch on, the console user reaches the LAN gateway and portal on any
    /// port; with it off nothing is blocked, so nothing is added; and outside a window there is no such pass.
    @Test
    func `the sign-in window passes the console user to the LAN on any TCP port, kill switch on only`() throws {
        let on = try lines(.error, profile(killSwitch: true), captive: true)
        let pass = try #require(on
            .first { $0.hasPrefix("pass out quick on en0") && $0.contains("to 192.168.20.0/24") && $0.contains("user 501") })
        #expect(pass.contains("proto tcp") && pass.contains("keep state") && !pass.contains("port "), "\(pass)")
        #expect(on.last == Self.blockAll)
        // Ports 80 and 443 stay for the open internet.
        #expect(on.contains { $0.contains("proto tcp") && $0.contains("to any port 443") && $0.contains("user 501") })
        #expect(try !lines(.error, profile(), captive: true).contains { $0.contains("to 192.168.20.0/24") && $0.contains("user 501") })
        #expect(try !lines(.error, profile(killSwitch: true)).contains { $0.contains("to 192.168.20.0/24") && $0.contains("user 501") })
    }

    /// A peer without an Endpoint connects to the profile's ListenPort: only that port, only while the tunnel may be up.
    @Test(arguments: [PFPhase.connecting, .connected, .error, .lockdown])
    func `a ListenPort passes inbound under the kill switch while connecting or connected`(phase: PFPhase) throws {
        var listening = try profile(killSwitch: true)
        listening.interface.listenPort = 51821
        listening.peers[0].endpoint = nil
        // Only for a socket of root, the engine's: another user's program on that port must not get through a kill switch.
        let passes = ["inet", "inet6"].map {
            "pass in quick on en0 \($0) proto udp from any to (en0) port 51821 user 0 keep state (if-bound)"
        }
        let rules = try lines(phase, listening), open = phase == .connecting || phase == .connected
        #expect(rules.filter { $0.contains("port 51821") } == (open ? passes : []))
        #expect(rules.last == Self.blockAll)
        listening.interface.listenPort = nil
        #expect(try !lines(phase, listening)
            .contains { $0.hasPrefix("pass in quick") && $0.contains("to (en0) port") && !$0.contains("port 68 ") })
    }

    @Test(arguments: [PFPhase.connecting, .error, .disconnecting])
    func `kill switch on blocks every failure state`(phase: PFPhase) throws {
        let rules = try lines(phase, profile(killSwitch: true))
        #expect(rules.last == Self.blockAll)
    }

    @Test
    func `kill switch off connected has no final block and kill switch on connected ends in block all`() throws {
        let off = try lines(.connected, profile())
        #expect(!off.contains(Self.blockAll))
        #expect(off.contains("pass out quick on utun7 all no state"))
        #expect(try lines(.connected, profile(killSwitch: true)).last == Self.blockAll)
    }

    @Test
    func `lockdown always blocks even when the configured tunnel has the kill switch off`() throws {
        #expect(try lines(.lockdown, profile()).last == Self.blockAll)
        #expect(try lines(.lockdown, nil).last == Self.blockAll)
    }

    // MARK: 2. Local network

    @Test(arguments: [true, false])
    func `a kill switch blocks the local network whatever the old Allow local network setting says`(allowLAN: Bool) throws {
        for phase in [PFPhase.connecting, .connected, .error, .lockdown] {
            let rules = try lines(phase, profile(killSwitch: true), allowLAN: allowLAN)
            // DHCP and neighbour discovery are what the underlay needs; every other pass towards a link-local, multicast or broadcast
            // destination is the old LAN pass.
            let text = rules.filter { !$0.contains("port 67") && !$0.contains("port 547") && !$0.contains("icmp6-type") }
                .joined(separator: "\n")
            for destination in ["169.254.0.0/16", "224.0.0.0/24", "255.255.255.255", "fe80::/10", "ff02::/16"] {
                #expect(!text.contains("to \(destination)"), "\(phase): \(destination)")
            }
            // No pass whose source and destination are both the underlay subnet (the old LAN pass).
            #expect(!rules.contains { $0.contains("from 192.168.20.0/24 to 192.168.20.0/24") })
            #expect(rules.last == Self.blockAll, "\(text)")
        }
    }

    @Test
    func `the underlay keeps what it needs while the local network is blocked: DHCP, neighbour discovery, endpoint and PMTU`() throws {
        let rules = try lines(.connected, profile(killSwitch: true))
        #expect(rules.contains { $0.hasPrefix("pass out quick on en0 inet proto udp from any port 68 to 255.255.255.255 port 67") })
        // Inbound DHCP is for the broadcast address or this interface's own address, not any destination.
        #expect(rules.contains { $0.hasPrefix("pass in quick on en0 inet proto udp from any port 67 to 255.255.255.255 port 68") })
        #expect(rules.contains { $0.hasPrefix("pass in quick on en0 inet proto udp from any port 67 to (en0) port 68") })
        #expect(!rules.contains { $0.hasPrefix("pass in quick on en0 inet proto udp from any port 67 to any port 68") })
        // S6: neighbour and multicast-listener discovery from any source (a solicitation carries the held packet's global
        // source; DAD uses `::`), to link-local and link-scope multicast.
        for type in [130, 131, 132, 133, 134, 135, 136, 143] {
            for destination in ["fe80::/10", "ff02::/16"] {
                #expect(
                    rules.contains { $0.contains("proto icmp6 from any to \(destination) icmp6-type \(type)") },
                    "\(type) \(destination)",
                )
            }
        }
        #expect(rules.contains { $0.hasPrefix("pass out quick on en0 inet proto udp") && $0.contains("to 198.51.100.8 port 51820 user 0") })
        #expect(rules.contains { $0.contains("proto icmp from 198.51.100.8 to any icmp-type 3") })
    }
}

private extension KillSwitchPolicyTests {
    /// S6: the router answers a neighbour solicitation from its link-local address to our global address; that advertisement
    /// has to pass, and only within the underlay's own IPv6 subnets. A subnet shorter than a /64 (a hostile router
    /// advertisement) is not used for any of the passes.
    @Test
    func `the router's link-local neighbour advertisement passes to the own IPv6 subnet, and a prefix shorter than a 64 is ignored`(
    ) throws {
        let dual = try UnderlaySnapshot(
            v4: 4, v6: 6, resolvers: ["192.168.20.1"], interfaceNames: ["en0"], interfaceV4Name: "en0", interfaceV6Name: "en0",
            lanSubnets: [IPAddressRange("192.168.20.0/24"), IPAddressRange("2001:db8:20::/64"), IPAddressRange("2001:db8::/48")],
        )
        for killSwitch in [true, false] {
            let rules = try lines(.connected, profile(.dualStack, killSwitch: killSwitch), underlay: dual)
            let own = "pass quick on en0 inet6 proto icmp6"
            #expect(rules.contains { $0.hasPrefix(own) && $0.contains("from fe80::/10 to 2001:db8:20::/64 icmp6-type 136") })
            #expect(rules.contains { $0.hasPrefix(own) && $0.contains("from 2001:db8:20::/64 to 2001:db8:20::/64 icmp6-type 135") })
            // Only type 136 comes from a link-local source to the subnet.
            #expect(!rules.contains { $0.contains("from fe80::/10 to 2001:db8:20::/64") && !$0.contains("icmp6-type 136") })
            // The /48 is not used at all.
            #expect(!rules.contains { $0.contains("2001:db8::/48") && $0.contains("icmp6") })
        }
    }

    // MARK: 3. IPv6 on an IPv4-only tunnel

    @Test(arguments: [false, true])
    func `a full IPv4-only tunnel blocks IPv6 on the underlay while connected, kill switch on or off`(killSwitch: Bool) throws {
        let rules = try lines(.connected, profile(.v4Only, killSwitch: killSwitch))
        let block = try #require(rules.firstIndex(of: Self.v6Block))
        // The link-local neighbour discovery and DHCPv6 passes the underlay needs come first.
        for needle in ["icmp6-type 133", "icmp6-type 134", "icmp6-type 135", "icmp6-type 136", "port 546 to ff02::1:2 port 547"] {
            let pass = try #require(rules.firstIndex { $0.hasPrefix("pass") && $0.contains(needle) }, "\(needle)")
            #expect(pass < block)
        }
        // And no pass lets other IPv6 out on the underlay afterwards.
        #expect(!rules[(block + 1)...].contains { $0.hasPrefix("pass out quick on en0 inet6") })
        #expect(!rules.contains { $0.hasPrefix("pass") && $0.contains("on en0 inet6 all") })
    }

    @Test
    func `the IPv6 block is not rendered once the user has left the tunnel with the kill switch off`() throws {
        #expect(try !lines(.disconnecting, profile()).contains(Self.v6Block))
    }

    /// S4: "IPv4-only" is decided by AllowedIPs. An IPv6 address with only 0.0.0.0/0 routed leaks IPv6 just the same.
    @Test(arguments: [false, true])
    func `a dual-address tunnel that routes only IPv4 blocks IPv6 outside the tunnel`(killSwitch: Bool) throws {
        var dualAddress = try profile(.v4Only, killSwitch: killSwitch)
        try dualAddress.interface.addresses.append(IPAddressRange("fd00::2/128"))
        #expect(dualAddress.isIPv4OnlyFullTunnel)
        #expect(dualAddress.effectiveIPv6Policy == .blockOutside)
        #expect(dualAddress.routesIPv6DefaultIntoTunnel)
        dualAddress.protection.ipv6Policy = .tunnel
        #expect(try lines(.connected, dualAddress).contains(Self.v6Block))
        // The route plan carries ::/0 into the tunnel on the Mac too.
        let routes = TunnelController.routes(dualAddress, interfaceName: "utun7")
        #expect(routes.contains { $0.destination == "::" && $0.prefixLength == 1 })
    }

    @Test
    func `an IPv6 default in AllowedIPs, or a split IPv4 tunnel, is not IPv4-only`() throws {
        #expect(try profile(.dualStack).isIPv4OnlyFullTunnel == false)
        var split = try profile()
        split.peers[0].allowedIPs = try [IPAddressRange("10.0.0.0/8")]
        #expect(split.isIPv4OnlyFullTunnel == false)
        var specificV6 = try profile()
        try specificV6.peers[0].allowedIPs.append(IPAddressRange("fd00::/8"))
        #expect(specificV6.isIPv4OnlyFullTunnel)
        #expect(specificV6.routesIPv6DefaultIntoTunnel)
    }
}

/// An ordinary packet of the console user's programs, leaving past the tunnel (en0) or through it (utun7).
private struct OrdinaryPacket {
    let name: String
    let probe: ExclusionProbe

    private init(_ name: String, _ proto: PFRule.ProtocolName, to destination: String, port: UInt16, tunnel: Bool = false) {
        let ipv6 = destination.contains(":")
        let source = tunnel ? (ipv6 ? "fd00::2" : "10.77.0.2") : (ipv6 ? "2001:db8:20::10" : "192.168.20.10")
        self.name = name
        probe = ExclusionProbe(tunnel ? "utun7" : "en0", out: true, proto, source, 40000, destination, port, uid: 501)
    }

    static let web = OrdinaryPacket("IPv4 TCP", .tcp, to: "203.0.113.50", port: 443)
    static let localNetwork = OrdinaryPacket("local network", .tcp, to: "192.168.20.30", port: 445)
    /// An address the tunnel carries, sent past it.
    static let tunnelServer = OrdinaryPacket("server of the tunnel", .tcp, to: "10.77.0.1", port: 443)
    static let datagram = OrdinaryPacket("IPv4 UDP", .udp, to: "203.0.113.50", port: 443)
    static let dns = [
        OrdinaryPacket("IPv4 DNS", .udp, to: "203.0.113.53", port: 53),
        OrdinaryPacket("IPv4 DNS over TCP", .tcp, to: "203.0.113.53", port: 53),
        OrdinaryPacket("IPv4 DNS over TLS", .tcp, to: "203.0.113.53", port: 853),
    ]
    static let ipv6 = [
        OrdinaryPacket("IPv6 TCP", .tcp, to: "2001:db8:99::50", port: 443),
        OrdinaryPacket("IPv6 UDP", .udp, to: "2001:db8:99::50", port: 443),
        OrdinaryPacket("IPv6 DNS", .udp, to: "2001:db8:99::53", port: 53),
    ]
    static let tunnelDNS = OrdinaryPacket("tunnel DNS", .udp, to: "10.77.0.1", port: 53, tunnel: true)
    static let tunnelled = [
        OrdinaryPacket("tunnel IPv4", .tcp, to: "203.0.113.50", port: 443, tunnel: true),
        OrdinaryPacket("tunnel IPv6", .tcp, to: "2001:db8:99::50", port: 443, tunnel: true),
        tunnelDNS,
    ]
    static let physical = [web, datagram, localNetwork, tunnelServer] + dns + ipv6
}

/// What makes the rules end in the final block, or not.
private enum PacketTableMode: CaseIterable { case killSwitchOff, killSwitchOn, lockdown }

private extension KillSwitchPolicyTests {
    /// The names of the ordinary packets that the rules of `policy` drop, by first match over a full IPv4-only tunnel.
    private func dropped(_ policy: PacketFilterPolicy, _ mode: PacketTableMode) throws -> Set<String> {
        let input = try PolicyModifiers(
            allowLAN: false, captiveWindow: nil, consoleUID: 501, underlay: Self.standardUnderlay(), lockdown: mode == .lockdown,
        )
        let (configured, configuredModifiers) = try PFPolicyModel.configuredProfile(
            profile(killSwitch: mode == .killSwitchOn), input, underlayName: "en0", consoleUID: 501, portNAT6: nil,
        )
        let (phase, modifiers, context) = try PFPolicyModel.effective(
            policy, context: configured, modifiers: configuredModifiers, natAnchorMissing: false,
        )
        let rules = try PacketFilterRenderer.rules(phase: phase, modifiers: modifiers, context: context)
        let addresses = ["en0": ["192.168.20.10", "2001:db8:20::10"], "utun7": ["10.77.0.2", "fd00::2"]]
        let packets = (OrdinaryPacket.physical + OrdinaryPacket.tunnelled).filter { packet in
            // A packet that no rule matches passes.
            rules.first {
                $0.admits(packet.probe, physical: addresses, table: context.tunnelRanges)
            }?.action == .block
        }
        return Set(packets.map(\.name))
    }

    /// The goldens pin the text, which a deliberate rule change records again. This table pins what the rules do to traffic.
    @Test(arguments: PacketTableMode.allCases)
    func `ordinary packets pass or drop as each phase promises`(mode: PacketTableMode) throws {
        let blocks = mode != .killSwitchOff
        let physical = Set(OrdinaryPacket.physical.map(\.name))
        let all = physical.union(OrdinaryPacket.tunnelled.map(\.name))
        // Without a kill switch: names and IPv6 never leave past the tunnel while it is wanted.
        let leaks = Set((OrdinaryPacket.dns + OrdinaryPacket.ipv6).map(\.name))
        let server = OrdinaryPacket.tunnelServer.name, tunnelDNS = OrdinaryPacket.tunnelDNS.name
        let endpoints = ["198.51.100.8:51820"]
        for policy in [PacketFilterPolicy.connecting(resolvers: ["192.168.20.1"], endpoints: endpoints), .error] {
            #expect(try dropped(policy, mode) == (blocks ? all : leaks.union([server, tunnelDNS])), "\(policy)")
        }
        let connected = PacketFilterPolicy.connected(interfaceName: "utun7", endpoints: endpoints)
        #expect(try dropped(connected, mode) == (blocks ? physical : leaks.union([server])))
        // The sign-in window opens web ports, and under a kill switch the local network, to the console user only.
        let window = PacketFilterPolicy.captiveWindow(expires: Date().addingTimeInterval(60))
        let signIn: Set<String> = [OrdinaryPacket.web.name, OrdinaryPacket.localNetwork.name, server]
        if mode == .lockdown {
            #expect(throws: (any Error).self, "Lockdown has no sign-in window") { try dropped(window, mode) }
        } else {
            #expect(try dropped(window, mode) == (blocks ? all.subtracting(signIn) : leaks.union([tunnelDNS])))
        }
        #expect(try dropped(.disconnecting, mode) == (blocks ? all : []))
        #expect(try dropped(.lockdown, mode) == all)
        if mode != .lockdown {
            #expect(try dropped(.disconnected, mode).isEmpty)
        }
    }
}

private extension KillSwitchPolicyTests {
    @Test
    func `a dual-stack tunnel, a split IPv4 tunnel and an explicit allow-outside choice are not blocked`() throws {
        #expect(try !lines(.connected, profile(.dualStack)).contains(Self.v6Block))
        var split = try profile()
        split.peers[0].allowedIPs = try [IPAddressRange("10.0.0.0/8")]
        #expect(try !lines(.connected, split).contains(Self.v6Block))
        let allow = try lines(.connected, profile(.v4Only, policy: .allowOutside))
        #expect(!allow.contains(Self.v6Block))
        #expect(allow.contains("pass out quick on en0 inet6 all flags S/SA keep state (if-bound)"))
    }

    @Test
    func `the effective IPv6 policy follows the tunnel family`() throws {
        #expect(try profile(.v4Only).effectiveIPv6Policy == .blockOutside)
        #expect(try profile(.dualStack).effectiveIPv6Policy == .tunnel)
        #expect(try profile(.v4Only, policy: .allowOutside).effectiveIPv6Policy == .allowOutside)
        #expect(try profile(.v4Only, policy: .blockOutside).effectiveIPv6Policy == .blockOutside)
    }

    // MARK: Goldens of the default (kill switch off) rule text

    /// S8: the default a new tunnel gets is pinned as text, per phase, next to the kill-switch-on goldens.
    @Test(arguments: ["connecting", "connected", "error", "disconnecting", "captive"])
    func `the kill switch off rulesets are golden`(name: String) throws {
        let phase: PFPhase = switch name {
        case "connecting": .connecting
        case "connected": .connected
        case "disconnecting": .disconnecting
        default: .error
        }
        let text = try lines(phase, profile(), captive: name == "captive").joined(separator: "\n") + "\n"
        #expect(try text == NetworkPortHarness.fixture("KillSwitchOff/\(name).pf"))
    }

    @Test
    func `the MLD and neighbour discovery passes read back from the names pfctl prints`() throws {
        let rendered = try lines(.error, profile(killSwitch: true)).joined(separator: "\n") + "\n"
        var printed = rendered.replacingOccurrences(of: "proto icmp6", with: "proto ipv6-icmp")
        for (name, number) in [
            ("groupqry", 130),
            ("grouprep", 131),
            ("groupterm", 132),
            ("routersol", 133),
            ("routeradv", 134),
            ("neighbrsol", 135),
            ("neighbradv", 136),
        ] {
            printed = printed.replacingOccurrences(of: "icmp6-type \(number)", with: "icmp6-type \(name)")
        }
        #expect(printed != rendered)
        #expect(PacketFilterReadback.matches(printed, rendered: rendered))
    }

    // MARK: Read-back and verification

    @Test(arguments: [PFPhase.connecting, .connected, .error, .lockdown, .disconnecting])
    func `the open rulesets read back as themselves and differ from the blocking ones`(phase: PFPhase) throws {
        let input = try PolicyModifiers(allowLAN: false, captiveWindow: nil, consoleUID: 501, underlay: Self.standardUnderlay())
        func text(_ killSwitch: Bool) throws -> String {
            let profile = try profile(killSwitch: killSwitch)
            var (context, modifiers) = try PFPolicyModel.configuredProfile(
                profile,
                input,
                underlayName: "en0",
                consoleUID: 501,
                portNAT6: nil,
            )
            if phase == .connected { context = try withTunnel(context) }
            return try PacketFilterRenderer.render(phase: phase, modifiers: modifiers, context: context)
        }
        let off = try text(false), on = try text(true)
        #expect(PacketFilterReadback.matches(off, rendered: off))
        if phase == .lockdown { #expect(off == on) } else { #expect(!PacketFilterReadback.matches(off, rendered: on)) }
    }
}
