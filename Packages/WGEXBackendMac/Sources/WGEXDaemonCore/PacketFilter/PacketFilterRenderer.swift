// SPDX-License-Identifier: MIT

import CryptoKit
import Foundation
import WGEXCore
import WGEXDaemonProtocol

public enum PacketFilterRenderer {
    public static let anchor = "com.apple/wgex"
    public static let canaryLabel = "wgex-canary"

    public static func rules(phase: PFPhase, modifiers: PFModifiers, context: PFContext) throws -> [PFRule] {
        if phase == .disconnected, !modifiers.captiveWindow {
            return []
        }
        try validate(phase: phase, modifiers: modifiers, context: context)
        var builder = PFRuleBuilder(context: context, modifiers: modifiers)
        if !blocks(phase: phase, modifiers: modifiers), phase == .disconnecting {
            // Kill switch off and the user has left the tunnel: nothing is blocked. Only the liveness canary and the loopback
            // pass remain, so the anchor still proves it is loaded. While the intent to be connected holds (connecting,
            // reasserting, error) the full ruleset below renders without its final `block all`, so the DNS, tunnel-range and
            // IPv6 protections hold through a roam or a wake; a sign-in window keeps the DNS and IPv6 blocks.
            builder.addCanary()
            try builder.add(on: PFInterface("lo0"))
            return builder.rules
        }
        #if WGEX_LAB_BUILD
            if let host = context.labEscapeHatch {
                addLabEscapeHatch(to: &builder, host: host, modifiers: modifiers, context: context)
            }
        #endif
        try builder.transport(phase: phase)
        builder.dns(phase: phase)
        builder.dhcpAndNDP()
        builder.exclusions()
        builder.exclusionPorts(phase: phase)
        builder.pmtuAndTunnelRanges()
        builder.ipv6AndAppleServices(phase: phase)
        builder.windowsAndLAN()
        if let physical = PFPolicyModel.splitIPv4Underlay(phase: phase, modifiers: modifiers, context: context) {
            builder.add(.pass, .outbound, on: physical, family: .ipv4, from: .interfaceAddress(physical), state: true)
        }
        if blocks(phase: phase, modifiers: modifiers) {
            builder.add(.block)
        }
        return IPv6PolicyRules.underlays(builder.rules, primary: context.underlay, ipv6: modifiers.ipv6Underlay)
    }

    private static func validate(phase: PFPhase, modifiers: PFModifiers, context: PFContext) throws {
        if phase == .connected, !modifiers.captiveWindow, context.tunnel == nil {
            throw DaemonFailure.pfInvalidInput("connected tunnel")
        }
        // The service refuses a sign-in window under Lockdown; a text that would open one anyway is never rendered.
        if modifiers.captiveWindow, modifiers.lockdown {
            throw DaemonFailure.pfInvalidInput("sign-in window under Lockdown")
        }
        if let apple = modifiers.appleServices, phase == .connected, apple.tunnel != context.tunnel {
            throw DaemonFailure.pfInvalidInput("Apple services tunnel")
        }
    }

    #if WGEX_LAB_BUILD
        /// Lab escape hatch (26 Oct 2026: a blocked guest stranded the lab twice). The leak verdicts record this one TCP/22
        /// exception for the hypervisor's host-only address.
        private static func addLabEscapeHatch(
            to builder: inout PFRuleBuilder, host: PFAddress, modifiers: PFModifiers, context: PFContext,
        ) {
            builder.add(
                .pass,
                .inbound,
                on: modifiers.canary == .loopback ? nil : context.underlay,
                proto: .tcp,
                from: .literal(host.text),
                port: 22,
                state: false,
            )
            builder.add(
                .pass,
                .outbound,
                on: modifiers.canary == .loopback ? nil : context.underlay,
                proto: .tcp,
                sourcePort: 22,
                to: .literal(host.text),
                state: false,
            )
        }
    #endif

    /// Whether the ruleset ends in `block all`: the tunnel's kill switch (or the global Lockdown, which the daemon folds into
    /// it) is on, or the phase is the global lockdown.
    package static func blocks(phase: PFPhase, modifiers: PFModifiers) -> Bool {
        modifiers.killSwitch || phase == .lockdown
    }

    /// Text order is table, nat, filter: pfctl requires translation before filtering. One load replaces both rulesets.
    public static func render(phase: PFPhase, modifiers: PFModifiers, context: PFContext) throws -> String {
        var lines = try rules(phase: phase, modifiers: modifiers, context: context).map(render)
        if !lines.isEmpty {
            lines.insert(contentsOf: natRules(phase: phase, modifiers: modifiers, context: context).map(render), at: 0)
        }
        if !context.tunnelRanges.isEmpty {
            let table = "<\(tunnelTable(context))>"
            if lines.contains(where: { $0.contains(table) }) {
                let ranges = context.tunnelRanges.map(\.stringRepresentation).joined(separator: ", ")
                lines.insert("table \(table) const { \(ranges) }", at: 0)
            }
        }
        return lines.isEmpty ? "" : lines.joined(separator: "\n") + "\n"
    }

    /// The constant table name binds read-back rules to their validated range set.
    package static func tunnelTable(_ context: PFContext) -> String {
        let text = context.tunnelRanges.map(\.stringRepresentation).joined(separator: ", ")
        let digest = SHA256.hash(data: Data(text.utf8)).prefix(8).map { String(format: "%03d", $0) }.joined()
        return "wgex_" + digest
    }
}

private struct PFRuleBuilder {
    let context: PFContext
    let modifiers: PFModifiers
    var rules: [PFRule] = []
    var underlay: PFInterface {
        context.underlay
    }

    /// Where the tunnel-range and outside-IPv6 blocks bind: the primary underlay, or nothing (every interface) when no
    /// route enforces them (Table = off, kill switch off). The tunnel's own pass is earlier and quick, so its traffic is
    /// never reached by them.
    var blockInterface: PFInterface? {
        modifiers.routesUnmanaged && !modifiers.killSwitch ? nil : underlay
    }

    mutating func add(
        _ action: PFRule.Action = .pass, _ direction: PFRule.Direction? = nil,
        on interface: PFInterface? = nil, family: PFRule.Family? = nil,
        proto: PFRule.ProtocolName? = nil, from source: PFRule.Address = .any, sourcePort: UInt16? = nil,
        to destination: PFRule.Address = .any, port: UInt16? = nil, uid: UInt32? = nil,
        icmp: UInt8? = nil, state: Bool = false, label: String? = nil,
    ) {
        var rule = PFRule(action)
        rule.direction = direction; rule.interface = interface; rule.family = family; rule.proto = proto
        let literals = [source, destination].compactMap { address -> String? in
            if case let .literal(value) = address, !value.hasPrefix("<") {
                return value
            }
            return nil
        }
        if family == nil, let literal = literals.first {
            rule.family = literal.contains(":") ? .ipv6 : .ipv4
        }
        rule.source = source; rule.sourcePort = sourcePort; rule.destination = destination; rule.destinationPort = port
        rule.uid = uid; rule.icmpType = icmp; rule.keepState = state; rule.label = label
        // No state outlives the rule that allowed it: every stateful pass on a physical interface binds its state to it,
        // so the interface flush that follows a stricter load removes it. Only the tunnel's own interface keeps floating
        // states, which go with the tunnel.
        rule.ifBound = state && interface != nil && interface != context.tunnel
        rules.append(rule)
    }

    mutating func transport(phase: PFPhase) throws {
        if modifiers.canary == .loopback {
            addCanary()
        }
        try add(on: PFInterface("lo0"))
        if phase == .connected, !modifiers.captiveWindow, let tunnel = context.tunnel {
            if let nat = PacketFilterRenderer.activePortNAT(phase: phase, modifiers: modifiers, context: context) {
                portRedirects(nat, via: underlay, tunnel: tunnel)
            }
            if case let (nat, physical)? = PacketFilterRenderer.activePortNAT6(phase: phase, modifiers: modifiers, context: context) {
                portRedirects(nat, via: physical, tunnel: tunnel)
            }
            add(.pass, .outbound, on: tunnel); add(.pass, .inbound, on: tunnel)
        }
        // Before endpoint or LAN passes, including on a documentation subnet.
        if modifiers.canary != .loopback {
            addCanary()
        }
        if let nat = PacketFilterRenderer.activePortNAT(phase: phase, modifiers: modifiers, context: context) {
            translatedSection(nat, on: underlay)
        }
        if case let (nat, physical)? = PacketFilterRenderer.activePortNAT6(phase: phase, modifiers: modifiers, context: context) {
            translatedSection(nat, on: physical)
        }
        if phase == .connecting || phase == .connected, !modifiers.captiveWindow {
            for endpoint in context.endpoints {
                add(
                    .pass,
                    .outbound,
                    on: underlay,
                    proto: endpoint.transport == .udp ? .udp : .tcp,
                    to: .literal(endpoint.address.text),
                    port: endpoint.port,
                    uid: 0,
                    state: true,
                )
            }
            listenPort()
        }
    }

    mutating func addCanary() {
        add(
            .block,
            .outbound,
            on: underlay,
            proto: .udp,
            to: .literal(modifiers.canary.address),
            port: 9,
            uid: 0,
            label: PacketFilterRenderer.canaryLabel,
        )
    }

    mutating func dns(phase: PFPhase) {
        for resolver in context.resolvers {
            for proto in [PFRule.ProtocolName.udp, .tcp] {
                add(
                    .pass,
                    .outbound,
                    on: underlay,
                    proto: proto,
                    to: .literal(resolver.text),
                    port: 53,
                    uid: 0,
                    state: true,
                    label: "wgex-resolver",
                )
                systemDNS(resolver, proto: proto, phase: phase)
                if modifiers.captiveWindow {
                    // System DNS may be emitted by mDNSResponder rather than the console uid.
                    add(.pass, .outbound, on: underlay, proto: proto, to: .literal(resolver.text), port: 53, state: true)
                    rules[rules.count - 1].ifBound = true
                }
            }
        }
        if phase == .connected, !modifiers.captiveWindow {
            for address in context.tunnelDNS {
                dnsPass(address, on: context.tunnel)
            }
            for address in context.lanTunnelDNS + context.outsideDNS {
                // With state: the reply of the profile's own resolver outside the tunnel is inbound on the underlay, and no
                // LAN pass admits it any more (a kill switch blocks the local network).
                dnsPass(address, on: underlay, state: true)
            }
        }
        for proto in [PFRule.ProtocolName.tcp, .udp] {
            for port: UInt16 in [53, 853] {
                add(.block, .outbound, proto: proto, port: port)
            }
        }
    }

    /// The system-resolver exception of a connected profile without DNS servers, or with System DNS or Split DNS: ports 53
    /// and 853 on the tunnel, and on the link unless the resolver is IPv6 and IPv6 outside the tunnel is blocked
    /// (`systemDNSUnderlayResolvers`).
    mutating func systemDNS(_ resolver: PFAddress, proto: PFRule.ProtocolName, phase: PFPhase) {
        guard phase == .connected, !modifiers.captiveWindow, context.useSystemDNS else { return }
        let physical = PacketFilterRenderer.systemDNSUnderlayResolvers(phase: phase, modifiers: modifiers, context: context)
            .filter { $0.address == resolver }
        for port: UInt16 in [53, 853] {
            for pair in physical {
                add(.pass, .outbound, on: pair.interface, proto: proto, to: .literal(resolver.text), port: port, state: true)
                rules[rules.count - 1].preserveInterface = true
            }
            if let tunnel = context.tunnel {
                add(.pass, .outbound, on: tunnel, proto: proto, to: .literal(resolver.text), port: port, state: true)
            }
        }
    }

    mutating func dnsPass(_ address: PFAddress, on interface: PFInterface?, state: Bool = false) {
        for proto in [PFRule.ProtocolName.udp, .tcp] {
            add(.pass, .outbound, on: interface, proto: proto, to: .literal(address.text), port: 53, state: state)
        }
    }

    var infrastructureInterface: PFInterface? {
        modifiers.canary == .loopback ? nil : underlay
    }

    mutating func dhcpAndNDP() {
        dhcp()
        neighbourDiscovery()
    }

    /// DHCPv4 replies reach the broadcast address and the interface's own address only, not any local address. Without an
    /// IPv4 address (no IPv4 canary) a server may answer to the address it offers, so then they pass to any destination.
    private mutating func dhcpReplies() {
        guard modifiers.canary == .ipv4 else {
            add(.pass, .inbound, on: infrastructureInterface, family: .ipv4, proto: .udp, sourcePort: 67, port: 68)
            return
        }
        for destination in [PFRule.Address.literal("255.255.255.255"), .interfaceAddress(underlay)] {
            add(.pass, .inbound, on: infrastructureInterface, family: .ipv4, proto: .udp, sourcePort: 67, to: destination, port: 68)
        }
    }

    /// DHCPv4 and DHCPv6 on the underlay.
    private mutating func dhcp() {
        add(
            .pass, .outbound, on: infrastructureInterface, family: .ipv4, proto: .udp, sourcePort: 68,
            to: .literal("255.255.255.255"), port: 67,
        )
        for subnet in context.lanSubnets where !subnet.isIPv6 {
            add(
                .pass,
                .outbound,
                on: infrastructureInterface,
                proto: .udp,
                sourcePort: 68,
                to: .literal(subnet.stringRepresentation),
                port: 67,
            )
        }
        dhcpReplies()
        add(
            .pass,
            .outbound,
            on: infrastructureInterface,
            proto: .udp,
            from: .literal("fe80::/10"),
            sourcePort: 546,
            to: .literal("ff02::1:2"),
            port: 547,
        )
        add(
            .pass,
            .inbound,
            on: infrastructureInterface,
            proto: .udp,
            from: .literal("fe80::/10"),
            sourcePort: 547,
            to: .literal("fe80::/10"),
            port: 546,
        )
    }

    /// Neighbour discovery and multicast listener discovery on the underlay.
    private mutating func neighbourDiscovery() {
        // Neighbour discovery and multicast listener discovery (RFC 4861, RFC 3810): types 130-132 (MLD), 133-136 (router and
        // neighbour discovery) and 143 (MLDv2 report), from any source (a neighbour solicitation carries the held packet's
        // global source, RFC 4861 section 7.2.2, and DAD uses `::`) to link-local and link-scope multicast. The advertisement
        // that answers a global-source solicitation goes to that global address, so types 135 and 136 also pass between
        // the underlay's own IPv6 subnets, and the router's advertisement, which it sends from its link-local address
        // (fe80::/10), passes to those subnets too (type 136 only). A subnet longer than a /64 is taken as it is; one shorter
        // than a /64 is not used at all, so a hostile router advertisement cannot widen what these passes reach.
        for destination in ["fe80::/10", "ff02::/16"] {
            for type: UInt8 in [130, 131, 132, 133, 134, 135, 136, 143] {
                add(on: infrastructureInterface, proto: .icmp6, to: .literal(destination), icmp: type)
            }
        }
        for subnet in context.lanSubnets where subnet.isIPv6 && subnet.networkPrefixLength >= Self.minimumNeighbourPrefix {
            for type: UInt8 in [135, 136] {
                add(
                    on: infrastructureInterface, proto: .icmp6, from: .literal(subnet.stringRepresentation),
                    to: .literal(subnet.stringRepresentation), icmp: type,
                )
            }
            add(
                on: infrastructureInterface, proto: .icmp6, from: .literal("fe80::/10"),
                to: .literal(subnet.stringRepresentation), icmp: 136,
            )
        }
    }

    /// The shortest prefix of an underlay IPv6 subnet that the neighbour-discovery passes accept.
    static let minimumNeighbourPrefix: UInt8 = 64

    /// Excluded destinations (DEC-087) pass on the physical interface without state: outbound to the range and inbound
    /// from it. Each pass carries its direction, so a range that contains the physical address never lets that address
    /// send to a destination outside the exclusions (M08-R01 F1). They follow the DNS blocks, so port 53 and 853 to an
    /// excluded address stay blocked, and precede the tunnel-range and outside-IPv6 blocks, so an exclusion inside
    /// AllowedIPs still leaves outside the tunnel.
    mutating func exclusions() {
        guard modifiers.canary != .loopback else { return }
        for range in modifiers.exclusions {
            add(.pass, .outbound, on: underlay, to: .literal(range.stringRepresentation))
            add(.pass, .inbound, on: underlay, from: .literal(range.stringRepresentation))
        }
    }

    mutating func pmtuAndTunnelRanges() {
        for address in Set(context.endpoints.map(\.address)).sorted() {
            add(
                .pass,
                .inbound,
                on: underlay,
                proto: address.isIPv6 ? .icmp6 : .icmp,
                from: .literal(address.text),
                icmp: address.isIPv6 ? 2 : 3,
            )
        }
        // A sign-in window has withdrawn the tunnel's routes on purpose, and the page it exists for may sit at any address
        // of these ranges, so the block is left out there; the kill switch's final block still covers everything else.
        if !context.tunnelRanges.isEmpty, !modifiers.captiveWindow {
            let family: PFRule.Family? = context.tunnelRanges.allSatisfy { !$0.isIPv6 } ? .ipv4
                : (context.tunnelRanges.allSatisfy(\.isIPv6) ? .ipv6 : nil)
            add(.block, .outbound, on: blockInterface, family: family, to: .literal("<\(PacketFilterRenderer.tunnelTable(context))>"))
        }
        // A range the tunnel has no route for follows the route of the local network that holds its place, on whatever
        // interface that is.
        if !modifiers.captiveWindow {
            for range in modifiers.unroutedRanges {
                add(.block, .outbound, to: .literal(range.stringRepresentation))
            }
        }
    }
}

private extension PFRuleBuilder {
    mutating func windowsAndLAN() {
        if modifiers.captiveWindow {
            for port: UInt16 in [80, 443] {
                add(
                    .pass,
                    .outbound,
                    on: underlay,
                    proto: .tcp,
                    port: port,
                    uid: context.consoleUID,
                    state: true,
                )
                rules[rules.count - 1].ifBound = true
            }
        }
        // Sign-in pages hosted on the LAN (FortiGate :1003, UniFi :8880 and :8843, MikroTik hotspot) use other ports. The window
        // is time-boxed and the user started it, so while it is open the console user may reach the underlay's own subnets
        // (gateway and portal) on any TCP port. With a kill switch off nothing else is blocked, so nothing is added.
        if modifiers.captiveWindow, modifiers.killSwitch {
            for subnet in context.lanSubnets {
                add(
                    .pass,
                    .outbound,
                    on: underlay,
                    proto: .tcp,
                    to: .literal(subnet.stringRepresentation),
                    uid: context.consoleUID,
                    state: true,
                )
                rules[rules.count - 1].ifBound = true
            }
        }
        // `allowLAN` is deliberately not rendered: a kill switch blocks the local network (owner decision 20 Dec 2026), and a
        // future caller must not be able to reopen it.
    }

    mutating func ipv6AndAppleServices(phase: PFPhase) {
        // Infrastructure and tunnel-range blocks precede outside-family passes; DNS stays blocked.
        if modifiers.ipv6Policy == .blockOutside {
            add(.block, .outbound, on: blockInterface, family: .ipv6)
        }
        if phase == .connected, !modifiers.captiveWindow, let apple = modifiers.appleServices {
            for destination in apple.destinations {
                add(.pass, .outbound, on: underlay, to: .literal(destination.stringRepresentation))
                rules[rules.count - 1].routeTo = apple.tunnel
            }
        }
        if PFPolicyModel.allowsOutsideIPv6(phase: phase, modifiers: modifiers) {
            // Bound to the interface, so the enforcer can end its states once a load withdraws or narrows the pass.
            add(.pass, .outbound, on: underlay, family: .ipv6, state: true)
            rules[rules.count - 1].ifBound = true
        }
    }

    /// A profile's ListenPort admits its peers: UDP to the interface's own address on that port, while connecting or
    /// connected. Without it a kill switch drops the first handshake of a peer that has no Endpoint, and of one whose address
    /// has changed. The state, bound to the interface, carries the replies. Only for a socket of root, which the engine's is:
    /// another user's program that holds the port gets nothing through a kill switch.
    mutating func listenPort() {
        guard modifiers.canary != .loopback, let port = context.listenPort else { return }
        for family in [PFRule.Family.ipv4, .ipv6] {
            add(
                .pass, .inbound, on: underlay, family: family, proto: .udp, to: .interfaceAddress(underlay), port: port, uid: 0,
                state: true,
            )
            rules[rules.count - 1].ifBound = true
        }
    }
}

/// The local-port passes (DEC-126) and the listed-port translation's filter rules (M08-T18).
private extension PFRuleBuilder {
    /// Excluded local ports (DEC-126) for apps that bind to the physical interface: outbound from that interface's own
    /// addresses and inbound to them, per family and transport, without state like the LAN and exclusion passes. No state
    /// means removing a port, switching tunnel or losing the intended tunnel revokes the pass on the next load; the
    /// enforcer flushes states only on interface changes, so a keep-state pass could outlive its exclusion. A packet
    /// sourced from the tunnel address never matches `(underlay)`, so it stays blocked on the physical interface. Same
    /// position as the address exclusions: after the DNS blocks, before the tunnel-range and outside-IPv6 blocks.
    mutating func exclusionPorts(phase: PFPhase) {
        guard modifiers.canary != .loopback else { return }
        for family in [PFRule.Family.ipv4, .ipv6] {
            for entry in modifiers.exclusionPorts {
                for transport in entry.transports {
                    let proto: PFRule.ProtocolName = transport == .tcp ? .tcp : .udp
                    add(
                        .pass,
                        .outbound,
                        on: underlay,
                        family: family,
                        proto: proto,
                        from: .interfaceAddress(underlay),
                        sourcePort: entry.lower,
                    )
                    rules[rules.count - 1].sourcePortEnd = entry.upper
                    add(
                        .pass,
                        .inbound,
                        on: underlay,
                        family: family,
                        proto: proto,
                        to: .interfaceAddress(underlay),
                        port: entry.lower,
                    )
                    rules[rules.count - 1].destinationPortEnd = entry.upper
                }
            }
        }
    }

    /// Block A (M08-T15 section 1), immediately before the tunnel pass, without state so the next load revokes it: a
    /// listed port's packets into the tunnel network, to the tunnel DNS and to DNS ports stay in the tunnel; the rest is
    /// routed to the physical router, where the nat rule translates it. Packets the stack already sourced from the
    /// physical address (strong-ES replies of an accepted connection) are sent back out the same way. The keeps apply to
    /// both sources, so a physical-sourced packet to a tunnel destination is never redirected onto the LAN (M08-T18 R1).
    /// One block per family: IPv6 uses the tunnel's IPv6 sources, the IPv6 underlay and its router (M08-T20).
    mutating func portRedirects(_ nat: PFPortNAT, via physical: PFInterface, tunnel: PFInterface) {
        let family = nat.family
        let keeps = nat.networks.map(\.stringRepresentation)
            + context.tunnelDNS.filter { $0.isIPv6 == (family == .ipv6) }.map(\.text)
        let sources = nat.addresses.map { PFRule.Address.literal($0.text) } + [.interfaceAddress(physical)]
        for (proto, lower, upper) in PacketFilterRenderer.portSelectors(modifiers.exclusionPorts) {
            for source in sources {
                for destination in keeps {
                    add(
                        .pass,
                        .outbound,
                        on: tunnel,
                        family: family,
                        proto: proto,
                        from: source,
                        sourcePort: lower,
                        to: .literal(destination),
                    )
                    rules[rules.count - 1].sourcePortEnd = upper
                }
                for port: UInt16 in [53, 853] {
                    add(.pass, .outbound, on: tunnel, family: family, proto: proto, from: source, sourcePort: lower, port: port)
                    rules[rules.count - 1].sourcePortEnd = upper
                }
                add(.pass, .outbound, on: tunnel, family: family, proto: proto, from: source, sourcePort: lower)
                rules[rules.count - 1].sourcePortEnd = upper
                rules[rules.count - 1].routeTo = physical
                rules[rules.count - 1].routeToGateway = nat.router
            }
        }
    }

    /// Block B (DEC-139 variant v1), right after the canary and before every other pass on the physical interface: a
    /// translated (tagged) packet is decided here and nowhere else (M08-T18 R1). Tagged packets to DNS ports and to the
    /// tunnel's own destinations are dropped, the listed ports pass stateful and bound to the physical interface (so the
    /// state never matches the same flow on the tunnel) with replies delivered through lo0, and any other tagged packet
    /// is dropped. No address-exclusion, endpoint or bound-port pass can therefore create a floating NAT state. The IPv6
    /// block follows the IPv4 one on the IPv6 underlay, with replies to `::1` (M08-T20).
    mutating func translatedSection(_ nat: PFPortNAT, on physical: PFInterface) {
        let family = nat.family
        for proto in [PFRule.ProtocolName.tcp, .udp] {
            for port: UInt16 in [53, 853] {
                add(.block, .outbound, on: physical, family: family, proto: proto, port: port)
                rules[rules.count - 1].tagged = PFPortNAT.tag
            }
        }
        let keeps = nat.networks.map(\.stringRepresentation)
            + context.tunnelDNS.filter { $0.isIPv6 == (family == .ipv6) }.map(\.text)
        for destination in keeps {
            add(.block, .outbound, on: physical, family: family, to: .literal(destination))
            rules[rules.count - 1].tagged = PFPortNAT.tag
        }
        for (proto, lower, upper) in PacketFilterRenderer.portSelectors(modifiers.exclusionPorts) {
            add(
                .pass,
                .outbound,
                on: physical,
                family: family,
                proto: proto,
                from: .interfaceAddress(physical),
                sourcePort: lower,
                state: true,
            )
            var rule = rules.removeLast()
            rule.sourcePortEnd = upper; rule.tagged = PFPortNAT.tag; rule.ifBound = true
            rule.replyTo = try? PFInterface("lo0"); rule.replyToGateway = try? PFAddress(nat.replyTo)
            rules.append(rule)
        }
        add(.block, .outbound, on: physical, family: family)
        rules[rules.count - 1].tagged = PFPortNAT.tag
    }
}
