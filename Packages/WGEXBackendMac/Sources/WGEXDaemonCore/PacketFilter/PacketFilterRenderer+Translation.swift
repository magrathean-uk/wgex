// SPDX-License-Identifier: MIT
import Foundation
import WGEXCore
import WGEXDaemonProtocol

/// Which resolvers and listed-port translations a phase puts in force, and the nat rules they become.
extension PacketFilterRenderer {
    /// The system resolvers a connected profile passes on the physical link on ports 53 and 853 (useSystemDNS). An
    /// IPv6 resolver gets no physical pass while "Block IPv6 outside the tunnel" is on (dnsfree review High 2); it keeps
    /// the tunnel pass. The enforcer kills the states of every resolver a later load drops from this list.
    package static func systemDNSUnderlayResolvers(phase: PFPhase, modifiers: PFModifiers, context: PFContext) -> [PFResolver] {
        guard phase == .connected, !modifiers.captiveWindow, context.useSystemDNS else { return [] }
        let resolvers = context.scopedResolvers.isEmpty ? context.resolvers.map { PFResolver(address: $0, interface: nil) } : context
            .scopedResolvers
        return resolvers.filter { !($0.address.isIPv6 && modifiers.ipv6Policy == .blockOutside) }.map {
            PFResolver(
                address: $0.address,
                interface: $0.interface ?? ($0.address.isIPv6 ? (modifiers.ipv6Underlay ?? context.underlay) : context.underlay),
            )
        }
    }

    /// `systemDNSUnderlayResolvers` by address, each address's interfaces in their listed order.
    package static func systemDNSInterfaces(phase: PFPhase, modifiers: PFModifiers, context: PFContext) -> [PFAddress: [PFResolver]] {
        Dictionary(grouping: systemDNSUnderlayResolvers(phase: phase, modifiers: modifiers, context: context), by: \.address)
    }

    /// Every resolver the connected policy passes on the physical link for any user: the system resolvers above and the
    /// profile's own servers on the local network or outside AllowedIPs. pf keeps these states floating, so the enforcer
    /// kills them by destination once a load drops a resolver.
    package static func physicalResolvers(phase: PFPhase, modifiers: PFModifiers, context: PFContext) -> [PFResolver] {
        guard phase == .connected, !modifiers.captiveWindow else { return [] }
        let own = (context.lanTunnelDNS + context.outsideDNS).map {
            PFResolver(address: $0, interface: $0.isIPv6 ? (modifiers.ipv6Underlay ?? context.underlay) : context.underlay)
        }
        return systemDNSUnderlayResolvers(phase: phase, modifiers: modifiers, context: context) + own
    }

    /// The listed-port translation in force for this phase, or nil: connected (not captive) with a tunnel, an IPv4
    /// underlay, listed ports and the translation values. The nat rules and their route-to passes are emitted together
    /// or not at all, so route-to never runs without NAT (fail closed).
    package static func activePortNAT(phase: PFPhase, modifiers: PFModifiers, context: PFContext) -> PFPortNAT? {
        guard phase == .connected, !modifiers.captiveWindow, context.tunnel != nil, modifiers.canary == .ipv4,
              !modifiers.exclusionPorts.isEmpty, let nat = modifiers.portNAT else { return nil }
        return nat
    }

    /// The IPv6 translation in force and its underlay (M08-T20): the same phase conditions as IPv4 on any physical
    /// underlay (not the loopback canary), with the IPv6 values, on `ipv6Underlay` or else the primary interface.
    package static func activePortNAT6(phase: PFPhase, modifiers: PFModifiers, context: PFContext) -> (PFPortNAT, PFInterface)? {
        guard phase == .connected, !modifiers.captiveWindow, context.tunnel != nil, modifiers.canary != .loopback,
              !modifiers.exclusionPorts.isEmpty, let nat = modifiers.portNAT6 else { return nil }
        return (nat, modifiers.ipv6Underlay ?? context.underlay)
    }

    /// The anchor's nat ruleset: one rule per tunnel address, entry and transport, sorted by port so skip steps apply;
    /// IPv4 first, then IPv6 on its underlay (M08-T20).
    public static func natRules(phase: PFPhase, modifiers: PFModifiers, context: PFContext) -> [PFNATRule] {
        var translations: [(PFPortNAT, PFInterface)] = []
        if let nat = activePortNAT(phase: phase, modifiers: modifiers, context: context) {
            translations.append((nat, context.underlay))
        }
        if let pair = activePortNAT6(phase: phase, modifiers: modifiers, context: context) {
            translations.append(pair)
        }
        return translations.flatMap { nat, physical in
            portSelectors(modifiers.exclusionPorts).flatMap { proto, lower, upper in
                nat.addresses.map { address in
                    PFNATRule(
                        interface: physical, proto: proto, source: address, port: lower, portEnd: upper,
                        tag: PFPortNAT.tag, target: nat.target,
                    )
                }
            }
        }
    }

    /// (transport, lower, upper) per entry and transport, by port then transport (TCP first).
    package static func portSelectors(_ entries: [PortExclusion]) -> [(PFRule.ProtocolName, UInt16, UInt16)] {
        entries.flatMap { entry in
            entry.transports.map { ($0 == .tcp ? PFRule.ProtocolName.tcp : .udp, entry.lower, entry.upper) }
        }.sorted { ($0.1, $0.2, $0.0.rawValue) < ($1.1, $1.2, $1.0.rawValue) }
    }
}
