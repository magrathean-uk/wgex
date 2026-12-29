// SPDX-License-Identifier: MIT

import Foundation
import WGEXCore
import WGEXDaemonProtocol

public enum PFVerificationStatus: String, Sendable {
    case unknown, unprotected, rulesVerified, blocked, protected, captiveWindow
}

/// The enforcer's pure helpers, kept apart from its state (split from PolicyEnforcer.swift in M08-T19).
package enum PFPolicyModel {
    /// Builds the filter context and modifiers from the configured profile and current underlay.
    package static func configuredProfile(
        _ profile: TunnelProfile?, _ modifiers: PolicyModifiers, underlayName name: String, consoleUID: UInt32, portNAT6: PFPortNAT?,
    ) throws -> (PFContext, PFModifiers) {
        let dns = try (profile?.interface.dns ?? []).map { try PFAddress($0.stringRepresentation) }
        let allowedIPs = profile?.peers.flatMap(\.allowedIPs) ?? []
        let ranges = (profile?.interface.addresses ?? []) + allowedIPs
        let ipv6Policy = profile?.effectiveIPv6Policy ?? .tunnel
        // Lockdown forces blocking whatever the tunnel's own kill switch says. No profile (recovery before the profile is
        // configured) fails closed: the kill switch is on.
        let lockdown = modifiers.lockdown || profile?.protection.alwaysOnLockdown == true
        let killSwitch = lockdown || (profile?.protection.killSwitchInForce ?? true)
        let allowOutsideIPv4 = profile != nil && !IPAddressRange.merged(allowedIPs.filter { !$0.isIPv6 }).contains(.allIPv4)
        let portNAT = PFPortNAT(addresses: profile?.interface.addresses ?? [], router: modifiers.underlay.ipv4Router)
        let lanDNS = dns.filter { address in
            !ranges.contains { $0.contains(address.range) } && modifiers.underlay.localSubnets.contains { $0.contains(address.range) }
        }
        // Without a DNS server (dnsfree review Medium 5: a `DNS =` line with search domains only counts as none), with System
        // DNS and for the names outside a Split DNS list, the system resolver answers (TunnelController.networkDNS).
        let systemResolvers = try (modifiers.underlay.resolvers + modifiers.underlay.supplementalResolvers).map(PFResolver.init)
        // System DNS installs no server of the profile, so none of them needs a way out. The LAN ones still count as such when
        // the destinations are sorted: an unused one is in no list.
        let outsideDNS = try (profile?.dnsServersOutsideTunnel ?? []).map { try PFAddress($0.stringRepresentation) }
            .filter { !lanDNS.contains($0) }
        let nextContext = try PFContext(
            underlay: PFInterface(name), resolvers: systemResolvers.map(\.address),
            tunnelDNS: dns.filter { !lanDNS.contains($0) && !outsideDNS.contains($0) },
            lanTunnelDNS: profile?.installsTunnelDNS == true ? lanDNS : [],
            lanSubnets: modifiers.underlay.lanSubnets, tunnelRanges: ranges, useSystemDNS: profile?.asksSystemResolvers == true,
            consoleUID: modifiers.consoleUID ?? consoleUID, scopedResolvers: systemResolvers,
            outsideDNS: profile?.installsTunnelDNS == true ? outsideDNS : [], listenPort: profile?.interface.listenPort,
            localSubnets: modifiers.underlay.localSubnets,
        )
        return try (nextContext, PFModifiers(
            // A kill switch blocks the local network (owner decision 20 Dec 2026): the global setting is no longer read.
            allowLAN: false, captiveWindow: modifiers.captiveWindow != nil,
            ipv6Policy: ipv6Policy,
            ipv6Underlay: modifiers.underlay.interfaceV6Name.map(PFInterface.init),
            canary: PFCanaryFamily.choose(modifiers.underlay), exclusions: modifiers.exclusions,
            exclusionPorts: modifiers.exclusionPorts, portNAT: portNAT, portNAT6: portNAT6,
            allowOutsideIPv4: allowOutsideIPv4, killSwitch: killSwitch,
            routesUnmanaged: !killSwitch && profile?.interface.installsNoRoutes == true, lockdown: lockdown,
            unroutedRanges: modifiers.unroutedRanges,
        ))
    }

    /// The direct pass follows the IPv4 primary and is available only to a connected split profile.
    package static func splitIPv4Underlay(phase: PFPhase, modifiers: PFModifiers, context: PFContext) -> PFInterface? {
        guard phase == .connected, !modifiers.captiveWindow, modifiers.canary == .ipv4, modifiers.allowOutsideIPv4 else {
            return nil
        }
        return context.underlay
    }

    /// "Allow IPv6 outside" is rendered in every phase of the tunnel except a sign-in window and the global lockdown.
    package static func allowsOutsideIPv6(phase: PFPhase, modifiers: PFModifiers) -> Bool {
        // Under Lockdown the pass renders only while the tunnel is connected: a reconnecting or failed tunnel sends no IPv6
        // outside, whatever the profile allowed.
        modifiers.ipv6Policy == .allowOutside && !modifiers.captiveWindow && phase != .lockdown
            && (!modifiers.lockdown || phase == .connected)
    }

    /// The "allow IPv6 outside" pass a rendered text holds, for the enforcer's state clean-up; nil when it holds none.
    /// `context` is the configured one: the ranges a phase leaves out of its table are not a change of the pass.
    package static func outsideIPv6Pass(phase: PFPhase, modifiers: PFModifiers, context: PFContext) -> PFOutsideIPv6Pass? {
        guard allowsOutsideIPv6(phase: phase, modifiers: modifiers),
              phase != .disconnecting || PacketFilterRenderer.blocks(phase: phase, modifiers: modifiers) else { return nil }
        return PFOutsideIPv6Pass(
            interface: modifiers.ipv6Underlay ?? context.underlay, blockedRanges: PacketFilterRenderer.tunnelTable(context),
        )
    }

    /// AllowedIPs that together carry the whole internet (0.0.0.0/1 with 128.0.0.0/1, or the list of "Exclude private
    /// networks") mean the same as 0.0.0.0/0, which is never in the table: blocking them while a tunnel without a kill switch is
    /// connecting or failed would cut nearly all traffic although the status says unprotected. Private ranges and ranges
    /// inside a wider one stay, as they do beside 0.0.0.0/0.
    package static func withoutInternetRanges(_ ranges: [IPAddressRange]) -> [IPAddressRange] {
        func narrowed(_ family: [IPAddressRange], beside privateRanges: [IPAddressRange], all: IPAddressRange) -> [IPAddressRange] {
            guard IPAddressRange.merged(family + privateRanges).contains(all) else { return family }
            return family.filter { range in
                privateRanges.contains { $0.contains(range) } || family.contains { $0 != range && $0.contains(range) }
            }
        }
        return narrowed(ranges.filter { !$0.isIPv6 }, beside: IPAddressRange.privateIPv4, all: .allIPv4)
            + narrowed(ranges.filter(\.isIPv6), beside: [], all: .allIPv6)
    }

    /// The phase, modifiers and context a policy renders with: the policy's own endpoints, resolvers and tunnel over the
    /// configured context, and no translation while the main ruleset lacks the nat-anchor.
    package static func effective(
        _ policy: PacketFilterPolicy, context: PFContext, modifiers: PFModifiers, natAnchorMissing: Bool,
    ) throws -> (PFPhase, PFModifiers, PFContext) {
        let phase: PFPhase
        var resolvers = context.resolvers, endpoints = context.endpoints, tunnel = context.tunnel
        var captive = false
        switch policy {
        case .disconnected: phase = .disconnected
        case let .connecting(addresses, candidates):
            phase = .connecting; resolvers = try addresses.map { try PFResolver($0).address }; endpoints = try candidates
                .map(PFEndpoint.init)
        case let .connected(interface, candidates):
            phase = .connected; tunnel = try PFInterface(interface); endpoints = try candidates.map(PFEndpoint.init)
        case .disconnecting: phase = .disconnecting
        case .error: phase = .error
        case .lockdown: phase = .lockdown
        case let .captiveWindow(expires):
            guard expires > Date() else { throw DaemonFailure.pfInvalidInput("expired captive window") }
            phase = .error; captive = true
        }
        let opensInternet = phase != .connected && !PacketFilterRenderer.blocks(phase: phase, modifiers: modifiers)
        let effective = try PFContext(
            underlay: context.underlay,
            tunnel: tunnel,
            endpoints: endpoints,
            resolvers: resolvers,
            tunnelDNS: context.tunnelDNS,
            lanTunnelDNS: context.lanTunnelDNS,
            lanSubnets: context.lanSubnets,
            tunnelRanges: opensInternet ? withoutInternetRanges(context.tunnelRanges) : context.tunnelRanges,
            useSystemDNS: context.useSystemDNS,
            consoleUID: context.consoleUID, scopedResolvers: phase == .connecting ? [] : context.scopedResolvers,
            outsideDNS: context.outsideDNS, listenPort: context.listenPort, localSubnets: context.lanTunnelDNS.map(\.range),
        )
        return (phase, PFModifiers(
            allowLAN: modifiers.allowLAN, captiveWindow: captive,
            ipv6Policy: modifiers.ipv6Policy, appleServices: modifiers.appleServices,
            ipv6Underlay: modifiers.ipv6Underlay, canary: modifiers.canary, exclusions: modifiers.exclusions,
            exclusionPorts: modifiers.exclusionPorts, portNAT: natAnchorMissing ? nil : modifiers.portNAT,
            portNAT6: natAnchorMissing ? nil : modifiers.portNAT6,
            allowOutsideIPv4: modifiers.allowOutsideIPv4, killSwitch: modifiers.killSwitch,
            routesUnmanaged: modifiers.routesUnmanaged, lockdown: modifiers.lockdown, unroutedRanges: modifiers.unroutedRanges,
        ), preserveLabContext(effective, original: context))
    }
}

package extension TunnelProfile {
    /// The network's own resolvers answer all names (no DNS server, or System DNS) or those outside a Split DNS list.
    var asksSystemResolvers: Bool {
        interface.dns.isEmpty || protection.dnsPolicy != .tunnelAll
    }

    /// The DNS servers no AllowedIPs entry carries, so their route is the physical one. An IPv6 server is not among them while
    /// IPv6 outside the tunnel is blocked: `::/0` then goes into the tunnel.
    var dnsServersOutsideTunnel: [DNSServer] {
        let carried = interface.addresses + peers.flatMap(\.allowedIPs)
        return interface.dns.filter { server in
            !carried.contains { $0.contains(server.address) } && !(server.address.isIPv6 && effectiveIPv6Policy == .blockOutside)
        }
    }
}

/// Lab only: the anchor's last loaded text (addresses and ports, never secrets) for the EXCL-PORT-ANY driver (M08-T18 R4).
package func labRecordLoaded(_ text: String) {
    #if WGEX_LAB_BUILD
        try? text.write(toFile: "/private/tmp/wgex-lab-pf-loaded.txt", atomically: true, encoding: .utf8)
    #endif
}

/// Any canary send failure is the canary's failure.
package func sendCanary(_ probe: @Sendable () async throws -> Void) async throws {
    do { try await probe() }
    catch { throw DaemonFailure(code: .pfCanaryFailed) }
}

package func preserveLabContext(_ next: PFContext, original context: PFContext) -> PFContext {
    #if WGEX_LAB_BUILD
        var result = next
        result.labEscapeHatch = context.labEscapeHatch
        return result
    #else
        return next
    #endif
}

package func killIPv6States(runner: PFCtl, modifiers: PFModifiers, primary: PFInterface) async throws {
    if let ipv6 = modifiers.ipv6Underlay, ipv6 != primary {
        try await runner.killStates(.interface(ipv6))
    }
}

package func primaryInterface(_ underlay: UnderlaySnapshot) -> String? {
    guard underlay.v4 != nil || underlay.v6 != nil else { return nil }
    switch PFCanaryFamily.choose(underlay) {
    case .ipv4: return underlay.interfaceV4Name ?? underlay.interfaceNames.first
    case .ipv6: return underlay.interfaceV6Name ?? underlay.interfaceNames.first
    case .loopback: return nil
    }
}
