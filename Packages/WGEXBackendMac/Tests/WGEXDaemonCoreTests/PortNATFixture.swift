// SPDX-License-Identifier: MIT
// swiftformat:disable redundantInternal
import Foundation
import WGEXCore
@testable import WGEXDaemonCore
import WGEXDaemonProtocol

/// M08-T19: the shared fixture of the port NAT suites: the tunnel address A, the scripted pfctl's enforcer, the underlay
/// and the checks on a loaded text.
internal enum PortNATFixture {
    internal static let source = "10.77.0.2"
    internal static let natState = "en0 udp 192.168.64.2:1911 (10.77.0.2:1911) -> 1.1.1.1:3478       MULTIPLE:SINGLE"
    internal static let commit = ["-o", "none", "-a", "com.apple/wgex", "-f", "-"]
    internal static let connected = PacketFilterPolicy.connected(interfaceName: "utun4", endpoints: [])

    internal static func underlay(
        _ name: String = "en0", router: String = "192.168.64.1", address: String? = "192.168.64.2",
    ) -> UnderlaySnapshot {
        UnderlaySnapshot(
            v4: 4, v6: nil, resolvers: ["192.168.64.1"], interfaceNames: [name], interfaceV4Name: name,
            lanSubnets: [], ipv4Router: router, ipv4Address: address,
        )
    }

    internal static func modifiers(
        _ ports: [String] = ["6881-6889/udp", "1911"], underlay: UnderlaySnapshot = underlay(),
    ) throws -> PolicyModifiers {
        try PolicyModifiers(
            allowLAN: false, captiveWindow: nil, consoleUID: 501, underlay: underlay, exclusionPorts: ports.map(PortExclusion.init),
        )
    }

    internal static func enforcer(
        _ system: PFNATSystem, journal: PFMemoryJournal = PFMemoryJournal(), underlay: UnderlaySnapshot = underlay(),
    ) async throws -> PolicyEnforcer {
        let enforcer = try PolicyEnforcer(
            runner: PFCtl(system: system), journal: journal,
            context: PFContext(underlay: PFInterface(underlay.interfaceV4Name ?? "en0"), consoleUID: 501),
            canaryProbe: { @Sendable in await system.probe() },
        )
        try await enforcer.configureProfile(Self.profile())
        try await enforcer.setModifiers(Self.modifiers(underlay: underlay))
        return enforcer
    }

    /// The tunnel whose address A the translation uses, optionally with listed ports for the controller (R1).
    internal static func profile(ports: [String] = []) throws -> TunnelProfile {
        var profile = try ControllerHarness.makeProfile()
        profile.interface.addresses = try [IPAddressRange("10.77.0.2/24")]
        profile.interface.dns = try [DNSServer("10.77.0.1")]
        profile.exclusions.ports = try ports.map(PortExclusion.init)
        return profile
    }

    internal static func isBlocking(_ text: String) -> Bool {
        let translates = ["nat on", "route-to", "reply-to", " tag ", "tagged"].contains { text.contains($0) }
        return !text.isEmpty && !translates && !text.contains("on utun4") && text.hasSuffix(PFNATSystem.finalDrop + "\n")
    }

    internal static func namesSource(_ states: [String]) -> Bool {
        states.contains { $0.contains(source + ":") }
    }
}

internal extension PFNATSystem {
    /// The blocking commits, from the first release on, that came while the daemon's reference was gone or pf was disabled.
    /// Loads before that release are left out: the replacement that comes before the first `-E` is in order.
    var blockingCommitsWithoutReference: [Int] {
        guard let release = calls.firstIndex(where: { $0.first == "-X" }) else { return [] }
        return calls.indices[release...].filter { index in
            calls[index] == PortNATFixture.commit && PortNATFixture.isBlocking(anchorAfter[index]) && !ownedAfter[index]
        }
    }
}
