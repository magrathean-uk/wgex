// SPDX-License-Identifier: MIT
import Foundation
import Testing
import WGEXCore
@testable import WGEXDaemonCore
import WGEXDaemonCoreTesting
import WGEXDaemonProtocol

/// While the Mac has no IPv4 address a DHCP server may answer to the address it offers; a pass for the broadcast address
/// and the interface's own address drops that answer, so the address never arrives.
@Suite(.timeLimit(.minutes(1)))
private struct DHCPWithoutAddressTests {
    private static let anyDestination = "from any port 67 to any port 68"

    /// The inbound DHCPv4 passes of a rendered text, as pfctl reads them.
    private static func replies(_ text: String) -> [String] {
        text.split(separator: "\n").map(String.init).filter { $0.hasPrefix("pass in") && $0.contains("port 67 to") }
    }

    private static func underlay(v4: Bool, v6: Bool) -> UnderlaySnapshot {
        UnderlaySnapshot(
            v4: v4 ? 4 : nil, v6: v6 ? 4 : nil, resolvers: [], interfaceNames: v4 || v6 ? ["en0"] : [],
            interfaceV4Name: v4 ? "en0" : nil, interfaceV6Name: v6 ? "en0" : nil,
        )
    }

    private static func render(_ canary: PFCanaryFamily) throws -> String {
        try PacketFilterRenderer.render(
            phase: .error, modifiers: PFModifiers(canary: canary),
            context: PFContext(underlay: PFInterface(canary == .loopback ? "lo0" : "en0"), consoleUID: 501),
        )
    }

    @Test
    func `without an IPv4 address the answer passes to any destination, on the same interfaces as before`() throws {
        let ipv6Only = try Self.replies(Self.render(.ipv6))
        #expect(ipv6Only.count == 1)
        #expect(ipv6Only.first?.hasPrefix("pass in quick on en0 inet proto udp \(Self.anyDestination)") == true)
        let none = try Self.replies(Self.render(.loopback))
        #expect(none.count == 1)
        #expect(none.first?.hasPrefix("pass in quick inet proto udp \(Self.anyDestination)") == true)
        let addressed = try Self.replies(Self.render(.ipv4))
        #expect(addressed.count == 2)
        #expect(addressed.allSatisfy { $0.contains("to 255.255.255.255 port 68") || $0.contains("to (en0) port 68") })
    }

    /// Only the inbound DHCP lines differ: no outbound rule and no other inbound one is wider.
    @Test
    func `no other rule changes with the address`() throws {
        func rest(_ text: String) -> [String] {
            text.split(separator: "\n").map(String.init).filter { Self.replies($0).isEmpty && !$0.contains("wgex-canary") }
        }
        #expect(try rest(Self.render(.ipv6)) == rest(Self.render(.ipv4)))
    }

    @Test
    func `the enforcer loads the rules again when the address arrives or goes`() async throws {
        let journal = PFMemoryJournal()
        let system = PFScriptedSystem(journal: journal)
        let enforcer = try PolicyEnforcer(
            runner: PFCtl(system: system), journal: journal,
            context: PFContext(underlay: PFInterface("en0"), consoleUID: 501), canaryProbe: { await system.probe() },
        )
        for (v4, v6) in [(false, false), (true, false), (false, true), (true, true), (false, false)] {
            try await enforcer.setModifiers(.init(
                allowLAN: false, captiveWindow: nil, consoleUID: 501, underlay: Self.underlay(v4: v4, v6: v6),
            ))
            try await enforcer.apply(.error)
            let loaded = await system.loaded
            #expect(loaded.contains(Self.anyDestination) == !v4, "v4: \(v4), v6: \(v6)")
            #expect(loaded.contains("to (en0) port 68") == v4, "v4: \(v4), v6: \(v6)")
        }
    }

    /// With Lockdown and no tunnel nothing else reacts to a network change.
    @Test
    func `without a tunnel the controller loads the rules again when the address goes and comes`() async throws {
        let harness = try ControllerHarness(underlay: Self.underlay(v4: true, v6: false))
        try await harness.install()
        var settings = MacGlobalSettings.defaults; settings.lockdown = true
        try await harness.controller.setGlobalSettings(settings, connectionUID: ControllerHarness.uid)
        for (v4, satisfied) in [(false, false), (true, true)] {
            let before = await harness.ports.modifiers.count
            try await harness.controller.pathChanged(Self.underlay(v4: v4, v6: false), satisfied: satisfied)
            let applied = await harness.ports.modifiers.dropFirst(before)
            #expect(applied.last.map { $0.underlay.v4 != nil } == v4)
        }
        await harness.controller.cancelBackgroundWork()
    }

    @Test
    func `pfctl's printing of the wider pass reads back as the loaded one`() {
        let rendered = "pass in quick on en0 inet proto udp from any port 67 to any port 68 no state"
        let printed = "pass in quick on en0 inet proto udp from any port = 67 to any port = 68 no state"
        #expect(PacketFilterReadback.canonical(rendered) == PacketFilterReadback.canonical(printed))
    }
}
