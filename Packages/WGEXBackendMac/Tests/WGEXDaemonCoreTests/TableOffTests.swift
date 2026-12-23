// SPDX-License-Identifier: MIT
import Foundation
import Testing
import WGEXCore
@testable import WGEXDaemonCore
import WGEXDaemonProtocol

/// wg-quick `Table = off`: the interface and its addresses come up, and no route is installed for the tunnel.
@Suite(.timeLimit(.minutes(1)))
private struct TableOffTests {
    @Test
    func `a Table off profile plans no tunnel routes even with exclusions`() throws {
        var profile = try ControllerHarness.makeProfile()
        #expect(!TunnelController.routes(profile, interfaceName: "utun7").isEmpty)
        profile.interface.installsNoRoutes = true
        #expect(TunnelController.routes(profile, interfaceName: "utun7").isEmpty)
        let excluded = try [IPAddressRange("192.0.2.0/24")]
        #expect(TunnelController.routes(profile, interfaceName: "utun7", excluding: excluded).isEmpty)
    }

    @Test(arguments: [false, true])
    func `starting a Table off tunnel configures the interface and installs no tunnel routes`(_ tableOff: Bool) async throws {
        let harness = try ControllerHarness()
        var profile = harness.profile
        profile.interface.installsNoRoutes = tableOff
        try await harness.registry.installProfile(profile, expectedRevision: nil, connectionUID: ControllerHarness.uid)
        _ = try await harness.start()
        let name = await harness.ports.interfaceName
        let tunnelRoutes = await harness.ports.routeItems.values.flatMap(\.self).filter { $0.interfaceName == name }
        #expect(tunnelRoutes.isEmpty == tableOff)
        // A routed IPv6 default adds a host address; Table = off adds nothing the profile did not list.
        let addresses = await harness.ports.addresses(named: name)
        #expect(addresses.contains(profile.interface.addresses[0]))
        #expect(!tableOff || addresses == profile.interface.addresses)
        #expect(await harness.controller.status.phase.isActive)
    }

    private static func context() throws -> PFContext {
        try PFContext(
            underlay: PFInterface("en0"), tunnel: PFInterface("utun7"), endpoints: [PFEndpoint("198.51.100.8:51820")],
            resolvers: [PFAddress("192.168.20.1")], tunnelDNS: [PFAddress("10.77.0.1")],
            tunnelRanges: [IPAddressRange("0.0.0.0/0"), IPAddressRange("10.77.0.0/24")], consoleUID: 501,
        )
    }

    /// Without a route the `::/0` blackhole is gone, so the blocks that keep IPv6 and the tunnel ranges off the physical
    /// network must hold on every interface, not just the primary underlay (security review). The tunnel's own pass
    /// comes first and is quick, so tunnel traffic never reaches them.
    @Test(arguments: [(false, false), (true, false), (true, true)])
    func `Table off with the kill switch off binds the IPv6 and tunnel-range blocks to no interface`(_ flags: (Bool, Bool)) throws {
        let (unmanaged, killSwitch) = flags
        let text = try PacketFilterRenderer.render(
            phase: .connected,
            modifiers: PFModifiers(ipv6Policy: .blockOutside, killSwitch: killSwitch, routesUnmanaged: unmanaged),
            context: Self.context(),
        )
        let lines = text.split(separator: "\n").map(String.init)
        let v6 = try #require(lines.firstIndex { $0.hasPrefix("block drop out quick") && $0.contains("inet6 all") })
        let range = try #require(lines.firstIndex { $0.contains("to <wgex_") })
        let tunnelPass = try #require(lines.firstIndex { $0.hasPrefix("pass out quick on utun7") })
        let bound = !(unmanaged && !killSwitch)
        for index in [v6, range] {
            #expect(lines[index].contains(" on en0 ") == bound)
            #expect(bound || !lines[index].contains(" on "))
            #expect(tunnelPass < index)
        }
    }

    /// The local network that holds a range of the tunnel can be on another interface than the primary one, so the range is
    /// blocked wherever its route leads, after the tunnel's own pass.
    @Test
    func `a range without a route is blocked on every interface but the tunnel`() throws {
        let profile = try ControllerHarness.makeProfile(killSwitch: false)
        let input = try PolicyModifiers(
            allowLAN: false, captiveWindow: nil, consoleUID: 501, underlay: ControllerHarness.underlay,
            unroutedRanges: [IPAddressRange("192.168.1.0/24")],
        )
        let (context, modifiers) = try PFPolicyModel.configuredProfile(
            profile, input, underlayName: "en0", consoleUID: 501, portNAT6: nil,
        )
        func lines(_ policy: PacketFilterPolicy) throws -> [String] {
            let (phase, effective, effectiveContext) = try PFPolicyModel.effective(
                policy, context: context, modifiers: modifiers, natAnchorMissing: false,
            )
            return try PacketFilterRenderer.render(phase: phase, modifiers: effective, context: effectiveContext)
                .split(separator: "\n").map(String.init)
        }
        let block = "block drop out quick inet from any to 192.168.1.0/24"
        let connected = try lines(.connected(interfaceName: "utun7", endpoints: []))
        let blocked = try #require(connected.firstIndex(of: block))
        let tunnelPass = try #require(connected.firstIndex { $0.hasPrefix("pass out quick on utun7") })
        #expect(tunnelPass < blocked)
        // The page to sign in on may be at any address.
        #expect(try !lines(.captiveWindow(expires: Date(timeIntervalSinceNow: 60))).contains(block))
    }

    /// With no route installed and the kill switch off, part of the protection cannot be enforced, so the status never
    /// claims it. A kill switch, or routes the daemon manages, keep the protected status.
    @Test(arguments: [(true, false, false), (true, true, true), (false, false, true)])
    func `a connected tunnel is protected only when routes are managed or the kill switch blocks`(
        _ flags: (tableOff: Bool, killSwitch: Bool, protected: Bool),
    ) async throws {
        let harness = try ControllerHarness(killSwitch: flags.killSwitch)
        var profile = harness.profile
        profile.interface.installsNoRoutes = flags.tableOff
        try await harness.registry.installProfile(profile, expectedRevision: nil, connectionUID: ControllerHarness.uid)
        _ = try await harness.start()
        let status = await harness.controller.status
        #expect(status.phase.isActive)
        #expect((status.protection == .protected) == flags.protected)
    }
}
