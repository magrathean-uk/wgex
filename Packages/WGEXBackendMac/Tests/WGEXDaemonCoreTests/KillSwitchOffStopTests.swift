// SPDX-License-Identifier: MIT

import Foundation
import Testing
import WGEXCore
@testable import WGEXDaemonCore
import WGEXDaemonProtocol

/// N1: with the kill switch off the stop's `.disconnecting` text holds only the canary and loopback, so it declares no tunnel
/// table. The enforcer must not read a table back that the text never loaded, or every stop fails and the retry loops.
@Suite(.timeLimit(.minutes(1)))
private struct KillSwitchOffStopTests {
    private static let kill = ["-k", "10.77.0.2"]

    private static func enforcer(_ system: PFNATSystem, killSwitch: Bool) async throws -> PolicyEnforcer {
        let enforcer = try PolicyEnforcer(
            runner: PFCtl(system: system), journal: PFMemoryJournal(),
            context: PFContext(underlay: PFInterface("en0"), consoleUID: 501),
        )
        var profile = try ControllerHarness.makeProfile(killSwitch: killSwitch)
        profile.interface.addresses = try [IPAddressRange("10.77.0.2/24")]
        profile.interface.dns = try [DNSServer("10.77.0.1")]
        try await enforcer.configureProfile(profile)
        try await enforcer.setModifiers(PolicyModifiers(
            allowLAN: false, captiveWindow: nil, consoleUID: 501, underlay: UnderlaySnapshot(
                v4: 4, v6: nil, resolvers: ["192.168.64.1"], interfaceNames: ["en0"], interfaceV4Name: "en0",
                lanSubnets: [], ipv4Router: "192.168.64.1",
            ),
            exclusionPorts: [PortExclusion("6881-6889/udp"), PortExclusion("1911")],
        ))
        return enforcer
    }

    @Test
    func `stopping a kill-switch-off tunnel succeeds, loads only the canary and loopback, then releases`() async throws {
        let system = PFNATSystem()
        let enforcer = try await Self.enforcer(system, killSwitch: false)
        try await enforcer.apply(.connected(interfaceName: "utun4", endpoints: []))
        #expect(await system.loaded.contains("table <wgex_"))
        try await enforcer.apply(.disconnecting)
        let loaded = await system.loaded
        #expect(!loaded.contains("table <") && !loaded.contains("block drop quick all") && !loaded.contains("nat on"))
        #expect(loaded.contains("label \"wgex-canary\"") && loaded.contains("pass quick on lo0 all no state"))
        #expect(await enforcer.verification() != .unknown)
        // No table read-back was asked of pf for the table-less text.
        let calls = await system.calls
        let load = try #require(calls.lastIndex(of: ["-o", "none", "-a", "com.apple/wgex", "-f", "-"]))
        #expect(!calls[load...].contains { $0.contains("-T") })
        try await enforcer.apply(.disconnected)
        #expect(await system.loaded.isEmpty)
        #expect(await enforcer.current() == .disconnected)
    }

    /// The fail-closed path: the stop's state clean-up keeps failing, so the enforcer ends on the blocking text. The retry
    /// then reaches the table-less stop text and completes; it did not before.
    @Test
    func `a kill-switch-off stop that fails closed completes on its retry`() async throws {
        let system = PFNATSystem()
        let enforcer = try await Self.enforcer(system, killSwitch: false)
        try await enforcer.apply(.connected(interfaceName: "utun4", endpoints: []))
        await system.seedState("en0 udp 192.168.64.2:1911 (10.77.0.2:1911) -> 1.1.1.1:3478       MULTIPLE:SINGLE")
        await system.failKills(.max)
        await system.flushOutcome(.fails)
        await #expect(throws: DaemonFailure.self) { try await enforcer.apply(.disconnecting) }
        #expect(await enforcer.verification() == .unknown)
        let blocked = await system.loaded
        #expect(blocked.hasSuffix("block drop quick all\n") && !blocked.contains("nat on"))
        // The cause clears; the retried stop and the disconnect both finish.
        await system.failKills(0)
        await system.flushOutcome(.clean)
        try await enforcer.apply(.disconnecting)
        #expect(await enforcer.verification() != .unknown)
        try await enforcer.apply(.disconnected)
        #expect(await system.loaded.isEmpty)
        #expect(await enforcer.current() == .disconnected)
    }

    @Test
    func `a kill-switch-on stop still verifies its tunnel table`() async throws {
        let system = PFNATSystem()
        let enforcer = try await Self.enforcer(system, killSwitch: true)
        try await enforcer.apply(.connected(interfaceName: "utun4", endpoints: []))
        let before = await system.calls.filter { $0.contains("-T") }.count
        try await enforcer.apply(.disconnecting)
        #expect(await system.calls.filter { $0.contains("-T") }.count == before + 1)
        #expect(await system.loaded.contains("table <wgex_"))
    }
}
