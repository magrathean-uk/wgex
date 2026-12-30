// SPDX-License-Identifier: MIT
import Foundation
import Testing
import WGEXCore
@testable import WGEXDaemonCore
import WGEXDaemonProtocol

/// M08-T18 (DEC-131, DEC-139): the enforcer half of the IPv4 full port exclusion, against a scripted pfctl.
/// The enforcer half: nat-anchor precondition, separate `-sn` read-back, and the state kill when the section changes.
@Suite(.timeLimit(.minutes(1)))
private struct PortNATEnforcerTests {
    /// The lab's listed ports (M08-T16), as in PortNATRenderTests.
    static func ports() throws -> [PortExclusion] {
        try [PortExclusion("6881-6889/udp"), PortExclusion("1911")]
    }

    static func underlay(router: String? = "192.168.64.1") -> UnderlaySnapshot {
        UnderlaySnapshot(
            v4: 4, v6: nil, resolvers: ["192.168.64.1"], interfaceNames: ["en0"], interfaceV4Name: "en0",
            lanSubnets: [], ipv4Router: router,
        )
    }

    static func enforcer(_ system: PFNATSystem, canary: Bool = false) async throws -> PolicyEnforcer {
        let enforcer = try PolicyEnforcer(
            runner: PFCtl(system: system), journal: PFMemoryJournal(),
            context: PFContext(underlay: PFInterface("en0"), consoleUID: 501),
            canaryProbe: canary ? { @Sendable in await system.probe() } : nil,
        )
        var profile = try ControllerHarness.makeProfile()
        profile.interface.addresses = try [IPAddressRange("10.77.0.2/24")]
        profile.interface.dns = try [DNSServer("10.77.0.1")]
        try await enforcer.configureProfile(profile)
        try await enforcer.setModifiers(PolicyModifiers(
            allowLAN: false, captiveWindow: nil, consoleUID: 501, underlay: underlay(),
            exclusionPorts: Self.ports(),
        ))
        return enforcer
    }

    @Test
    func `connected loads nat and filter together and reads both back`() async throws {
        let system = PFNATSystem()
        let enforcer = try await Self.enforcer(system)
        try await enforcer.apply(.connected(interfaceName: "utun4", endpoints: []))
        let loaded = await system.loaded
        #expect(loaded.contains("nat on en0 inet proto tcp from 10.77.0.2 port 1911 to any tag WGEX_PX -> (en0:0) static-port"))
        #expect(loaded.contains("route-to (en0 192.168.64.1)"))
        let calls = await system.calls
        #expect(calls.contains(["-s", "nat"]))
        let load = try #require(calls.lastIndex(of: ["-o", "none", "-a", "com.apple/wgex", "-f", "-"]))
        #expect(calls[(load + 1)...].contains(["-a", "com.apple/wgex", "-sn"]))
        #expect(await enforcer.verification() == .rulesVerified)
        #expect(await !enforcer.portTranslationUnavailable())
    }

    @Test
    func `a wrong nat read-back fails the load closed`() async throws {
        let system = PFNATSystem()
        await system.dropNATOnLoad()
        let enforcer = try await Self.enforcer(system)
        await #expect(throws: DaemonFailure.self) {
            try await enforcer.apply(.connected(interfaceName: "utun4", endpoints: []))
        }
        #expect(await enforcer.verification() == .unknown)
    }

    @Test
    func `without the nat-anchor in the main ruleset ports fall back to the bound-only form and report it`() async throws {
        let system = PFNATSystem()
        await system.removeNATAnchor()
        let enforcer = try await Self.enforcer(system)
        try await enforcer.apply(.connected(interfaceName: "utun4", endpoints: []))
        let loaded = await system.loaded
        #expect(!loaded.contains("nat on") && !loaded.contains("route-to") && !loaded.contains("tagged"))
        #expect(loaded.contains("pass out quick on en0 inet proto udp from (en0) port 1911 to any no state"))
        #expect(await enforcer.portTranslationUnavailable())
        #expect(await enforcer.verification() == .rulesVerified)
    }

    @Test
    func `leaving the connected phase empties the nat section and then kills the tunnel address states`() async throws {
        let system = PFNATSystem()
        let enforcer = try await Self.enforcer(system)
        try await enforcer.apply(.connected(interfaceName: "utun4", endpoints: []))
        #expect(await !system.calls.contains(["-k", "10.77.0.2"]))
        try await enforcer.apply(.disconnecting)
        let calls = await system.calls
        let kill = try #require(calls.firstIndex(of: ["-k", "10.77.0.2"]))
        let load = try #require(calls.lastIndex(of: ["-o", "none", "-a", "com.apple/wgex", "-f", "-"]))
        #expect(load < kill)
        #expect(await !system.loaded.contains("nat on"))
        // The emptied nat ruleset is read back too, and a further load without translation kills nothing more.
        #expect(calls[load...].contains(["-a", "com.apple/wgex", "-sn"]))
        try await enforcer.apply(.disconnected)
        #expect(await system.calls.filter { $0 == ["-k", "10.77.0.2"] }.count == 1)
    }

    /// The blocking replacement: no translation, no redirect, no tagged pass, the final block, no tunnel pass.
    static func endsBlocking(_ system: PFNATSystem) async throws {
        let loaded = await system.loaded
        #expect(!loaded.contains("nat on") && !loaded.contains("route-to") && !loaded.contains("tagged"))
        #expect(!loaded.contains("on utun4"))
        #expect(loaded.hasSuffix("block drop quick all\n"))
        let calls = await system.calls
        let load = try #require(calls.lastIndex(of: ["-o", "none", "-a", "com.apple/wgex", "-f", "-"]))
        #expect(calls[load...].contains(["-a", "com.apple/wgex", "-sn"]))
        #expect(calls[load...].contains(["-a", "com.apple/wgex", "-sr"]))
        #expect(calls[load...].contains(["-k", "10.77.0.2"]))
    }

    /// High 1: any failed or ambiguous read-back of a load that installs translation ends in the verified blocking
    /// replacement, an empty nat section read back, and the recorded tunnel address's states killed.
    @Test(arguments: [PFNATSystem.Fault.natReadError, .natMismatch, .filterReadError, .filterMismatch, .canaryReadError])
    func `a failed read-back after the first nat load fails closed and kills the recorded sources`(fault: PFNATSystem.Fault) async throws {
        let system = PFNATSystem()
        await system.inject(fault)
        let enforcer = try await Self.enforcer(system, canary: fault == .canaryReadError)
        await #expect(throws: DaemonFailure.self) {
            try await enforcer.apply(.connected(interfaceName: "utun4", endpoints: []))
        }
        #expect(await enforcer.verification() == .unknown)
        try await Self.endsBlocking(system)
    }

    @Test
    func `the blocking replacement keeps no pass for a listed port, single or ranged`() async throws {
        let system = PFNATSystem()
        let enforcer = try await Self.enforcer(system)
        try await enforcer.apply(.connected(interfaceName: "utun4", endpoints: []))
        func passes(_ port: String) async -> Bool {
            await system.loaded.split(separator: "\n").contains { $0.hasPrefix("pass") && $0.contains("port \(port)") }
        }
        #expect(await passes("1911"))
        #expect(await passes("6881:6889"))
        await system.inject(.filterReadError)
        await #expect(throws: DaemonFailure.self) {
            try await enforcer.apply(.connected(interfaceName: "utun4", endpoints: []))
        }
        try await Self.endsBlocking(system)
        #expect(await !passes("1911"))
        #expect(await !passes("6881:6889"))
    }

    /// High 3: a failed state kill is retried at once; two failures then a success complete the apply.
    @Test
    func `a failed state kill is retried immediately`() async throws {
        let system = PFNATSystem()
        let enforcer = try await Self.enforcer(system)
        try await enforcer.apply(.connected(interfaceName: "utun4", endpoints: []))
        await system.failKills(2)
        try await enforcer.apply(.disconnecting)
        #expect(await system.calls.filter { $0 == ["-k", "10.77.0.2"] }.count == 3)
        #expect(await enforcer.verification() == .rulesVerified)
    }

    /// High 3 (R2): when the source kills keep failing, the translating interface's states are flushed and a state read
    /// must name none of the sources before the transition is accepted; a flush that fails, or leaves a state naming a
    /// source, falls back to blocking, reports no protected phase and keeps the sources pending.
    @Test(arguments: [PFNATSystem.FlushOutcome.clean, .fails, .leavesStates])
    func `a source kill that keeps failing falls back to the interface flush verified by a state read`(
        outcome: PFNATSystem.FlushOutcome,
    ) async throws {
        let system = PFNATSystem()
        let enforcer = try await Self.enforcer(system)
        try await enforcer.apply(.connected(interfaceName: "utun4", endpoints: []))
        await system.seedState("en0 udp 192.168.64.2:1911 (10.77.0.2:1911) -> 1.1.1.1:3478       MULTIPLE:SINGLE")
        await system.failKills(.max)
        await system.flushOutcome(outcome)
        // A port edit changes the nat section, so the old translation's states must go. It also withdraws a stateful
        // pass, so a failing interface flush fails this load as well; the apply below is what the assertions follow.
        try? await enforcer.setModifiers(PolicyModifiers(
            allowLAN: false, captiveWindow: nil, consoleUID: 501, underlay: Self.underlay(),
            exclusionPorts: [PortExclusion("1912")],
        ))
        let kill = ["-k", "10.77.0.2"], flush = ["-i", "en0", "-F", "states"]
        if outcome == .clean {
            try await enforcer.apply(.connected(interfaceName: "utun4", endpoints: []))
            let calls = await system.calls
            let lastKill = try #require(calls.lastIndex(of: kill))
            let read = try #require(calls.lastIndex(of: ["-s", "states"]))
            #expect(calls.filter { $0 == kill }.count == PolicyEnforcer.stateKillAttempts)
            #expect(lastKill < read)
            #expect(calls[lastKill ..< read].contains(flush))
            #expect(await enforcer.verification() == .rulesVerified)
            // Nothing stays pending: an unchanged reload kills nothing more.
            try await enforcer.apply(.connected(interfaceName: "utun4", endpoints: []))
            #expect(await system.calls.filter { $0 == kill }.count == PolicyEnforcer.stateKillAttempts)
            return
        }
        await #expect(throws: DaemonFailure.self) {
            try await enforcer.apply(.connected(interfaceName: "utun4", endpoints: []))
        }
        #expect(await enforcer.verification() == .unknown)
        let calls = await system.calls
        #expect(calls.contains(flush))
        if outcome == .leavesStates {
            #expect(try calls[#require(calls.firstIndex(of: flush))...].contains(["-s", "states"]))
        }
        let attempts = calls.filter { $0 == kill }.count
        #expect(attempts >= PolicyEnforcer.stateKillAttempts)
        let loaded = await system.loaded
        #expect(!loaded.contains("nat on") && !loaded.contains("on utun4") && loaded.hasSuffix("block drop quick all\n"))
        // Still pending: the next load retries it.
        await system.failKills(0)
        await system.flushOutcome(.clean)
        try await enforcer.apply(.disconnected)
        #expect(await system.calls.filter { $0 == kill }.count == attempts + 1)
    }

    /// Medium 3: the live daemon reaches the enforcer through the liveness adapter.
    @Test
    func `the liveness adapter forwards the translation-unavailable flag`() async throws {
        let system = PFNATSystem()
        await system.removeNATAnchor()
        let enforcer = try await Self.enforcer(system)
        let adapter = PolicyLivenessAdapter(policy: enforcer, runner: PFCtl(system: system))
        let port: any DaemonPolicyManaging = adapter
        try await port.apply(.connected(interfaceName: "utun4", endpoints: []))
        #expect(await port.portTranslationUnavailable())
    }

    @Test
    func `no router means no translation and no nat-anchor query`() async throws {
        let system = PFNATSystem()
        let enforcer = try await Self.enforcer(system)
        try await enforcer.setModifiers(PolicyModifiers(
            allowLAN: false, captiveWindow: nil, consoleUID: 501, underlay: Self.underlay(router: nil),
            exclusionPorts: Self.ports(),
        ))
        try await enforcer.apply(.connected(interfaceName: "utun4", endpoints: []))
        #expect(await !system.loaded.contains("nat on"))
        // The one read of the main translation rules is the earlier-rule check's, not the translation's nat-anchor query.
        #expect(await system.calls.filter { $0 == ["-s", "nat"] }.count == 1)
        #expect(await !system.calls.contains(["-a", "com.apple/wgex", "-sn"]))
    }
}
