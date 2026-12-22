// SPDX-License-Identifier: MIT

import Foundation
import Testing
import WGEXCore
@testable import WGEXDaemonCore
import WGEXDaemonProtocol

/// The packet filter side of the Mac kill switch audit: rule text and the commands the service issues.
private struct KillSwitchLeakPFTests {
    private static let addresses = ["192.168.64.2", "fd00:64::2"]

    private static func context() throws -> PFContext {
        try PFContext(
            underlay: PFInterface("en0"), tunnel: PFInterface("utun7"),
            endpoints: [PFEndpoint("198.51.100.8:51820")], resolvers: [PFAddress("192.168.20.1")],
            tunnelDNS: [PFAddress("10.77.0.1")],
            lanSubnets: [IPAddressRange("192.168.20.0/24")],
            tunnelRanges: [IPAddressRange("0.0.0.0/0"), IPAddressRange("::/0")], consoleUID: 501,
        )
    }

    private func make(_ system: PFScriptedSystem) throws -> PolicyEnforcer {
        try PolicyEnforcer(
            runner: PFCtl(system: system), journal: PFMemoryJournal(),
            context: PFContext(underlay: PFInterface("en0"), consoleUID: 501),
        )
    }

    private func configure(_ enforcer: PolicyEnforcer) async throws {
        try await enforcer.setModifiers(.init(
            allowLAN: false, captiveWindow: nil, consoleUID: 501,
            underlay: .init(v4: 4, v6: nil, resolvers: [], interfaceNames: ["en0"], interfaceAddresses: Self.addresses),
        ))
    }

    private func isKill(_ call: [String]) -> Bool {
        call == ["-i", "en0", "-F", "states"] || call.first == "-k"
    }

    // MARK: No state outlives the rule that allowed it

    @Test(arguments: PFPhase.allCases, [false, true])
    func `every stateful pass on the physical interface binds its state to that interface`(phase: PFPhase, window: Bool) throws {
        let rules = try PacketFilterRenderer.rules(
            phase: phase, modifiers: PFModifiers(captiveWindow: window, ipv6Policy: .allowOutside, allowOutsideIPv4: true),
            context: Self.context(),
        )
        let physical = try PFInterface("en0")
        for rule in rules where rule.keepState && rule.interface == physical {
            #expect(rule.ifBound, "floating state: \(rule)")
        }
    }

    /// The same, for the rules that move to a separate IPv6 interface: the copy keeps the state bound to its own interface.
    @Test(arguments: PFPhase.allCases)
    func `every stateful pass on a separate IPv6 interface binds its state to that interface`(phase: PFPhase) throws {
        let ipv6 = try PFInterface("en1")
        let rules = try PacketFilterRenderer.rules(
            phase: phase, modifiers: PFModifiers(ipv6Policy: .allowOutside, ipv6Underlay: ipv6, allowOutsideIPv4: true),
            context: Self.context(),
        )
        let onIPv6 = rules.filter { $0.interface == ipv6 && $0.keepState }
        for rule in onIPv6 {
            #expect(rule.ifBound, "floating state on the IPv6 interface: \(rule)")
        }
        if phase == .connected {
            #expect(!onIPv6.isEmpty, "the connected rules pass IPv6 outside on its own interface")
        }
    }

    /// What the window's passes allowed ends with the window, whichever way it ends and whatever the rules become: the
    /// interface flush for the bound states and a kill by source for everything the physical addresses sourced.
    @Test(arguments: [
        PacketFilterPolicy.error,
        .lockdown,
        .connecting(resolvers: [], endpoints: []),
        .connected(interfaceName: "utun7", endpoints: []),
    ])
    func `the end of a sign-in window removes the states its passes allowed`(next: PacketFilterPolicy) async throws {
        let system = PFScriptedSystem(journal: PFMemoryJournal())
        let enforcer = try make(system)
        try await configure(enforcer)
        try await enforcer.apply(.error)
        try await enforcer.apply(.captiveWindow(expires: Date().addingTimeInterval(60)))
        let window = await system.loaded
        #expect(window.contains("port 443 user 501 flags S/SA keep state (if-bound)"))
        let before = await system.calls.count
        try await enforcer.apply(next)
        let kills = await system.calls.dropFirst(before).filter(isKill)
        #expect(kills.contains(["-i", "en0", "-F", "states"]))
        for address in Self.addresses {
            #expect(kills.contains(["-k", address]), "no kill of the states sourced from \(address)")
        }
    }

    /// An older service's rules may have made floating states. The first rule set this service loads cannot know, so it
    /// kills by source as well as flushing, before anything is reported in force.
    @Test
    func `the first blocking load after an update kills what an older rule set left floating`() async throws {
        let system = PFScriptedSystem(journal: PFMemoryJournal())
        let enforcer = try make(system)
        try await configure(enforcer)
        try await enforcer.apply(.error)
        let calls = await system.calls
        #expect(calls.contains(["-i", "en0", "-F", "states"]))
        for address in Self.addresses {
            #expect(calls.contains(["-k", address]))
        }
        // Nothing stricter follows, so nothing more is killed.
        let kills = calls.filter(isKill).count
        try await enforcer.apply(.error)
        #expect(await system.calls.filter(isKill).count == kills)
    }

    /// With no interface address known (the first load before the underlay, a network that is down) nothing could be killed by
    /// source: the kill stays pending, with "unknown before", and runs on the first load that knows the addresses.
    @Test
    func `a kill by source with no address to name stays pending until the addresses are known`() async throws {
        let system = PFScriptedSystem(journal: PFMemoryJournal())
        let enforcer = try make(system)
        try await enforcer.setModifiers(.init(
            allowLAN: false, captiveWindow: nil, consoleUID: 501,
            underlay: .init(v4: 4, v6: nil, resolvers: [], interfaceNames: ["en0"]),
        ))
        try await enforcer.apply(.error)
        #expect(await system.calls.filter { $0.first == "-k" }.isEmpty, "no address, no kill")
        #expect(await enforcer.sourceKillPending)
        try await configure(enforcer)
        try await enforcer.apply(.error)
        let calls = await system.calls
        for address in Self.addresses {
            #expect(calls.contains(["-k", address]), "no kill of the states sourced from \(address)")
        }
        #expect(await !enforcer.sourceKillPending)
    }

    @Test
    func `a kill that keeps failing is retried and then fails the apply, and the next apply kills again`() async throws {
        let system = PFScriptedSystem(journal: PFMemoryJournal())
        let enforcer = try make(system)
        try await configure(enforcer)
        await system.failKills(.max)
        await #expect(throws: (any Error).self) { try await enforcer.apply(.error) }
        let attempts = await system.calls.filter { $0 == ["-k", Self.addresses[0]] }.count
        #expect(attempts >= PolicyEnforcer.stateKillAttempts)
        #expect(await enforcer.verificationStatus != .blocked, "protection must not be reported in force")
        await system.failKills(0)
        try await enforcer.apply(.error)
        #expect(await system.calls.contains(["-k", Self.addresses[1]]))
    }

    // MARK: IPv6 and local network width

    @Test(arguments: PFPhase.allCases)
    func `under Lockdown the allow-outside IPv6 pass exists only while the tunnel is connected`(phase: PFPhase) throws {
        let text = try PacketFilterRenderer.render(
            phase: phase, modifiers: PFModifiers(ipv6Policy: .allowOutside, lockdown: true), context: Self.context(),
        )
        let pass = "pass out quick on en0 inet6 all flags S/SA keep state (if-bound)"
        #expect(text.contains(pass) == (phase == .connected))
    }

    @Test
    func `a sign-in window is never rendered under Lockdown`() {
        #expect(throws: (any Error).self) {
            try PacketFilterRenderer.render(
                phase: .error, modifiers: PFModifiers(captiveWindow: true, lockdown: true), context: Self.context(),
            )
        }
    }

    @Test
    func `a local subnet wider than a sixteen bit prefix is replaced by the gateway or dropped`() throws {
        func subnets(_ router: String?, _ wide: String) throws -> [String] {
            try UnderlaySnapshot(
                v4: 4, v6: nil, resolvers: [], interfaceNames: ["en0"],
                lanSubnets: [IPAddressRange(wide), IPAddressRange("192.168.64.0/24")], ipv4Router: router,
            ).lanSubnets.map(\.description)
        }
        #expect(try subnets("128.0.0.1", "128.0.0.0/1").sorted() == ["128.0.0.1/32", "192.168.64.0/24"])
        #expect(try subnets("10.0.0.1", "128.0.0.0/1") == ["192.168.64.0/24"], "a gateway outside the subnet stands in for nothing")
        #expect(try subnets(nil, "10.0.0.0/8") == ["192.168.64.0/24"])
    }

    // MARK: Verification

    @Test
    func `a pass or quick rule ahead of the stock anchor means enforcement cannot be verified`() async throws {
        let early = "pass in quick on en1 all no state\n"
        #expect(PacketFilterReadback.filterRuleBeforeStockAnchor(early + "anchor \"com.apple/*\" all\n"))
        #expect(PacketFilterReadback.filterRuleBeforeStockAnchor("block drop quick on lo0 all\nanchor \"com.apple/*\" all\n"))
        // Translation, scrub, and rules after the anchor do not count.
        #expect(!PacketFilterReadback.filterRuleBeforeStockAnchor(
            "scrub-anchor \"com.apple/*\" all fragment reassemble\nanchor \"com.apple/*\" all\n" + early,
        ))
        let system = PFScriptedSystem(journal: PFMemoryJournal())
        let enforcer = try make(system)
        await system.setEarlierMainRule(early)
        // The rules are loaded all the same: the check decides only what is claimed.
        try await enforcer.apply(.lockdown)
        #expect(await system.loaded.contains("block drop"))
        #expect(await enforcer.verificationStatus == .unknown)
        #expect(await enforcer.earlierPassRule())
    }

    @Test
    func `the diagnostics report lists earlier sibling anchors and whether they hold pass rules`() {
        let listing = "com.apple/200.AirDrop\ncom.apple/250.ApplicationFirewall\ncom.apple/wgex\ncom.apple/zzz\n"
        #expect(PFSiblingAnchors.before(listing) == ["com.apple/200.AirDrop", "com.apple/250.ApplicationFirewall"])
        let report = PFSiblingAnchors.report([
            (name: "com.apple/200.AirDrop", rules: "pass quick on en0 all\n"),
            (name: "com.apple/250.ApplicationFirewall", rules: "block drop all\n"),
            (name: "com.apple/300.Other", rules: nil),
        ])
        #expect(report.contains("com.apple/200.AirDrop: holds pass rules, has quick rules"))
        #expect(report.contains("com.apple/250.ApplicationFirewall: no pass rules"))
        #expect(report.contains("com.apple/300.Other: rules unreadable"))
    }
}
