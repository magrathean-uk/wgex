// SPDX-License-Identifier: MIT

import Foundation
import Synchronization
import Testing
import WGEXCore
@testable import WGEXDaemonCore
import WGEXDaemonProtocol

private struct PacketFilterEnforcerTests {
    @Test
    func `state kills occur on blocking entry and underlay replacement only`() async throws {
        let journal = PFMemoryJournal(), system = PFScriptedSystem(journal: PFMemoryJournal())
        let enforcer = try make(journal: journal, system: system)
        try await enforcer.apply(.connecting(resolvers: [], endpoints: []))
        try await enforcer.apply(.connected(interfaceName: "utun7", endpoints: []))
        try await enforcer.apply(.error)
        try await enforcer.apply(.lockdown)
        #expect(await system.calls.filter { $0.contains("states") }.count == 1)
        try await enforcer.setModifiers(.init(
            allowLAN: false, captiveWindow: nil, consoleUID: 501,
            underlay: .init(v4: 8, v6: nil, resolvers: [], interfaceNames: ["en1"]),
        ))
        try await enforcer.apply(.error)
        #expect(await system.calls.filter { $0.contains("states") }.count == 2)
        try await enforcer.setModifiers(.init(
            allowLAN: false, captiveWindow: nil, consoleUID: 501,
            underlay: .init(v4: 9, v6: nil, resolvers: [], interfaceNames: ["en1"]),
        ))
        try await enforcer.apply(.error)
        #expect(await system.calls.filter { $0.contains("states") }.count == 3)
    }

    @Test
    func `stale interface names without primary indices still use global infrastructure passes`() async throws {
        let journal = PFMemoryJournal(), system = PFScriptedSystem(journal: PFMemoryJournal())
        let enforcer = try make(journal: journal, system: system)
        try await enforcer.setModifiers(.init(
            allowLAN: false,
            captiveWindow: nil,
            consoleUID: 501,
            underlay: .init(v4: nil, v6: nil, resolvers: [], interfaceNames: ["stale0"]),
        ))
        try await enforcer.apply(.error)
        let text = await system.loaded
        #expect(text.contains("pass out quick inet proto udp from any port 68"))
        #expect(text.contains("on lo0 inet proto udp from any to 127.0.0.2 port 9"))
        #expect(!text.contains("on stale0"))
    }

    @Test
    func `error readback withdraws captive passes even with stale modifiers`() async throws {
        let journal = PFMemoryJournal(), system = PFScriptedSystem(journal: PFMemoryJournal())
        let enforcer = try make(journal: journal, system: system) { await system.probe() }
        let window = try CaptiveWindowModel.open(seconds: 60, maximum: 300, continuous: .zero, wall: Date())
        try await enforcer.setModifiers(.init(
            allowLAN: false, captiveWindow: window, consoleUID: 501,
            underlay: .init(v4: 4, v6: nil, resolvers: ["192.0.2.53"], interfaceNames: ["en0"]),
        ))
        try await enforcer.apply(.captiveWindow(expires: window.expiresAtWall))
        #expect(await system.loaded.contains("port 80 user 501"))
        try await enforcer.apply(.error)
        let text = await system.loaded
        #expect(!text.contains("port 80 "))
        #expect(!text.contains("port 443 "))
        try await enforcer.verifyEvaluation()
        #expect(await enforcer.verificationStatus == .blocked)
    }

    @Test
    func `IPv6 only underlay renders the same family selected by the sender`() async throws {
        let journal = PFMemoryJournal(), system = PFScriptedSystem(journal: PFMemoryJournal())
        let enforcer = try make(journal: journal, system: system) { await system.probe() }
        let underlay = UnderlaySnapshot(
            v4: nil,
            v6: 6,
            resolvers: [],
            interfaceNames: ["en6"],
            interfaceV4Name: "stale4",
            interfaceV6Name: "en6",
        )
        #expect(PFCanaryFamily.choose(underlay) == .ipv6)
        try await enforcer.setModifiers(.init(allowLAN: false, captiveWindow: nil, consoleUID: 501, underlay: underlay))
        try await enforcer.apply(.error)
        #expect(await system.loaded.contains("on en6 inet6 proto udp from any to 2001:db8::1 port 9"))
        try await enforcer.verifyEvaluation()
        #expect(await enforcer.verificationStatus == .blocked)
    }

    @Test
    func `pfctl timeout releases the operation latch and a retry succeeds`() async throws {
        let journal = PFMemoryJournal(), system = PFScriptedSystem(journal: PFMemoryJournal())
        let enforcer = try make(journal: journal, system: system) { await system.probe() }
        await system.timeOutNextLoad()
        await #expect(throws: DaemonFailure.portTimedOut) { try await enforcer.apply(.error) }
        #expect(await enforcer.verificationStatus == .unknown)
        try await enforcer.apply(.error)
        try await enforcer.verifyEvaluation()
        #expect(await enforcer.verificationStatus == .blocked)
    }

    @Test
    func `captive to error readback matches the established blocking golden`() async throws {
        let journal = PFMemoryJournal(), system = PFScriptedSystem(journal: PFMemoryJournal())
        let context = try PFContext(
            underlay: PFInterface("en0"), tunnel: PFInterface("utun7"),
            endpoints: [PFEndpoint("198.51.100.8:51820"), PFEndpoint("[2001:db8::8]:51820")],
            resolvers: [PFAddress("192.168.20.1"), PFAddress("2001:db8:20::1")],
            tunnelDNS: [PFAddress("10.77.0.1")], lanTunnelDNS: [PFAddress("192.168.20.53")],
            lanSubnets: [IPAddressRange("192.168.20.0/24"), IPAddressRange("2001:db8:20::/64")],
            tunnelRanges: [IPAddressRange("0.0.0.0/0"), IPAddressRange("::/0"), IPAddressRange("10.77.0.0/24")], consoleUID: 501,
        )
        let enforcer = try PolicyEnforcer(
            runner: PFCtl(system: system),
            journal: journal,
            context: context,
            modifiers: PFModifiers(captiveWindow: true), canaryProbe: { await system.probe() },
        )
        try await enforcer.apply(.captiveWindow(expires: Date().addingTimeInterval(60)))
        try await enforcer.apply(.error)
        let text = await system.loaded
        #expect(try text == NetworkPortHarness.fixture("PacketFilterGoldens/error-lan0-captive0.pf"))
        try await enforcer.verifyEvaluation()
        #expect(await enforcer.verificationStatus == .blocked)
    }

    private func make(
        journal: PFMemoryJournal, system: PFScriptedSystem, canaryProbe: (@Sendable () async throws -> Void)? = nil,
    ) throws -> PolicyEnforcer {
        try PolicyEnforcer(
            runner: PFCtl(system: system),
            journal: journal,
            context: PFContext(underlay: PFInterface("en0"), consoleUID: 501), canaryProbe: canaryProbe,
        )
    }

    @Test
    func `profile configuration crosses the liveness adapter and renders tunnel ranges`() async throws {
        let journal = PFMemoryJournal(), system = PFScriptedSystem(journal: PFMemoryJournal())
        let enforcer = try make(journal: journal, system: system)
        let adapter = PolicyLivenessAdapter(policy: enforcer, runner: PFCtl(system: system))
        var profile = try ControllerHarness.makeProfile()
        profile.interface.addresses = try [IPAddressRange("10.77.0.2/24")]
        try profile.peers[0].allowedIPs.append(IPAddressRange("10.77.0.0/24"))
        try await adapter.configureProfile(profile)
        try await adapter.setModifiers(.init(
            allowLAN: false,
            captiveWindow: nil,
            consoleUID: 501,
            underlay: .init(v4: 4, v6: nil, resolvers: [], interfaceNames: ["en0"]),
        ))
        try await adapter.apply(.error)
        let rendered = await system.loaded
        #expect(!rendered.contains("10.77.0.2/24"))
        #expect(rendered.components(separatedBy: "10.77.0.0/24").count == 2)
        #expect(await system.loaded.contains("10.77.0.1/32"))
        #expect(await system.loaded.contains("block drop out quick on en0 inet6 all"))
    }

    @Test
    func `a blocking load precedes enable, the saved token the first connecting load, and release the empty one`() async throws {
        let journal = PFMemoryJournal()
        let recording = PFScriptedSystem(journal: journal)
        let enforcer = try make(journal: journal, system: recording)
        try await enforcer.apply(.connecting(resolvers: ["192.0.2.53"], endpoints: ["198.51.100.1:51820"]))
        let commits = await recording.commits, applied = await recording.calls
        #expect(commits.count == 2)
        // The fail-safe text goes in before there is a reference; only the requested text passes the server's port.
        let replacement = try #require(commits.first)
        #expect(replacement.text.hasSuffix("block drop quick all\n") && !replacement.text.contains("port 51820"))
        #expect(replacement.token == nil)
        let connecting = try #require(commits.first { $0.text.contains("port 51820") })
        #expect(connecting.token == "99", "the token was not saved before the first connecting load")
        let load = try #require(applied.firstIndex(of: ["-o", "none", "-a", "com.apple/wgex", "-f", "-"]))
        #expect(try load < #require(applied.firstIndex(of: ["-E"])))
        #expect(await enforcer.verificationStatus == .rulesVerified)
        try await enforcer.apply(.lockdown)
        let calls = await recording.calls
        #expect(calls.filter { $0 == ["-E"] }.count == 1)
        try await enforcer.apply(.disconnected)
        #expect(journal.readToken() == nil)
        #expect(await enforcer.verificationStatus == .unprotected)
        // M08-T19 R2 (DEC-165) rule 1: the reference is released last, only after the empty commit was read back empty,
        // so blocking text that is loaded is always enforced.
        let after = await recording.calls
        let release = try #require(after.lastIndex(of: ["-X", "99"]))
        let empty = try #require(after.lastIndex(of: ["-o", "none", "-a", "com.apple/wgex", "-f", "-"]))
        let readBack = try #require(after.lastIndex(of: ["-a", "com.apple/wgex", "-sr"]))
        #expect(empty < readBack)
        #expect(readBack < release)
        #expect(await recording.loaded.isEmpty)
        #expect(await enforcer.current() == .disconnected)
    }

    @Test(arguments: [false, true])
    func `readback mismatch or missing stock anchor reports unknown`(stock: Bool) async throws {
        let journal = PFMemoryJournal(), recording = PFScriptedSystem(journal: PFMemoryJournal())
        let enforcer = try make(journal: journal, system: recording) {} // no canary is ever counted
        if stock {
            await recording.setMissingStock()
        } else {
            await recording.setMismatch()
        }
        if stock {
            // Rules that only block are loaded and held; what cannot be done is claim them.
            try await enforcer.apply(.lockdown)
            #expect(await enforcer.evaluationLost())
        } else {
            await #expect(throws: (any Error).self) { try await enforcer.apply(.lockdown) }
        }
        #expect(await enforcer.verificationStatus == .unknown)
        #expect(await enforcer.current() == (stock ? .lockdown : .disconnected))
        if stock {
            await #expect(throws: (any Error).self, "a tunnel pass is refused") {
                try await enforcer.apply(.connecting(resolvers: [], endpoints: []))
            }
        }
        if stock {
            #expect(await enforcer.siblingAnchors.contains("com.apple/200.AirDrop"))
        }
        if stock {
            await #expect(throws: DaemonFailure.pfVerification) { try await enforcer.verifyEvaluation() }
        } else {
            try await enforcer.verifyEvaluation() // no policy is loaded, so there is nothing to check and nothing to claim
        }
        #expect(await enforcer.verificationStatus == .unknown)
    }

    @Test
    func `journal failure prevents enable and leaves the blocking replacement loaded`() async throws {
        let journal = PFMemoryJournal(failWrite: true), recording = PFScriptedSystem(journal: journal)
        let enforcer = try make(journal: journal, system: recording)
        await #expect(throws: (any Error).self) { try await enforcer.apply(.lockdown) }
        let calls = await recording.calls
        #expect(!calls.contains(["-E"]))
        #expect(!calls.contains(["-X", "99"]))
        // A syntax check is no load: the blocking text has to be committed.
        let commits = await recording.commits
        #expect(!commits.isEmpty)
        #expect(commits.allSatisfy { $0.text.hasSuffix("block drop quick all\n") && $0.token == nil })
        #expect(await enforcer.verificationStatus == .unknown)
    }

    @Test
    func `canary must increment and rules must still match`() async throws {
        let journal = PFMemoryJournal(), recording = PFScriptedSystem(journal: PFMemoryJournal())
        let counted = Mutex(true), replaced = Mutex(false)
        let enforcer = try make(journal: journal, system: recording) {
            if replaced.withLock({ $0 }) { await recording.setMismatch() }
            if counted.withLock({ $0 }) { await recording.probe() }
        }
        try await enforcer.apply(.connected(interfaceName: "utun7", endpoints: []))
        await recording.setCanary(5)
        try await enforcer.verifyEvaluation()
        #expect(await enforcer.verificationStatus == .protected)
        counted.withLock { $0 = false }
        await #expect(throws: DaemonFailure.pfVerification) { try await enforcer.verifyEvaluation() }
        #expect(await enforcer.verificationStatus == .unknown)
        // The rules change between the two reads of the counter: a count that rises does not vouch for other rules.
        counted.withLock { $0 = true }
        replaced.withLock { $0 = true }
        await #expect(throws: DaemonFailure.pfVerification) { try await enforcer.verifyEvaluation() }
        #expect(await enforcer.verificationStatus == .unknown)
    }

    @Test
    func `captive and teardown do not kill states`() async throws {
        let journal = PFMemoryJournal(), recording = PFScriptedSystem(journal: PFMemoryJournal())
        let enforcer = try make(journal: journal, system: recording)
        // The first blocking load flushes once: it cannot know what an earlier rule set allowed.
        try await enforcer.apply(.error)
        let flushed = await recording.calls.filter { $0.contains("states") }.count
        #expect(flushed == 1)
        try await enforcer.apply(.captiveWindow(expires: Date().addingTimeInterval(60)))
        try await enforcer.apply(.disconnecting)
        #expect(await recording.calls.filter { $0.contains("states") }.count == flushed)
        await #expect(throws: (any Error).self) { try await enforcer.apply(.captiveWindow(expires: .distantPast)) }
    }
}

private extension PacketFilterEnforcerTests {
    private static let directIPv4 = "pass out quick on en0 inet from (en0) to any flags S/SA keep state (if-bound)"

    @Test(arguments: [
        ([["198.51.100.0/24"]], true),
        ([["::/0"]], true),
        ([["0.0.0.0/1"], ["192.0.0.0/2"]], true),
        ([["0.0.0.0/0"]], false),
        ([["0.0.0.0/1"], ["128.0.0.0/1"]], false),
        ([["0.0.0.0/1"], ["128.0.0.0/2", "192.0.0.0/2"]], false),
    ])
    func `all peers AllowedIPs decide whether IPv4 can go direct`(routeCase: ([[String]], Bool)) async throws {
        let (peerRoutes, split) = routeCase
        let journal = PFMemoryJournal(), system = PFScriptedSystem(journal: PFMemoryJournal())
        let enforcer = try make(journal: journal, system: system) { await system.probe() }
        var profile = try ControllerHarness.makeProfile()
        let template = profile.peers[0]
        profile.peers = try peerRoutes.map { routes in
            var peer = template
            peer.allowedIPs = try routes.map(IPAddressRange.init)
            return peer
        }
        try await enforcer.configureProfile(profile)
        try await enforcer.setModifiers(.init(
            allowLAN: false, captiveWindow: nil, consoleUID: 501,
            underlay: .init(v4: 4, v6: nil, resolvers: [], interfaceNames: ["en0"]),
        ))
        try await enforcer.apply(.connected(interfaceName: "utun7", endpoints: []))
        #expect(await system.loaded.contains(Self.directIPv4) == split)
        try await enforcer.verifyEvaluation()
        #expect(await enforcer.verificationStatus == .protected)
    }

    @Test
    func `withdrawing split IPv4 also clears its interface states`() async throws {
        let journal = PFMemoryJournal(), system = PFScriptedSystem(journal: PFMemoryJournal())
        let enforcer = try make(journal: journal, system: system)
        let context = try PFContext(underlay: PFInterface("en0"), consoleUID: 501)
        try await enforcer.configure(context: context, modifiers: PFModifiers(allowOutsideIPv4: true))
        try await enforcer.apply(.connecting(resolvers: [], endpoints: []))
        try await enforcer.apply(.connected(interfaceName: "utun7", endpoints: []))
        #expect(await system.loaded.contains(Self.directIPv4))
        let kill = ["-i", "en0", "-F", "states"]
        #expect(await system.calls.filter { $0 == kill }.count == 1)
        try await enforcer.apply(.disconnecting)
        #expect(await !(system.loaded.contains(Self.directIPv4)))
        #expect(await system.calls.filter { $0 == kill }.count == 2)
    }
}

/// Traffic outside the tunnel: the "allow IPv6 outside" pass, wide AllowedIPs, a lost network and the canary's own evidence.
private struct OutsideTrafficTests {
    private static let outsideIPv6 = "pass out quick on en0 inet6 all flags S/SA keep state (if-bound)"
    private static let kill = ["-i", "en0", "-F", "states"]
    private static let load = ["-o", "none", "-a", "com.apple/wgex", "-f", "-"]
    private static let blockAll = "block drop quick all\n"
    private static let halves = ["0.0.0.0/1", "128.0.0.0/1"]
    /// What the editor's "Exclude private networks" writes.
    private static var withoutPrivate: [String] {
        IPAddressRange.subtracting([.allIPv4], excluding: IPAddressRange.privateIPv4).map(\.stringRepresentation)
    }

    private func make(
        _ system: PFScriptedSystem, canaryProbe: (@Sendable () async throws -> Void)? = nil,
    ) throws -> PolicyEnforcer {
        try PolicyEnforcer(
            runner: PFCtl(system: system), journal: PFMemoryJournal(),
            context: PFContext(underlay: PFInterface("en0"), consoleUID: 501), canaryProbe: canaryProbe,
        )
    }

    private func configure(
        _ enforcer: PolicyEnforcer, _ profile: TunnelProfile, online: Bool = true, lockdown: Bool = false,
        window: CaptiveWindowRecord? = nil,
    ) async throws {
        try await enforcer.configureProfile(profile)
        try await enforcer.setModifiers(PolicyModifiers(
            allowLAN: false, captiveWindow: window, consoleUID: 501,
            underlay: online ? UnderlaySnapshot(
                v4: 4, v6: 6, resolvers: ["192.168.20.1"], interfaceNames: ["en0"], interfaceV4Name: "en0", interfaceV6Name: "en0",
                interfaceAddresses: ["192.168.20.10", "2001:db8:20::10"],
            ) : UnderlaySnapshot(v4: nil, v6: nil, resolvers: [], interfaceNames: []),
            lockdown: lockdown,
        ))
    }

    /// Connects a full IPv4 tunnel that allows IPv6 outside, and returns how often en0's states were flushed so far.
    private func connectAllowingIPv6(_ enforcer: PolicyEnforcer, _ system: PFScriptedSystem) async throws -> (TunnelProfile, Int) {
        var profile = try ControllerHarness.makeProfile()
        profile.protection.ipv6Policy = .allowOutside
        try await configure(enforcer, profile)
        try await enforcer.apply(.connecting(resolvers: [], endpoints: []))
        try await enforcer.apply(.connected(interfaceName: "utun7", endpoints: []))
        #expect(await system.loaded.contains(Self.outsideIPv6))
        return await (profile, system.calls.filter { $0 == Self.kill }.count)
    }

    @Test
    func `a stop under Lockdown ends the IPv6 connections the tunnel let outside`() async throws {
        let system = PFScriptedSystem(journal: PFMemoryJournal()), enforcer = try make(system)
        let (profile, before) = try await connectAllowingIPv6(enforcer, system)
        try await configure(enforcer, profile, lockdown: true)
        try await enforcer.apply(.lockdown)
        #expect(await !system.loaded.contains(Self.outsideIPv6))
        let calls = await system.calls
        #expect(calls.filter { $0 == Self.kill }.count > before)
        #expect(try #require(calls.lastIndex(of: Self.kill)) > #require(calls.lastIndex(of: Self.load)))
    }

    /// Saving an edit goes from connected to error to connecting on the same interface.
    @Test(arguments: [(IPv6Policy.blockOutside, false, true), (.allowOutside, true, true), (.allowOutside, false, false)])
    func `a saved edit ends outside IPv6 connections only when it withdraws or narrows the pass`(
        _ edit: (policy: IPv6Policy, routesMore: Bool, ends: Bool),
    ) async throws {
        let system = PFScriptedSystem(journal: PFMemoryJournal()), enforcer = try make(system)
        var (profile, before) = try await connectAllowingIPv6(enforcer, system)
        try await enforcer.apply(.error)
        #expect(await system.calls.filter { $0 == Self.kill }.count == before)
        profile.protection.ipv6Policy = edit.policy
        if edit.routesMore { try profile.peers[0].allowedIPs.append(IPAddressRange("2001:db8:5::/48")) }
        try await configure(enforcer, profile)
        try await enforcer.apply(.connecting(resolvers: [], endpoints: []))
        #expect(await system.loaded.contains(Self.outsideIPv6) == (edit.policy == .allowOutside))
        let ended = await system.calls.filter { $0 == Self.kill }.count
        #expect((ended > before) == edit.ends)
        before = ended
        try await enforcer.apply(.connected(interfaceName: "utun7", endpoints: []))
        #expect(await system.calls.filter { $0 == Self.kill }.count == before)
    }

    @Test(arguments: [Self.halves, Self.withoutPrivate, ["10.0.0.0/8"]], [false, true])
    func `the sign-in window reaches addresses inside AllowedIPs`(routes: [String], killSwitch: Bool) async throws {
        let system = PFScriptedSystem(journal: PFMemoryJournal()), enforcer = try make(system)
        var profile = try ControllerHarness.makeProfile(killSwitch: killSwitch)
        profile.peers[0].allowedIPs = try routes.map(IPAddressRange.init)
        let window = try CaptiveWindowModel.open(seconds: 60, maximum: 300, continuous: .zero, wall: Date())
        try await configure(enforcer, profile, window: window)
        try await enforcer.apply(.captiveWindow(expires: window.expiresAtWall))
        let text = await system.loaded
        #expect(text.contains("to any port 443 user 501"))
        #expect(!text.contains("<wgex_"))
        #expect(text.hasSuffix(Self.blockAll) == killSwitch)
    }

    /// Wi-Fi to Ethernet while the window is open: what it let out on the first interface ends with it too.
    @Test
    func `the end of a sign-in window ends its connections on every interface it was open on`() async throws {
        let system = PFScriptedSystem(journal: PFMemoryJournal()), enforcer = try make(system)
        let window = try CaptiveWindowModel.open(seconds: 60, maximum: 300, continuous: .zero, wall: Date())
        try await enforcer.configureProfile(ControllerHarness.makeProfile())
        for name in ["en0", "en1"] {
            try await enforcer.setModifiers(PolicyModifiers(
                allowLAN: false, captiveWindow: window, consoleUID: 501,
                underlay: UnderlaySnapshot(
                    v4: 4, v6: nil, resolvers: [], interfaceNames: [name], interfaceV4Name: name,
                    interfaceAddresses: [name == "en0" ? "192.168.20.10" : "192.168.30.10"],
                ),
            ))
            try await enforcer.apply(.captiveWindow(expires: window.expiresAtWall))
        }
        let opened = await system.calls.count
        try await enforcer.apply(.error)
        let kills = await Set(system.calls.dropFirst(opened).filter { $0.contains("states") })
        #expect(kills == [["-i", "en1", "-F", "states"], Self.kill])
    }

    /// With the kill switch off, AllowedIPs that carry the whole internet as ranges block no more than 0.0.0.0/0 does while the
    /// tunnel is not up. A kill switch, and the connected state, keep every range in the block.
    @Test(arguments: [Self.halves, Self.withoutPrivate], [false, true])
    func `ranges that cover the internet are treated like the default route while connecting`(
        routes: [String], killSwitch: Bool,
    ) async throws {
        let system = PFScriptedSystem(journal: PFMemoryJournal()), enforcer = try make(system)
        var profile = try ControllerHarness.makeProfile(killSwitch: killSwitch)
        profile.peers[0].allowedIPs = try (routes + ["192.168.77.0/24"]).map(IPAddressRange.init)
        try await configure(enforcer, profile)
        for policy in [PacketFilterPolicy.connecting(resolvers: [], endpoints: []), .error] {
            try await enforcer.apply(policy)
            let table = await system.loaded.split(separator: "\n").first.map(String.init) ?? ""
            #expect(table.contains("192.168.77.0/24"))
            // The tunnel's DNS server stays blocked outside it, unless no route carries it: then it is asked outside.
            #expect(table.contains("10.77.0.1/32") == (routes == Self.halves), "\(table)")
            #expect(table.contains("128.0.0.0/") == killSwitch, "\(table)")
        }
        try await enforcer.apply(.connected(interfaceName: "utun7", endpoints: []))
        #expect(await system.loaded.split(separator: "\n").first?.contains("128.0.0.0/") == true)
    }

    @Test(arguments: [(false, false), (true, false), (false, true)])
    func `losing the network blocks everything only with a kill switch or Lockdown`(_ flags: (Bool, Bool)) async throws {
        let (killSwitch, lockdown) = flags
        let system = PFScriptedSystem(journal: PFMemoryJournal()), enforcer = try make(system)
        try await configure(enforcer, ControllerHarness.makeProfile(killSwitch: killSwitch), online: false, lockdown: lockdown)
        try await enforcer.apply(.error)
        let text = await system.loaded, blocks = killSwitch || lockdown
        #expect(text.hasSuffix(Self.blockAll) == blocks)
        #expect(await enforcer.blocksTraffic() == blocks)
        #expect(text.contains("block drop out quick proto udp from any to any port 53"))
    }

    /// pf counts every packet that reaches the canary's rule. Packets from before another program took the anchor out of the main
    /// ruleset must not stand in for this check's own canary.
    @Test(arguments: [false, true])
    func `ordinary traffic from before a check never proves its canary`(reapplies: Bool) async throws {
        let system = PFScriptedSystem(journal: PFMemoryJournal()), evaluated = Mutex(true)
        let enforcer = try make(system, canaryProbe: {
            if evaluated.withLock({ $0 }) { await system.probe() }
        })
        try await enforcer.apply(.lockdown)
        #expect(await enforcer.verification() == .blocked)
        await system.setCanary(40)
        try await enforcer.verifyEvaluation()
        #expect(await enforcer.verification() == .blocked)
        await system.setCanary(90)
        evaluated.withLock { $0 = false }
        await #expect(throws: (any Error).self) {
            if reapplies { try await enforcer.apply(.lockdown) } else { try await enforcer.verifyEvaluation() }
        }
        #expect(await enforcer.verification() == .unknown)
    }
}

/// `blocksTraffic` is what the status word `blocked` rests on, so it has to follow the rules that are really loaded.
private extension OutsideTrafficTests {
    @Test(arguments: [(false, false), (true, false), (false, true)])
    func `the enforcer says it blocks exactly when the loaded rules end in the final block`(_ flags: (Bool, Bool)) async throws {
        let (killSwitch, lockdown) = flags, blocks = killSwitch || lockdown
        let system = PFScriptedSystem(journal: PFMemoryJournal()), enforcer = try make(system)
        try await configure(enforcer, ControllerHarness.makeProfile(killSwitch: killSwitch), lockdown: lockdown)
        #expect(await enforcer.blocksTraffic() == false, "nothing is loaded yet")
        let phases: [(policy: PacketFilterPolicy, blocks: Bool)] = [
            (.connecting(resolvers: [], endpoints: []), blocks),
            (.connected(interfaceName: "utun7", endpoints: []), blocks),
            (.error, blocks),
            (.captiveWindow(expires: Date().addingTimeInterval(60)), blocks),
            (.lockdown, true),
            (.disconnecting, blocks),
            (.disconnected, false),
        ]
        for phase in phases {
            if lockdown, case .captiveWindow = phase.policy { continue } // Lockdown has no sign-in window.
            try await enforcer.apply(phase.policy)
            #expect(await system.loaded.hasSuffix(Self.blockAll) == phase.blocks, "\(phase.policy)")
            #expect(await enforcer.blocksTraffic() == phase.blocks, "\(phase.policy)")
        }
    }

    /// Taking the reference loads the fail-safe text, which blocks everything even for a tunnel without a kill switch.
    @Test
    func `the fail-safe load counts as blocking with the kill switch off, and only until the next policy`() async throws {
        let system = PFScriptedSystem(journal: PFMemoryJournal()), enforcer = try make(system)
        try await configure(enforcer, ControllerHarness.makeProfile(killSwitch: false))
        _ = try await enforcer.acquireToken(existing: nil)
        #expect(await system.loaded.hasSuffix(Self.blockAll))
        #expect(await enforcer.blocksTraffic())
        try await enforcer.apply(.error)
        #expect(await !system.loaded.isEmpty)
        #expect(await !system.loaded.hasSuffix(Self.blockAll))
        #expect(await enforcer.blocksTraffic() == false)
    }
}

private struct PacketFilterLifecycleTests {
    private func make(
        _ journal: PFMemoryJournal, _ recording: PFScriptedSystem, canaryProbe: (@Sendable () async throws -> Void)? = nil,
    ) throws -> PolicyEnforcer {
        try PolicyEnforcer(
            runner: PFCtl(system: recording),
            journal: journal,
            context: PFContext(underlay: PFInterface("en0"), consoleUID: 501), canaryProbe: canaryProbe,
        )
    }

    @Test
    func `restored token never enables a second reference`() async throws {
        let journal = PFMemoryJournal(token: "99")
        let recording = PFScriptedSystem(journal: journal)
        let enforcer = try make(journal, recording)
        try await enforcer.apply(.lockdown)
        #expect(await !recording.calls.contains(["-E"]))
        #expect(journal.readToken() == "99")
    }

    @Test
    func `disabled PF fails the check, whatever the counter held before`() async throws {
        let journal = PFMemoryJournal(), recording = PFScriptedSystem(journal: PFMemoryJournal())
        let enforcer = try make(journal, recording) { await recording.probe() }
        try await enforcer.apply(.lockdown)
        #expect(await enforcer.verificationStatus == .blocked)
        await recording.setCanary(9)
        await recording.setDisabled()
        await #expect(throws: DaemonFailure.pfVerification) { try await enforcer.verifyEvaluation() }
        #expect(await enforcer.verificationStatus == .unknown)
    }

    @Test
    func `release failure preserves the token and reports unknown`() async throws {
        let journal = PFMemoryJournal(), recording = PFScriptedSystem(journal: PFMemoryJournal())
        let enforcer = try make(journal, recording)
        try await enforcer.apply(.lockdown)
        await recording.setFailRelease()
        await #expect(throws: DaemonFailure.portSystem(code: 3)) { try await enforcer.apply(.disconnected) }
        #expect(journal.readToken() == "99")
        // M08-T19 R2: the release follows the empty load, so its failure makes the fail-closed path load the blocking text again.
        #expect(await enforcer.current() == .error)
        #expect(await !recording.loaded.isEmpty)
        #expect(await enforcer.verificationStatus == .unknown)
    }
}
