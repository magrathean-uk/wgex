// SPDX-License-Identifier: MIT
import Foundation
import Testing
import WGEXCore
@testable import WGEXDaemonCore
import WGEXDaemonCoreTesting
import WGEXDaemonProtocol
import WGEXEngineInterface

private struct StatisticsVerifier: ProtectionVerifying {
    func verify(_ expectation: ProtectionExpectation) async throws {
        _ = try await expectation.engine.statistics()
    }
}

/// Another program's rule ahead of WGEX's anchor changes what WGEX claims, never what it loads or lets go of (error 308): a
/// stop, a Deactivate and a recovery end exactly as without the rule; protection stays unknown, with the reason, until a run of
/// the main rule set check finds nothing.
@Suite(.timeLimit(.minutes(1)))
private struct KillSwitchEarlierRuleTests {
    private static let early = "pass in quick on lo1 all no state\n"
    private static let https = "pass out quick proto tcp to any port 443 flags S/SA keep state\n"

    private static func factory(_ system: EarlierRulePFSystem) -> @Sendable (DaemonJournal) throws -> any DaemonPolicyManaging {
        { journal in
            let runner = PFCtl(system: system)
            let enforcer = try PolicyEnforcer(
                runner: runner, journal: DaemonPFTokenJournal(journal: journal),
                context: PFContext(underlay: PFInterface("en0"), consoleUID: 501), canaryProbe: { await system.probe() },
            )
            return PolicyLivenessAdapter(policy: enforcer, runner: runner)
        }
    }

    /// The real enforcer is the policy port, so the engine check is the plain statistics read (as in the liveness tests).
    private static let ports: @Sendable (DaemonPorts) -> DaemonPorts = { base in
        DaemonPorts(
            engineFactory: base.engineFactory, routes: base.routes, dns: base.dns, policy: base.policy, resolver: base.resolver,
            device: base.device, verifier: StatisticsVerifier(), reality: base.reality, selfTest: base.selfTest,
        )
    }

    private static let underlay = UnderlaySnapshot(v4: 4, v6: nil, resolvers: [], interfaceNames: ["en0"])

    /// Five seconds with a live peer, then the tick (without a handshake the tunnel starts rotating its endpoint).
    private func tick(_ harness: ControllerHarness) async throws {
        harness.clock.advance(.seconds(5))
        let peer = try #require(harness.profile.peers.first?.publicKey)
        await harness.controller.consume(
            .handshakeCompleted(peer: peer, at: harness.clock.wallNow), generation: harness.controller.currentGeneration,
        )
        try await harness.controller.tick()
    }

    private func rig() async throws -> (ControllerHarness, EarlierRulePFSystem) {
        let system = EarlierRulePFSystem()
        let harness = try ControllerHarness(policyFactory: Self.factory(system), underlay: Self.underlay, portsTransform: Self.ports)
        await harness.ports.setInterfaceName("utun7")
        try await harness.install()
        _ = try await harness.start()
        return (harness, system)
    }

    private func expectReleased(_ harness: ControllerHarness, _ system: EarlierRulePFSystem) async {
        #expect(await harness.controller.status.phase == .idle)
        #expect(await system.text.isEmpty, "the anchor is empty")
        #expect(await system.reference == nil, "the reference is released")
        #expect(harness.journal.snapshot().pfToken == nil)
        #expect(await harness.controller.protectionFailureReason == nil)
    }

    // MARK: Teardown is never gated by the check

    @Test
    func `a stop with an earlier rule present ends idle, with an empty anchor and the reference released`() async throws {
        let (harness, system) = try await rig()
        await system.inject(Self.early)
        try await harness.controller.stop(profileID: harness.profile.id, connectionUID: ControllerHarness.uid)
        await expectReleased(harness, system)
        await harness.controller.cancelBackgroundWork()
    }

    @Test
    func `Deactivate from the failed state ends the same way with the rule present`() async throws {
        let (harness, system) = try await rig()
        await system.silenceCanary(true)
        await #expect(throws: (any Error).self) { try await harness.controller.networkChanged(trigger: .buildChanged) }
        await system.silenceCanary(false)
        await system.inject(Self.early)
        _ = try? await harness.controller.stop(profileID: harness.profile.id, connectionUID: ControllerHarness.uid)
        harness.clock.advance(.seconds(5)); try? await harness.controller.tick()
        await expectReleased(harness, system)
        await harness.controller.cancelBackgroundWork()
    }

    @Test
    func `recovery with a tunnel up loads its blocking rules and reports unknown with the reason, then a stop releases`() async throws {
        let (harness, system) = try await rig()
        await system.inject(Self.early)
        await harness.controller.cancelBackgroundWork()
        let replacement = try harness.replacementController(
            portsTransform: Self.ports,
            policyFactory: Self.factory(system),
            underlay: Self.underlay,
        )
        try await replacement.reconcileAtStartup()
        let loaded = await system.text
        #expect(loaded.contains("block drop"), "blocking rules are loaded")
        #expect(await replacement.status.protection == .unknown)
        #expect(await replacement.protectionFailureReason == PolicyDoubt.earlierPass.message)
        if case .failed = await replacement.status.phase { Issue.record("recovery failed instead of reporting unknown") }
        try await replacement.stop(profileID: harness.profile.id, connectionUID: ControllerHarness.uid)
        #expect(await replacement.status.phase == .idle)
        #expect(await system.text.isEmpty)
        #expect(await system.reference == nil)
        await replacement.cancelBackgroundWork()
    }

    // MARK: Sticky

    @Test
    func `the reason survives the liveness repair and every later tick until the rule is gone`() async throws {
        let (harness, system) = try await rig()
        await system.inject(Self.https)
        let controller = harness.controller
        func killSwitch() async throws -> Bool? {
            try await controller.publicationMeasurement(nextSequence: { 1 }).status.killSwitchActive
        }
        var detected = 0
        for tick in 1 ... 12 where detected == 0 {
            try await self.tick(harness)
            if await controller.protectionFailureReason == PolicyDoubt.earlierPass.message { detected = tick }
        }
        #expect(detected > 0 && detected <= 6, "the main rule set check runs every sixth verification: found at tick \(detected)")
        for tick in 0 ..< 12 {
            if tick == 3 {
                // An external disable makes the verification fail: the repair re-applies the policy and must not clear the reason.
                await system.disable()
            }
            try await self.tick(harness)
            #expect(await controller.status.protection == .unknown, "tick \(tick)")
            #expect(await controller.protectionFailureReason == PolicyDoubt.earlierPass.message, "tick \(tick)")
            #expect(try await killSwitch() == false, "tick \(tick)")
        }
        // The rule goes: the next run of the check clears the reason and the protection is measured again.
        await system.removeInjected()
        for _ in 0 ..< 6 {
            try await tick(harness)
        }
        #expect(await controller.protectionFailureReason == nil)
        #expect(await controller.status.protection == .protected)
        #expect(try await killSwitch() == true)
        await controller.cancelBackgroundWork()
    }

    // MARK: What the check sees

    private func enforcer(_ system: EarlierRulePFSystem) throws -> PolicyEnforcer {
        try PolicyEnforcer(
            runner: PFCtl(system: system), journal: PFMemoryJournal(),
            context: PFContext(underlay: PFInterface("en0"), consoleUID: 501), canaryProbe: { await system.probe() },
        )
    }

    private func claim(_ system: EarlierRulePFSystem) async throws -> (earlier: Bool, status: PFVerificationStatus) {
        let enforcer = try enforcer(system)
        try await enforcer.apply(.connected(interfaceName: "utun7", endpoints: []))
        return await (enforcer.earlierPassRule(), enforcer.verificationStatus)
    }

    @Test
    func `the empty anchor claims nothing, so it keeps no reason`() async throws {
        let system = EarlierRulePFSystem()
        await system.inject(Self.early)
        let enforcer = try enforcer(system)
        try await enforcer.apply(.lockdown)
        #expect(await enforcer.earlierPassRule())
        try await enforcer.apply(.disconnected)
        #expect(await !enforcer.earlierPassRule())
        #expect(await system.text.isEmpty)
    }

    @Test
    func `an anchor called before the system's, with a pass rule inside, is an earlier rule`() async throws {
        let system = EarlierRulePFSystem()
        await system.inject("anchor \"lab\" all\n")
        await system.setAnchor("lab", rules: Self.https)
        let result = try await claim(system)
        #expect(result.earlier && result.status == .unknown)
    }

    @Test
    func `a nat pass, rdr pass or binat pass rule of the main translation rules is an earlier rule`() async throws {
        for rule in [
            "nat pass on en0 inet from 10.0.0.0/8 to any -> (en0)\n",
            "rdr pass on en0 inet proto tcp to port 80 -> 10.0.0.2\n",
            "binat pass on en0 from 10.0.0.2 to any -> 192.0.2.9\n",
        ] {
            let system = EarlierRulePFSystem()
            await system.setTranslation(rule)
            let result = try await claim(system)
            #expect(result.earlier && result.status == .unknown, "\(rule)")
        }
    }

    @Test
    func `the system's own anchors never make protection unknown, and their rules are not read`() async throws {
        let system = EarlierRulePFSystem()
        await system.inject("anchor \"com.apple/200.AirDrop\" quick all\nanchor \"com.apple.internet-sharing\" all\n")
        await system.setAnchor("com.apple.internet-sharing", rules: "pass quick all\n")
        let result = try await claim(system)
        #expect(!result.earlier && result.status == .protected)
        #expect(await system.anchorsRead.isEmpty)
    }

    @Test
    func `an anchor with no pass or quick rule is harmless`() async throws {
        let system = EarlierRulePFSystem()
        await system.inject("anchor \"lab\" all\n")
        await system.setAnchor("lab", rules: "block drop out proto tcp to any port 25\n")
        let result = try await claim(system)
        #expect(!result.earlier && result.status == .protected)
    }

    @Test
    func `the walk reads at most three levels and sixteen anchors, then stops without an error`() async throws {
        // A chain four levels deep with the pass at the fourth level is not seen; nor is a pass behind the sixteenth read.
        let deep = EarlierRulePFSystem()
        await deep.inject("anchor \"a\" all\n")
        await deep.setAnchor("a", rules: "anchor \"b\" all\n")
        await deep.setAnchor("a/b", rules: "anchor \"c\" all\n")
        await deep.setAnchor("a/b/c", rules: "anchor \"d\" all\n")
        await deep.setAnchor("a/b/c/d", rules: Self.https)
        let first = try await claim(deep)
        #expect(!first.earlier)
        #expect(await deep.anchorsRead == ["a", "a/b", "a/b/c"])

        // The wildcard's listing is one of the sixteen reads, which leaves fifteen for its children.
        let names = (0 ..< 20).map { "w/c\(String(format: "%02d", $0))" }
        for (passing, seen) in [(14, true), (15, false)] {
            let wide = EarlierRulePFSystem()
            await wide.inject("anchor \"w/*\" all\n")
            await wide.setAnchor("w", rules: "", children: names)
            for name in names {
                await wide.setAnchor(name, rules: name == names[passing] ? Self.https : "")
            }
            let second = try await claim(wide)
            #expect(second.earlier == seen && second.status == (seen ? .unknown : .protected))
            #expect(await wide.anchorsListed == ["w"])
            #expect(await wide.anchorsRead == Array(names.prefix(15)))
        }
    }
}
