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

/// How this Mac's packet filter can stop evaluating WGEX's rules without WGEX.
private enum LostFilter: CaseIterable {
    case anchorMissing, disabled

    func happen(_ system: EarlierRulePFSystem) async {
        switch self {
        case .anchorMissing: await system.callStockAnchor(false)
        case .disabled: await system.disable()
        }
    }
}

/// A packet filter that does not evaluate WGEX's rules has nothing to hold: a stop and a Deactivate still end disconnected, with
/// the reference released, and until a clean check nothing is claimed and the status says why.
@Suite(.timeLimit(.minutes(1)))
private struct KillSwitchFilterLostTests {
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

    @Test(arguments: LostFilter.allCases)
    private func `a stop ends idle when the packet filter does not evaluate the rules`(lost: LostFilter) async throws {
        let (harness, system) = try await rig()
        await lost.happen(system)
        try await harness.controller.stop(profileID: harness.profile.id, connectionUID: ControllerHarness.uid)
        await expectReleased(harness, system)
        await harness.controller.cancelBackgroundWork()
    }

    @Test
    func `a missing anchor is named, blocks nothing it cannot block, and clears with a clean check`() async throws {
        let (harness, system) = try await rig()
        let controller = harness.controller
        await system.callStockAnchor(false)
        try? await tick(harness)
        #expect(await controller.protectionFailureReason == PolicyDoubt.notEvaluated.message)
        #expect(await controller.status.protection == .unknown)
        #expect(try await controller.publicationMeasurement(nextSequence: { 1 }).status.killSwitchActive == false)
        try? await tick(harness)
        #expect(await controller.protectionFailureReason == PolicyDoubt.notEvaluated.message)
        await system.callStockAnchor(true)
        for _ in 0 ..< 12 {
            try? await tick(harness)
        }
        #expect(await controller.protectionFailureReason == nil)
        try await controller.stop(profileID: harness.profile.id, connectionUID: ControllerHarness.uid)
        await expectReleased(harness, system)
        await controller.cancelBackgroundWork()
    }

    @Test
    func `recovery without the anchor reports unknown with the reason, and a stop then releases`() async throws {
        let (harness, system) = try await rig()
        await system.callStockAnchor(false)
        await harness.controller.cancelBackgroundWork()
        let replacement = try harness.replacementController(
            portsTransform: Self.ports, policyFactory: Self.factory(system), underlay: Self.underlay,
        )
        // The tunnel that was up cannot be brought back under a claim, so its start is refused; the rules are loaded.
        _ = try? await replacement.reconcileAtStartup()
        #expect(await system.text.contains("block drop"), "blocking rules are loaded")
        #expect(await replacement.status.protection == .unknown)
        #expect(await replacement.protectionFailureReason == PolicyDoubt.notEvaluated.message)
        try await replacement.stop(profileID: harness.profile.id, connectionUID: ControllerHarness.uid)
        #expect(await replacement.status.phase == .idle)
        #expect(await system.text.isEmpty)
        #expect(await system.reference == nil)
        await replacement.cancelBackgroundWork()
    }

    /// A start would claim protection that nothing enforces, so it is still refused.
    @Test
    func `a start without the anchor is refused with the reason`() async throws {
        let system = EarlierRulePFSystem()
        await system.callStockAnchor(false)
        let harness = try ControllerHarness(policyFactory: Self.factory(system), underlay: Self.underlay, portsTransform: Self.ports)
        await harness.ports.setInterfaceName("utun7")
        try await harness.install()
        await #expect(throws: (any Error).self) { _ = try await harness.start() }
        #expect(await harness.controller.protectionFailureReason == PolicyDoubt.notEvaluated.message)
        #expect(await ![ProtectionState.protected, .blocked].contains(harness.controller.status.protection))
        try await harness.controller.stop(profileID: harness.profile.id, connectionUID: ControllerHarness.uid)
        #expect(await system.text.isEmpty)
        #expect(await system.reference == nil)
        await harness.controller.cancelBackgroundWork()
    }

    /// While a start waits for its keys, the blocking load is all that was measured: what it found is said, not a kill switch.
    @Test
    func `a start that is still waiting says that nothing enforces its rules`() async throws {
        let system = EarlierRulePFSystem(), gate = StepGate(point: .validateSecrets)
        await system.callStockAnchor(false)
        let harness = try ControllerHarness(
            gate: gate, policyFactory: Self.factory(system), underlay: Self.underlay, portsTransform: Self.ports,
        )
        try await harness.install()
        let start = Task { try await harness.start() }
        await gate.wait()
        #expect(await harness.controller.protectionFailureReason == PolicyDoubt.notEvaluated.message)
        #expect(await harness.controller.status.protection == .unknown)
        #expect(try await harness.controller.publicationMeasurement(nextSequence: { 1 }).status.killSwitchActive == false)
        await gate.release()
        await #expect(throws: (any Error).self) { try await start.value }
        await harness.controller.cancelBackgroundWork()
    }

    @Test
    func `the diagnostics name the rule ahead of WGEX and an anchor that is gone`() async {
        let system = EarlierRulePFSystem()
        func report() async -> String {
            await PFEarlierRules.collect { try await system.run(arguments: $0, input: Data(), deadline: 1) }
        }
        #expect(await report().contains("nothing passes"))
        await system.inject("anchor \"lab\" all\npass out quick on en0 all\n")
        #expect(await report().contains("passes: main rule set: pass out quick on en0 all"))
        await system.callStockAnchor(false)
        #expect(await report().contains("no longer calls com.apple/*"))
    }
}
