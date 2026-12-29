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

/// A controller whose policy port is the real enforcer over an `EarlierRulePFSystem`, for the earlier-rule and lost-filter
/// suites. A replacement controller shares the scripted system and passes its reopened journal to `factory`.
enum EarlierRuleController {
    static func factory(_ system: EarlierRulePFSystem) -> @Sendable (DaemonJournal) throws -> any DaemonPolicyManaging {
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
    static let ports: @Sendable (DaemonPorts) -> DaemonPorts = { base in
        DaemonPorts(
            engineFactory: base.engineFactory, routes: base.routes, dns: base.dns, policy: base.policy, resolver: base.resolver,
            device: base.device, verifier: StatisticsVerifier(), reality: base.reality, selfTest: base.selfTest,
        )
    }

    static let underlay = UnderlaySnapshot(v4: 4, v6: nil, resolvers: [], interfaceNames: ["en0"])

    /// Five seconds with a live peer, then the tick (without a handshake the tunnel starts rotating its endpoint).
    static func tick(_ harness: ControllerHarness) async throws {
        harness.clock.advance(.seconds(5))
        let peer = try #require(harness.profile.peers.first?.publicKey)
        await harness.controller.consume(
            .handshakeCompleted(peer: peer, at: harness.clock.wallNow), generation: harness.controller.currentGeneration,
        )
        try await harness.controller.tick()
    }

    static func rig() async throws -> (ControllerHarness, EarlierRulePFSystem) {
        let system = EarlierRulePFSystem()
        let harness = try ControllerHarness(policyFactory: factory(system), underlay: underlay, portsTransform: ports)
        await harness.ports.setInterfaceName("utun7")
        try await harness.install()
        _ = try await harness.start()
        return (harness, system)
    }

    static func expectReleased(_ harness: ControllerHarness, _ system: EarlierRulePFSystem) async {
        #expect(await harness.controller.status.phase == .idle)
        #expect(await system.text.isEmpty, "the anchor is empty")
        #expect(await system.reference == nil, "the reference is released")
        #expect(harness.journal.snapshot().pfToken == nil)
        #expect(await harness.controller.protectionFailureReason == nil)
    }
}
