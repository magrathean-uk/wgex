// SPDX-License-Identifier: MIT

import Foundation
import Testing
import WGEXCore
@testable import WGEXDaemonCore
import WGEXDaemonProtocol

/// The global Lockdown over a tunnel whose own kill switch is off: every ruleset the controller loads for it must still end in
/// the final block. Scripted pfctl only; nothing is loaded into pf.
@Suite(.timeLimit(.minutes(1)))
private struct LockdownRulesTests {
    private static func turnLockdownOn(_ harness: ControllerHarness) async throws {
        var settings = MacGlobalSettings.defaults; settings.lockdown = true
        try await harness.controller.setGlobalSettings(settings, connectionUID: ControllerHarness.uid)
    }

    /// Without Lockdown the same start loads rules without a final block, so the block below comes from Lockdown alone.
    @Test(arguments: [true, false])
    func `the connecting and connected rules end in the final block only under Lockdown`(lockdown: Bool) async throws {
        let system = PFNATSystem()
        let harness = try ControllerHarness(
            policyFactory: { journal in
                try PolicyEnforcer(
                    runner: PFCtl(system: system), journal: DaemonPFTokenJournal(journal: journal),
                    context: PFContext(underlay: PFInterface("en0"), consoleUID: 501),
                    canaryProbe: { @Sendable in await system.probe() },
                )
            },
            underlay: PortNATFixture.underlay(),
            portsTransform: { ports in
                DaemonPorts(
                    engineFactory: ports.engineFactory, routes: ports.routes, dns: ports.dns, policy: ports.policy,
                    resolver: ports.resolver, device: ports.device, verifier: PortNATStopTests.EngineVerifier(),
                    reality: ports.reality, selfTest: UnavailableSelfTestProbes(),
                )
            },
            killSwitch: false,
        )
        await harness.ports.setInterfaceName("utun4")
        try await harness.install()
        if lockdown {
            try await Self.turnLockdownOn(harness)
        }
        let before = await system.calls.count
        _ = try await harness.start()
        let calls = await system.calls, anchors = await system.anchorAfter
        let texts = zip(calls, anchors).dropFirst(before).filter { $0.0 == PortNATFixture.commit }.map(\.1)
        // Taking the pf reference loads the fail-safe text first, which blocks everything with or without Lockdown.
        #expect(texts.first?.hasSuffix(PFNATSystem.finalDrop + "\n") == true)
        let loaded = texts.dropFirst()
        let connecting = loaded.filter { !$0.contains("on utun4") }, connected = loaded.filter { $0.contains("on utun4") }
        #expect(!connecting.isEmpty && !connected.isEmpty)
        for text in connecting + connected {
            #expect(text.hasSuffix(PFNATSystem.finalDrop + "\n") == lockdown, "\(text)")
        }
        await harness.controller.cancelBackgroundWork()
    }

    /// Both places that hand modifiers to the policy port: the token acquisition and every applied policy.
    @Test
    func `every modifier the controller hands over carries Lockdown while it is on`() async throws {
        let harness = try ControllerHarness(killSwitch: false)
        try await harness.install()
        let before = await harness.ports.modifiers.count
        try await Self.turnLockdownOn(harness)
        _ = try await harness.start()
        let modifiers = await harness.ports.modifiers.dropFirst(before)
        #expect(!modifiers.isEmpty)
        #expect(modifiers.allSatisfy { $0.lockdown })
        await harness.controller.cancelBackgroundWork()
    }
}
