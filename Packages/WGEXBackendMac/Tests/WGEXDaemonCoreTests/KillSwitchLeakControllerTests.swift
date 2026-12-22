// SPDX-License-Identifier: MIT

import Foundation
import Testing
import WGEXCore
@testable import WGEXDaemonCore
import WGEXDaemonCoreTesting
import WGEXDaemonProtocol

/// The controller side of the Mac kill switch audit: no sign-in window under Lockdown, a measured "kill switch on", a
/// blocking rule set before a start waits for anything, and no empty rule set while switching tunnels.
private struct KillSwitchLeakControllerTests {
    private func rig(killSwitch: Bool = true, alwaysOn: Bool = false) async throws -> ControllerHarness {
        let harness = try ControllerHarness()
        var profile = harness.profile
        profile.protection.killSwitch = killSwitch
        profile.protection.alwaysOnLockdown = alwaysOn
        _ = try await harness.registry.installProfile(profile, expectedRevision: nil, connectionUID: ControllerHarness.uid)
        return harness
    }

    private func lockdown(_ on: Bool, _ harness: ControllerHarness) async throws {
        var settings = MacGlobalSettings.defaults; settings.lockdown = on
        try await harness.controller.setGlobalSettings(settings)
    }

    private func isWindow(_ policy: PacketFilterPolicy) -> Bool {
        if case .captiveWindow = policy { return true }
        return false
    }

    @Test(arguments: [false, true])
    func `a sign-in window is refused under Lockdown, global or the tunnel's own`(alwaysOn: Bool) async throws {
        let rig = try await rig(alwaysOn: alwaysOn)
        if !alwaysOn {
            try await lockdown(true, rig)
        }
        _ = try await rig.start()
        for extend in [false, true] {
            await #expect(throws: DaemonFailure(code: .captiveLockdown)) {
                try await rig.controller.openCaptiveWindow(seconds: 30, connectionUID: ControllerHarness.uid, extendOnly: extend)
            }
        }
        #expect(rig.journal.snapshot().captiveWindow == nil)
        #expect(await !isWindow(rig.ports.policy))
        await rig.controller.cancelBackgroundWork()
    }

    @Test
    func `turning Lockdown on closes an open sign-in window at once`() async throws {
        let rig = try await rig()
        _ = try await rig.start()
        try await rig.controller.openCaptiveWindow(seconds: 60, connectionUID: ControllerHarness.uid)
        #expect(rig.journal.snapshot().captiveWindow != nil)
        #expect(await isWindow(rig.ports.policy))
        try await lockdown(true, rig)
        #expect(rig.journal.snapshot().captiveWindow == nil)
        #expect(await !isWindow(rig.ports.policy))
        await rig.controller.cancelBackgroundWork()
    }

    @Test
    func `the kill switch reads on only while the blocking rules are verified in force`() async throws {
        let rig = try await rig()
        _ = try await rig.start()
        func reported() async throws -> Bool? {
            try await rig.controller.publicationMeasurement(nextSequence: { 1 }).status.killSwitchActive
        }
        #expect(try await reported() == true)
        try await rig.controller.openCaptiveWindow(seconds: 60, connectionUID: ControllerHarness.uid)
        #expect(try await reported() == false, "an open sign-in window is not a kill switch in force")
        try await rig.controller.closeCaptiveWindow()
        #expect(try await reported() == true)
        await rig.controller.cancelBackgroundWork()
    }

    @Test(arguments: [false, true])
    func `a shutdown with Lockdown on leaves the Lockdown rules when no tunnel is intended, never the tunnel's rules`(
        intent: Bool,
    ) async throws {
        let rig = try await rig()
        try await lockdown(true, rig)
        if intent {
            _ = try await rig.start()
        }
        let before = rig.trace.calls.count
        try await rig.controller.shutdownCleanly()
        let calls = Array(rig.trace.calls.dropFirst(before))
        #expect(calls.contains(intent ? "pf.error" : "pf.lockdown"))
        #expect(!calls.contains(intent ? "pf.lockdown" : "pf.error"))
        #expect(!calls.contains("pf.release"))
    }

    @Test(arguments: [true, false])
    func `a start with the kill switch on loads a blocking rule set before it creates anything`(killSwitch: Bool) async throws {
        let rig = try await rig(killSwitch: killSwitch)
        _ = try await rig.start()
        let calls = rig.trace.calls
        let create = try #require(calls.firstIndex(of: "engine.create"))
        let blocking = calls.firstIndex(of: "pf.error")
        if killSwitch {
            #expect(try #require(blocking) < create)
        } else {
            #expect(try blocking == nil || #require(blocking) > create, "a tunnel without a kill switch is not blocked while it starts")
        }
        await rig.controller.cancelBackgroundWork()
    }
}

/// Switching from a tunnel whose kill switch is in force to another has no moment with an empty rule set.
private struct KillSwitchSwitchTests {
    private func rig(secondKillSwitch: Bool) async throws -> (CompositionFixture, TunnelProfile) {
        let fixture = try CompositionFixture(harness: ControllerHarness())
        try await fixture.connect()
        _ = try await fixture.installAndStart()
        var second = try ControllerHarness.makeProfile(killSwitch: secondKillSwitch)
        second.name = "Second"
        second.interface.addresses = try [IPAddressRange("10.78.0.2/32")]
        second.peers[0].endpoint = try Endpoint("other.example.test:51820")
        _ = try await fixture.harness.registry.installProfile(second, expectedRevision: nil, connectionUID: ControllerHarness.uid)
        return (fixture, second)
    }

    /// Waits (in real time, up to two seconds) for the deadline task the fake clock woke to leave the idle phase.
    private func settle(_ fixture: CompositionFixture) async {
        for _ in 0 ..< 200 {
            if await fixture.harness.controller.status.phase != .idle { return }
            try? await Task.sleep(for: .milliseconds(10))
        }
    }

    @Test
    func `a switch hands the intent over and keeps blocking until the new tunnel starts`() async throws {
        let (fixture, second) = try await rig(secondKillSwitch: true)
        let before = fixture.harness.trace.calls.count
        #expect(try await fixture.call(.stop(profileID: fixture.harness.profile.id, reason: .userRequested), switchingTo: second.id) == .ok)
        let calls = Array(fixture.harness.trace.calls.dropFirst(before))
        #expect(!calls.contains("pf.release") && !calls.contains("pf.disconnected"), "no empty rule set: \(calls)")
        #expect(fixture.harness.journal.snapshot().intent?.profileID == second.id)
        #expect(await fixture.harness.controller.status.protection == .blocked)
        await fixture.harness.controller.cancelBackgroundWork()
    }

    @Test(arguments: [true, false])
    func `a new tunnel that does not start within 30 seconds is in its ordinary failed state`(killSwitch: Bool) async throws {
        let (fixture, second) = try await rig(secondKillSwitch: killSwitch)
        #expect(try await fixture.call(.stop(profileID: fixture.harness.profile.id, reason: .userRequested), switchingTo: second.id) == .ok)
        fixture.harness.clock.advance(.seconds(31))
        await settle(fixture)
        let status = await fixture.harness.controller.status
        guard case .failed = status.phase else {
            Issue.record("expected the failed state, got \(status.phase)")
            return
        }
        // Blocked when the new tunnel's kill switch is on, released when it is off.
        #expect(status.protection == (killSwitch ? .blocked : .unprotected))
        await fixture.harness.controller.cancelBackgroundWork()
    }

    @Test
    func `a stop that names no other tunnel is an ordinary stop`() async throws {
        let (fixture, _) = try await rig(secondKillSwitch: true)
        #expect(try await fixture.call(.stop(profileID: fixture.harness.profile.id, reason: .userRequested)) == .ok)
        #expect(fixture.harness.journal.snapshot().intent == nil)
        await fixture.harness.controller.cancelBackgroundWork()
    }
}
