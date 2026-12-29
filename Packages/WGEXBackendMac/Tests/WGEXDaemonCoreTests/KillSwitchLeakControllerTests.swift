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
    private func rig(
        killSwitch: Bool = true, alwaysOn: Bool = false, secureInstall: any SecureInstallChecking = VerifiedSecureInstall(),
        ports: [PortExclusion] = [],
    ) async throws -> ControllerHarness {
        let harness = try ControllerHarness(secureInstall: secureInstall)
        var profile = harness.profile
        profile.protection.killSwitch = killSwitch
        profile.protection.alwaysOnLockdown = alwaysOn
        profile.exclusions.ports = ports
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
        let opened = rig.trace.calls.count
        try await lockdown(true, rig)
        let calls = rig.trace.calls.dropFirst(opened)
        #expect(calls.contains("routes.install") && calls.contains("dns.apply"), "the tunnel gets its routes and DNS back")
        #expect(rig.journal.snapshot().captiveWindow == nil)
        #expect(await !isWindow(rig.ports.policy))
        await rig.controller.cancelBackgroundWork()
    }

    /// The tunnel cannot come back behind the sign-in page: Lockdown is in force all the same, with the window's passes gone.
    @Test
    func `Lockdown is saved even when the window's close cannot bring the tunnel back`() async throws {
        let rig = try await rig(killSwitch: false)
        _ = try await rig.start()
        try await rig.controller.openCaptiveWindow(seconds: 60, connectionUID: ControllerHarness.uid)
        rig.trace.fail(at: "routes.install", repeating: true)
        try await lockdown(true, rig)
        #expect(await rig.controller.settings.lockdown)
        #expect(rig.journal.snapshot().settings.lockdown)
        #expect(await !isWindow(rig.ports.policy))
        #expect(await rig.ports.modifiers.last?.lockdown == true)
        rig.trace.fail(at: nil)
        await rig.controller.cancelBackgroundWork()
    }

    /// Every check of an open window that meets another program's earlier rule records the doubt again: the window's countdown
    /// and its end stay in reach, and nothing is claimed.
    @Test
    func `a doubt hides no open sign-in window, and claims nothing`() async throws {
        let rig = try await rig()
        _ = try await rig.start()
        try await rig.controller.openCaptiveWindow(seconds: 60, connectionUID: ControllerHarness.uid)
        let expires = try #require(rig.journal.snapshot().captiveWindow?.expiresAtWall)
        for _ in 0 ..< 2 {
            rig.clock.advance(.seconds(25))
            await rig.controller.recordDoubt(.earlierPass)
            let status = await rig.controller.status
            #expect(status.protection == .captiveWindow(expires: expires))
            #expect(status.verifiedAt == rig.clock.wallNow, "the window's rules were measured, so the report is not an old one")
        }
        #expect(try await rig.controller.publicationMeasurement(nextSequence: { 1 }).status.killSwitchActive == false)
        try await rig.controller.closeCaptiveWindow()
        await rig.controller.recordDoubt(.earlierPass)
        #expect(await rig.controller.status.protection == .unknown)
        await rig.controller.cancelBackgroundWork()
    }

    /// Only a pass that other programs can use, and that nothing else cleans up after, counts as "the rules got stricter".
    @Test
    func `the service's own passes and resolver passes do not end other connections`() {
        let kept = "pass out quick on en0 inet6 all flags S/SA keep state (if-bound)"
        let passes = PolicyEnforcer.statefulPasses([
            kept,
            "pass out quick on en0 inet proto udp from any to 198.51.100.8 port 51820 user 0 keep state (if-bound)",
            "pass out quick on en0 inet proto udp from any to 192.168.20.53 port 53 keep state (if-bound)",
            "pass out quick on en0 inet proto tcp from any to 192.168.20.53 port 853 flags S/SA keep state (if-bound)",
            "pass out quick on utun7 inet proto udp from any to 10.77.0.1 port 53 keep state",
        ].map { $0 + "\n" }.joined())
        #expect(passes == PolicyEnforcer.statefulPasses(kept + "\n") && passes.count == 1)
        let window = "pass out quick on en0 inet proto udp from any to 192.168.20.1 port 53 user 501 keep state (if-bound)\n"
        #expect(PolicyEnforcer.statefulPasses(window).count == 1, "the sign-in window's lookups end with it")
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
        // A recorded policy failure, and a protection that is not measured as blocked or protected, are no kill switch in force.
        await rig.controller.setPolicyFailure(DaemonFailure.pfVerification)
        #expect(try await reported() == false, "a recorded failure")
        await rig.controller.clearPolicyFailure()
        #expect(try await reported() == true)
        await rig.controller.transition(.active(rig.controller.currentGeneration), protection: .unknown)
        #expect(try await reported() == false, "an unknown protection")
        await rig.controller.cancelBackgroundWork()
    }

    /// An open that passed its Lockdown check before a Lockdown commit refuses inside the serial slot: nothing is withdrawn.
    @Test
    func `a sign-in window that waited for a Lockdown commit is refused and withdraws nothing`() async throws {
        let hold = StatusHold()
        let rig = try await rig(secureInstall: HoldingSecureInstall(hold: hold))
        _ = try await rig.start()
        await hold.arm()
        let opening = Task {
            try await rig.controller.openCaptiveWindow(seconds: 30, connectionUID: ControllerHarness.uid)
        }
        await hold.waitUntilParked() // The open has passed its first Lockdown check.
        try await lockdown(true, rig)
        let before = rig.trace.calls.count
        await hold.release()
        await #expect(throws: DaemonFailure(code: .captiveLockdown)) { try await opening.value }
        let calls = Array(rig.trace.calls.dropFirst(before))
        #expect(!calls.contains("dns.remove") && !calls.contains("routes.remove"), "the tunnel keeps its DNS and routes: \(calls)")
        #expect(rig.journal.snapshot().captiveWindow == nil)
        #expect(await !isWindow(rig.ports.policy))
        await rig.controller.cancelBackgroundWork()
    }

    /// The list of interface addresses is recorded for the kill by source; by itself it is no path change, so a listed
    /// port's connections are not reset by a rule set reload when an IPv6 temporary address comes and goes.
    @Test
    func `a change of the interface addresses alone reloads nothing, with a listed port too`() async throws {
        let rig = try await rig(ports: [PortExclusion("6881")])
        _ = try await rig.start()
        let before = rig.trace.calls.count
        let base = ControllerHarness.underlay
        let renewed = UnderlaySnapshot(
            v4: 4, v6: 6, resolvers: base.resolvers, interfaceNames: base.interfaceNames, interfaceAddresses: ["2001:db8:64::99"],
        )
        try await rig.controller.networkChanged(trigger: .configuration, underlay: UnderlayEvent(snapshot: renewed, satisfied: true))
        let calls = Array(rig.trace.calls.dropFirst(before))
        #expect(calls.allSatisfy { !$0.hasPrefix("pf.") && !$0.hasPrefix("engine.") }, "\(calls)")
        #expect(await rig.controller.underlay.interfaceAddresses == ["2001:db8:64::99"], "recorded for the kill by source")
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

/// Holds the first secure-install read after `arm()` until `release()`, so a test can run another operation in between.
private actor StatusHold {
    private var armed = false, arrived = false
    private var parked: CheckedContinuation<Void, Never>?
    private var watcher: CheckedContinuation<Void, Never>?
    func arm() {
        armed = true
    }

    func enter() async {
        guard armed else { return }
        armed = false; arrived = true
        watcher?.resume(); watcher = nil
        await withCheckedContinuation { parked = $0 }
    }

    func waitUntilParked() async {
        if arrived { return }
        await withCheckedContinuation { watcher = $0 }
    }

    func release() {
        parked?.resume(); parked = nil
    }
}

private struct HoldingSecureInstall: SecureInstallChecking {
    let hold: StatusHold
    func status() async -> SecureInstallReport {
        await hold.enter()
        return VerifiedSecureInstall().status()
    }

    func perform() async -> SecureInstallReport {
        VerifiedSecureInstall().status()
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
        let clock = fixture.harness.clock
        // The deadline registers on a task of its own, and counts from then.
        try await waitForCondition { clock.pendingSleeps.contains(.seconds(30)) }
        clock.advance(.seconds(29))
        #expect(clock.pendingSleeps.contains(.seconds(1)))
        #expect(fixture.harness.journal.snapshot().intent?.profileID == second.id)
        #expect(await fixture.harness.controller.status.phase == .idle)
        #expect(await fixture.harness.controller.status.protection == .blocked)
        clock.advance(.seconds(1))
        try await waitForCondition {
            guard case .failed = await fixture.harness.controller.status.phase else { return false }
            return true
        }
        let status = await fixture.harness.controller.status
        guard case .failed = status.phase else {
            Issue.record("expected the failed state, got \(status.phase)")
            return
        }
        // Blocked when the new tunnel's kill switch is on, released when it is off.
        #expect(status.protection == (killSwitch ? .blocked : .unprotected))
        await fixture.harness.controller.cancelBackgroundWork()
    }

    /// The hand-over only keeps blocking when the old tunnel's kill switch blocks and the target is the same owner's: in every
    /// other case the stop is an ordinary stop, with the empty rule set and the reference released.
    @Test(arguments: [false, true])
    func `a switch from a tunnel without a kill switch, or to another owner's tunnel, is an ordinary stop`(otherOwner: Bool) async throws {
        let fixture = try CompositionFixture(harness: ControllerHarness(killSwitch: otherOwner))
        try await fixture.connect()
        _ = try await fixture.installAndStart()
        var second = try ControllerHarness.makeProfile()
        second.name = "Second"
        second.interface.addresses = try [IPAddressRange("10.78.0.2/32")]
        second.peers[0].endpoint = try Endpoint("other.example.test:51820")
        let owner = otherOwner ? ControllerHarness.uid + 1 : ControllerHarness.uid
        _ = try await fixture.harness.registry.installProfile(second, expectedRevision: nil, connectionUID: owner)
        let before = fixture.harness.trace.calls.count
        #expect(try await fixture.call(.stop(profileID: fixture.harness.profile.id, reason: .userRequested), switchingTo: second.id) == .ok)
        let calls = Array(fixture.harness.trace.calls.dropFirst(before))
        #expect(calls.contains("pf.disconnected") && calls.contains("pf.release"), "an ordinary stop: \(calls)")
        #expect(fixture.harness.journal.snapshot().intent == nil)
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
