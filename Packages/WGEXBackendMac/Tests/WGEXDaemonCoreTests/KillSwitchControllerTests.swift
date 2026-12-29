// SPDX-License-Identifier: MIT

import Foundation
import Testing
import WGEXCore
@testable import WGEXDaemonCore
import WGEXDaemonCoreTesting
import WGEXDaemonProtocol

/// The controller side of the 20 Dec 2026 owner decisions: honest protection words, always-on lockdown, 2-minute sign-in.
private struct KillSwitchControllerTests {
    private func harness(_ edit: (inout TunnelProfile) -> Void) async throws -> ControllerHarness {
        let harness = try ControllerHarness()
        var profile = harness.profile
        edit(&profile)
        _ = try await harness.registry.installProfile(profile, expectedRevision: nil, connectionUID: 501)
        return harness
    }

    @Test
    func `a failure state is called blocked only when the packet filter blocks`() async throws {
        let off = try await harness { $0.protection.killSwitch = false }
        _ = try await off.start()
        await off.controller.transition(.reasserting(off.controller.generation, reason: .pathChanged), protection: .blocked)
        #expect(await off.controller.status.protection == .unprotected)
        #expect(await off.controller.policyBlocksTraffic == false)
        await off.controller.cancelBackgroundWork()

        let on = try await harness { $0.protection.killSwitch = true }
        _ = try await on.start()
        await on.controller.transition(.reasserting(on.controller.generation, reason: .pathChanged), protection: .blocked)
        #expect(await on.controller.status.protection == .blocked)
        #expect(await on.controller.policyBlocksTraffic)
        await on.controller.cancelBackgroundWork()
    }

    /// A service that goes away, for good or for an update that macOS has to allow first, leaves no block behind that nobody can
    /// remove; a kill switch keeps its block.
    @Test(arguments: [false, true], [false, true])
    func `an orderly termination keeps the block only with the kill switch on`(killSwitch: Bool, update: Bool) async throws {
        let rig = try await harness { $0.protection.killSwitch = killSwitch }
        _ = try await rig.start()
        await rig.controller.cancelBackgroundWork()
        if update { try await rig.controller.prepareForUpdate() } else { try await rig.controller.shutdownCleanly() }
        #expect(await rig.ports.policy == (killSwitch ? .error : .disconnecting))
        #expect(rig.journal.snapshot().intent != nil)
        #expect(rig.journal.snapshot().pfToken != nil)
    }

    /// Lead decision on worker note 7: a kill-switch-off tunnel that has failed for good (secrets missing, nothing retries)
    /// renders as disconnected, no blocks. A kill switch keeps blocking there, and a tunnel still reconnecting keeps the
    /// failure text either way.
    @Test(arguments: [false, true])
    func `a terminal failed state with the kill switch off stops blocking, with it on keeps blocking`(killSwitch: Bool) async throws {
        let rig = try await harness { $0.protection.killSwitch = killSwitch }
        _ = try await rig.start()
        try await rig.store.deleteBundle(profileID: rig.profile.id)
        await rig.controller.cancelBackgroundWork()
        let replacement = try rig.replacementController()
        try await replacement.reconcileAtStartup()
        if killSwitch {
            #expect(await replacement.status.phase == .failed(.secretsUnavailable, blockedByPolicy: true, needsSecrets: true))
            #expect(await rig.ports.policy == .error)
            #expect(await replacement.status.protection == .blocked)
        } else {
            #expect(await replacement.status.phase == .failed(.secretsUnavailable, blockedByPolicy: false, needsSecrets: true))
            #expect(await replacement.status.protection == .unprotected)
            #expect(await rig.ports.policy == .disconnecting)
            #expect(await rig.ports.blocksTraffic() == false)
            #expect(await replacement.failurePolicy == .disconnecting)
        }
    }

    @Test
    func `a kill-switch-off tunnel that is still reconnecting keeps its failure text`() async throws {
        let rig = try await harness { $0.protection.killSwitch = false }
        _ = try await rig.start()
        await rig.controller.transition(.reasserting(rig.controller.generation, reason: .pathChanged), protection: .blocked)
        #expect(await rig.controller.failurePolicy == .error)
        #expect(await rig.controller.givesUpBlocking == false)
        await rig.controller.cancelBackgroundWork()
    }

    /// S2: a settings change during recovery publishes the measured protection, not an assumed `blocked`.
    @Test(arguments: [false, true])
    func `a recovery settings change publishes what the packet filter measured`(killSwitch: Bool) async throws {
        let rig = try await harness { $0.protection.killSwitch = killSwitch }
        _ = try await rig.start()
        await rig.controller.testEnterRecovery()
        let settings = await rig.controller.settings
        try await rig.controller.setGlobalSettings(settings, connectionUID: ControllerHarness.uid)
        #expect(await rig.controller.policyBlocksTraffic == killSwitch)
        #expect(await rig.controller.status.protection == (killSwitch ? .blocked : .unprotected))
        await rig.controller.cancelBackgroundWork()
    }

    /// S2, through the real reassert path (not a direct `transition` call).
    @Test(arguments: [false, true])
    func `a wake reassert says blocked only with a kill switch`(killSwitch: Bool) async throws {
        let rig = try await harness { $0.protection.killSwitch = killSwitch }
        let generation = try await rig.start()
        try await rig.controller.powerChanged(.sleep)
        rig.clock.advance(.seconds(6))
        try await rig.controller.powerChanged(.wake)
        #expect(await rig.controller.status.phase == .reasserting(generation, reason: .wake))
        #expect(await rig.controller.status.protection == (killSwitch ? .blocked : .unprotected))
        await rig.controller.cancelBackgroundWork()
    }

    /// S2: a failed start publishes `blockedByPolicy` and the word from the same source.
    @Test(arguments: [false, true])
    func `a failed start is blocked by policy only when the packet filter blocks`(killSwitch: Bool) async throws {
        let rig = try await harness { $0.protection.killSwitch = killSwitch }
        rig.trace.fail(at: "engine.create")
        await #expect(throws: HostTestError.injected) { _ = try await rig.start() }
        let status = await rig.controller.status
        guard case let .failed(_, blockedByPolicy, _) = status.phase else {
            Issue.record("Expected a failed phase, got \(status.phase)"); return
        }
        #expect(blockedByPolicy == killSwitch)
        #expect(status.protection == (killSwitch ? .blocked : .unprotected))
        await rig.controller.cancelBackgroundWork()
    }

    /// The same failed start as the service runs it: the word comes through the liveness adapter from the enforcer and its rules.
    @Test(arguments: [false, true])
    func `a failed start behind the real enforcer is called blocked only when its rules block`(killSwitch: Bool) async throws {
        let system = PFNATSystem()
        let rig = try ControllerHarness(
            policyFactory: { journal in
                let runner = PFCtl(system: system)
                return try PolicyLivenessAdapter(
                    policy: PolicyEnforcer(
                        runner: runner, journal: DaemonPFTokenJournal(journal: journal),
                        context: PFContext(underlay: PFInterface("en0"), consoleUID: 501),
                        canaryProbe: { @Sendable in await system.probe() },
                    ),
                    runner: runner,
                )
            },
            underlay: PortNATFixture.underlay(), killSwitch: killSwitch,
        )
        try await rig.install()
        rig.trace.fail(at: "engine.create")
        await #expect(throws: HostTestError.injected) { _ = try await rig.start() }
        let loaded = await system.loaded, status = await rig.controller.status
        // Rules are loaded either way (the DNS and IPv6 blocks stay), so "something is loaded" cannot stand for "blocked".
        #expect(!loaded.isEmpty)
        #expect(loaded.hasSuffix(PFNATSystem.finalDrop + "\n") == killSwitch)
        guard case let .failed(_, blockedByPolicy, _) = status.phase else {
            Issue.record("Expected a failed phase, got \(status.phase)"); return
        }
        #expect(blockedByPolicy == killSwitch)
        #expect(status.protection == (killSwitch ? .blocked : .unprotected))
        await rig.controller.cancelBackgroundWork()
    }

    /// The sign-in window opens and closes the same way with the kill switch on or off; what differs is only the rules.
    @Test(arguments: [false, true])
    func `the sign-in window opens and closes with the kill switch on or off`(killSwitch: Bool) async throws {
        let rig = try await harness { $0.protection.killSwitch = killSwitch }
        let generation = try await rig.start()
        func reportedKillSwitch() async throws -> Bool? {
            try await rig.controller.publicationMeasurement(nextSequence: { 1 }).status.killSwitchActive
        }
        #expect(try await reportedKillSwitch() == killSwitch)
        let routes = await rig.ports.routeItems[generation] ?? []
        let dns = await rig.ports.dnsItems[generation]
        #expect(!routes.isEmpty && dns != nil)
        try await rig.controller.openCaptiveWindow(seconds: 10, connectionUID: ControllerHarness.uid)
        #expect(rig.journal.snapshot().captiveWindow != nil)
        #expect(await rig.ports.modifiers.last?.captiveWindow != nil)
        #expect(await rig.ports.modifiers.last?.lockdown == false)
        guard case .captiveWindow = await rig.controller.status.protection else {
            await Issue.record("Expected the captive window protection, got \(rig.controller.status.protection)"); return
        }
        #expect(await rig.ports.routeItems[generation] == nil)
        #expect(await rig.ports.dnsItems[generation] == nil)
        try await rig.controller.closeCaptiveWindow()
        #expect(rig.journal.snapshot().captiveWindow == nil)
        #expect(await rig.ports.modifiers.last?.captiveWindow == nil)
        #expect(await Set(rig.ports.routeItems[generation] ?? []) == Set(routes))
        #expect(await rig.ports.dnsItems[generation] == dns)
        #expect(await rig.controller.status.phase == .active(generation))
        #expect(try await reportedKillSwitch() == killSwitch)
        await rig.controller.cancelBackgroundWork()
    }

    /// N3: an app cache that still says 300 s asks for more than the daemon's 120 s limit; the request is clamped, not refused.
    @Test
    func `a sign-in window request above the daemon's limit is clamped`() async throws {
        let rig = try await harness { $0.protection.killSwitch = true }
        _ = try await rig.start()
        try await rig.controller.openCaptiveWindow(seconds: 300, connectionUID: ControllerHarness.uid)
        let window = try #require(rig.journal.snapshot().captiveWindow)
        #expect(window.expiresAtWall.timeIntervalSince(rig.clock.wallNow) <= 120)
        await rig.controller.cancelBackgroundWork()
    }

    /// B1 at the controller: every policy the daemon applies carries the Lockdown into the modifiers.
    @Test
    func `the controller tells the policy port whether Lockdown is on`() async throws {
        let plain = try await harness { $0.protection.killSwitch = false }
        _ = try await plain.start()
        #expect(await plain.ports.modifiers.allSatisfy { !$0.lockdown })
        await plain.controller.cancelBackgroundWork()
    }

    @Test
    func `a tunnel with always-on lockdown arms the persisted Lockdown on its first handshake and not before`() async throws {
        let plain = try await harness { $0.protection.killSwitch = false }
        let open = try await plain.start()
        await plain.handshake(open)
        #expect(await plain.controller.settings.lockdown == false)
        #expect(try await plain.controller.publicationMeasurement(nextSequence: { 1 }).status.lockdownActive == false)
        await plain.controller.cancelBackgroundWork()

        let locked = try await harness { $0.protection.alwaysOnLockdown = true }
        #expect(await locked.controller.settings.lockdown == false)
        let epoch = try await locked.start()
        // The start committed, but a wrong key or a dead server gets this far too: the Mac must not be cut off for it.
        #expect(await locked.controller.status.phase == .active(epoch))
        #expect(await locked.controller.settings.lockdown == false)
        #expect(locked.journal.snapshot().settings.lockdown == false)
        await locked.handshake(epoch)
        #expect(await locked.controller.settings.lockdown)
        #expect(locked.journal.snapshot().settings.lockdown)
        // The app learns it through the status it already receives (S1).
        #expect(try await locked.controller.publicationMeasurement(nextSequence: { 1 }).status.lockdownActive == true)
        // Lockdown holds after a stop: the failure policy is the lockdown text.
        #expect(await locked.controller.failurePolicy == .lockdown)
        #expect(await locked.controller.policyBlocksTraffic)
        // The Lockdown switch is the way off, and a later rekey of the same tunnel does not turn it on again.
        var settings = await locked.controller.settings
        settings.lockdown = false
        try await locked.controller.setGlobalSettings(settings)
        await locked.handshake(epoch)
        #expect(await locked.controller.settings.lockdown == false)
        await locked.controller.cancelBackgroundWork()
    }

    /// S1: a failed first start (here the engine) must not leave the Mac in Lockdown with the app unaware.
    @Test
    func `a failed first start does not arm Lockdown`() async throws {
        let rig = try await harness { $0.protection.alwaysOnLockdown = true }
        rig.trace.fail(at: "engine.create")
        await #expect(throws: HostTestError.injected) { _ = try await rig.start() }
        #expect(await rig.controller.settings.lockdown == false)
        #expect(rig.journal.snapshot().settings.lockdown == false)
        await rig.controller.cancelBackgroundWork()
    }

    /// S1: an armed cutover trial and Lockdown exclude each other, so the trial's start never arms it.
    @Test
    func `a cutover trial start does not arm Lockdown`() async throws {
        let rig = try await harness { $0.protection.alwaysOnLockdown = true }
        _ = try await rig.controller.startCutover(
            profileID: rig.profile.id, connectionUID: ControllerHarness.uid, confirmWithin: 600, secrets: ControllerHarness.bundle(),
        )
        #expect(await rig.controller.cutoverIsArmed)
        await rig.handshake(rig.controller.currentGeneration)
        #expect(await rig.controller.settings.lockdown == false)
        await rig.controller.cancelBackgroundWork()
    }

    /// Lead decision 1: what the status says is the filter's kill switch now. A saved change is read only at the next start
    /// (`configureProfile` runs in `performStart`), so the service does NOT apply it at once and the app must say so.
    @Test(arguments: [false, true])
    func `the reported kill switch is the applied one: a saved change shows only after the next start`(saved: Bool) async throws {
        let rig = try await harness { $0.protection.killSwitch = saved }
        func reported() async throws -> Bool? {
            try await rig.controller.publicationMeasurement(nextSequence: { 1 }).status.killSwitchActive
        }
        #expect(try await reported() == false) // nothing applied: no kill switch in force
        _ = try await rig.start()
        #expect(try await reported() == saved)

        var edited = rig.profile
        edited.protection.killSwitch = !saved
        let revision = try await rig.registry.installProfile(edited, expectedRevision: 1, connectionUID: ControllerHarness.uid)
        #expect(revision == 2)
        #expect(try await reported() == saved, "the saved change is not in force before the next start")

        _ = try await rig.start()
        #expect(try await reported() == !saved)
        await rig.controller.cancelBackgroundWork()
    }

    @Test
    func `the sign-in window is two minutes by default and the old allow local network setting is not read`() async throws {
        #expect(MacGlobalSettings.defaults.captiveWindowSeconds == 120)
        let harness = try ControllerHarness()
        #expect(await harness.controller.policyAllowsLAN == false)
    }
}
