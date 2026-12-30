// SPDX-License-Identifier: MIT
import Foundation
import Synchronization
import Testing
import WGEXCore
@testable import WGEXDaemonCore
import WGEXDaemonCoreTesting
import WGEXDaemonProtocol
import WGEXEngineInterface

@Suite(.timeLimit(.minutes(1)))
private struct ResilientMaintenanceTests {
    @Test(arguments: [0, -1, 3601, Int.max])
    func `invalid settings do not enter maintenance or touch policy`(_ seconds: Int) async throws {
        let harness = try ControllerHarness()
        var settings = MacGlobalSettings.defaults; settings.captiveWindowSeconds = seconds
        await #expect(throws: DaemonFailure.controllerInvalidConfiguration) { try await harness.controller.setGlobalSettings(settings) }
        #expect(harness.trace.calls.isEmpty)
        #expect(harness.journal.snapshot().settings == .defaults)
        #expect(await harness.controller.status == .idle)
    }

    @Test
    func `a settings write the journal rejects leaves the old values in the controller`() async throws {
        let fault = TeardownFaultSwitch()
        let harness = try ControllerHarness(journalTransform: { base in
            TeardownJournalFault(base, fault) { before, after in before.settings != after.settings }
        })
        var settings = MacGlobalSettings.defaults; settings.captiveWindowSeconds = 180
        fault.on.withLock { $0 = true }
        await #expect(throws: HostTestError.self) { try await harness.controller.setGlobalSettings(settings) }
        #expect(harness.journal.snapshot().settings == .defaults)
        #expect(await harness.controller.currentSettings() == .defaults)
        fault.on.withLock { $0 = false }
        try await harness.controller.setGlobalSettings(settings)
        #expect(harness.journal.snapshot().settings == settings)
        #expect(await harness.controller.currentSettings() == settings)
    }

    @Test(arguments: [false, true])
    func `maintenance failure derives policy from intent and lockdown`(_ lockdown: Bool) async throws {
        let harness = try ControllerHarness()
        if lockdown {
            var settings = MacGlobalSettings.defaults; settings.lockdown = true
            try await harness.controller.setGlobalSettings(settings)
        }
        await #expect(throws: HostTestError.self) { try await harness.controller.maintenance { _, _ in throw HostTestError.injected } }
        #expect(await harness.ports.policy == (lockdown ? .lockdown : .disconnected))
        #expect(await harness.controller.status.protection == (lockdown ? .blocked : .unprotected))
    }

    /// Run with the kill switch on and off: off, the failure text blocks nothing, so the word is unprotected, and the retry
    /// heals the same way.
    @Test(arguments: ["pf.canary", "verify", "routes.install", "dns.apply"], [true, false])
    func `maintenance failures recover on tick without user action`(_ point: String, killSwitch: Bool) async throws {
        let harness = try ControllerHarness(killSwitch: killSwitch); try await harness.install(); let epoch = try await harness.start()
        await harness.handshake(epoch)
        harness.trace.fail(at: point)
        await #expect(throws: (any Error).self) { try await harness.controller.networkChanged(trigger: .route) }
        #expect(await harness.controller.status.protection == (killSwitch ? .blocked : .unprotected))
        #expect(await harness.ports.policy == .error)
        harness.clock.advance(.seconds(5))
        var updates = await harness.controller.statusUpdates().makeAsyncIterator()
        try await harness.controller.tick()
        try #require(await harness.controller.status.phase == .active(epoch))
        #expect(await harness.controller.status.protection == .protected)
        var sawReasserting = false
        while let status = await updates.next() {
            if case .reasserting = status.phase {
                sawReasserting = true
            }
            if case .active = status.phase {
                break
            }
        }
        #expect(sawReasserting)
    }

    @Test
    func `an event queued behind a failed operation is delivered before newer ones`() async throws {
        let harness = try ControllerHarness(); try await harness.install(); let epoch = try await harness.start()
        let peer = harness.profile.peers[0].publicKey
        let first = harness.clock.wallNow, second = first.addingTimeInterval(1)
        await #expect(throws: HostTestError.self) {
            try await harness.controller.maintenance { controller, generation in
                await controller.consume(.handshakeCompleted(peer: peer, at: first), generation: generation)
                throw HostTestError.injected
            }
        }
        #expect(await harness.controller.status.health.lastHandshake == first)
        await harness.controller.consume(.handshakeCompleted(peer: peer, at: second), generation: epoch)
        harness.clock.advance(.seconds(5)); try await harness.controller.tick()
        #expect(await harness.controller.status.health.lastHandshake == second)
    }

    /// Routes, DNS, rules and the engine being right again says nothing about the server.
    @Test
    func `a maintenance retry stays reasserting and asks for a handshake until a server answers`() async throws {
        let harness = try ControllerHarness(); try await harness.install(); let epoch = try await harness.start()
        harness.trace.fail(at: "verify")
        await #expect(throws: (any Error).self) { try await harness.controller.networkChanged(trigger: .route) }
        #expect(!harness.trace.calls.contains("engine.handshake"))
        harness.clock.advance(.seconds(5)); try await harness.controller.tick()
        #expect(await harness.controller.status.phase == .reasserting(epoch, reason: .pathChanged))
        #expect(await harness.controller.status.protection == .blocked)
        guard case .connecting = await harness.ports.policy else { Issue.record("the connected rules are loaded"); return }
        #expect(harness.trace.calls.filter { $0 == "engine.handshake" }.count == 1)
        await harness.handshake(epoch)
        #expect(await harness.controller.status.phase == .active(epoch))
        #expect(await harness.controller.status.protection == .protected)
    }

    /// The update keeps the intent, so the fence its stop raised must not outlive it.
    @Test
    func `a tunnel whose update preparation failed is reconnected by the periodic retry`() async throws {
        let harness = try ControllerHarness(); try await harness.install(); let epoch = try await harness.start()
        harness.trace.fail(at: "routes.remove")
        await #expect(throws: (any Error).self) { try await harness.controller.prepareForUpdate() }
        #expect(harness.journal.snapshot().intent?.profileID == harness.profile.id)
        #expect(await harness.controller.maintenanceState.retryAt == harness.clock.now + .seconds(5))
        harness.clock.advance(.seconds(5)); try await harness.controller.tick()
        let next = await harness.controller.currentGeneration
        #expect(next.rawValue > epoch.rawValue)
        #expect(await harness.controller.status.phase == .active(next))
        _ = try await harness.controller.stop(profileID: harness.profile.id, connectionUID: ControllerHarness.uid)
        #expect(await harness.controller.status.phase == .idle)
    }

    @Test(arguments: [PFVerificationStatus.captiveWindow, .rulesVerified, .protected, .unknown])
    func `wrong verification class cannot prove blocking`(_ status: PFVerificationStatus) async throws {
        let harness = try ControllerHarness()
        await harness.ports.reportVerification(status)
        await #expect(throws: (any Error).self) { try await harness.controller.applyPolicy(
            .error,
            generation: harness.controller.currentGeneration,
        ) }
        #expect(await harness.controller.status.protection == .unknown)
    }

    @Test(arguments: [
        DaemonStep.stopBlocking,
        .removeDNS,
        .removeRoutes,
        .engineDown,
        .engineShutdown,
        .finalPolicy,
        .releaseToken,
        .stopKillStates,
        .deleteSecrets,
    ])
    func `every stop checkpoint failure still completes all teardown steps`(_ step: DaemonStep) async throws {
        let harness = try ControllerHarness(gate: StepGate(point: step, failing: true))
        try await harness.install(); _ = try await harness.start()
        await #expect(throws: (any Error).self) {
            try await harness.controller.stop(profileID: harness.profile.id, connectionUID: ControllerHarness.uid)
        }
        #expect(await harness.controller.engines.isEmpty)
        #expect(harness.trace.calls.contains("engine.shutdown"))
        #expect(harness.trace.calls.contains("secrets.delete"))
        #expect(harness.trace.calls.contains("dns.remove"))
        #expect(harness.trace.calls.contains("routes.remove"))
        // M08-T19 R2: a step that failed before the final policy keeps the stop's blocking text and its reference; the
        // final policy is the empty anchor only when every earlier step succeeded. Either way the stop publishes failed
        // with the measured protection (never unknown over a verified anchor) and arms the periodic retry.
        let beforeFinal: Set<DaemonStep> = [.stopBlocking, .removeDNS, .removeRoutes, .engineDown, .engineShutdown]
        #expect(await harness.ports.policy == (beforeFinal.contains(step) ? .disconnecting : .disconnected))
        let status = await harness.controller.status
        guard case .failed = status.phase else { Issue.record("\(step): \(status.phase)"); return }
        #expect(status.protection == (beforeFinal.contains(step) ? .blocked : .unprotected))
        #expect(await harness.controller.maintenanceState.retryAt != nil)
        #expect(await harness.controller.status.recoveryFailureReason?.rawValue == 6)
        _ = try await harness.controller.stop(profileID: harness.profile.id, connectionUID: ControllerHarness.uid)
        #expect(await harness.controller.status.phase == .idle)
        #expect(await harness.controller.status.protection == .unprotected)
    }

    @Test(arguments: ["dns.remove", "routes.remove", "engine.down", "pf.disconnecting", "pf.disconnected", "pf.release"], [true, false])
    func `port failures do not trap explicit stop`(_ point: String, killSwitch: Bool) async throws {
        let harness = try ControllerHarness(killSwitch: killSwitch); try await harness.install(); _ = try await harness.start()
        harness.trace.fail(at: point)
        await #expect(throws: (any Error).self) {
            try await harness.controller.stop(profileID: harness.profile.id, connectionUID: ControllerHarness.uid)
        }
        #expect(await harness.controller.engines.isEmpty)
        #expect(harness.trace.calls.contains("engine.shutdown"))
        #expect(harness.trace.calls.contains("secrets.delete"))
        // A failed step before the final policy never moves to the empty anchor (M08-T19 R2): the final step reloads the
        // stop's blocking policy, which is measured blocked; a failed empty load or release stays failed and unknown.
        let finalFailed = point == "pf.disconnected" || point == "pf.release"
        #expect(harness.trace.calls.contains("pf.disconnected") == finalFailed)
        #expect(await harness.controller.status.protection == (finalFailed ? .unknown : (killSwitch ? .blocked : .unprotected)))
        #expect(await harness.controller.maintenanceState.retryAt != nil)
        _ = try await harness.controller.stop(profileID: harness.profile.id, connectionUID: ControllerHarness.uid)
        #expect(await harness.controller.status.protection == .unprotected)
    }

    @Test
    func `captive failure withdraws exception before subsequent restoration`() async throws {
        let harness = try ControllerHarness(); try await harness.install(); let epoch = try await harness.start()
        await harness.handshake(epoch)
        try await harness.controller.openCaptiveWindow(seconds: 30, connectionUID: ControllerHarness.uid)
        harness.trace.fail(at: "routes.install")
        await #expect(throws: (any Error).self) { try await harness.controller.closeCaptiveWindow() }
        #expect(harness.journal.snapshot().captiveWindow == nil)
        #expect(await harness.ports.modifiers.last?.captiveWindow == nil)
        #expect(await harness.ports.policy == .error)
        harness.clock.advance(.seconds(5)); try await harness.controller.tick()
        #expect(await harness.controller.status.protection == .protected)
    }

    @Test(arguments: [DaemonStep.installRoutes, .createEngine, .connected])
    func `watchdog fences a cancellation insensitive adapter and stop proceeds`(_ step: DaemonStep) async throws {
        let gate = StepGate(point: step)
        let harness = try ControllerHarness(); try await harness.install()
        await harness.ports.suspend(using: gate)
        let start = Task { try await harness.start() }
        await gate.wait()
        let old = await harness.controller.currentGeneration
        let abandoned = await harness.controller.operation
        for _ in 0 ..< 2000 where !harness.clock.pendingSleeps.contains(.seconds(60)) {
            await Task.yield()
        }
        defer { Task { await gate.release() } }
        try #require(harness.clock.pendingSleeps.contains(.seconds(60)))
        harness.clock.advance(.seconds(60))
        _ = await start.result
        #expect(await harness.controller.currentGeneration != old)
        // Expiry reloads the blocking policy and claims only what the policy port then measures (M1-25).
        #expect(await harness.controller.status.protection == .blocked)
        #expect(await harness.ports.verification() == .blocked)
        _ = try await harness.controller.stop(profileID: harness.profile.id, connectionUID: ControllerHarness.uid)
        #expect(await harness.controller.engines.isEmpty)
        #expect(await harness.controller.status.protection == .unprotected)
        await gate.release()
        _ = await abandoned?.result
        #expect(await harness.controller.status.phase == .idle)
        #expect(await harness.controller.engines.isEmpty)
        #expect(harness.journal.snapshot().resources.isEmpty)
    }
}
