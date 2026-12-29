// SPDX-License-Identifier: MIT
import Foundation
import Testing
import WGEXCore
@testable import WGEXDaemonCore
import WGEXDaemonProtocol

@Suite(.timeLimit(.minutes(1)))
private struct CutoverTests {
    private func arm(_ harness: ControllerHarness) async throws {
        try await harness.install()
        try await startTrial(harness)
    }

    @Test
    func `sleep and wall clock advance do not consume awake confirmation time`() async throws {
        let awake = HostClock()
        let harness = try ControllerHarness(watchdogClock: awake)
        try await arm(harness)
        let record = try #require(harness.journal.snapshot().cutover)
        harness.clock.advance(.seconds(7200))
        try await harness.controller.expireCutover(record.id)
        #expect(await harness.controller.status.protection == .protected)
        #expect(await harness.controller.cutoverIsArmed)
        awake.advance(.seconds(60))
        try await harness.controller.expireCutover(record.id)
        try await assertRolledBack(harness, reason: .timeout)
    }

    @Test
    func `late confirmation cannot defeat timeout`() async throws {
        let harness = try ControllerHarness()
        try await arm(harness)
        harness.clock.advance(.seconds(60))
        await #expect(throws: DaemonError.self) { try await harness.controller.confirmCutover(connectionUID: ControllerHarness.uid) }
        #expect(await harness.controller.status.cutover != .confirmed)
        let record = try #require(harness.journal.snapshot().cutover)
        try await harness.controller.expireCutover(record.id)
        try await assertRolledBack(harness, reason: .timeout)
    }

    @Test
    func `persistent policy failure is unknown and an abort retry recovers without blocking`() async throws {
        let harness = try ControllerHarness()
        try await arm(harness)
        harness.trace.fail(at: "pf.disconnected", repeating: true)
        await #expect(throws: DaemonError.self) { try await harness.controller.abortCutover(connectionUID: ControllerHarness.uid) }
        #expect(await harness.controller.status.protection == .unknown)
        #expect(harness.journal.snapshot().cutover?.rollbackPending == true)
        #expect(harness.trace.calls.contains("secrets.delete"))
        harness.trace.fail(at: nil)
        try await harness.controller.abortCutover(connectionUID: ControllerHarness.uid)
        try await assertRolledBack(harness, reason: .aborted)
    }

    @Test(arguments: [
        DaemonStep.cutoverIntent,
        .cutoverBootIntent,
        .removeDNS,
        .removeRoutes,
        .inspectReality,
        .configureInterface,
        .engineDown,
        .engineShutdown,
        .finalPolicy,
        .releaseToken,
        .deleteSecrets,
        .cutoverComplete,
    ])
    func `checkpoint faults never skip rollback effects`(_ step: DaemonStep) async throws {
        let gate = StepGate(point: step, failing: true, enabled: false)
        let harness = try ControllerHarness(gate: gate)
        try await arm(harness)
        await gate.enable()
        try await harness.controller.abortCutover(connectionUID: ControllerHarness.uid)
        try await assertRolledBack(harness, reason: .aborted)
        #expect(await !harness.controller.status.cutoverRollbackFailures.isEmpty)
    }

    @Test
    func `normal startup preparation rolls back the trial before its blocking stage`() async throws {
        let harness = try ControllerHarness()
        try await arm(harness)
        let replacement = try harness.replacementController()
        let offset = harness.trace.calls.count
        try await replacement.prepareStartupBlocking()
        try await replacement.reconcileAtStartup()
        #expect(await replacement.status.cutover == .rolledBack(reason: .daemonRestart))
        #expect(await replacement.status.protection == .unprotected)
        #expect(!harness.trace.calls.dropFirst(offset).contains("pf.error"))
    }

    @Test(arguments: [false, true])
    func `startup cutover reconciliation is idempotent after rollback or confirmation`(_ confirmed: Bool) async throws {
        let harness = try ControllerHarness()
        try await arm(harness)
        if confirmed {
            try await harness.controller.confirmCutover(connectionUID: ControllerHarness.uid)
        }
        let controller = try harness.replacementController()
        if confirmed {
            #expect(try await !controller.reconcileCutoverAtStartup())
        } else {
            #expect(try await controller.reconcileCutoverAtStartup())
        }
        let document = try DaemonJournal(directory: harness.directory).snapshot()
        let status = await controller.status
        let calls = harness.trace.calls
        #expect(try await !controller.reconcileCutoverAtStartup())
        #expect(try await !controller.reconcileCutoverAtStartup())
        #expect(try DaemonJournal(directory: harness.directory).snapshot() == document)
        #expect(await controller.status == status)
        #expect(harness.trace.calls == calls)
    }

    @Test
    func `direct lockdown mutation is refused while armed`() async throws {
        let harness = try ControllerHarness()
        try await arm(harness)
        var settings = MacGlobalSettings.defaults
        settings.lockdown = true
        let requested = settings
        await #expect(throws: DaemonFailure(code: .slotRefused)) { try await harness.controller.setGlobalSettings(requested) }
        #expect(!harness.journal.snapshot().settings.lockdown)
        try await harness.controller.abortCutover(connectionUID: ControllerHarness.uid)
    }

    @Test
    func `arm uses normal start and awake time expiry removes every owned resource`() async throws {
        let harness = try ControllerHarness()
        try await arm(harness)
        let deadline = harness.clock.wallNow.addingTimeInterval(60)
        #expect(await harness.controller.status.cutover == .armed(deadline: deadline))
        #expect(await harness.controller.status.protection == .protected)
        let record = try #require(harness.journal.snapshot().cutover)
        harness.clock.advance(.seconds(60))
        try await harness.controller.expireCutover(record.id)
        try await assertRolledBack(harness, reason: .timeout)
    }

    @Test
    func `confirm persists and an obsolete timer cannot roll back confirmed intent`() async throws {
        let harness = try ControllerHarness()
        try await arm(harness)
        let record = try #require(harness.journal.snapshot().cutover)
        try await harness.controller.confirmCutover(connectionUID: ControllerHarness.uid)
        harness.clock.advance(.seconds(3601))
        try await harness.controller.expireCutover(record.id)
        #expect(await harness.controller.status.cutover == .confirmed)
        #expect(harness.journal.snapshot().cutover?.state == .confirmed)
        #expect(harness.journal.snapshot().intent?.profileID == harness.profile.id)
        let replacement = try harness.replacementController()
        try await replacement.reconcileAtStartup()
        #expect(await replacement.status.cutover == .confirmed)
        #expect(await replacement.status.protection == .protected)
    }

    @Test
    func `abort is immediate and idempotent`() async throws {
        let harness = try ControllerHarness()
        try await arm(harness)
        try await harness.controller.abortCutover(connectionUID: ControllerHarness.uid)
        try await harness.controller.abortCutover(connectionUID: ControllerHarness.uid)
        try await assertRolledBack(harness, reason: .aborted)
    }

    @Test
    func `reboot while armed rolls back before any blocking or intent restore`() async throws {
        let harness = try ControllerHarness()
        try await arm(harness)
        let offset = harness.trace.calls.count
        let replacement = try harness.replacementController()
        try await replacement.reconcileAtStartup()
        #expect(await replacement.status.cutover == .rolledBack(reason: .daemonRestart))
        #expect(await replacement.status.protection == .unprotected)
        let persisted = try DaemonJournal(directory: harness.directory).snapshot()
        #expect(persisted.intent == nil)
        #expect(!harness.trace.calls.dropFirst(offset).contains("pf.error"))
        #expect(!harness.trace.calls.dropFirst(offset).contains("engine.create"))
        #expect(await harness.ports.ownedRoutes().isEmpty)
        #expect(persisted.pfToken == nil)
    }

    @Test(arguments: [true, false])
    func `armed cutover refuses lockdown and boot intent`(_ lockdown: Bool) async throws {
        let harness = try ControllerHarness()
        try await arm(harness)
        var settings = MacGlobalSettings.defaults
        settings.lockdown = true
        let request: Request = lockdown ? .setGlobalSettings(settings)
            : .setStartBeforeLoginIntent(profileID: harness.profile.id, enabled: true)
        let reply = await harness.controller.handle(request, context: context(harness), secrets: nil)
        #expect(reply == .error(.busy))
        #expect(!harness.journal.snapshot().settings.lockdown)
        #expect(try await harness.registry.bootIntent() == nil)
        try await harness.controller.abortCutover(connectionUID: ControllerHarness.uid)
    }

    @Test(arguments: [
        "dns.remove",
        "routes.remove",
        "device.remove",
        "engine.down",
        "pf.disconnected",
        "pf.release",
        "secrets.delete",
    ])
    func `rollback attempts every step after each adapter fault and never finishes blocked`(_ fault: String) async throws {
        let harness = try ControllerHarness()
        try await arm(harness)
        let offset = harness.trace.calls.count
        harness.trace.fail(at: fault)
        try? await harness.controller.abortCutover(connectionUID: ControllerHarness.uid)
        let calls = Array(harness.trace.calls.dropFirst(offset))
        for point in [
            "dns.remove",
            "routes.remove",
            "device.remove",
            "engine.down",
            "engine.shutdown",
            "pf.disconnected",
            "pf.release",
            "secrets.delete",
        ] {
            #expect(calls.contains(point), "Missing rollback step: \(point)")
        }
        #expect(await harness.controller.status.protection == .unprotected)
        #expect(await harness.ports.policy == .disconnected)
        #expect(await harness.ports.token == nil)
        #expect(harness.journal.snapshot().intent == nil)
        #expect(await harness.controller.status.cutover == .rolledBack(reason: .aborted))
        #expect(await harness.controller.status.recoveryFailureReason == nil)
        let record = try #require(harness.journal.snapshot().cutover)
        #expect(!record.failures.isEmpty)
    }

    @Test(arguments: [59, 3601, Int.max])
    func `invalid windows have no effects`(_ seconds: Int) async throws {
        let harness = try ControllerHarness()
        try await harness.install()
        await #expect(throws: DaemonError.self) {
            try await harness.controller.startCutover(
                profileID: harness.profile.id, connectionUID: ControllerHarness.uid, confirmWithin: seconds,
                secrets: ControllerHarness.bundle(),
            )
        }
        #expect(harness.journal.snapshot().cutover == nil)
        #expect(harness.trace.calls.isEmpty)
    }

    private func assertRolledBack(_ harness: ControllerHarness, reason: CutoverRollbackReason) async throws {
        #expect(await harness.controller.status.cutover == .rolledBack(reason: reason))
        #expect(await harness.controller.status.protection == .unprotected)
        #expect(harness.journal.snapshot().intent == nil)
        #expect(harness.journal.snapshot().pfToken == nil)
        #expect(harness.journal.snapshot().pfPolicy == .disconnected)
        #expect(try await harness.registry.bootIntent() == nil)
        #expect(await harness.ports.ownedRoutes().isEmpty)
        #expect(await harness.ports.dnsItems.isEmpty)
        #expect(await harness.controller.engines.isEmpty)
        await #expect(throws: (any Error).self) { _ = try await harness.store.loadBundle(profileID: harness.profile.id) }
    }

    private func context(_ harness: ControllerHarness) -> DaemonRequestContext {
        DaemonRequestContext(
            peer: VerifiedPeerIdentity(uid: ControllerHarness.uid, pid: 7, auditSessionID: 10, codeSigningVerdict: .requirementSatisfied),
            visibleProfileIDs: [harness.profile.id], clientBuild: 1,
        )
    }
}

private extension CutoverTests {
    @Test(arguments: [false, true])
    func `a finished rollback keeps none of the trial's network details`(_ expires: Bool) async throws {
        let harness = try ControllerHarness()
        await harness.ports.setAnswers(["203.0.113.10"])
        harness.ports.dns.setNetworkAnswers(["203.0.113.77"], for: "peer.example.test")
        var profile = try ControllerHarness.makeProfile()
        profile.exclusions = try TunnelExclusions(entries: ["excluded.example.test"])
        profile.interface.dns = []
        try await harness.registry.installProfile(profile, expectedRevision: nil, connectionUID: ControllerHarness.uid)
        _ = try await harness.controller.startCutover(
            profileID: profile.id, connectionUID: ControllerHarness.uid, confirmWithin: 60, secrets: ControllerHarness.bundle(),
        )
        #expect(await harness.controller.status.resolvedExclusions != nil)
        if expires {
            let record = try #require(harness.journal.snapshot().cutover)
            harness.clock.advance(.seconds(60))
            try await harness.controller.expireCutover(record.id)
        } else {
            try await harness.controller.abortCutover(connectionUID: ControllerHarness.uid)
        }
        let status = await harness.controller.status
        #expect(status.phase == .idle)
        #expect(status.cutover == .rolledBack(reason: expires ? .timeout : .aborted))
        #expect(status.resolvedExclusions == nil)
        #expect(status.unresolvedExclusions.isEmpty)
        #expect(status.localNetworkOverlaps.isEmpty)
    }

    @Test(arguments: [false, true])
    func `trial profile removal is busy until rollback completes`(_ pending: Bool) async throws {
        let harness = try ControllerHarness()
        try await arm(harness)
        if pending {
            harness.trace.fail(at: "routes.remove", repeating: true)
            await #expect(throws: DaemonError.self) { try await harness.controller.abortCutover(connectionUID: ControllerHarness.uid) }
        }
        let offset = harness.trace.calls.count
        let reply = await harness.controller.handle(
            .removeProfile(harness.profile.id, purgeSecrets: false), context: context(harness), secrets: nil,
        )
        #expect(reply == .error(.busy))
        #expect(try await harness.registry.ownerUID(for: harness.profile.id) == ControllerHarness.uid)
        #expect(harness.trace.calls.count == offset)
        harness.trace.fail(at: nil)
        try await harness.controller.abortCutover(connectionUID: ControllerHarness.uid)
        try await assertRolledBack(harness, reason: .aborted)
    }

    @Test(arguments: ["abort", "expiry", "restart"])
    func `vanished trial registration cannot strand rollback`(_ trigger: String) async throws {
        let harness = try ControllerHarness()
        try await arm(harness)
        let trial = try #require(harness.journal.snapshot().cutover)
        try await harness.registry.removeProfile(harness.profile.id, purgeSecrets: false, connectionUID: ControllerHarness.uid)
        let controller = try trigger == "restart" ? harness.replacementController() : harness.controller
        if trigger == "restart" {
            #expect(try await controller.reconcileCutoverAtStartup())
        } else if trigger == "expiry" {
            harness.clock.advance(.seconds(60))
            try await controller.expireCutover(trial.id)
        } else {
            try await controller.abortCutover(connectionUID: ControllerHarness.uid)
        }
        let persisted = try DaemonJournal(directory: harness.directory).snapshot()
        #expect(persisted.cutover?.rollbackPending == false)
        #expect(persisted.intent == nil)
        #expect(persisted.pfToken == nil)
        #expect(await controller.status.phase == .idle)
        #expect(await controller.status.protection == .unprotected)
        #expect(await controller.status.recoveryFailureReason == nil)
        #expect(await controller.handle(.setGlobalSettings(.defaults), context: context(harness), secrets: nil) == .ok)
        await #expect(throws: (any Error).self) { _ = try await harness.store.loadBundle(profileID: harness.profile.id) }
    }

    @Test
    func `confirmation after completed timeout keeps the timed out category`() async throws {
        let harness = try ControllerHarness()
        try await arm(harness)
        let trial = try #require(harness.journal.snapshot().cutover)
        harness.clock.advance(.seconds(60))
        try await harness.controller.expireCutover(trial.id)
        #expect(await harness.controller.handle(.confirmCutover, context: context(harness), secrets: nil) == .error(.tunnel(.timedOut)))
    }

    @Test(arguments: [false, true])
    func `pending cutover rollback cannot enter ordinary blocking recovery`(_ startup: Bool) async throws {
        let harness = try ControllerHarness()
        try await arm(harness)
        harness.trace.fail(at: "pf.disconnected", repeating: true)
        let controller = try startup ? harness.replacementController() : harness.controller
        if startup {
            #expect(try await controller.reconcileCutoverAtStartup())
        } else {
            await #expect(throws: DaemonError.self) { try await controller.abortCutover(connectionUID: ControllerHarness.uid) }
        }
        let offset = harness.trace.calls.count
        try await controller.verifyRecoveryProtection()
        #expect(await controller.status.protection == .unknown)
        #expect(await !controller.shouldRetryStartup())
        #expect(!harness.trace.calls.dropFirst(offset).contains("pf.error"))
        #expect(try DaemonJournal(directory: harness.directory).snapshot().cutover?.rollbackPending == true)
        harness.trace.fail(at: nil)
        try await controller.abortCutover(connectionUID: ControllerHarness.uid)
        #expect(await controller.status.protection == .unprotected)
        #expect(try DaemonJournal(directory: harness.directory).snapshot().cutover?.rollbackPending == false)
    }
}

private extension CutoverTests {
    /// M04-T34 (rc9 sitting): the app's stop of the trial's profile ended the trial as an abort and the daemon logged nothing,
    /// so the sitting could not tell who rolled it back. The request and the rollback are now on the operation log. Sent
    /// through the dispatcher, which routes `stopCurrent` as a stop of the active profile: the log still names the request
    /// the client sent.
    @Test(arguments: [false, true])
    func `a stop that ends the trial logs its request and the rollback`(_ current: Bool) async throws {
        let sink = OperationLogSink()
        let harness = try ControllerHarness(operationLog: sink.append)
        try await arm(harness)
        let dispatcher = DaemonDispatcher(
            service: harness.controller, daemonVersion: "test", daemonBuild: 10, minimumClientBuild: 1,
            authorisation: .init(isConsoleUser: { _ in true }),
        )
        let app = InMemoryXPCTransport(daemon: dispatcher, peer: .init(
            uid: ControllerHarness.uid, pid: 11, auditSessionID: 1, codeSigningVerdict: .requirementSatisfied,
        ))
        try await app.connect(callbacks: .init())
        func call(_ request: Request) async throws -> Reply {
            try await WireCodec.decode(Reply.self, from: app.send(Envelope(body: request).encoded(), secrets: nil))
        }
        _ = try await call(.hello(clientVersion: "test", clientBuild: 10))
        let request: Request = current ? .stopCurrent(reason: .userRequested)
            : .stop(profileID: harness.profile.id, reason: .userRequested)
        #expect(try await call(request) == .ok)
        await app.invalidate()
        try await assertRolledBack(harness, reason: .aborted)
        #expect(sink.lines.filter { $0.hasPrefix("cutover ") } == [
            "cutover abort via " + (current ? "stopCurrent" : "stop"),
            "cutover rollback begin reason=aborted",
            "cutover rollback end reason=aborted complete",
        ])
    }

    /// M04-T37 (DEC-186): the app's stop carries "unless a trial is armed", so a trial the CLI armed after the app last
    /// looked is refused by the daemon on its own queue: the typed error, the trial left armed and protected, the refusal
    /// logged with the request the client sent. Without the condition (the CLI, older clients) the same stop still ends it.
    @Test(arguments: [false, true])
    func `a guarded stop is refused while a trial is armed and an unguarded one still ends it`(_ current: Bool) async throws {
        let sink = OperationLogSink()
        let harness = try ControllerHarness(operationLog: sink.append)
        try await arm(harness)
        let trial = try #require(harness.journal.snapshot().cutover?.id)
        let refused = Reply.error(.cutoverArmed(deadline: harness.clock.wallNow.addingTimeInterval(60), trial: trial))
        let app = try await connectedApp(harness)
        let stop: Request = current ? .stopCurrent(reason: .userRequested)
            : .stop(profileID: harness.profile.id, reason: .userRequested)
        #expect(try await send(app, stop, unlessCutoverArmed: true) == refused)
        #expect(try await send(app, .disarmOnDemand(profileID: harness.profile.id), unlessCutoverArmed: true) == refused)
        #expect(await harness.controller.status.cutover == .armed(deadline: harness.clock.wallNow.addingTimeInterval(60)))
        #expect(await harness.controller.status.protection == .protected)
        #expect(harness.journal.snapshot().intent?.profileID == harness.profile.id)
        #expect(sink.lines.filter { $0.hasPrefix("cutover ") } == [
            "cutover kept: " + (current ? "stopCurrent" : "stop") + " refused while the trial is armed",
            "cutover kept: disarmOnDemand refused while the trial is armed",
        ])
        #expect(try await send(app, stop) == .ok)
        await app.invalidate()
        try await assertRolledBack(harness, reason: .aborted)
    }

    /// M04-T37: with no trial armed the guarded stop is the ordinary stop (the healthy path does not drift).
    @Test
    func `a guarded stop with no trial armed stops as before`() async throws {
        let harness = try ControllerHarness()
        try await harness.install()
        _ = try await harness.start()
        let app = try await connectedApp(harness)
        #expect(try await send(app, .stopCurrent(reason: .userRequested), unlessCutoverArmed: true) == .ok)
        await app.invalidate()
        #expect(await harness.controller.status.phase == .idle)
        #expect(harness.journal.snapshot().intent == nil)
    }

    /// M04-T37: Register Again asks for the unregister lease first. It is refused while a trial is armed; once granted a
    /// cutover start is refused until the lease lapses, and then a trial arms again.
    @Test
    func `the unregister lease is refused while armed, refuses a cutover start while held and lapses`() async throws {
        let sink = OperationLogSink()
        let harness = try ControllerHarness(operationLog: sink.append)
        try await arm(harness)
        let app = try await connectedApp(harness)
        let deadline = harness.clock.wallNow.addingTimeInterval(60)
        let trial = try #require(harness.journal.snapshot().cutover?.id)
        #expect(try await send(app, .quiesceForUnregister(seconds: 15)) == .error(.cutoverArmed(deadline: deadline, trial: trial)))
        #expect(await harness.controller.status.cutover == .armed(deadline: deadline))
        try await harness.controller.abortCutover(connectionUID: ControllerHarness.uid)
        #expect(try await send(app, .quiesceForUnregister(seconds: 15)) == .ok)
        #expect(try await send(app, .quiesceForUnregister(seconds: 61)) == .error(.malformedMessage))
        await #expect(throws: DaemonFailure(code: .slotRefused)) { try await self.startTrial(harness) }
        #expect(harness.journal.snapshot().cutover?.state == .rolledBack(reason: .aborted))
        #expect(sink.lines.contains("cutover start refused: unregister lease held"))
        harness.clock.advance(.seconds(15))
        try await startTrial(harness)
        #expect(await harness.controller.status.cutover == .armed(deadline: harness.clock.wallNow.addingTimeInterval(60)))
        await app.invalidate()
        try await harness.controller.abortCutover(connectionUID: ControllerHarness.uid)
    }

    private func startTrial(_ harness: ControllerHarness) async throws {
        _ = try await harness.controller.startCutover(
            profileID: harness.profile.id, connectionUID: ControllerHarness.uid,
            confirmWithin: 60, secrets: ControllerHarness.bundle(),
        )
    }

    /// The app's connection: requests reach the controller through the dispatcher, as from the app.
    private func connectedApp(_ harness: ControllerHarness) async throws -> InMemoryXPCTransport {
        let dispatcher = DaemonDispatcher(
            service: harness.controller, daemonVersion: "test", daemonBuild: 10, minimumClientBuild: 1,
            authorisation: .init(isConsoleUser: { _ in true }),
        )
        let app = InMemoryXPCTransport(daemon: dispatcher, peer: .init(
            uid: ControllerHarness.uid, pid: 11, auditSessionID: 1, codeSigningVerdict: .requirementSatisfied,
        ))
        try await app.connect(callbacks: .init())
        _ = try await send(app, .hello(clientVersion: "test", clientBuild: 10))
        return app
    }

    private func send(_ app: InMemoryXPCTransport, _ request: Request, unlessCutoverArmed: Bool? = nil) async throws -> Reply {
        let envelope = Envelope(unlessCutoverArmed: unlessCutoverArmed, body: request)
        return try await WireCodec.decode(Reply.self, from: app.send(envelope.encoded(), secrets: nil))
    }
}
