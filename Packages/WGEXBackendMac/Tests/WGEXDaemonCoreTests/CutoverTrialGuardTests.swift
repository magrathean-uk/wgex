// SPDX-License-Identifier: MIT
import Foundation
import Synchronization
import Testing
import WGEXCore
@testable import WGEXDaemonCore
import WGEXDaemonProtocol

/// M04-T37 fix round 1 (REV-M04-T37, DEC-191): the daemon side of the trial guard. End Trial aborts only the trial it
/// names; a guarded request holds trial arming off until it ends; a guarded stop with nothing to stop still refuses a trial
/// armed before its intent; the unregister lease is checked again after the start's last await.
@Suite(.timeLimit(.minutes(1)))
private struct CutoverTrialGuardTests {
    /// M04-T37: a lease granted while a cutover start is in flight wins: the trial is never armed, so the unregister that
    /// follows cannot roll one back. Fix round 1 (REV-M04-T37 Low): the start is held in its daemon-store secrets read,
    /// after the first lease check and before the second, so only the second check can refuse it.
    @Test
    func `a lease granted while a cutover start reads its secrets refuses the arming`() async throws {
        let held = HeldSecretRead()
        let harness = try ControllerHarness(secretsTransform: { HeldLoadStore(base: $0, held: held) })
        try await harness.install()
        try await harness.store.saveBundle(ControllerHarness.bundle().wireBytes(), profileID: harness.profile.id)
        let starting = Task {
            try await harness.controller.startCutover(
                profileID: harness.profile.id, connectionUID: ControllerHarness.uid, confirmWithin: 60,
            )
        }
        await held.reached()
        try await harness.controller.quiesceForUnregister(seconds: 15)
        held.open()
        await #expect(throws: DaemonFailure(code: .slotRefused)) { _ = try await starting.value }
        #expect(harness.journal.snapshot().cutover == nil)
        #expect(await harness.controller.status.cutover == nil)
    }

    /// M04-T37 fix round 1 (REV-M04-T37 Blocker): End Trial names the trial its prompt showed. A trial confirmed since (the
    /// CLI confirmed it while the prompt was open) or another trial is refused with the typed error and nothing changes;
    /// the CLI's unnamed abort is unchanged.
    @Test
    func `end trial never aborts a confirmed trial or another trial`() async throws {
        let sink = OperationLogSink()
        let harness = try ControllerHarness(operationLog: sink.append)
        try await arm(harness)
        let shown = try #require(harness.journal.snapshot().cutover?.id)
        #expect(await harness.controller.status.cutoverTrialID == shown)
        let app = try await connectedApp(harness)
        #expect(try await send(app, .abortCutover, onlyCutoverTrial: UUID()) == .error(.cutoverTrialChanged))
        #expect(harness.journal.snapshot().cutover?.isArmed == true)
        try await harness.controller.confirmCutover(connectionUID: ControllerHarness.uid)
        #expect(try await send(app, .abortCutover, onlyCutoverTrial: shown) == .error(.cutoverTrialChanged))
        #expect(harness.journal.snapshot().cutover?.state == .confirmed)
        #expect(await harness.controller.status.protection == .protected)
        #expect(harness.journal.snapshot().intent?.profileID == harness.profile.id)
        #expect(sink.lines.filter { $0.hasPrefix("cutover ") } == [
            "cutover kept: abortCutover named a trial that is no longer armed",
            "cutover kept: abortCutover named a trial that is no longer armed",
        ])
        await app.invalidate()
    }

    /// M04-T37 fix round 1: the named armed trial ends; once it is rolled back, or gone, the same name is refused.
    @Test
    func `end trial aborts the armed trial it names and only once`() async throws {
        let harness = try ControllerHarness()
        try await arm(harness)
        let shown = try #require(harness.journal.snapshot().cutover?.id)
        let app = try await connectedApp(harness)
        #expect(try await send(app, .abortCutover, onlyCutoverTrial: shown) == .ok)
        #expect(harness.journal.snapshot().cutover?.state == .rolledBack(reason: .aborted))
        #expect(harness.journal.snapshot().intent == nil)
        #expect(try await send(app, .abortCutover, onlyCutoverTrial: shown) == .error(.cutoverTrialChanged))
        try await harness.journal.mutate(generation: harness.controller.currentGeneration) { $0.cutover = nil }
        #expect(try await send(app, .abortCutover, onlyCutoverTrial: shown) == .error(.cutoverTrialChanged))
        #expect(try await send(app, .abortCutover) == .ok)
        await app.invalidate()
    }

    /// A confirm that names a trial (the first-connection test) never confirms another one: that trial keeps its automatic
    /// return. The named trial is confirmed, and the CLI's unnamed confirm is unchanged.
    @Test
    func `a confirm that names a trial confirms only that trial`() async throws {
        let harness = try ControllerHarness()
        try await arm(harness)
        let armed = try #require(harness.journal.snapshot().cutover?.id)
        let app = try await connectedApp(harness)
        #expect(try await send(app, .confirmCutover, onlyCutoverTrial: UUID()) == .error(.cutoverTrialChanged))
        #expect(harness.journal.snapshot().cutover?.isArmed == true)
        #expect(try await send(app, .confirmCutover, onlyCutoverTrial: armed) == .ok)
        #expect(harness.journal.snapshot().cutover?.state == .confirmed)
        await app.invalidate()
    }

    /// M04-T37 fix round 1 (REV-M04-T37 Medium): a guarded disarm held before its durable write, then a newer cutover start
    /// of the profile. The disarm passed its trial check, so no trial arms until it ends: the start is refused, and the
    /// disarm never clears the selection of a trial armed after its check.
    @Test
    func `a cutover start is refused while a guarded disarm is in flight`() async throws {
        try await expectReleased { harness, sink in try await refuseStartDuringDisarm(harness, sink) }
    }

    private func refuseStartDuringDisarm(_ harness: ControllerHarness, _ sink: OperationLogSink) async throws {
        try await harness.install()
        // A copy: the controller keeps the predicate, and the harness owns the controller.
        let profileID = harness.profile.id
        let gate = PointGate { $0 == .disarming(profileID) }
        await harness.controller.setOnDemandPause(gate.pause)
        let app = try await connectedApp(harness)
        let disarm = Task {
            try await send(app, .disarmOnDemand(profileID: profileID), unlessCutoverArmed: true)
        }
        try await gate.reached()
        await #expect(throws: DaemonFailure(code: .slotRefused)) { try await startTrial(harness) }
        #expect(harness.journal.snapshot().cutover == nil)
        gate.open()
        #expect(try await disarm.value == .ok)
        #expect(sink.lines.contains("cutover start refused: a guarded stop is in flight"))
        try await startTrial(harness)
        #expect(harness.journal.snapshot().cutover?.isArmed == true)
        await app.invalidate()
        try await harness.controller.abortCutover(connectionUID: ControllerHarness.uid)
    }

    /// M04-T38 (REV-M04-T37b Low): the guarded disarm's hold on trial arming ends however the request ends. A disarm that
    /// fails after taking the hold, one whose request is cancelled while it waits before its durable write, and one whose
    /// app disconnects meanwhile each release it: a cutover start that follows is armed.
    @Test(arguments: [DisarmEnd.failed, .cancelled, .disconnected])
    func `a guarded disarm releases its hold on arming however it ends`(_ end: DisarmEnd) async throws {
        try await expectReleased { harness, sink in try await endDisarm(end, harness, sink) }
    }

    private func endDisarm(_ end: DisarmEnd, _ harness: ControllerHarness, _ sink: OperationLogSink) async throws {
        try await harness.install()
        let app = try await connectedApp(harness)
        if end == .failed {
            // An unknown profile: admitted past the trial check (the hold is taken), refused by the registry.
            let reply = try await send(app, .disarmOnDemand(profileID: UUID()), unlessCutoverArmed: true)
            #expect(reply != .ok)
        } else {
            let profileID = harness.profile.id
            let gate = PointGate { $0 == .disarming(profileID) }
            await harness.controller.setOnDemandPause(gate.pause)
            let disarm = Task {
                try await send(app, .disarmOnDemand(profileID: profileID), unlessCutoverArmed: true)
            }
            try await gate.reached()
            await #expect(throws: DaemonFailure(code: .slotRefused)) { try await startTrial(harness) }
            #expect(sink.lines.contains("cutover start refused: a guarded stop is in flight"))
            if end == .cancelled {
                disarm.cancel()
            } else {
                await app.invalidate()
            }
            gate.open()
            _ = await disarm.result
        }
        try await startTrial(harness)
        #expect(harness.journal.snapshot().cutover?.isArmed == true)
        await app.invalidate()
        try await harness.controller.abortCutover(connectionUID: ControllerHarness.uid)
    }

    /// M04-T37 fix round 1 (REV-M04-T37 Medium): a trial armed in the journal whose start has yet to reserve the intent. The
    /// app's guarded stopCurrent finds nothing to stop and is still refused, with the trial named, so the app asks; the
    /// CLI's unguarded one stays `.ok`, and another user's trial is neither disclosed nor refused.
    @Test
    func `a guarded stopCurrent with nothing to stop is refused while a trial is armed before its intent`() async throws {
        let harness = try ControllerHarness()
        try await harness.install()
        let deadline = harness.clock.wallNow.addingTimeInterval(60)
        let trial = CutoverRecord(
            profileID: harness.profile.id, ownerUID: ControllerHarness.uid, deadline: deadline, awakeDeadline: .seconds(60),
        )
        try await harness.journal.mutate(generation: harness.controller.currentGeneration) { $0.cutover = trial }
        #expect(await harness.controller.activeProfileID() == nil)
        let app = try await connectedApp(harness)
        #expect(try await send(app, .stopCurrent(reason: .userRequested), unlessCutoverArmed: true)
            == .error(.cutoverArmed(deadline: deadline, trial: trial.id)))
        #expect(try await send(app, .stopCurrent(reason: .userRequested)) == .ok)
        try await harness.controller.refuseIdleStopWhileTrialArmed(callerUID: ControllerHarness.uid + 1)
        #expect(harness.journal.snapshot().cutover == trial)
        await app.invalidate()
    }

    /// Runs `body` on a harness of its own, then requires that nothing keeps the harness or its state directory.
    private func expectReleased(_ body: (ControllerHarness, OperationLogSink) async throws -> Void) async throws {
        weak var released: ControllerHarness?
        let root: URL
        do {
            let sink = OperationLogSink()
            let harness = try ControllerHarness(operationLog: sink.append)
            released = harness; root = harness.root
            try await body(harness, sink)
        }
        #expect(released == nil)
        #expect(!FileManager.default.fileExists(atPath: root.path))
    }

    private func arm(_ harness: ControllerHarness) async throws {
        try await harness.install()
        try await startTrial(harness)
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

    private func send(
        _ app: InMemoryXPCTransport, _ request: Request, unlessCutoverArmed: Bool? = nil, onlyCutoverTrial: UUID? = nil,
    ) async throws -> Reply {
        let envelope = Envelope(unlessCutoverArmed: unlessCutoverArmed, onlyCutoverTrial: onlyCutoverTrial, body: request)
        return try await WireCodec.decode(Reply.self, from: app.send(envelope.encoded(), secrets: nil))
    }
}

/// How the guarded disarm ends (M04-T38).
private enum DisarmEnd: Sendable {
    case failed, cancelled, disconnected
}

/// Holds the controller's first daemon-store secrets read until the test opens it (M04-T37 fix round 1).
private final class HeldSecretRead: Sendable {
    private let first = Mutex(true)
    private let entered: AsyncStream<Void>
    private let enter: AsyncStream<Void>.Continuation
    private let released: AsyncStream<Void>
    private let release: AsyncStream<Void>.Continuation

    init() {
        (entered, enter) = AsyncStream.makeStream()
        (released, release) = AsyncStream.makeStream()
    }

    func hold() async {
        guard first.withLock({ isFirst in
            defer { isFirst = false }
            return isFirst
        }) else { return }
        enter.yield()
        for await _ in released {
            return
        }
    }

    func reached() async {
        for await _ in entered {
            return
        }
    }

    func open() {
        release.yield()
    }
}

private struct HeldLoadStore: TunnelSecretStoring {
    let base: any TunnelSecretStoring
    let held: HeldSecretRead

    func saveBundle(_ bytes: consuming SecretBytes, profileID: UUID) async throws {
        try await base.saveBundle(bytes, profileID: profileID)
    }

    func loadBundle(profileID: UUID) async throws -> SecretBytes {
        await held.hold()
        return try await base.loadBundle(profileID: profileID)
    }

    func deleteBundle(profileID: UUID) async throws {
        try await base.deleteBundle(profileID: profileID)
    }

    func storedBundleProfileIDs() async throws -> [UUID] {
        try await base.storedBundleProfileIDs()
    }

    func removeAllSecrets() async throws {
        try await base.removeAllSecrets()
    }

    func removeAllBundles() async throws {
        try await base.removeAllBundles()
    }

    func removeWrappingKey() async throws {
        try await base.removeWrappingKey()
    }
}
