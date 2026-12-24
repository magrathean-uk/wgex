// SPDX-License-Identifier: MIT
import Foundation
import Synchronization
import Testing
import WGEXCore
@testable import WGEXDaemonCore
import WGEXDaemonProtocol

/// M08-T19c: "teardown pending" is a journal mark written before a teardown's first destructive step and cleared only once
/// that teardown has finished. One controller row per finding of the final Tier A review of M08-T19b, over the real
/// enforcer and the scripted pfctl (which disables pf when the reference is released). The rows use no M08-T19c API, so
/// each runs, and fails, on the M08-T19b base.
@Suite(.timeLimit(.minutes(1)))
private struct PortNATDurableTeardownTests {
    typealias L = PortNATFixture
    typealias S = PortNATStopTests
    typealias T = PortNATDisconnectTableTests

    final class Switch: Sendable {
        let on = Mutex(false)
    }

    /// The controller's daemon journal fails every write that records the cutover rollback (its state or
    /// `rollbackPending`) while the switch is on; every other write goes through.
    final class RollbackRecordFault: DaemonJournalling {
        let base: DaemonJournal, fault: Switch
        init(_ base: DaemonJournal, _ fault: Switch) {
            self.base = base; self.fault = fault
        }

        func snapshot() -> DaemonJournalDocument {
            base.snapshot()
        }

        func allocate(intent: TunnelIntent?, deletingSecretsOf: UUID?) throws -> Generation {
            try base.allocate(intent: intent, deletingSecretsOf: deletingSecretsOf)
        }

        func mutate(generation: Generation?, _ body: (inout DaemonJournalDocument) throws -> Void) throws {
            if fault.on.withLock({ $0 }) {
                let before = base.snapshot().cutover
                var probe = base.snapshot()
                try body(&probe)
                if probe.cutover?.state != before?.state || probe.cutover?.rollbackPending != before?.rollbackPending {
                    throw HostTestError.injected
                }
            }
            try base.mutate(generation: generation, body)
        }

        func purgeStateFiles() throws {
            try base.purgeStateFiles()
        }
    }

    /// The gate held since call `start`: no release, the anchor never emptied, the blocking text under the held reference
    /// and A still journalled.
    static func expectHeld(_ rig: S.Rig, since start: Int, journal: DaemonJournalDocument? = nil, _ label: String) async {
        let calls = await Array(rig.system.calls[start...]), anchors = await Array(rig.system.anchorAfter[start...])
        let loaded = await rig.system.loaded, enabled = await rig.system.pfEnabled, held = await rig.system.referenceHeld
        let journal = journal ?? rig.harness.journal.snapshot()
        #expect(!calls.contains { $0.first == "-X" }, "\(label): no release while the teardown is pending")
        #expect(!anchors.contains(""), "\(label): the anchor is never emptied while the teardown is pending")
        #expect(L.isBlocking(loaded) && enabled && held, "\(label): the blocking text under the held reference")
        #expect(journal.pfToken != nil && journal.pfNATSources == [L.source], "\(label): the reference and A stay journalled")
    }

    /// Ticks until the disconnect completes, at most three periodic retries.
    static func healed(_ rig: S.Rig, _ controller: TunnelController, _ label: String) async {
        await T.heal(rig)
        for _ in 0 ..< 3 where await !T.check(rig, controller, translated: true, label) {
            await T.tick(rig, controller)
        }
        #expect(await T.check(rig, controller, translated: true, label), "\(label): the retry completes the disconnect")
    }

    /// Finding 1 (rollback): the rollback's DNS removal failed and the rollback is still inside its resource steps (parked
    /// inspecting the generation) when an underlay callback drains the slot and the watchdog fires. The rollback marked its
    /// teardown before any step, so the expiry holds the blocking text and the reference instead of emptying and releasing.
    @Test
    func `a watchdog during a rollback with DNS outstanding holds the blocking text`() async throws {
        let rig = try await S.rig(cutover: true)
        let controller = rig.harness.controller
        let inspect = StepGate(point: .inspectReality)
        await rig.harness.ports.suspendInspect(using: inspect)
        rig.harness.trace.fail(at: "dns.remove", repeating: true)
        let abort = Task { try? await controller.abortCutover(connectionUID: ControllerHarness.uid) }
        await inspect.wait()
        let start = await rig.system.calls.count
        await controller.operationExpired(id: controller.operationID)
        await Self.expectHeld(rig, since: start, "watchdog during the rollback")
        #expect(await T.failed(controller.status.phase))
        await inspect.release()
        await abort.value
        await Self.healed(rig, controller, "rollback after the watchdog")
        #expect(rig.harness.journal.snapshot().cutover?.rollbackPending == false)
    }

    /// Finding 1 (next process): a stop leaves its DNS removal pending; the next process's reconciliation is parked
    /// inspecting the journalled generation when its watchdog fires. The journalled mark holds the blocking text there too.
    @Test
    func `a restarted daemon's reconciliation watchdog holds the blocking text of the journalled teardown`() async throws {
        let rig = try await S.rig()
        rig.harness.trace.fail(at: "dns.remove", repeating: true)
        #expect(await !S.stop(rig))
        await rig.harness.controller.cancelBackgroundWork()
        let next = try T.restarted(rig)
        let inspect = StepGate(point: .inspectReality)
        await rig.harness.ports.suspendInspect(using: inspect)
        let recovery = Task { try? await next.reconcileAtStartup() }
        await inspect.wait()
        let start = await rig.system.calls.count
        await next.operationExpired(id: next.operationID)
        await Self.expectHeld(rig, since: start, journal: next.journal.snapshot(), "reconciliation watchdog")
        await inspect.release()
        await recovery.value
        await Self.healed(rig, next, "the next process after the watchdog")
    }

    /// Finding 2: SIGTERM cancels a stop parked before its DNS removal, which then errors. The stop marked its teardown when
    /// it began, so the cancellation that ends it early leaves the gate held: SIGTERM keeps the blocking text, the reference
    /// and A, and the next process completes the disconnect.
    @Test
    func `SIGTERM that cancels a stop before its DNS removal fails keeps the blocking text and the reference`() async throws {
        let gate = StepGate(point: .removeDNS, enabled: false)
        let rig = try await S.rig(gate: gate)
        rig.harness.trace.fail(at: "dns.remove", repeating: true)
        await gate.enable()
        let stop = Task { await S.stop(rig) }
        await gate.wait()
        let start = await rig.system.calls.count
        try? await rig.harness.controller.shutdownCleanly()
        #expect(await !stop.value)
        await Self.expectHeld(rig, since: start, "SIGTERM cancelled the stop")
        await T.heal(rig)
        let next = try T.restarted(rig)
        try? await next.reconcileAtStartup()
        await Self.healed(rig, next, "the next process completes the disconnect")
    }

    /// The engine verifier, parked at `gate` once it is enabled; insensitive to cancellation like the real adapter.
    struct ParkedVerifier: ProtectionVerifying {
        let gate: StepGate
        func verify(_ expectation: ProtectionExpectation) async throws {
            try await gate.adapterCall(.verify, generation: expectation.resources.generation)
            try await S.EngineVerifier().verify(expectation)
        }
    }

    /// Fix round 1 (blocker): a stop arrives while a maintenance tick is parked in the verifier; it clears the intent and
    /// waits for the tick. SIGTERM cancels the waiting stop, which ends at its cancellation check before its own teardown
    /// begins. The stop journalled its mark before it cleared the intent, so SIGTERM keeps the blocking text, the reference
    /// and A with the tunnel's DNS still installed, and the next process removes DNS before it releases.
    @Test
    func `SIGTERM while a stop waits for a maintenance operation keeps the blocking text until DNS is removed`() async throws {
        let parked = StepGate(point: .verify, enabled: false)
        let rig = try await S.rig(verifier: ParkedVerifier(gate: parked))
        let controller = rig.harness.controller
        let generation = await controller.currentGeneration
        await parked.enable()
        let tick = Task { await T.tick(rig, controller) }
        await parked.wait()
        let stop = Task { await S.stop(rig) }
        for _ in 0 ..< 10000 where await controller.intended != nil {
            await Task.yield()
        }
        #expect(await controller.intended == nil, "the stop cleared the intent and waits for the parked tick")
        #expect(rig.harness.journal.snapshot().pendingTeardown != nil, "the mark is journalled before the stop waits")
        let start = await rig.system.calls.count
        let shutdown = Task { try? await controller.shutdownCleanly() }
        for _ in 0 ..< 10000 where await controller.acceptingRequests {
            await Task.yield()
        }
        await parked.release()
        await shutdown.value
        _ = await tick.value
        #expect(await !stop.value, "SIGTERM cancelled the waiting stop")
        #expect(!rig.harness.trace.calls.contains("dns.remove"), "the cancelled stop never reached its DNS removal")
        #expect(await rig.harness.ports.dnsItems[generation] != nil, "the tunnel's DNS is still installed")
        await Self.expectHeld(rig, since: start, "SIGTERM cancelled the stop waiting for maintenance")
        let next = try T.restarted(rig)
        try? await next.reconcileAtStartup()
        await Self.healed(rig, next, "the next process removes DNS, then releases")
        #expect(await rig.harness.ports.dnsItems[generation] == nil, "DNS removed by the completed disconnect")
    }

    /// Finding 3: an older stop leaves DNS pending; a new start undoes the old generation (parked removing its addresses,
    /// its DNS removal failed) and a stop arrives meanwhile. The cancelled start undoes its own generation, which has no DNS,
    /// and its `.disconnected` goes through the gate: the older teardown keeps its blocking text and the reference.
    @Test
    func `a start's undo after an older stop left DNS pending holds the blocking text`() async throws {
        let rig = try await S.rig()
        let controller = rig.harness.controller
        rig.harness.trace.fail(at: "dns.remove", repeating: true)
        #expect(await !S.stop(rig), "the older stop leaves its DNS removal pending")
        let parked = StepGate(point: .configureInterface)
        await rig.harness.ports.suspendRemoveAddresses(using: parked)
        let restart = Task { try? await rig.harness.start() }
        await parked.wait()
        let start = await rig.system.calls.count
        let stop = Task { await S.stop(rig) }
        for _ in 0 ..< 10000 where await controller.intended != nil {
            await Task.yield()
        }
        #expect(await controller.intended == nil, "the stop reserved while the start undoes the old generation")
        await parked.release()
        _ = await restart.value
        #expect(await !stop.value, "the stop meets the same DNS fault")
        await Self.expectHeld(rig, since: start, "undo of the cancelled start")
        await Self.healed(rig, controller, "DNS removal healed")
    }

    /// Finding 4: with lockdown on, a translating tunnel's stop loads lockdown directly. Its NAT clean-up succeeds, but the
    /// journalled source stays until the DNS removal has succeeded, so the pending teardown keeps its NAT record.
    @Test
    func `a lockdown stop whose DNS removal fails keeps the NAT record until the retry removes DNS`() async throws {
        let rig = try await S.rig()
        let controller = rig.harness.controller
        var settings = MacGlobalSettings.defaults; settings.lockdown = true
        try await controller.setGlobalSettings(settings, connectionUID: ControllerHarness.uid)
        rig.harness.trace.fail(at: "dns.remove", repeating: true)
        #expect(await !S.stop(rig))
        let loaded = await rig.system.loaded, held = await rig.system.referenceHeld
        #expect(!loaded.isEmpty && !loaded.contains("nat on") && held, "lockdown under the reference")
        #expect(rig.harness.journal.snapshot().pfNATSources == [L.source], "A stays journalled while DNS is pending")
        #expect(await !L.namesSource(rig.system.stateLines), "the translation states are already clean")
        await T.heal(rig)
        await T.tick(rig, controller)
        let journal = rig.harness.journal.snapshot()
        #expect(journal.pfNATSources == nil && journal.pfEmptyPending == nil, "the finished teardown drops the record")
        let status = await controller.status
        #expect(status.phase == .idle && status.protection == .blocked, "\(status.phase) \(status.protection)")
        #expect(await !L.namesSource(rig.system.stateLines))
    }

    /// A filter that no longer evaluates WGEX's rules leaves the Lockdown text unmeasured for good. The stop and the uninstall
    /// still finish, and what the stop leaves is never called blocked.
    @Test(arguments: [false, true])
    func `a lockdown stop and an uninstall finish when pf does not evaluate the rules`(uninstalls: Bool) async throws {
        let rig = try await S.rig()
        let controller = rig.harness.controller
        var settings = MacGlobalSettings.defaults; settings.lockdown = true
        try await controller.setGlobalSettings(settings, connectionUID: ControllerHarness.uid)
        await rig.system.detachParent()
        if uninstalls {
            try await controller.uninstall(purgeState: false)
            #expect(rig.harness.journal.snapshot().uninstall?.completed == true)
            #expect(await rig.system.loaded.isEmpty)
            return
        }
        #expect(await S.stop(rig), "the stop finishes")
        let journal = rig.harness.journal.snapshot(), status = await controller.status
        #expect(journal.pfNATSources == nil && journal.pendingTeardown == nil, "nothing is left to retry")
        #expect(status.phase == .idle && status.protection == .unknown, "\(status.phase) \(status.protection)")
        #expect(await controller.protectionFailureReason == PolicyDoubt.notEvaluated.message)
        #expect(try await controller.publicationMeasurement(nextSequence: { 1 }).status.killSwitchActive == false)
    }

    /// Finding 5: an armed trial is aborted while a journal fault spans both writes of the rollback's record. Once
    /// storage heals, the periodic retry runs the rollback again, never an ordinary stop, and records it rolled back.
    @Test
    func `an armed cutover whose rollback record never reaches the journal is rolled back by the retry`() async throws {
        let fault = Switch()
        let rig = try await S.rig(cutover: true, journalTransform: { RollbackRecordFault($0, fault) })
        let controller = rig.harness.controller
        fault.on.withLock { $0 = true }
        await #expect(throws: (any Error).self) { try await controller.abortCutover(connectionUID: ControllerHarness.uid) }
        #expect(rig.harness.journal.snapshot().cutover?.isArmed == true, "both writes of the rollback's record failed")
        #expect(await controller.maintenanceState.retryAt != nil, "the failed rollback arms the periodic retry")
        fault.on.withLock { $0 = false }
        await T.tick(rig, controller)
        let healed = try #require(rig.harness.journal.snapshot().cutover)
        #expect(healed.state == .rolledBack(reason: .aborted) && !healed.rollbackPending, "the retry rolled back: \(healed.state)")
        #expect(await T.check(rig, controller, translated: true, "armed rollback completed"))
    }

    /// Finding 6: the rollback's bundle deletion fails through its inline attempts while DNS, pf and the completion write
    /// succeed. The admission barrier (`rollbackPending`) never stands without the periodic retry, which completes the
    /// rollback once the deletion heals.
    @Test
    func `a rollback whose bundle deletion fails keeps its retry armed until every step completes`() async throws {
        let rig = try await S.rig(cutover: true)
        let controller = rig.harness.controller
        rig.harness.trace.fail(at: "secrets.delete", repeating: true)
        await #expect(throws: (any Error).self) { try await controller.abortCutover(connectionUID: ControllerHarness.uid) }
        #expect(rig.harness.journal.snapshot().cutover?.rollbackPending == true, "the admission barrier stands")
        #expect(await controller.maintenanceState.retryAt != nil, "with the periodic retry armed")
        await T.heal(rig)
        await T.tick(rig, controller)
        #expect(rig.harness.journal.snapshot().cutover?.rollbackPending == false, "the retry completed every step")
        #expect(await T.check(rig, controller, translated: true, "bundle deletion healed"))
    }
}
