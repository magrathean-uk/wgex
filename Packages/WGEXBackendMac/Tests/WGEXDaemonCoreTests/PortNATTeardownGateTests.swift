// SPDX-License-Identifier: MIT
import Foundation
import Synchronization
import Testing
import WGEXCore
@testable import WGEXDaemonCore
import WGEXDaemonProtocol

/// M08-T19b: one controller row per double fault the final M08-T19 review left in the disconnect ordering, over the real
/// enforcer and the scripted pfctl (which disables pf when the reference is released).
@Suite(.timeLimit(.minutes(1)))
private struct PortNATDoubleFaultTests {
    typealias L = PortNATFixture
    typealias S = PortNATStopTests
    typealias T = PortNATDisconnectTableTests

    final class Switch: Sendable {
        let on = Mutex(false)
    }

    /// The ownership journal fails the write a release makes (no token, no attempt) while the switch is on.
    final class ReleaseWriteFault: PFTokenJournalling {
        let base: DaemonPFTokenJournal, fault: Switch
        init(_ journal: DaemonJournal, _ fault: Switch) {
            base = DaemonPFTokenJournal(journal: journal); self.fault = fault
        }

        func readState() -> PFTokenState {
            base.readState()
        }

        func writeState(_ state: PFTokenState) throws {
            if fault.on.withLock({ $0 }), state.token == nil, state.attempt == nil {
                throw DaemonFailure.pfJournal
            }
            try base.writeState(state)
        }

        func readToken() -> String? {
            base.readToken()
        }

        func writeNATRecovery(sources: [String], interfaces: [String], emptyPending: Bool) throws {
            try base.writeNATRecovery(sources: sources, interfaces: interfaces, emptyPending: emptyPending)
        }
    }

    /// Finding 1: `-X` drops the last reference (pf is disabled) and the ownership write fails. The token is gone, so the
    /// fail-closed path takes a new reference before its blocking load instead of loading rules pf would not evaluate.
    @Test
    func `a journal write failure after the release takes a new reference before any blocking load`() async throws {
        let fault = Switch()
        let rig = try await S.rig(tokenJournal: { ReleaseWriteFault($0, fault) })
        let controller = rig.harness.controller
        fault.on.withLock { $0 = true }
        #expect(await !S.stop(rig), "the stop fails on the ownership write after the release")
        #expect(await rig.system.calls.contains(["-X", "99"]), "the release took effect")
        let loaded = await rig.system.loaded, enabled = await rig.system.pfEnabled, held = await rig.system.referenceHeld
        #expect(L.isBlocking(loaded) && enabled && held, "the blocking text is loaded under a new reference")
        await T.check(rig, controller, translated: true, "release write fault")
        await T.tick(rig, controller)
        await T.check(rig, controller, translated: true, "release write fault retry")
        fault.on.withLock { $0 = false }
        await T.tick(rig, controller)
        #expect(await T.check(rig, controller, translated: true, "release write fault healed"))
        #expect(await !rig.system.pfEnabled)
        let unowned = await rig.system.blockingCommitsWithoutReference
        #expect(unowned.isEmpty, "blocking loads pf would not evaluate, at calls \(unowned)")
    }

    /// The end state cannot show the order, so the check of the rows that release must see it in the calls.
    @Test
    func `a blocking commit between a release and the reacquisition is caught though the end state is right`() async throws {
        let system = PFNATSystem(), text = PFNATSystem.finalDrop + "\n"
        for arguments in [["-E"], L.commit, ["-X", "99"], L.commit, ["-E"], L.commit] {
            _ = try await system.run(arguments: arguments, input: Data(arguments == L.commit ? text.utf8 : "".utf8), deadline: 1)
        }
        let loaded = await system.loaded, enabled = await system.pfEnabled, held = await system.referenceHeld
        #expect(L.isBlocking(loaded) && enabled && held)
        #expect(await system.blockingCommitsWithoutReference == [3])
    }

    /// Finding 2: the stop's DNS removal fails twice, so its retry waits in the longer backoff; a tick before it is due
    /// meets repeated `-vsr` failures. Maintenance holds the stop's blocking policy: no empty anchor, no release, A and
    /// the reference kept, until the stop's own retry removes DNS first.
    @Test
    func `a tick inside the backoff after a second DNS removal failure keeps the reference and A`() async throws {
        let rig = try await S.rig()
        let controller = rig.harness.controller
        rig.harness.trace.fail(at: "dns.remove", repeating: true)
        #expect(await !S.stop(rig))
        await T.tick(rig, controller)
        let due = try #require(await controller.maintenanceState.retryAt)
        await rig.system.failCanaryReads()
        let start = await rig.system.calls.count
        rig.harness.clock.advance(.seconds(6))
        #expect(rig.harness.clock.now < due, "the tick falls inside the backoff window")
        try? await controller.tick()
        let calls = await Array(rig.system.calls[start...]), anchors = await Array(rig.system.anchorAfter[start...])
        #expect(calls.contains(["-a", "com.apple/wgex", "-vsr"]), "the tick verified the held text and met the faults")
        #expect(!calls.contains { $0.first == "-X" }, "no release ahead of the DNS removal")
        #expect(!anchors.contains(""), "the anchor is never emptied ahead of the DNS removal")
        let journal = rig.harness.journal.snapshot()
        let enabled = await rig.system.pfEnabled, held = await rig.system.referenceHeld
        #expect(enabled && held && journal.pfToken != nil)
        #expect(journal.pfNATSources == [L.source] && journal.pfEmptyPending != true)
        await T.check(rig, controller, translated: true, "tick inside the backoff")
        await T.heal(rig)
        await T.tick(rig, controller)
        #expect(await T.check(rig, controller, translated: true, "DNS removal healed"))
    }

    /// Finding 3: a restart after a failed disconnect whose startup `.error` and its fail-closed fallback both fail to
    /// prove the anchor. The first publication, captured as the startup fence opens, says failed, never idle.
    @Test
    func `a restart whose restore cannot prove the anchor publishes failed before the fence opens`() async throws {
        let rig = try await S.rig()
        await T.inject([.blockingCommit], rig)
        #expect(await !S.stop(rig))
        let controller = try T.restarted(rig)
        await #expect(throws: (any Error).self) { try await controller.prepareStartupBlocking() }
        let first = try await controller.publicationMeasurement(nextSequence: { 1 })
        #expect(T.failed(first.status.phase), "the first publication says \(first.status.phase)")
        #expect([.unknown, .blocked].contains(first.status.protection), "\(first.status.protection)")
        await T.check(rig, controller, translated: true, "restart under the fault")
        await T.heal(rig)
        await T.tick(rig, controller)
        #expect(await T.check(rig, controller, translated: true, "restart healed"))
    }

    /// Where the blocking-load fault of the rollback row starts (M08-T19b R1 low).
    enum RollbackFault: String, CaseIterable, Sendable {
        /// From the first blocking load: the rollback's replacement fails while NAT is still installed.
        case blockingCommit
        /// Once the empty text is committed: the rollback reaches the empty commit and its read-back first.
        case blockingAfterEmpty
    }

    /// Finding 4: the real cutover rollback calls the policy port itself. Persistent empty read-back and blocking-load
    /// faults exhaust its inline attempts; it arms the periodic retry, which runs the rollback again once they heal.
    /// R1: with the blocking fault after the empty commit the row reaches that commit and its read-back, and a tick after
    /// the faults heal, inside the longer backoff, never replays the trial's tunnel pass or publishes protected (R1-2).
    @Test(arguments: RollbackFault.allCases)
    func `a cutover rollback that exhausts its inline attempts is resumed by the periodic retry once healed`(
        fault: RollbackFault,
    ) async throws {
        let rig = try await S.rig(cutover: true, liveness: true)
        let controller = rig.harness.controller
        await rig.system.failEmptyFilterReads()
        switch fault {
        case .blockingCommit: await rig.system.failBlockingLoads()
        case .blockingAfterEmpty: await rig.system.failBlockingLoadsAfterEmptyCommit()
        }
        let start = await rig.system.calls.count
        await #expect(throws: (any Error).self) { try await controller.abortCutover(connectionUID: ControllerHarness.uid) }
        if fault == .blockingAfterEmpty {
            let calls = await Array(rig.system.calls[start...]), anchors = await Array(rig.system.anchorAfter[start...])
            let empty = try #require(calls.indices.first { calls[$0] == L.commit && anchors[$0].isEmpty }, "the empty commit")
            #expect(calls[empty...].contains(["-a", "com.apple/wgex", "-sr"]), "the empty commit is read back")
        }
        #expect(rig.harness.journal.snapshot().cutover?.rollbackPending == true)
        #expect(await controller.maintenanceState.retryAt != nil, "the failed rollback arms the periodic retry")
        await T.check(rig, controller, translated: true, "rollback under the faults")
        await T.tick(rig, controller)
        await T.check(rig, controller, translated: true, "rollback retry under the faults")
        await T.heal(rig)
        await PortNATTeardownGateTests.tickBeforeRetry(rig, controller, "\(fault) healed tick before the rollback's retry")
        await T.tick(rig, controller)
        #expect(await T.check(rig, controller, translated: true, "rollback healed"), "the healed retry completes the rollback")
        #expect(rig.harness.journal.snapshot().cutover?.rollbackPending == false)
        #expect(await !rig.system.pfEnabled)
    }
}

/// M08-T19b repair round 1: the teardown gate. While a stop or a cutover rollback has its teardown pending, no other path
/// empties the anchor, releases the reference or clears the NAT record; the pending teardown removes DNS first and
/// releases after. One controller row per finding of the Tier A review of 66284f26, over the real enforcer and the
/// scripted pfctl (which disables pf when the reference is released).
@Suite(.timeLimit(.minutes(1)))
private struct PortNATTeardownGateTests {
    typealias L = PortNATFixture
    typealias S = PortNATStopTests
    typealias T = PortNATDisconnectTableTests
    typealias D = PortNATDoubleFaultTests

    /// The controller's daemon journal fails every write that records the cutover rollback (its state or
    /// `rollbackPending`) while the switch is on; every other write goes through.
    final class RollbackRecordFault: DaemonJournalling {
        let base: DaemonJournal, fault: D.Switch
        init(_ base: DaemonJournal, _ fault: D.Switch) {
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

    /// The controller's daemon journal fails every write while the switch is on.
    final class WriteFault: DaemonJournalling {
        let base: DaemonJournal, fault: D.Switch
        init(_ base: DaemonJournal, _ fault: D.Switch) {
            self.base = base; self.fault = fault
        }

        func snapshot() -> DaemonJournalDocument {
            base.snapshot()
        }

        func allocate(intent: TunnelIntent?, deletingSecretsOf: UUID?) throws -> Generation {
            if fault.on.withLock({ $0 }) {
                throw HostTestError.injected
            }
            return try base.allocate(intent: intent, deletingSecretsOf: deletingSecretsOf)
        }

        func mutate(generation: Generation?, _ body: (inout DaemonJournalDocument) throws -> Void) throws {
            if fault.on.withLock({ $0 }) {
                throw HostTestError.injected
            }
            try base.mutate(generation: generation, body)
        }

        func purgeStateFiles() throws {
            try base.purgeStateFiles()
        }
    }

    /// The next process with its daemon journal wrapped: a new controller and enforcer over the same state, pfctl and ports.
    static func restarted(
        _ rig: S.Rig, journal transform: @escaping @Sendable (DaemonJournal) -> any DaemonJournalling,
    ) throws -> TunnelController {
        let harness = rig.harness, system = rig.system
        let journal = try DaemonJournal(directory: StateDirectory(root: harness.root))
        let enforcer = try PolicyEnforcer(
            runner: PFCtl(system: system), journal: DaemonPFTokenJournal(journal: journal),
            context: PFContext(underlay: PFInterface("en0"), consoleUID: 501),
            canaryProbe: { @Sendable in await system.probe() },
        )
        let ports = DaemonPorts(
            engineFactory: harness.ports, routes: harness.ports, dns: harness.ports, policy: enforcer,
            resolver: harness.ports, device: harness.ports, verifier: S.EngineVerifier(), reality: harness.ports,
            selfTest: UnavailableSelfTestProbes(),
        )
        return TunnelController(
            registry: harness.registry, secureInstall: VerifiedSecureInstall(), journal: transform(journal),
            secrets: harness.store, ports: ports, underlay: L.underlay(), clock: harness.clock, operationClock: harness.clock,
        )
    }

    /// The gate held since call `start`: no release, the anchor never emptied, the blocking text loaded under the held
    /// reference and A still journalled.
    static func expectHeld(_ rig: S.Rig, since start: Int, journal: DaemonJournalDocument? = nil, _ label: String) async {
        let calls = await Array(rig.system.calls[start...]), anchors = await Array(rig.system.anchorAfter[start...])
        let loaded = await rig.system.loaded, enabled = await rig.system.pfEnabled, held = await rig.system.referenceHeld
        let journal = journal ?? rig.harness.journal.snapshot()
        #expect(!calls.contains { $0.first == "-X" }, "\(label): no release while the teardown is pending")
        #expect(!anchors.contains(""), "\(label): the anchor is never emptied while the teardown is pending")
        #expect(L.isBlocking(loaded) && enabled && held, "\(label): the blocking text under the held reference")
        #expect(journal.pfToken != nil && journal.pfNATSources == [L.source], "\(label): the reference and A stay journalled")
    }

    /// Finding R1-2: a tick before the rollback's retry is due, with pf healed, verifies the journalled policy. It never
    /// commits the trial's tunnel pass again or publishes protected after the trial's engine and routes are gone.
    static func tickBeforeRetry(_ rig: S.Rig, _ controller: TunnelController, _ label: String) async {
        guard let due = await controller.maintenanceState.retryAt else {
            Issue.record("\(label): no periodic retry armed"); return
        }
        let start = await rig.system.calls.count
        rig.harness.clock.advance(.seconds(1))
        #expect(rig.harness.clock.now < due, "\(label): the tick falls before the retry is due")
        try? await controller.tick()
        let calls = await Array(rig.system.calls[start...]), anchors = await Array(rig.system.anchorAfter[start...])
        #expect(!zip(calls, anchors).contains { $0 == L.commit && $1.contains("on utun4") }, "\(label): no tunnel pass")
        #expect(await controller.status.protection != .protected, "\(label): never protected without the engine")
        await T.check(rig, controller, translated: true, label)
    }

    /// Finding R1-1 (stop watchdog): the stop expires while its DNS removal is outstanding. The expiry holds the stop's
    /// blocking text and the reference instead of applying the empty anchor; the recovery then removes the resources and
    /// completes the disconnect.
    @Test
    func `a stop that expires while its DNS removal is outstanding holds the blocking text`() async throws {
        let gate = StepGate(point: .removeDNS, enabled: false)
        let rig = try await S.rig(gate: gate)
        let controller = rig.harness.controller
        await gate.enable()
        let stop = Task { await S.stop(rig) }
        await gate.wait()
        // The deadline arms on a task of its own. Armed after the advance, nothing would ever move the clock to it.
        do { try await waitForCondition { rig.harness.clock.pendingSleeps.contains(.seconds(60)) } } catch {
            await gate.release()
            _ = await stop.value
            throw error
        }
        let start = await rig.system.calls.count
        rig.harness.clock.advance(.seconds(61))
        #expect(await !stop.value, "the stop expires")
        await gate.release()
        await Self.expectHeld(rig, since: start, "expired stop")
        #expect(await T.failed(controller.status.phase))
        await T.check(rig, controller, translated: true, "expired stop")
        await T.tick(rig, controller)
        #expect(await T.check(rig, controller, translated: true, "recovery after the expiry"))
    }

    /// Finding R1-1 (settings): after an ordinary DNS removal error, an authorised settings write with lockdown off during
    /// the backoff keeps the stop's blocking text and its failure; the stop's retry completes once DNS heals.
    @Test
    func `a settings write with lockdown off during a pending DNS teardown holds the blocking text`() async throws {
        let rig = try await S.rig()
        let controller = rig.harness.controller
        rig.harness.trace.fail(at: "dns.remove", repeating: true)
        #expect(await !S.stop(rig))
        let start = await rig.system.calls.count
        try? await controller.setGlobalSettings(.defaults, connectionUID: ControllerHarness.uid)
        await Self.expectHeld(rig, since: start, "settings write")
        #expect(await T.failed(controller.status.phase), "the stop's failure stands")
        await T.check(rig, controller, translated: true, "settings write")
        await T.heal(rig)
        await T.tick(rig, controller)
        #expect(await T.check(rig, controller, translated: true, "DNS removal healed"))
    }

    /// Finding R1-7 (low): SIGTERM while the stop's DNS removal is pending keeps the blocking text and the reference; the
    /// next process's recovery removes the resources and then completes the disconnect.
    @Test
    func `SIGTERM during a pending DNS teardown keeps the blocking text and the reference for the next process`() async throws {
        let rig = try await S.rig()
        rig.harness.trace.fail(at: "dns.remove", repeating: true)
        #expect(await !S.stop(rig))
        let start = await rig.system.calls.count
        try? await rig.harness.controller.shutdownCleanly()
        await Self.expectHeld(rig, since: start, "SIGTERM")
        await T.heal(rig)
        let next = try T.restarted(rig)
        try? await next.reconcileAtStartup()
        #expect(await T.check(rig, next, translated: true, "the next process completes the disconnect"))
    }

    /// Finding R1-3: the rollback's DNS removal fails. The rollback holds the blocking text instead of emptying the anchor
    /// and releasing, and keeps its retry armed while pf is healthy and DNS still fails, until both complete.
    @Test
    func `a rollback whose DNS removal fails holds the blocking text and keeps its retry armed until DNS heals`() async throws {
        let rig = try await S.rig(cutover: true)
        let controller = rig.harness.controller
        rig.harness.trace.fail(at: "dns.remove", repeating: true)
        let start = await rig.system.calls.count
        await #expect(throws: (any Error).self) { try await controller.abortCutover(connectionUID: ControllerHarness.uid) }
        await Self.expectHeld(rig, since: start, "rollback")
        #expect(rig.harness.journal.snapshot().cutover?.rollbackPending == true)
        #expect(await controller.maintenanceState.retryAt != nil, "the rollback arms its retry")
        await T.check(rig, controller, translated: true, "rollback under the DNS fault")
        await T.tick(rig, controller)
        await Self.expectHeld(rig, since: start, "rollback retry with pf healthy and DNS failing")
        #expect(await controller.maintenanceState.retryAt != nil, "the retry stays armed while DNS fails")
        rig.harness.trace.fail(at: nil)
        await T.tick(rig, controller)
        #expect(await T.check(rig, controller, translated: true, "DNS removal healed"))
        #expect(rig.harness.journal.snapshot().cutover?.rollbackPending == false)
        #expect(await !rig.system.pfEnabled)
    }

    /// Finding R1-5: both writes of the rollback's record fail and its pf steps fail, so the trial stays armed in the
    /// journal. Once storage and pf heal, the retry completes the rollback, never an ordinary stop.
    @Test
    func `a rollback whose record never reaches the journal is completed by the retry, not an ordinary stop`() async throws {
        let fault = D.Switch()
        let rig = try await S.rig(cutover: true, journalTransform: { RollbackRecordFault($0, fault) })
        let controller = rig.harness.controller
        fault.on.withLock { $0 = true }
        await rig.system.failEmptyFilterReads()
        await #expect(throws: (any Error).self) { try await controller.abortCutover(connectionUID: ControllerHarness.uid) }
        let trial = try #require(rig.harness.journal.snapshot().cutover)
        #expect(!trial.rollbackPending, "both writes of the rollback's record failed")
        #expect(trial.state != .confirmed && trial.state != .rolledBack(reason: .aborted), "the trial stays armed")
        #expect(await controller.maintenanceState.retryAt != nil, "the failed rollback arms the periodic retry")
        await T.check(rig, controller, translated: true, "rollback with its record lost")
        // Storage heals first, so this retry gets as far as the empty anchor and meets the read fault there.
        fault.on.withLock { $0 = false }
        let start = await rig.system.calls.count
        await T.tick(rig, controller)
        let calls = await Array(rig.system.calls[start...]), anchors = await Array(rig.system.anchorAfter[start...])
        let empty = try #require(
            calls.indices.first { calls[$0] == L.commit && anchors[$0].isEmpty }, "the retry never committed the empty anchor",
        )
        #expect(calls.indices.contains { $0 > empty && calls[$0] == ["-a", "com.apple/wgex", "-sr"] && anchors[$0].isEmpty })
        #expect(rig.harness.journal.snapshot().cutover?.rollbackPending == true, "the unread anchor leaves the rollback pending")
        #expect(await controller.maintenanceState.retryAt != nil, "and arms another retry")
        await T.check(rig, controller, translated: true, "rollback retry under the read fault")
        await T.heal(rig)
        await T.tick(rig, controller)
        let healed = try #require(rig.harness.journal.snapshot().cutover)
        #expect(healed.state == .rolledBack(reason: .aborted) && !healed.rollbackPending, "the retry rolled back: \(healed.state)")
        #expect(await T.check(rig, controller, translated: true, "rollback completed"))
        #expect(await !rig.system.pfEnabled, "the reference is released")
    }

    /// Finding R1-4: `-X` drops the last reference (pf disabled) but reports an error, and the follow-up reference read
    /// fails. Ownership is unknown, so no blocking text is loaded until a fresh reference is taken and pf evaluates it.
    @Test
    func `a release whose reference read-back fails takes a fresh reference before any blocking load`() async throws {
        let rig = try await S.rig()
        let controller = rig.harness.controller
        await rig.system.failRelease(); await rig.system.failReferenceReadAfterRelease()
        #expect(await !S.stop(rig))
        let loaded = await rig.system.loaded, enabled = await rig.system.pfEnabled, held = await rig.system.referenceHeld
        #expect(L.isBlocking(loaded) && enabled && held, "the blocking text is loaded only under a fresh reference")
        await T.check(rig, controller, translated: true, "release read-back fault")
        await T.tick(rig, controller)
        await T.check(rig, controller, translated: true, "release read-back fault retry")
        await T.heal(rig)
        await T.tick(rig, controller)
        #expect(await T.check(rig, controller, translated: true, "release read-back fault healed"))
        #expect(await !rig.system.pfEnabled)
        let unowned = await rig.system.blockingCommitsWithoutReference
        #expect(unowned.isEmpty, "blocking loads pf would not evaluate, at calls \(unowned)")
    }

    /// Finding R1-6 (low): the restart after a failed disconnect cannot clear the clean-shutdown marker. The first
    /// publication, captured as the startup fence opens, says failed, never idle.
    @Test
    func `a restart that cannot clear the clean-shutdown marker publishes failed before the fence opens`() async throws {
        let rig = try await S.rig()
        await T.inject([.blockingCommit], rig)
        #expect(await !S.stop(rig))
        await T.heal(rig)
        let fault = D.Switch()
        fault.on.withLock { $0 = true }
        let controller = try Self.restarted(rig, journal: { WriteFault($0, fault) })
        await #expect(throws: (any Error).self) { try await controller.prepareStartupBlocking() }
        let first = try await controller.publicationMeasurement(nextSequence: { 1 })
        #expect(T.failed(first.status.phase), "the first publication says \(first.status.phase)")
        #expect([.unknown, .blocked].contains(first.status.protection), "\(first.status.protection)")
        fault.on.withLock { $0 = false }
        await T.tick(rig, controller)
        #expect(await T.check(rig, controller, translated: true, "restart healed"))
    }
}
