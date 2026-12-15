// SPDX-License-Identifier: MIT
import Foundation
import Synchronization
import Testing
import WGEXCore
@testable import WGEXDaemonCore
import WGEXDaemonProtocol

/// M08-T19d: one controller row per Medium the M08-T19c review left in the teardown (DEC-179), over the real enforcer and
/// the scripted pfctl (which disables pf when the reference is released). The rows use no M08-T19d API, so each runs,
/// and fails, on the M08-T19c base.
@Suite(.timeLimit(.minutes(1)))
private struct PortNATTeardownMediumTests {
    typealias L = PortNATFixture
    typealias S = PortNATStopTests
    typealias T = PortNATDisconnectTableTests

    typealias Switch = TeardownFaultSwitch
    typealias JournalFault = TeardownJournalFault
    typealias NATRecordFault = TeardownNATRecordFault

    /// The gate held since call `start` (as M08-T19c's rows check it): no release, the anchor never emptied, the blocking
    /// text under the held reference and A still journalled.
    static func expectHeld(_ rig: S.Rig, since start: Int, journal: DaemonJournalDocument? = nil, _ label: String) async {
        let calls = await Array(rig.system.calls[start...]), anchors = await Array(rig.system.anchorAfter[start...])
        let loaded = await rig.system.loaded, enabled = await rig.system.pfEnabled, held = await rig.system.referenceHeld
        let journal = journal ?? rig.harness.journal.snapshot()
        #expect(!calls.contains { $0.first == "-X" }, "\(label): no release while the teardown is pending")
        #expect(!anchors.contains(""), "\(label): the anchor is never emptied while the teardown is pending")
        #expect(L.isBlocking(loaded) && enabled && held, "\(label): the blocking text under the held reference")
        #expect(journal.pfToken != nil && journal.pfNATSources == [L.source], "\(label): the reference and A stay journalled")
    }

    /// Heals the faults, then ticks until the disconnect completes, at most three periodic retries.
    static func healed(_ rig: S.Rig, _ controller: TunnelController, _ label: String) async {
        await T.heal(rig)
        for _ in 0 ..< 3 where await !T.check(rig, controller, translated: true, label) {
            await T.tick(rig, controller)
        }
        #expect(await T.check(rig, controller, translated: true, label), "\(label): the retry completes the disconnect")
    }

    static func lockdown(_ controller: TunnelController) async throws {
        var settings = MacGlobalSettings.defaults; settings.lockdown = true
        try await controller.setGlobalSettings(settings, connectionUID: ControllerHarness.uid)
    }

    /// Item 1: `-X` drops the last reference (pf disabled) but reports an error, and every reference read fails through the
    /// fail-closed reacquisition and the periodic retry. The retry re-proves ownership before it loads anything, so no
    /// blocking text is loaded while pf, disabled by the release, would not evaluate it.
    @Test
    func `a retry after an unreadable release loads no blocking text before it re-proves the reference`() async throws {
        let rig = try await S.rig()
        let controller = rig.harness.controller
        await rig.system.failRelease(); await rig.system.failReferenceReadAfterRelease(4)
        #expect(await !S.stop(rig))
        await T.check(rig, controller, translated: true, "unreadable release")
        await T.tick(rig, controller)
        let loaded = await rig.system.loaded, enabled = await rig.system.pfEnabled
        #expect(!L.isBlocking(loaded) || enabled, "no blocking text while pf is disabled")
        await T.check(rig, controller, translated: true, "retry while the reference reads fail")
        await Self.healed(rig, controller, "reference reads healed")
        #expect(await !rig.system.pfEnabled, "the reference is released last")
    }

    /// Item 2: a journal from before M08-T19c holds no mark for a failed stop's teardown (no intent, the resources and the
    /// reference still owned). The next process marks the teardown before its inspection, so the watchdog that fires there
    /// holds the blocking text instead of emptying the anchor and releasing.
    @Test
    func `a legacy journal's teardown is marked before the restarted daemon's inspection`() async throws {
        let rig = try await S.rig()
        rig.harness.trace.fail(at: "dns.remove", repeating: true)
        #expect(await !S.stop(rig))
        await rig.harness.controller.cancelBackgroundWork()
        try rig.harness.journal.mutate(generation: nil) { $0.pendingTeardown = nil }
        let legacy = rig.harness.journal.snapshot()
        #expect(legacy.intent == nil && !legacy.resources.isEmpty && legacy.pfToken != nil, "a legacy journal's failed stop")
        let next = try T.restarted(rig)
        let inspect = StepGate(point: .inspectReality)
        await rig.harness.ports.suspendInspect(using: inspect)
        let recovery = Task { try? await next.reconcileAtStartup() }
        await inspect.wait()
        #expect(await next.journal.snapshot().pendingTeardown != nil, "the mark is journalled before the inspection")
        let start = await rig.system.calls.count
        await next.operationExpired(id: next.operationID)
        let held = await next.journal.snapshot()
        await Self.expectHeld(rig, since: start, journal: held, "legacy reconciliation watchdog")
        await inspect.release()
        await recovery.value
        await Self.healed(rig, next, "the next process after the watchdog")
    }

    /// Item 3 (stop): with lockdown on, the translating tunnel's stop keeps the NAT record until DNS is removed, then
    /// shrinks it. That shrink's write fails: the stop keeps its mark and reports failed, and the retry shrinks it.
    @Test
    func `a lockdown stop whose NAT record shrink fails keeps its mark and fails until the retry shrinks it`() async throws {
        let fault = Switch()
        let rig = try await S.rig(tokenJournal: { NATRecordFault($0, fault) })
        let controller = rig.harness.controller
        try await Self.lockdown(controller)
        fault.on.withLock { $0 = true }
        #expect(await !S.stop(rig), "the failed shrink fails the stop")
        var journal = rig.harness.journal.snapshot()
        #expect(journal.pendingTeardown != nil && journal.pfNATSources == [L.source], "the mark and the record stay")
        let phase = await controller.status.phase
        #expect(T.failed(phase), "\(phase)")
        #expect(await controller.maintenanceState.retryAt != nil, "the failed stop arms the periodic retry")
        fault.on.withLock { $0 = false }
        await T.tick(rig, controller)
        journal = rig.harness.journal.snapshot()
        #expect(journal.pendingTeardown == nil && journal.pfNATSources == nil, "the retry shrank the record and cleared the mark")
        let status = await controller.status
        #expect(status.phase == .idle && status.protection == .blocked, "\(status.phase) \(status.protection)")
    }

    /// Item 3 (lockdown recovery): a lockdown stop leaves DNS and its NAT record pending; the next process's lockdown
    /// recovery removes the resources and shrinks the record before it clears the mark.
    @Test
    func `lockdown recovery shrinks the NAT record before it clears the mark`() async throws {
        let rig = try await S.rig()
        try await Self.lockdown(rig.harness.controller)
        rig.harness.trace.fail(at: "dns.remove", repeating: true)
        #expect(await !S.stop(rig))
        #expect(rig.harness.journal.snapshot().pfNATSources == [L.source])
        await rig.harness.controller.cancelBackgroundWork()
        await T.heal(rig)
        let next = try T.restarted(rig)
        try await next.reconcileAtStartup()
        let journal = await next.journal.snapshot()
        #expect(journal.pendingTeardown == nil, "the recovered teardown finished")
        #expect(journal.pfNATSources == nil && journal.pfEmptyPending == nil, "the record shrank before the mark went")
        let loaded = await rig.system.loaded
        #expect(L.isBlocking(loaded) && !loaded.contains("nat on"), "lockdown stays")
    }

    /// Item 4: an uninstall meets an armed trial. Its rollback, in the uninstall's order, leaves the empty anchor, the NAT
    /// clean-up and the release to the uninstall's own steps, and the empty read-back there fails: the mark stays, so the
    /// SIGTERM that follows keeps the blocking text and the reference, and the next process's uninstall finishes.
    @Test
    func `an uninstall rollback keeps its mark until the uninstall's release`() async throws {
        let rig = try await S.rig(cutover: true)
        let controller = rig.harness.controller
        await rig.system.failEmptyFilterReads()
        await #expect(throws: DaemonFailure.uninstall(.emptyPolicy)) { try await controller.uninstall(purgeState: false) }
        #expect(rig.harness.journal.snapshot().pendingTeardown != nil, "the rollback's mark waits for the release")
        let start = await rig.system.calls.count
        try? await controller.shutdownCleanly()
        await Self.expectHeld(rig, since: start, "SIGTERM after the failed empty read-back")
        await T.heal(rig)
        let next = try T.restarted(rig)
        try await next.uninstall(purgeState: false)
        let journal = await next.journal.snapshot()
        #expect(journal.pendingTeardown == nil && journal.pfToken == nil && journal.uninstall?.completed == true)
        let loaded = await rig.system.loaded, enabled = await rig.system.pfEnabled
        #expect(loaded.isEmpty && !enabled, "empty anchor, reference released")
        #expect(await rig.system.violations == [])
    }

    /// Items 5 and 6 (rollback): an earlier failed stop's mark is still journalled when a trial is aborted, and every
    /// write of the rollback's record fails. The rollback's mark, held in this process only, removes nothing, and it is not
    /// masked by the older journalled mark: the periodic retry runs the rollback, never an ordinary stop.
    @Test
    func `a rollback whose record never reaches the journal is not masked by an older mark and removes nothing`() async throws {
        let fault = Switch()
        let rig = try await S.rig(cutover: true, journalTransform: { JournalFault.rollbackWrites($0, fault) })
        let controller = rig.harness.controller
        let generation = await controller.currentGeneration
        // The mark an earlier failed stop of the same profile left; a later start leaves it in place.
        try rig.harness.journal.mutate(generation: nil) {
            $0.pendingTeardown = PendingTeardownRecord(profileID: rig.harness.profile.id, dnsGenerations: [])
        }
        fault.on.withLock { $0 = true }
        let calls = rig.harness.trace.calls.count
        await #expect(throws: (any Error).self) { try await controller.abortCutover(connectionUID: ControllerHarness.uid) }
        #expect(!rig.harness.trace.calls.dropFirst(calls).contains("dns.remove"), "nothing removed on an unjournalled mark")
        #expect(await rig.harness.ports.dnsItems[generation] != nil, "the trial's DNS is still installed")
        let loaded = await rig.system.loaded, held = await rig.system.referenceHeld
        #expect(L.isBlocking(loaded) && held, "the rollback holds the blocking text under the reference")
        #expect(rig.harness.journal.snapshot().cutover?.isArmed == true, "the trial stays armed")
        #expect(await controller.maintenanceState.retryAt != nil, "the failed rollback arms the periodic retry")
        fault.on.withLock { $0 = false }
        await T.tick(rig, controller)
        let trial = try #require(rig.harness.journal.snapshot().cutover)
        #expect(trial.state == .rolledBack(reason: .aborted) && !trial.rollbackPending, "the retry rolled back: \(trial.state)")
        #expect(await T.check(rig, controller, translated: true, "rollback completed"))
    }

    /// Item 6 (stop): the teardown mark's write fails. The stop holds the blocking text, removes nothing on a mark held in
    /// memory only, reports failed and arms the retry, which writes the mark and completes the teardown.
    @Test
    func `a stop whose mark cannot be journalled removes nothing and fails until the retry`() async throws {
        let fault = Switch()
        let rig = try await S.rig(journalTransform: { JournalFault.markWrites($0, fault) })
        let controller = rig.harness.controller
        let generation = await controller.currentGeneration
        fault.on.withLock { $0 = true }
        let start = await rig.system.calls.count, calls = rig.harness.trace.calls.count
        #expect(await !S.stop(rig))
        #expect(!rig.harness.trace.calls.dropFirst(calls).contains("dns.remove"), "nothing removed on an unjournalled mark")
        #expect(await rig.harness.ports.dnsItems[generation] != nil, "the tunnel's DNS is still installed")
        await Self.expectHeld(rig, since: start, "stop with its mark unjournalled")
        #expect(await T.failed(controller.status.phase))
        #expect(await controller.maintenanceState.retryAt != nil, "the failed stop arms the periodic retry")
        fault.on.withLock { $0 = false }
        await Self.healed(rig, controller, "the retry journals the mark and completes")
        #expect(await rig.harness.ports.dnsItems[generation] == nil)
    }

    /// Item 6 (recovery stop): a stop while startup recovery is pending, with the mark's write failing, removes no
    /// journalled resource either.
    @Test
    func `a recovery stop whose mark cannot be journalled removes nothing`() async throws {
        let fault = Switch()
        let rig = try await S.rig(journalTransform: { JournalFault.markWrites($0, fault) })
        let controller = rig.harness.controller
        try await controller.recoveryFailed(.profileUnavailable)
        fault.on.withLock { $0 = true }
        let calls = rig.harness.trace.calls.count
        #expect(await !S.stop(rig))
        let made = Array(rig.harness.trace.calls.dropFirst(calls))
        #expect(!made.contains("reality.inspect") && !made.contains("dns.remove"), "nothing removed: \(made)")
        #expect(await T.failed(controller.status.phase))
        fault.on.withLock { $0 = false }
        #expect(await S.stop(rig), "the stop again, with its mark journalled, completes")
        #expect(await T.check(rig, controller, translated: true, "recovery stop completed"))
    }
}

/// M08-T19d fix round 1 (DEC-199): one invariant for journal-write failures. A teardown mark, an intent or an abort that
/// cannot be journalled runs nothing destructive (no PF release, no empty anchor, no bundle or intent deletion, no engine
/// left live); the blocking text holds, failed is published and a retry is armed that a lockdown change or a restart does
/// not disarm, and that retry finishes the pending operation. One row per review finding, over the real enforcer.
@Suite(.timeLimit(.minutes(1)))
private struct PortNATJournalOutageTests {
    typealias L = PortNATFixture
    typealias S = PortNATStopTests
    typealias T = PortNATDisconnectTableTests
    typealias M = PortNATTeardownMediumTests

    /// Every daemon journal write and every generation allocation fails while the switch is on.
    static func outage(_ fault: M.Switch) -> @Sendable (DaemonJournal) -> any DaemonJournalling {
        { M.JournalFault($0, fault, allocating: true) { _, _ in true } }
    }

    /// A failed stop of the translating tunnel (DNS removal fails) whose mark is then dropped: a journal from before
    /// M08-T19c, with no intent and no mark while the resources and the reference are still owned. DNS heals after.
    static func legacyJournal(lockdown: Bool = false) async throws -> S.Rig {
        let rig = try await S.rig()
        if lockdown {
            try await M.lockdown(rig.harness.controller)
        }
        rig.harness.trace.fail(at: "dns.remove", repeating: true)
        #expect(await !S.stop(rig))
        await rig.harness.controller.cancelBackgroundWork()
        try rig.harness.journal.mutate(generation: nil) { $0.pendingTeardown = nil }
        let legacy = rig.harness.journal.snapshot()
        #expect(legacy.intent == nil && !legacy.resources.isEmpty && legacy.pfToken != nil, "a legacy journal's failed stop")
        await T.heal(rig)
        return rig
    }

    static func protected(_ status: TunnelStatus) -> Bool {
        if case .active = status.phase {
            return true
        }
        return status.protection == .protected
    }

    /// Blocker 1 (Cutover.swift:364): the journal fails every write and the generation allocation while a live trial is
    /// aborted. The rollback leaves no engine listed, so its retry, once writes recover, runs the rollback; it never
    /// reasserts the trial's engine and publishes protected without the peer endpoint passes.
    @Test
    func `an abort during a journal outage leaves no live engine for the retry to reassert`() async throws {
        let fault = M.Switch()
        let rig = try await S.rig(cutover: true, journalTransform: Self.outage(fault))
        let controller = rig.harness.controller
        fault.on.withLock { $0 = true }
        await #expect(throws: (any Error).self) { try await controller.abortCutover(connectionUID: ControllerHarness.uid) }
        #expect(await controller.engines.isEmpty, "no engine left live under the blocking text")
        let loaded = await rig.system.loaded, held = await rig.system.referenceHeld
        #expect(L.isBlocking(loaded) && held, "the blocking text under the reference")
        #expect(await T.failed(controller.status.phase), "the failed rollback publishes failed")
        #expect(await controller.maintenanceState.retryAt != nil, "the failed rollback arms the retry")
        fault.on.withLock { $0 = false }
        for _ in 0 ..< 3 {
            await T.tick(rig, controller)
            #expect(await !Self.protected(controller.status), "the retry never reasserts the trial's engine")
        }
        let trial = try #require(rig.harness.journal.snapshot().cutover)
        #expect(trial.state == .rolledBack(reason: .aborted) && !trial.rollbackPending, "the retry rolled back: \(trial.state)")
        #expect(await T.check(rig, controller, translated: true, "rollback after the outage"))
    }

    /// Blocker 2 (Cutover.swift:369): a confirmed trial is aborted while every journal write fails. The abort reached no
    /// journal, so the bundle stays: the next process, which reads the confirmed trial and its intent, reconnects instead
    /// of waiting for secrets that the unjournalled abort deleted.
    @Test
    func `an unjournalled abort keeps the bundle and a restart reconnects the confirmed trial`() async throws {
        let fault = M.Switch()
        let rig = try await S.rig(cutover: true, journalTransform: Self.outage(fault))
        let controller = rig.harness.controller, profileID = rig.harness.profile.id
        try await controller.confirmCutover(connectionUID: ControllerHarness.uid)
        fault.on.withLock { $0 = true }
        await #expect(throws: (any Error).self) { try await controller.abortCutover(connectionUID: ControllerHarness.uid) }
        #expect(rig.harness.journal.snapshot().intent != nil, "the abort never reached the journal")
        _ = try await rig.harness.store.loadBundle(profileID: profileID)
        #expect(await T.failed(controller.status.phase))
        await controller.cancelBackgroundWork()
        let next = try T.restarted(rig)
        try? await next.reconcileAtStartup()
        let status = await next.status
        if case let .failed(_, _, needsSecrets) = status.phase {
            #expect(!needsSecrets, "the restart is not left waiting for secrets")
        }
        let generation = await next.currentGeneration
        #expect(status.phase == .active(generation), "the confirmed trial reconnects: \(status.phase)")
    }

    /// Blocker 3 (Reconciliation.swift:97): the next process cannot journal a legacy journal's mark. It keeps the mark in
    /// memory and fails the recovery before any removal, so the orderly shutdown that follows holds the blocking text
    /// and the reference while the tunnel's DNS is still installed.
    @Test
    func `a legacy mark that cannot be journalled holds the blocking text through shutdown`() async throws {
        let rig = try await Self.legacyJournal()
        let fault = M.Switch(); fault.on.withLock { $0 = true }
        let next = try T.restarted(rig, journalTransform: { M.JournalFault.markWrites($0, fault) })
        let calls = rig.harness.trace.calls.count
        await #expect(throws: (any Error).self) { try await next.reconcileAtStartup() }
        #expect(!rig.harness.trace.calls.dropFirst(calls).contains("dns.remove"), "nothing removed on an unjournalled mark")
        #expect(await !next.journal.snapshot().resources.isEmpty, "the tunnel's resources are still journalled")
        let start = await rig.system.calls.count
        try? await next.shutdownCleanly()
        await M.expectHeld(rig, since: start, journal: next.journal.snapshot(), "shutdown after the failed legacy mark")
        fault.on.withLock { $0 = false }
        let after = try T.restarted(rig)
        try? await after.reconcileAtStartup()
        await M.healed(rig, after, "the next recovery journals the mark and finishes")
    }

    /// Blocker 4 (Policy.swift:273): under lockdown the legacy journal's recovery finishes but the mark's clear fails.
    /// The reconciliation stays pending with its retry and publishes failed; lockdown is then turned off, which holds the
    /// blocking text through the gate, and the armed retry, once writes recover, empties the anchor and clears the mark.
    @Test
    func `a failed legacy mark clear keeps its retry through lockdown off`() async throws {
        let rig = try await Self.legacyJournal(lockdown: true)
        let fault = M.Switch(); fault.on.withLock { $0 = true }
        let next = try T.restarted(rig, journalTransform: {
            M.JournalFault($0, fault) { before, after in before.pendingTeardown != nil && after.pendingTeardown == nil }
        })
        try? await next.reconcileAtStartup()
        let mark = await next.journal.snapshot().pendingTeardown
        #expect(mark != nil && mark?.profileID == nil, "the legacy mark stays")
        #expect(await T.failed(next.status.phase), "the failed clear publishes failed")
        #expect(await next.shouldRetryStartup(), "the reconciliation's retry is armed")
        var settings = MacGlobalSettings.defaults; settings.lockdown = false
        try? await next.setGlobalSettings(settings, connectionUID: ControllerHarness.uid)
        #expect(await L.isBlocking(rig.system.loaded), "the gate holds the blocking text")
        #expect(await next.shouldRetryStartup(), "turning lockdown off leaves the retry armed")
        fault.on.withLock { $0 = false }
        await T.tick(rig, next)
        #expect(await next.journal.snapshot().pendingTeardown == nil, "the retry cleared the mark")
        #expect(await T.check(rig, next, translated: true, "the retry finished the legacy teardown"))
    }

    /// Blocker 5 (Policy.swift:278): a profile whose id is all zeros is a real profile. Its stop fails on DNS removal; the
    /// mark names it, so the periodic retry stops it again and finishes once DNS recovers.
    @Test
    func `a profile with the all-zero id keeps its teardown target and retry`() async throws {
        let harness = try ControllerHarness(); try await harness.install()
        // The harness's profile, every reference to its id rewritten to the all-zero id.
        let zero = UUID(uuid: (0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0))
        let text = try String(decoding: JSONEncoder().encode(harness.profile), as: UTF8.self)
            .replacingOccurrences(of: harness.profile.id.uuidString, with: zero.uuidString)
        let profile = try JSONDecoder().decode(TunnelProfile.self, from: Data(text.utf8))
        #expect(profile.id == zero)
        _ = try await harness.registry.installProfile(profile, expectedRevision: nil, connectionUID: ControllerHarness.uid)
        let controller = harness.controller
        _ = try await controller.start(profileID: profile.id, connectionUID: ControllerHarness.uid, secrets: ControllerHarness.bundle())
        harness.trace.fail(at: "dns.remove", repeating: true)
        await #expect(throws: (any Error).self) {
            _ = try await controller.stop(profileID: profile.id, connectionUID: ControllerHarness.uid)
        }
        #expect(await controller.pendingTeardownProfileID == profile.id, "the mark names the profile")
        harness.trace.fail(at: nil)
        harness.clock.advance(.seconds(61))
        try? await controller.tick()
        #expect(harness.journal.snapshot().pendingTeardown == nil, "the stop's retry finished the teardown")
        #expect(await controller.status.phase == .idle)
    }

    /// Medium (Monitoring.swift:74): after a failed underlay read, the monitor's retry delivers an address-only change with
    /// the configuration trigger. It verifies PF, routes and DNS before the monitor's recovery republishes protection.
    @Test
    func `a NAT-only change in the monitor's retry after a failed read verifies`() async throws {
        let harness = try ControllerHarness(); try await harness.install()
        _ = try await harness.start()
        let base = ControllerHarness.underlay
        func snapshot(address: String) -> UnderlaySnapshot {
            UnderlaySnapshot(
                v4: base.v4, v6: base.v6, resolvers: base.resolvers, interfaceNames: base.interfaceNames,
                ipv4Router: "192.0.2.1", ipv4Address: address,
            )
        }
        func change(to next: UnderlaySnapshot) async throws -> [String] {
            let offset = harness.trace.calls.count
            try await harness.controller.networkChanged(trigger: .configuration, underlay: UnderlayEvent(snapshot: next, satisfied: true))
            return Array(harness.trace.calls.dropFirst(offset))
        }
        let first = snapshot(address: "192.0.2.10")
        _ = try await change(to: first)
        let same = try await change(to: first)
        #expect(!same.isEmpty, "an unchanged snapshot is verified: \(same)")
        #expect(try await change(to: snapshot(address: "192.0.2.11")).isEmpty, "a healthy address-only change is deduplicated")
        await harness.controller.monitoringFailed()
        let retried = try await change(to: snapshot(address: "192.0.2.12"))
        #expect(retried == same, "the retry verifies as an unchanged snapshot does: \(retried)")
    }

    /// Medium (Uninstall.swift:252): an uninstall meets an armed trial, and the disconnect's NAT record shrink after its
    /// release fails. The release step keeps the mark and fails; the uninstall's retry shrinks the record, then clears it.
    @Test
    func `an uninstall keeps its mark while the released disconnect's NAT record stays`() async throws {
        let fault = M.Switch()
        let rig = try await S.rig(cutover: true, tokenJournal: { M.NATRecordFault($0, fault, shrinking: true) })
        let controller = rig.harness.controller
        fault.on.withLock { $0 = true }
        await #expect(throws: (any Error).self) { try await controller.uninstall(purgeState: false) }
        var journal = rig.harness.journal.snapshot()
        #expect(journal.pfNATSources == [L.source] && journal.pendingTeardown != nil, "the record and the mark stay")
        fault.on.withLock { $0 = false }
        try await controller.uninstall(purgeState: false)
        journal = rig.harness.journal.snapshot()
        #expect(journal.pendingTeardown == nil && journal.pfNATSources == nil && journal.uninstall?.completed == true)
    }

    /// Medium (ordinary rollback): the trial's rollback empties the anchor and releases, but the NAT record cannot shrink.
    /// The rollback stays pending with its mark and fails; the retry shrinks the record and finishes.
    @Test
    func `a rollback keeps its mark while the released disconnect's NAT record stays`() async throws {
        let fault = M.Switch()
        let rig = try await S.rig(cutover: true, tokenJournal: { M.NATRecordFault($0, fault, shrinking: true) })
        let controller = rig.harness.controller
        fault.on.withLock { $0 = true }
        await #expect(throws: (any Error).self) { try await controller.abortCutover(connectionUID: ControllerHarness.uid) }
        var journal = rig.harness.journal.snapshot()
        #expect(journal.pfNATSources == [L.source] && journal.pendingTeardown != nil, "the record and the mark stay")
        #expect(journal.cutover?.rollbackPending == true, "the rollback stays pending")
        #expect(await controller.maintenanceState.retryAt != nil, "the retry is armed")
        fault.on.withLock { $0 = false }
        await T.tick(rig, controller)
        journal = rig.harness.journal.snapshot()
        #expect(journal.pendingTeardown == nil && journal.pfNATSources == nil && journal.cutover?.rollbackPending == false)
        #expect(await T.check(rig, controller, translated: true, "rollback after the shrink"))
    }

    /// Medium (disconnected startup): the next process recovers a failed stop's teardown to the empty anchor, but the NAT
    /// record cannot shrink after the release. The recovery fails with the mark kept; its retry shrinks it and clears.
    @Test
    func `a disconnected recovery keeps its mark while the released disconnect's NAT record stays`() async throws {
        let rig = try await S.rig()
        rig.harness.trace.fail(at: "dns.remove", repeating: true)
        #expect(await !S.stop(rig))
        await rig.harness.controller.cancelBackgroundWork()
        await T.heal(rig)
        let fault = M.Switch(); fault.on.withLock { $0 = true }
        let next = try T.restarted(rig, tokenJournal: { M.NATRecordFault($0, fault, shrinking: true) })
        await #expect(throws: (any Error).self) { try await next.reconcileAtStartup() }
        var journal = await next.journal.snapshot()
        #expect(journal.pfNATSources == [L.source] && journal.pendingTeardown != nil, "the record and the mark stay")
        fault.on.withLock { $0 = false }
        try await next.reconcileAtStartup()
        journal = await next.journal.snapshot()
        #expect(journal.pendingTeardown == nil && journal.pfNATSources == nil, "the retry shrank the record, then cleared")
    }
}
