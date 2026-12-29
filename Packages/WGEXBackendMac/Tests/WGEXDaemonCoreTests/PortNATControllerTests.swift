// SPDX-License-Identifier: MIT
// swiftformat:disable redundantInternal
import Foundation
import Synchronization
import Testing
import WGEXCore
@testable import WGEXDaemonCore
import WGEXDaemonProtocol
import WGEXEngineInterface

/// M08-T19 repair round 1: the controller's stop and its retry over the real enforcer and the scripted pfctl, for a tunnel
/// whose listed ports translate. A stop either completes (empty anchor, idle, unprotected) or fails with the blocking text
/// loaded and the published phase failed (findings 1 and 2). The daemon journal keeps A and the pending disconnect until
/// the empty anchor is verified, across the retry.
@Suite(.timeLimit(.minutes(1)))
internal struct PortNATStopTests {
    internal typealias L = PortNATFixture

    /// The fault the first stop meets.
    internal enum Fault: String, CaseIterable, Sendable {
        /// One state read fails during `.disconnecting`; the fail-closed clean-up then succeeds (finding 2).
        case stateReadOnce
        /// The token release (`-X`) on the final step, and again on the retry while it stays (finding 1).
        case release
        /// The `-sr` read-back after the empty commit, and again on the retry while it stays (finding 1).
        case emptyReadBack
    }

    internal struct Rig {
        internal let system: PFNATSystem, harness: ControllerHarness
    }

    /// Only the engine is checked: the real enforcer, not the host fake, holds the policy.
    internal struct EngineVerifier: ProtectionVerifying {
        internal func verify(_ expectation: ProtectionExpectation) async throws {
            _ = try await expectation.engine.statistics()
        }
    }

    /// `cutover`: the tunnel comes up as a cutover trial instead of a plain start; `tokenJournal` wraps the enforcer's
    /// ownership journal (M08-T19b).
    /// `gate` parks a controller step, `journalTransform` wraps the controller's daemon journal and `liveness` puts the
    /// production liveness adapter, whose repair re-applies the journalled policy, in front of the enforcer (M08-T19b R1).
    /// `verifier` stands in for the engine verifier (M08-T19c R1 parks a maintenance tick inside it).
    internal static func rig(
        cutover: Bool = false, gate: StepGate = StepGate(), liveness: Bool = false,
        verifier: any ProtectionVerifying = EngineVerifier(),
        journalTransform: (@Sendable (DaemonJournal) -> any DaemonJournalling)? = nil,
        tokenJournal: @escaping @Sendable (DaemonJournal) -> any PFTokenJournalling = { DaemonPFTokenJournal(journal: $0) },
    ) async throws -> Rig {
        let system = PFNATSystem()
        let harness = try ControllerHarness(
            gate: gate,
            policyFactory: { journal in
                let enforcer = try PolicyEnforcer(
                    runner: PFCtl(system: system), journal: tokenJournal(journal),
                    context: PFContext(underlay: PFInterface("en0"), consoleUID: 501),
                    canaryProbe: { @Sendable in await system.probe() },
                )
                return liveness ? PolicyLivenessAdapter(policy: enforcer, runner: PFCtl(system: system)) : enforcer
            },
            journalTransform: journalTransform,
            underlay: L.underlay(),
            portsTransform: { ports in
                DaemonPorts(
                    engineFactory: ports.engineFactory, routes: ports.routes, dns: ports.dns, policy: ports.policy,
                    resolver: ports.resolver, device: ports.device, verifier: verifier, reality: ports.reality,
                    selfTest: UnavailableSelfTestProbes(),
                )
            },
        )
        await harness.ports.setInterfaceName("utun4")
        try await harness.install()
        let template = try L.profile(ports: ["6881-6889/udp", "1911"])
        var profile = harness.profile
        profile.interface = template.interface; profile.exclusions = template.exclusions
        _ = try await harness.registry.installProfile(profile, expectedRevision: 1, connectionUID: ControllerHarness.uid)
        if cutover {
            _ = try await harness.controller.startCutover(
                profileID: harness.profile.id, connectionUID: ControllerHarness.uid, confirmWithin: 600,
                secrets: ControllerHarness.bundle(),
            )
        } else {
            _ = try await harness.start()
        }
        #expect(await system.loaded.contains("nat on en0"), "the listed ports translate")
        await system.seedState(L.natState)
        return Rig(system: system, harness: harness)
    }

    internal static func inject(_ fault: Fault, _ system: PFNATSystem) async {
        switch fault {
        case .stateReadOnce: await system.failStateReads(1)
        case .release: await system.failRelease()
        case .emptyReadBack: await system.failEmptyFilterReads()
        }
    }

    internal static func stop(_ rig: Rig) async -> Bool {
        do {
            _ = try await rig.harness.controller.stop(profileID: rig.harness.profile.id, connectionUID: ControllerHarness.uid)
            return true
        } catch { return false }
    }

    /// The outcome is consistent: a completed stop has the verified empty anchor and publishes idle and unprotected; a
    /// failed one keeps the blocking text, publishes failed with no protection claim beyond blocked, and its journal still
    /// names A and the pending disconnect for the retry or a restart.
    internal static func expectConsistent(_ rig: Rig, completed: Bool, _ label: String) async {
        let loaded = await rig.system.loaded, status = await rig.harness.controller.status
        let journal = rig.harness.journal.snapshot()
        #expect(await rig.system.violations == [], "\(label)")
        if completed {
            #expect(loaded.isEmpty, "\(label): a completed stop empties the anchor")
            #expect(status.phase == .idle && status.protection == .unprotected, "\(label): \(status.phase) \(status.protection)")
            #expect(journal.pfNATSources == nil && journal.pfEmptyPending == nil && journal.pfToken == nil, "\(label)")
            #expect(await !L.namesSource(rig.system.stateLines), "\(label)")
            return
        }
        #expect(L.isBlocking(loaded), "\(label): a failed stop keeps the blocking text, not an empty anchor")
        guard case .failed = status.phase else {
            Issue.record("\(label): a failed stop publishes failed, not \(status.phase)"); return
        }
        #expect(status.protection == .blocked || status.protection == .unknown, "\(label): \(status.protection)")
        #expect(journal.pfNATSources == [L.source], "\(label): A stays journalled until the empty anchor is verified")
    }

    @Test(arguments: Fault.allCases)
    internal func `a stop with a fault fails on the blocking text or completes, and its retry completes`(fault: Fault) async throws {
        let rig = try await Self.rig()
        await Self.inject(fault, rig.system)
        let first = await Self.stop(rig)
        await Self.expectConsistent(rig, completed: first, "\(fault) first stop")
        if fault != .stateReadOnce {
            #expect(!first, "\(fault): the final step fails while the fault stays")
            #expect(rig.harness.journal.snapshot().pfEmptyPending == true, "\(fault)")
            // The retry while the fault stays fails the same way and keeps the record.
            let again = await Self.stop(rig)
            #expect(!again, "\(fault): the retry fails while the fault stays")
            await Self.expectConsistent(rig, completed: again, "\(fault) retry under the fault")
            #expect(rig.harness.journal.snapshot().pfEmptyPending == true, "\(fault)")
        }
        await rig.system.heal()
        if !first {
            #expect(await Self.stop(rig), "\(fault): the healed retry completes")
        }
        await Self.expectConsistent(rig, completed: true, "\(fault) healed")
    }
}

/// M08-T19 R2: the one disconnect ordering, driven through the controller over the real enforcer and the scripted pfctl
/// (which disables pf when the reference is released), for a tunnel whose listed ports translate. Every path that reaches
/// the empty anchor (the stop, a `.disconnected` straight from translation, the user's retry, the periodic retry, a
/// re-applied `.disconnected` and the startup recovery after a crash) meets one or two faults, and after every step the
/// anchor holds a verified ruleset, the blocking text with the reference held, or its last load with the phase failed.
@Suite(.timeLimit(.minutes(2)))
internal struct PortNATDisconnectTableTests {
    internal typealias L = PortNATFixture
    internal typealias S = PortNATStopTests

    internal enum Path: String, CaseIterable, Sendable {
        /// The stop, then the periodic retry under the faults, then healed.
        case normal
        /// `.disconnected` straight from the translating connected phase (the cutover rollback's and the uninstall's final
        /// step), then the periodic retry, then a stop once healed.
        case direct
        /// The stop, the user's stop again under the faults, then the periodic retry healed.
        case retry
        /// A completed stop, then `.disconnected` re-applied by a settings change, then the periodic retry.
        case reapplied
        /// The stop, a crash, then the next process's startup recovery and its retry.
        case restart
        /// The user's stop while startup recovery is pending (`finishRecoveryStop`), again by the user, then healed (R1-6).
        case recoveryStop
    }

    internal enum Fault: String, CaseIterable, Sendable {
        /// `blockingAfterEmpty`: every blocking load once an empty text is committed, not from the first load (R1-6).
        case cleanUp, emptyCommit, emptyReadBack, blockingCommit, dnsRemoval, release, blockingAfterEmpty
    }

    internal struct Case: Sendable, CustomTestStringConvertible {
        internal let path: Path, faults: [Fault]
        internal var testDescription: String {
            "\(path.rawValue) \(faults.map(\.rawValue).joined(separator: "+"))"
        }
    }

    internal static let faultSets: [[Fault]] = Fault.allCases.map { [$0] } + Fault.allCases.indices.flatMap { first in
        Fault.allCases.indices.filter { $0 > first }.map { [Fault.allCases[first], Fault.allCases[$0]] }
    }

    /// Faults a path never meets: a direct `.disconnected` removes no DNS; the recovery stop removes resources through the
    /// reality port, and the recovery's verified `.error` load has already cleaned A's states.
    internal static func inert(_ path: Path) -> Set<Fault> {
        switch path {
        case .direct: [.dnsRemoval]
        case .recoveryStop: [.dnsRemoval, .cleanUp]
        default: []
        }
    }

    /// Every case holds a fault that fails on its own path. `blockingAfterEmpty` alone fails nothing: no blocking load
    /// follows the empty commit of a disconnect that succeeds. Re-applying `.disconnected` over a completed stop only
    /// commits the empty anchor and reads it back, so nothing else fails there unless one of those two does first.
    internal static let cases = Path.allCases.flatMap { path in
        faultSets.filter { reaches(path, $0) }.map { Case(path: path, faults: $0) }
    }

    private static func reaches(_ path: Path, _ faults: [Fault]) -> Bool {
        if path == .reapplied {
            return faults.contains(.emptyCommit) || faults.contains(.emptyReadBack)
        }
        return !Set(faults).subtracting(inert(path)).subtracting([.blockingAfterEmpty]).isEmpty
    }

    internal static func inject(_ faults: [Fault], _ rig: S.Rig) async {
        for fault in faults {
            switch fault {
            case .cleanUp: await rig.system.failKills(.max); await rig.system.failFlush(on: "en0")
            case .emptyCommit: await rig.system.failEmptyCommits()
            case .emptyReadBack: await rig.system.failEmptyFilterReads()
            case .blockingCommit: await rig.system.failBlockingLoads()
            case .dnsRemoval: rig.harness.trace.fail(at: "dns.remove", repeating: true)
            case .release: await rig.system.failRelease()
            case .blockingAfterEmpty: await rig.system.failBlockingLoadsAfterEmptyCommit()
            }
        }
    }

    internal static func heal(_ rig: S.Rig) async {
        await rig.system.heal(); rig.harness.trace.fail(at: nil)
    }

    internal static func failed(_ phase: TunnelPhase) -> Bool {
        if case .failed = phase {
            return true
        }
        return false
    }

    /// The next process: a new controller and enforcer over the same journal file, pfctl and host ports.
    internal static func restarted(
        _ rig: S.Rig, journalTransform: (@Sendable (DaemonJournal) -> any DaemonJournalling)? = nil,
        tokenJournal: @escaping @Sendable (DaemonJournal) -> any PFTokenJournalling = { DaemonPFTokenJournal(journal: $0) },
    ) throws -> TunnelController {
        let system = rig.system
        return try rig.harness.replacementController(
            portsTransform: { ports in
                DaemonPorts(
                    engineFactory: ports.engineFactory, routes: ports.routes, dns: ports.dns, policy: ports.policy,
                    resolver: ports.resolver, device: ports.device, verifier: S.EngineVerifier(), reality: ports.reality,
                    selfTest: UnavailableSelfTestProbes(),
                )
            },
            policyFactory: { journal in
                try PolicyEnforcer(
                    runner: PFCtl(system: system), journal: tokenJournal(journal),
                    context: PFContext(underlay: PFInterface("en0"), consoleUID: 501),
                    canaryProbe: { @Sendable in await system.probe() },
                )
            },
            underlay: L.underlay(),
            journalTransform: journalTransform,
        )
    }

    /// The periodic retry: the clock passes the longest backoff and the daemon ticks.
    internal static func tick(_ rig: S.Rig, _ controller: TunnelController) async {
        rig.harness.clock.advance(.seconds(61))
        try? await controller.tick()
    }

    /// The R2 rules after one step. Returns whether the disconnect has completed.
    @discardableResult
    internal static func check(
        _ rig: S.Rig, _ controller: TunnelController, translated: Bool, _ label: String,
    ) async -> Bool {
        let loaded = await rig.system.loaded, status = await controller.status, journal = await controller.journal.snapshot()
        let enabled = await rig.system.pfEnabled, held = await rig.system.referenceHeld && journal.pfToken != nil
        let completed = loaded.isEmpty && status.phase == .idle && status.protection == .unprotected
        #expect(await rig.system.violations == [], "\(label)")
        if loaded.isEmpty {
            #expect(completed || failed(status.phase), "\(label): an empty anchor with \(status.phase) \(status.protection)")
        }
        if status.phase == .idle {
            #expect(completed, "\(label): idle over \(loaded.isEmpty ? "an empty" : "a loaded") anchor")
        }
        if completed {
            #expect(journal.pfToken == nil && journal.pfNATSources == nil && journal.pfEmptyPending == nil, "\(label)")
            #expect(await !L.namesSource(rig.system.stateLines), "\(label): no translation state survives")
            return true
        }
        if L.isBlocking(loaded) {
            #expect(enabled && held, "\(label): blocking text is loaded only under the held reference")
        }
        // Until the disconnect completes, or a reconnect (the direct path's retry) loads a tunnel ruleset again.
        if translated, failed(status.phase) {
            #expect(journal.pfNATSources == [L.source], "\(label): A stays journalled until the verified clean-up")
        }
        switch status.phase {
        case .failed:
            #expect(status.protection == .blocked || status.protection == .unknown, "\(label): \(status.protection)")
            if !loaded.isEmpty, !L.isBlocking(loaded), !loaded.contains("nat on") {
                Issue.record("\(label): a failed phase over an unexpected anchor")
            }
        case .active, .reasserting:
            // The direct path's retry reconnects the intended tunnel: a verified tunnel ruleset under the reference.
            #expect(!loaded.isEmpty && enabled && held, "\(label): a tunnel ruleset under the reference")
        default:
            Issue.record("\(label): neither completed, failed nor a tunnel phase but \(status.phase)")
        }
        return false
    }

    /// A `.disconnected` applied straight to the controller under the faults, then the periodic retry under them.
    internal static func directDisconnect(_ faults: [Fault], _ rig: S.Rig, _ label: String) async {
        await inject(faults, rig)
        let controller = rig.harness.controller
        await #expect(throws: (any Error).self) {
            try await controller.applyPolicy(.disconnected, generation: controller.currentGeneration)
        }
        await check(rig, controller, translated: true, "\(label) direct disconnect")
        #expect(await controller.maintenanceState.retryAt != nil, "\(label): the failed disconnect arms the periodic retry")
        await tick(rig, controller)
        await check(rig, controller, translated: true, "\(label) periodic retry under the faults")
    }

    /// The stop under the faults, the user's retry, a tick inside the backoff window, then the periodic retry or a
    /// restart's startup recovery. Returns the controller that owns the rest of the row.
    internal static func failedStop(_ item: Case, _ rig: S.Rig, _ label: String) async throws -> TunnelController {
        let controller = rig.harness.controller
        await inject(item.faults, rig)
        #expect(await !S.stop(rig), "\(label): the stop fails under the faults")
        await check(rig, controller, translated: true, "\(label) stop")
        #expect(await controller.maintenanceState.retryAt != nil, "\(label): the failed stop arms the periodic retry")
        if item.path == .retry {
            #expect(await !S.stop(rig), "\(label): the user's retry fails under the faults")
            await check(rig, controller, translated: true, "\(label) user retry")
        }
        if item.path == .restart {
            let next = try Self.restarted(rig)
            try? await next.reconcileAtStartup()
            await check(rig, next, translated: true, "\(label) startup under the faults")
            return next
        }
        await tickInsideBackoff(rig, controller, label)
        await tick(rig, controller)
        await check(rig, controller, translated: true, "\(label) periodic retry under the faults")
        return controller
    }

    /// R1-6: a tick before the retry is due runs maintenance only. The failed stop's retry owns the empty anchor and the
    /// release, so the tick never releases (M08-T19b).
    internal static func tickInsideBackoff(_ rig: S.Rig, _ controller: TunnelController, _ label: String) async {
        guard let due = await controller.maintenanceState.retryAt else {
            Issue.record("\(label): no periodic retry armed"); return
        }
        let start = await rig.system.calls.count
        rig.harness.clock.advance(.seconds(4))
        #expect(rig.harness.clock.now < due, "\(label): the tick falls inside the backoff window")
        try? await controller.tick()
        let calls = await Array(rig.system.calls[start...])
        #expect(!calls.contains { $0.first == "-X" }, "\(label): no release inside the backoff window")
        await check(rig, controller, translated: true, "\(label) tick inside the backoff window")
    }

    /// The recovery stop over the real enforcer (R1-6): the user's stop while startup recovery is pending, under the
    /// faults, then again by the user. The recovery's verified `.error` load has already cleaned A's states.
    internal static func recoveryStop(_ faults: [Fault], _ rig: S.Rig, _ label: String) async throws {
        let controller = rig.harness.controller
        try await controller.recoveryFailed(.profileUnavailable)
        await inject(faults, rig)
        #expect(await !S.stop(rig), "\(label): the recovery stop fails under the faults")
        await check(rig, controller, translated: false, "\(label) recovery stop")
        #expect(await controller.maintenanceState.retryAt != nil, "\(label): the failed recovery stop arms the retry")
        #expect(await !S.stop(rig), "\(label): the user's retry fails under the faults")
        await check(rig, controller, translated: false, "\(label) recovery stop retry")
    }

    @Test(arguments: cases)
    internal func `every disconnect path under one or two faults ends verified, blocking under the reference, or failed`(
        item: Case,
    ) async throws {
        let rig = try await S.rig()
        let label = item.testDescription
        var controller = rig.harness.controller
        var translated = true
        switch item.path {
        case .normal, .retry, .restart:
            controller = try await Self.failedStop(item, rig, label)
        case .recoveryStop:
            translated = false
            try await Self.recoveryStop(item.faults, rig, label)
        case .direct:
            await Self.directDisconnect(item.faults, rig, label)
        case .reapplied:
            #expect(await S.stop(rig))
            translated = false
            await Self.check(rig, controller, translated: false, "\(label) completed stop")
            await Self.inject(item.faults, rig)
            let start = await rig.system.calls.count
            try? await controller.setGlobalSettings(.defaults, connectionUID: ControllerHarness.uid)
            try await Self.expectEmptyCommit(rig, since: start, label)
            #expect(await Self.failed(controller.status.phase), "\(label): the failed re-apply is published")
            #expect(await controller.maintenanceState.retryAt != nil, "\(label): a retry is armed")
            await Self.check(rig, controller, translated: false, "\(label) re-applied")
            await Self.tick(rig, controller)
            await Self.check(rig, controller, translated: false, "\(label) periodic retry under the faults")
        }
        await Self.heal(rig)
        await Self.tick(rig, controller)
        let healed = await Self.check(rig, controller, translated: translated, "\(label) healed retry")
        if item.path == .direct {
            #expect(!healed)
            _ = await S.stop(rig)
        }
        if item.path == .recoveryStop, !healed {
            #expect(await S.stop(rig), "\(label): the healed recovery stop completes")
        }
        #expect(await Self.check(rig, controller, translated: translated, "\(label) end"), "\(label): the disconnect completes")
        #expect(await !rig.system.pfEnabled, "\(label): the reference is released last")
    }

    /// The first commit since call `start` is of the empty anchor, whether or not pfctl took it.
    private static func expectEmptyCommit(_ rig: S.Rig, since start: Int, _ label: String) async throws {
        let calls = await rig.system.calls, anchors = await rig.system.anchorAfter
        let load = try #require(calls[start...].firstIndex(of: L.commit), "\(label): nothing was re-applied")
        #expect(anchors[load].isEmpty, "\(label): the re-applied text is the empty anchor")
    }

    @Test
    internal func `a settings change after a completed stop re-applies the empty anchor`() async throws {
        let rig = try await S.rig()
        #expect(await S.stop(rig))
        let start = await rig.system.calls.count
        try await rig.harness.controller.setGlobalSettings(.defaults, connectionUID: ControllerHarness.uid)
        try await Self.expectEmptyCommit(rig, since: start, "clean re-apply")
        #expect(await Self.check(rig, rig.harness.controller, translated: false, "clean re-apply"))
    }
}

/// M08-T19 R2 rule 4: the controller records the primary address on every address-only change, with or without listed
/// ports, so the ledger compares a later translation against the address it really used.
@Suite(.timeLimit(.minutes(1)))
private struct PortNATAddressTests {
    typealias L = PortNATFixture
    typealias S = PortNATStopTests

    @Test
    func `an address change with no listed ports is recorded, so the change back leaves no stale translation`() async throws {
        let system = PFNATSystem()
        let harness = try ControllerHarness(
            policyFactory: { journal in
                try PolicyEnforcer(
                    runner: PFCtl(system: system), journal: DaemonPFTokenJournal(journal: journal),
                    context: PFContext(underlay: PFInterface("en0"), consoleUID: 501),
                    canaryProbe: { @Sendable in await system.probe() },
                )
            },
            underlay: L.underlay(),
            portsTransform: { ports in
                DaemonPorts(
                    engineFactory: ports.engineFactory, routes: ports.routes, dns: ports.dns, policy: ports.policy,
                    resolver: ports.resolver, device: ports.device, verifier: S.EngineVerifier(), reality: ports.reality,
                    selfTest: UnavailableSelfTestProbes(),
                )
            },
        )
        await harness.ports.setInterfaceName("utun4")
        try await harness.install()
        let template = try L.profile(ports: ["6881-6889/udp", "1911"])
        var profile = harness.profile
        profile.interface = template.interface; profile.exclusions = template.exclusions
        _ = try await harness.registry.installProfile(profile, expectedRevision: 1, connectionUID: ControllerHarness.uid)
        // A to B while no ports are listed (no tunnel): only the recorded address changes.
        let addressB = L.underlay(address: "192.168.64.3")
        try await harness.controller.networkChanged(trigger: .configuration, underlay: UnderlayEvent(snapshot: addressB, satisfied: true))
        #expect(await harness.controller.underlay.ipv4Address == "192.168.64.3", "the address is recorded without listed ports")
        // The start with listed ports translates on B.
        _ = try await harness.start()
        #expect(await system.loaded.contains("nat on en0"))
        await system.seedState("en0 udp 192.168.64.3:1911 (10.77.0.2:1911) -> 1.1.1.1:3478       MULTIPLE:SINGLE")
        // B back to A: the controller sees a change, re-applies, and the ledger kills the states translating to B.
        try await harness.controller.networkChanged(
            trigger: .configuration, underlay: UnderlayEvent(snapshot: L.underlay(), satisfied: true),
        )
        #expect(await harness.controller.underlay.ipv4Address == "192.168.64.2")
        #expect(await !L.namesSource(system.stateLines), "no translation to B survives the change back to A")
        #expect(await system.violations == [])
    }
}
