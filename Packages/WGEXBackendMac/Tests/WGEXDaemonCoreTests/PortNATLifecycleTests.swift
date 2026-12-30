// SPDX-License-Identifier: MIT
import Foundation
import Testing
import WGEXCore
@testable import WGEXDaemonCore
import WGEXDaemonProtocol
import WGEXEngineInterface

/// M08-T19 (design M08-T15 section 4, T4): the port translation's state lifecycle and crash clean-up, against the scripted
/// pfctl that keeps the anchor's nat and filter rulesets apart and checks the fail-closed invariant after every command.
/// Every transition that changes the nat section kills the tunnel address states after its load; the sources are
/// journalled before a load can install them and killed on recovery right after the blocking replacement; a disconnect
/// releases its reference only after the empty anchor is read back and the NAT clean-up is verified.
@Suite(.timeLimit(.minutes(1)))
private struct PortNATLifecycleTests {
    typealias L = PortNATFixture

    // MARK: Kill after the load

    enum Transition: String, CaseIterable, Sendable {
        case portRemoval, interfaceChange, addressChange, captiveWindow, disconnect
    }

    /// The fake runner records the order: the load that changes the nat section commits first, then `-k A` runs, and no
    /// state names A afterwards. The journal keeps A only while a nat section still translates from it.
    @Test(arguments: Transition.allCases)
    func `every transition kills the tunnel address states after the load that changed the nat section`(
        transition: Transition,
    ) async throws {
        let system = PFNATSystem(), journal = PFMemoryJournal()
        let enforcer = try await L.enforcer(system, journal: journal)
        try await enforcer.apply(L.connected)
        #expect(journal.readState().natSources == [L.source])
        await system.seedState(L.natState)
        let start = await system.calls.count
        switch transition {
        case .portRemoval:
            try await enforcer.setModifiers(L.modifiers(["6881-6889/udp"]))
            try await enforcer.apply(L.connected)
        case .interfaceChange:
            try await enforcer.setModifiers(L.modifiers(underlay: L.underlay("en1")))
            try await enforcer.apply(L.connected)
        case .addressChange:
            // Same subnet, same router: the rendered text is equal (T18 review Medium 2).
            try await enforcer.setModifiers(L.modifiers(underlay: L.underlay(address: "192.168.64.3")))
            try await enforcer.apply(L.connected)
        case .captiveWindow:
            try await enforcer.apply(.captiveWindow(expires: Date().addingTimeInterval(300)))
        case .disconnect:
            try await enforcer.apply(.disconnected)
        }
        let calls = await Array(system.calls[start...]), anchors = await Array(system.anchorAfter[start...])
        let load = try #require(calls.firstIndex(of: L.commit))
        let kill = try #require(calls.firstIndex(of: ["-k", L.source]))
        #expect(load < kill)
        #expect(await !L.namesSource(system.stateLines))
        #expect(await system.violations == [])
        let translating = transition == .portRemoval || transition == .interfaceChange || transition == .addressChange
        #expect(journal.readState().natSources == (translating ? [L.source] : nil))
        switch transition {
        case .interfaceChange: #expect(anchors[load].contains("nat on en1") && !anchors[load].contains("nat on en0"))
        case .portRemoval: #expect(!anchors[load].contains("port 1911"))
        case .addressChange: #expect(await enforcer.verification() == .protected)
        case .captiveWindow: #expect(!anchors[load].contains("nat on") && !anchors[load].contains("route-to"))
        case .disconnect:
            #expect(await system.loaded.isEmpty)
            #expect(journal.readState().emptyPending == nil)
        }
    }

    /// A router-only change re-renders block A's route-to target; the nat section names `(en0:0)` and stays.
    @Test
    func `a router-only change reloads the route-to target`() async throws {
        let system = PFNATSystem()
        let enforcer = try await L.enforcer(system)
        try await enforcer.apply(L.connected)
        try await enforcer.setModifiers(L.modifiers(underlay: L.underlay(router: "192.168.64.254")))
        try await enforcer.apply(L.connected)
        let loaded = await system.loaded
        #expect(loaded.contains("route-to (en0 192.168.64.254)") && !loaded.contains("route-to (en0 192.168.64.1)"))
        #expect(await enforcer.verification() == .protected)
        #expect(await system.violations == [])
    }

    /// R2 rule 5: a tunnel with no listed ports disconnects from the stop's verified blocking text with exactly the
    /// commands used previously: the empty commit, its read-back, then the release. No extra blocking load, no `-sn`.
    @Test
    func `a healthy disconnect with no listed ports runs the commands main ran`() async throws {
        let system = PFNATSystem(), journal = PFMemoryJournal()
        let enforcer = try await L.enforcer(system, journal: journal)
        try await enforcer.setModifiers(L.modifiers([]))
        try await enforcer.apply(L.connected)
        try await enforcer.apply(.disconnecting)
        let start = await system.calls.count
        try await enforcer.apply(.disconnected)
        let calls = await Array(system.calls[start...])
        #expect(calls == [
            ["-o", "none", "-n", "-a", "com.apple/wgex", "-f", "-"], L.commit, ["-a", "com.apple/wgex", "-sr"],
            ["-s", "References"], ["-X", "99"],
        ])
        #expect(await system.loaded.isEmpty)
        #expect(await enforcer.verification() == .unprotected)
        let state = journal.readState()
        #expect(state.token == nil && state.natSources == nil && state.emptyPending == nil)
    }

    // MARK: Disconnect table (T18 review, round 3 Medium; M08-T19 R2 ordering)

    enum Path: String, CaseIterable, Sendable {
        /// The controller's stop: `.disconnecting`, then the final `.disconnected`, then that final step again.
        case normal
        /// `.disconnected` straight from the translating connected phase, then the same disconnect retried.
        case direct
    }

    /// A PF fault; the table runs each alone and in pairs (R2).
    enum Point: String, CaseIterable, Sendable {
        /// The NAT state clean-up: `-k` keeps failing and the interface flush fails.
        case cleanUp
        /// The commit of the empty text.
        case emptyCommit
        /// The `-sr` read-back after the empty commit.
        case emptyReadBack
        /// Every load of the blocking text.
        case blockingCommit
        /// The token release (`-X`).
        case release
        /// Every blocking load once an empty text is committed: with `emptyReadBack`, the anchor cannot be proven (R1 3).
        case blockingAfterEmpty
    }

    struct Case: Sendable, CustomTestStringConvertible {
        let path: Path, points: [Point]
        var testDescription: String {
            "\(path.rawValue) \(points.map(\.rawValue).joined(separator: "+"))"
        }
    }

    static let pointSets: [[Point]] = Point.allCases.map { [$0] } + Point.allCases.indices.flatMap { first in
        Point.allCases.indices.filter { $0 > first }.map { [Point.allCases[first], Point.allCases[$0]] }
    }

    /// `blockingAfterEmpty` alone fails nothing: the disconnect succeeds before any blocking load follows its empty commit.
    static let cases = Path.allCases.flatMap { path in
        pointSets.filter { $0 != [.blockingAfterEmpty] }.map { Case(path: path, points: $0) }
    }

    static func inject(_ points: [Point], _ system: PFNATSystem) async {
        for point in points {
            switch point {
            case .cleanUp: await system.failKills(.max); await system.failFlush(on: "en0")
            case .emptyCommit: await system.failEmptyCommits()
            case .emptyReadBack: await system.failEmptyFilterReads()
            case .blockingCommit: await system.failBlockingLoads()
            case .release: await system.failRelease()
            case .blockingAfterEmpty: await system.failBlockingLoadsAfterEmptyCommit()
            }
        }
    }

    /// The R2 rules after every step, under single and double faults. A step that succeeds leaves a verified ruleset
    /// with a known status; a step that fails keeps the reference (so pf enforces any blocking text it loaded), the
    /// pending disconnect and A journalled, and leaves (b) or its last load (c). The anchor is never empty unless the step
    /// failed with the reference held, and blocking text is never loaded while pf is disabled. Healed, the disconnect
    /// commits the empty text after (b), reads it back and releases the reference last (rule 1).
    @Test(arguments: cases)
    func `a disconnect with one or two faults keeps the reference until the empty anchor is proven`(item: Case) async throws {
        let system = PFNATSystem(), journal = PFMemoryJournal()
        let enforcer = try await L.enforcer(system, journal: journal)
        try await enforcer.apply(L.connected)
        await system.seedState(L.natState)
        await Self.inject(item.points, system)
        let steps: [PacketFilterPolicy] = item.path == .normal ? [.disconnecting, .disconnected, .disconnected]
            : [.disconnected, .disconnected]
        for (index, policy) in steps.enumerated() {
            let failed: Bool
            do { try await enforcer.apply(policy); failed = false } catch { failed = true }
            let loaded = await system.loaded, status = await enforcer.verification(), state = journal.readState()
            let step = "\(item.testDescription) step \(index) \(policy)"
            let held = state.token == "99", enabled = await system.pfEnabled
            #expect(await system.violations == [], "\(step)")
            #expect(policy != .disconnected || failed, "\(step): every final step fails while the fault stays")
            #expect(held && enabled, "\(step): the reference is held until the empty anchor is proven")
            #expect(state.natSources == [L.source], "\(step): A stays journalled until the empty anchor is verified")
            #expect(!loaded.isEmpty || failed, "\(step): an empty anchor only on a failed step")
            if L.isBlocking(loaded) {
                #expect(enabled, "\(step): blocking text while pf is disabled")
            }
            if failed {
                #expect(status == .unknown, "\(step)")
                #expect(state.needsNATRecovery, "\(step): the journal names what a restart recovers")
            } else {
                #expect(status != .unknown && L.isBlocking(loaded), "\(step): the verified stop text")
            }
            if policy == .disconnected {
                #expect(state.emptyPending == true, "\(step)")
            }
            if item.points.contains(.cleanUp) {
                #expect(await !system.calls.contains(["-X", "99"]), "\(step): no release before the clean-up")
            }
        }
        // Healed, the disconnect retried once more ends on the verified empty anchor with a clean journal.
        await system.heal()
        let start = await system.calls.count
        try await enforcer.apply(.disconnected)
        let calls = await Array(system.calls[start...]), anchors = await Array(system.anchorAfter[start...])
        #expect(await system.loaded.isEmpty)
        #expect(await enforcer.verification() == .unprotected)
        #expect(await system.violations == [])
        #expect(await !L.namesSource(system.stateLines))
        let state = journal.readState()
        #expect(state.natSources == nil && state.emptyPending == nil && state.token == nil)
        let empty = try #require(calls.indices.last { calls[$0] == L.commit && anchors[$0].isEmpty })
        // The nat ruleset is read back flushed after the empty commit (uninstall and disconnect, M08-T15 section 2).
        #expect(calls[empty...].contains(["-a", "com.apple/wgex", "-sn"]))
        // Rule 1: the reference is released last, after the empty commit and its read-back.
        let release = try #require(calls.firstIndex(of: ["-X", "99"]))
        let readBack = try #require(calls.indices.last { calls[$0] == ["-a", "com.apple/wgex", "-sr"] })
        #expect(empty < readBack && readBack < release)
        #expect(await !system.pfEnabled)
    }
}

/// M08-T19: the recovery record, the restart's clean-up and the underlay changes that reach the policy.
@Suite(.timeLimit(.minutes(1)))
private struct PortNATRecoveryTests {
    typealias L = PortNATFixture

    // MARK: Journal

    @Test
    func `the recovery record round-trips and an older record decodes without it`() throws {
        let state = PFTokenState(
            token: "99", bootSession: UUID(), pid: 123, natSources: [L.source], natInterfaces: ["en0"], emptyPending: true,
        )
        #expect(try JSONDecoder().decode(PFTokenState.self, from: JSONEncoder().encode(state)) == state)
        let legacy = try JSONDecoder().decode(PFTokenState.self, from: Data(#"{"token":"99","pid":123}"#.utf8))
        #expect(legacy.token == "99" && legacy.natSources == nil && legacy.emptyPending == nil && !legacy.needsNATRecovery)
        #expect(legacy.natInterfaces == nil)
        let document = try JSONSerialization.jsonObject(with: JSONEncoder().encode(DaemonJournalDocument())) as? [String: Any]
        #expect(document?["pfNATSources"] == nil && document?["pfEmptyPending"] == nil)
        let older = try JSONDecoder().decode(DaemonJournalDocument.self, from: JSONEncoder().encode(DaemonJournalDocument()))
        #expect(older.pfNATSources == nil && older.pfEmptyPending == nil)
    }

    /// The daemon journal keeps the record apart: an ownership write (the token lifecycle's) never clobbers it, and the
    /// record's own write leaves the ownership alone.
    @Test
    func `the daemon journal keeps the recovery record apart from ownership`() throws {
        let harness = try ControllerHarness()
        let journal = DaemonPFTokenJournal(journal: harness.journal)
        try journal.writeNATRecovery(sources: [L.source], interfaces: ["en0"], emptyPending: true)
        try journal.writeState(PFTokenState(token: "99", bootSession: UUID(), pid: 123))
        #expect(journal.readState().natSources == [L.source] && journal.readState().emptyPending == true)
        #expect(journal.readState().natInterfaces == ["en0"])
        #expect(harness.journal.snapshot().pfNATSources == [L.source])
        try journal.writeNATRecovery(sources: [], interfaces: [], emptyPending: false)
        #expect(journal.readState().token == "99" && journal.readState().pid == 123)
        #expect(harness.journal.snapshot().pfNATSources == nil && harness.journal.snapshot().pfEmptyPending == nil)
        #expect(harness.journal.snapshot().pfNATInterfaces == nil)
    }

    /// The record is durable before any load that may install the sources, even one whose commit then fails; the
    /// fail-closed recovery's verified clean-up clears it again.
    @Test
    func `the sources are journalled before every nat load`() async throws {
        let system = PFNATSystem(), journal = PFMemoryJournal()
        let enforcer = try await L.enforcer(system, journal: journal)
        await system.probeJournal { journal.readState() }
        await system.failNATCommits()
        await #expect(throws: DaemonFailure.self) { try await enforcer.apply(L.connected) }
        #expect(journal.readState().natSources == nil)
        await system.heal()
        try await enforcer.apply(L.connected)
        #expect(journal.readState().natSources == [L.source])
        let probes = await system.journalAtNATLoads
        #expect(probes.count >= 4 && probes.filter(\.commit).count >= 2, "the failed commit and the one after the repair")
        #expect(probes.allSatisfy { $0.sources == [L.source] && $0.interfaces == ["en0"] })
    }

    // MARK: Recovery

    /// A `kill -9` while connected (token journalled) or during a disconnect after its release (no token, the pending
    /// disconnect journalled): the next process's first load is the blocking replacement, and the journalled source's
    /// states are killed right after it. The record keeps A until the disconnect has proven the empty anchor (R2 rule 3).
    @Test(arguments: [true, false])
    func `a restart kills the journalled sources right after the blocking replacement`(tokenJournalled: Bool) async throws {
        let system = PFNATSystem(), journal = PFMemoryJournal(token: tokenJournalled ? "99" : nil)
        journal.seedRecovery(sources: [L.source], emptyPending: tokenJournalled ? nil : true)
        await system.seedState(L.natState)
        // Without a journalled token the disconnect already released the reference, which disabled pf.
        if !tokenJournalled {
            await system.dropReference()
            await system.disable()
        }
        let held = await system.referenceHeld, enabled = await system.pfEnabled
        #expect(held == tokenJournalled && enabled == tokenJournalled)
        let enforcer = try await L.enforcer(system, journal: journal)
        // The controller's startup protection.
        try await enforcer.apply(.error)
        let calls = await system.calls, anchors = await system.anchorAfter
        let blocking = try #require(calls.firstIndex(of: L.commit))
        let kill = try #require(calls.firstIndex(of: ["-k", L.source]))
        #expect(L.isBlocking(anchors[blocking]) && blocking < kill)
        #expect(calls[kill...].contains(["-s", "states"]))
        #expect(await !L.namesSource(system.stateLines))
        #expect(journal.readState().natSources == [L.source], "the startup protection keeps the record")
        #expect(await system.violations == [])
        // A released reference is taken anew; a journalled one is kept.
        #expect(calls.contains(["-E"]) != tokenJournalled)
        let protected = await system.referenceHeld, evaluating = await system.pfEnabled
        #expect(protected && evaluating)
        // The reconciliation's disconnect then ends on the verified empty anchor, and only then is the record cleared.
        try await enforcer.apply(.disconnected)
        #expect(await system.loaded.isEmpty)
        #expect(await enforcer.verification() == .unprotected)
        let state = journal.readState()
        #expect(state.token == nil && state.natSources == nil && state.emptyPending == nil)
        #expect(await system.calls.contains(["-X", "99"]))
        let stillHeld = await system.referenceHeld, stillEnabled = await system.pfEnabled
        #expect(!stillHeld && !stillEnabled)
    }

    /// A pending disconnect alone (the reference already released) also recovers: blocking, then the empty anchor.
    @Test
    func `a restart after a disconnect released its reference finishes it from the blocking text`() async throws {
        let system = PFNATSystem(), journal = PFMemoryJournal()
        journal.seedRecovery(sources: nil, emptyPending: true)
        await system.dropReference()
        await system.disable()
        let held = await system.referenceHeld, enabled = await system.pfEnabled
        #expect(!held && !enabled)
        let enforcer = try await L.enforcer(system, journal: journal)
        try await enforcer.apply(.disconnected)
        let calls = await system.calls, anchors = await system.anchorAfter
        let commits = calls.indices.filter { calls[$0] == L.commit }
        #expect(commits.count == 2)
        #expect(L.isBlocking(anchors[commits[0]]) && anchors[commits[1]].isEmpty)
        #expect(!calls.contains { $0.first == "-X" }, "there is no owned reference to release")
        let stillHeld = await system.referenceHeld, stillEnabled = await system.pfEnabled
        #expect(!stillHeld && !stillEnabled)
        #expect(await enforcer.verification() == .unprotected)
        #expect(journal.readState().emptyPending == nil)
    }

    /// The controller runs its startup protection for a journalled source or a pending disconnect, even with no token,
    /// no attempt and a disconnected policy recorded.
    @Test(arguments: [true, false])
    func `the startup protection runs for a journalled recovery record`(sources: Bool) async throws {
        let harness = try ControllerHarness()
        #expect(await !harness.controller.requiresStartupProtection)
        try harness.journal.mutate(generation: nil) {
            if sources {
                $0.pfNATSources = [L.source]
            } else {
                $0.pfEmptyPending = true
            }
        }
        #expect(await harness.controller.requiresStartupProtection)
    }

    // MARK: Underlay changes reach the policy (T18 review Medium 2)

    enum UnderlayChange: String, CaseIterable, Sendable { case router, address }

    struct ChangeCase: Sendable, CustomTestStringConvertible {
        let change: UnderlayChange, ports: Bool
        var testDescription: String {
            "\(change.rawValue)\(ports ? " with listed ports" : "")"
        }
    }

    static let changes = UnderlayChange.allCases.flatMap { change in [false, true].map { ChangeCase(change: change, ports: $0) } }

    /// A router-only change is a new snapshot, so the controller re-applies the policy: `.connecting`, which empties the
    /// nat section and kills A's states (`.connected` follows the next handshake). An address-only change matters only to
    /// the port translation's ledger (R1 finding 4): with listed ports it re-applies too; a tunnel with no exclusions
    /// records it and runs nothing, as on main, where the monitor dropped the unchanged snapshot (M08-T19d).
    @Test(arguments: changes)
    func `an underlay change re-applies the policy, an address-only one only with listed ports`(item: ChangeCase) async throws {
        let harness = try ControllerHarness(); try await harness.install()
        if item.ports {
            var profile = harness.profile
            profile.exclusions.ports = try [PortExclusion("1911")]
            _ = try await harness.registry.installProfile(profile, expectedRevision: 1, connectionUID: ControllerHarness.uid)
        }
        _ = try await harness.start()
        let base = ControllerHarness.underlay
        func snapshot(router: String, address: String) -> UnderlaySnapshot {
            UnderlaySnapshot(
                v4: base.v4, v6: base.v6, resolvers: base.resolvers, interfaceNames: base.interfaceNames,
                ipv4Router: router, ipv4Address: address,
            )
        }
        func change(to next: UnderlaySnapshot) async throws -> [String] {
            let offset = harness.trace.calls.count
            try await harness.controller.networkChanged(trigger: .configuration, underlay: UnderlayEvent(snapshot: next, satisfied: true))
            return Array(harness.trace.calls.dropFirst(offset))
        }
        let first = snapshot(router: "192.0.2.1", address: "192.0.2.10")
        _ = try await change(to: first)
        let same = try await change(to: first)
        #expect(!same.contains("pf.endpoints"))
        let next = item.change == .router ? snapshot(router: "192.0.2.254", address: "192.0.2.10")
            : snapshot(router: "192.0.2.1", address: "192.0.2.11")
        #expect(next != first)
        let changed = try await change(to: next)
        if item.change == .address, !item.ports {
            #expect(changed.isEmpty, "deduplicated: no PF, route or DNS check runs (\(changed))")
            #expect(await harness.controller.underlay == next, "the address is recorded")
        } else {
            #expect(changed.contains("pf.endpoints"))
        }
    }

    // MARK: Repair round 1

    /// A `.disconnected` re-applied after a completed stop whose empty read-back fails is not proven empty: it fails closed
    /// to the blocking text with the pending disconnect journalled, with or without listed ports, and never ends on an
    /// empty anchor with the phase unknown (R1 finding 3, the single fault and the recovery guard).
    @Test(arguments: [true, false])
    func `a re-applied disconnect whose empty read-back fails ends on the blocking text`(ports: Bool) async throws {
        let system = PFNATSystem(), journal = PFMemoryJournal()
        let enforcer = try await L.enforcer(system, journal: journal)
        if !ports {
            try await enforcer.setModifiers(L.modifiers([]))
        }
        try await enforcer.apply(L.connected)
        try await enforcer.apply(.disconnecting)
        try await enforcer.apply(.disconnected)
        #expect(await system.loaded.isEmpty)
        #expect(await enforcer.verification() == .unprotected)
        await system.failEmptyFilterReads()
        await #expect(throws: DaemonFailure.self) { try await enforcer.apply(.disconnected) }
        #expect(await L.isBlocking(system.loaded), "the blocking text, not an empty anchor with the phase unknown")
        #expect(await enforcer.verification() == .unknown)
        #expect(journal.readState().emptyPending == true)
        #expect(await system.violations == [])
        await system.heal()
        try await enforcer.apply(.disconnected)
        #expect(await system.loaded.isEmpty)
        #expect(await enforcer.verification() == .unprotected)
        #expect(journal.readState().emptyPending == nil && journal.readState().token == nil)
    }

    /// A daemon death with translation on en0, then a restart with en1 primary while `-k` keeps failing: the journal names
    /// en0 with A, so the recovery flushes en0 and its state read is clean (R1 finding 5).
    @Test
    func `a restart on another primary interface cleans up on the journalled interface`() async throws {
        let system = PFNATSystem(), journal = PFMemoryJournal()
        try await L.enforcer(system, journal: journal).apply(L.connected)
        await system.seedState(L.natState)
        let restarted = try await L.enforcer(system, journal: journal, underlay: L.underlay("en1"))
        await system.failKills(.max)
        // Every kill fails, the by-source kill of the physical addresses too, so this load is reported failed.
        try? await restarted.apply(.error)
        #expect(await system.calls.contains(["-i", "en0", "-F", "states"]))
        #expect(await !L.namesSource(system.stateLines))
        #expect(journal.readState().natSources == [L.source] && journal.readState().natInterfaces == ["en0"])
        #expect(await system.violations == [])
        await system.heal()
        try await restarted.apply(.disconnected)
        #expect(journal.readState().natSources == nil && journal.readState().natInterfaces == nil)
    }

    /// The configd reader carries the primary IPv4 service's address into the snapshot.
    @Test
    func `the snapshot records the primary IPv4 address`() {
        let read = UnderlayMonitorModel.snapshot(
            ipv4: ["PrimaryInterface": "en0", "Router": "192.168.64.1", "Address": "192.168.64.2"], ipv6: [:],
            indexes: ["en0": 4], resolvers: [],
        )
        #expect(read.ipv4Address == "192.168.64.2")
        let renumbered = UnderlayMonitorModel.snapshot(
            ipv4: ["PrimaryInterface": "en0", "Router": "192.168.64.1", "Address": "192.168.64.3"], ipv6: [:],
            indexes: ["en0": 4], resolvers: [],
        )
        #expect(read != renumbered)
    }
}
