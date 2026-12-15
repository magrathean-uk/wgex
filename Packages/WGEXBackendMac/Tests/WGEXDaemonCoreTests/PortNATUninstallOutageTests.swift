// SPDX-License-Identifier: MIT
import Foundation
import Synchronization
import Testing
import WGEXCore
@testable import WGEXDaemonCore
import WGEXDaemonProtocol

/// M08-T19d fix round 3 (DEC-201): the uninstall's rollback under a journal outage, the uninstall resumed by the next
/// process after a failed NAT shrink, and the legacy mark as an older reader decodes it. Over the real enforcer and the
/// scripted pfctl, with the faults in `TeardownJournalFaults.swift`.
@Suite(.timeLimit(.minutes(1)))
private struct PortNATUninstallOutageTests {
    typealias L = PortNATFixture
    typealias S = PortNATStopTests
    typealias T = PortNATDisconnectTableTests

    /// Round 2 blocker (Cutover.swift:378): an uninstall meets a live trial and every write of the trial's abort fails. The
    /// uninstall's rollback loads the blocking text before the trial's engine goes, so the connected anchor and its
    /// exclusion passes never stand over a torn-down tunnel. The uninstall reports failed with no maintenance retry behind
    /// its fence, and its own retry, once writes recover, finishes it.
    @Test
    func `an uninstall whose trial abort cannot be journalled blocks before the engine goes`() async throws {
        let fault = TeardownFaultSwitch(), gate = StepGate(point: .engineDown, enabled: false)
        let rig = try await S.rig(cutover: true, gate: gate, journalTransform: { TeardownJournalFault.rollbackWrites($0, fault) })
        let controller = rig.harness.controller
        await gate.enable(); fault.on.withLock { $0 = true }
        let uninstall = Task { try await controller.uninstall(purgeState: false) }
        await gate.wait()
        #expect(await L.isBlocking(rig.system.loaded), "the blocking text is loaded before the engine goes down")
        await gate.release()
        await #expect(throws: DaemonFailure.uninstall(.stopTunnel)) { try await uninstall.value }
        let loaded = await rig.system.loaded, held = await rig.system.referenceHeld, status = await controller.status
        #expect(L.isBlocking(loaded) && held, "the blocking text under the reference")
        #expect(await controller.engines.isEmpty, "the trial's engine is down")
        #expect(T.failed(status.phase) && status.protection == .blocked, "the uninstall reports failed: \(status.phase)")
        #expect(rig.harness.journal.snapshot().cutover?.isArmed == true, "the abort never reached the journal")
        #expect(await controller.maintenanceState.retryAt == nil, "no maintenance retry behind the uninstall fence")
        fault.on.withLock { $0 = false }
        try await controller.uninstall(purgeState: false)
        let journal = rig.harness.journal.snapshot()
        #expect(journal.pendingTeardown == nil && journal.pfToken == nil && journal.uninstall?.completed == true)
        let after = await rig.system.loaded, enabled = await rig.system.pfEnabled
        #expect(after.isEmpty && !enabled, "the uninstall's retry empties the anchor and releases the reference")
        #expect(await rig.system.violations == [])
    }

    /// Round 2 Medium (Uninstall.swift:257): the disconnect's NAT record cannot shrink after the uninstall's release, and
    /// the next process resumes the uninstall past its empty policy step. Its fresh enforcer has not read the empty anchor
    /// back, so the release step loads and verifies it again, NAT clean-up included, and the uninstall finishes.
    @Test
    func `a restarted uninstall re-verifies the empty anchor before its release`() async throws {
        let fault = TeardownFaultSwitch()
        let rig = try await S.rig(cutover: true, tokenJournal: { TeardownNATRecordFault($0, fault, shrinking: true) })
        let controller = rig.harness.controller
        fault.on.withLock { $0 = true }
        await #expect(throws: DaemonFailure.uninstall(.releaseReference)) { try await controller.uninstall(purgeState: false) }
        var journal = rig.harness.journal.snapshot()
        #expect(journal.pfNATSources == [L.source] && journal.pendingTeardown != nil, "the record and the mark stay")
        #expect(journal.uninstall?.finished.contains(.emptyPolicy) == true, "the empty policy step is journalled done")
        fault.on.withLock { $0 = false }
        await controller.cancelBackgroundWork()
        let next = try T.restarted(rig)
        try await next.uninstall(purgeState: false)
        journal = await next.journal.snapshot()
        #expect(journal.pendingTeardown == nil && journal.pfNATSources == nil && journal.uninstall?.completed == true)
        let loaded = await rig.system.loaded, enabled = await rig.system.pfEnabled
        #expect(loaded.isEmpty && !enabled, "empty anchor, reference released")
        #expect(await rig.system.violations == [])
    }

    /// The record as a daemon from before M08-T19d decodes it: `profileID` is required.
    struct OlderPendingTeardownRecord: Decodable {
        var profileID: UUID
        var dnsGenerations: [Generation]
        var natSources: [String]?
        var natInterfaces: [String]?
        var rollbackOf: UUID?
    }

    struct OlderJournalDocument: Decodable {
        var pendingTeardown: OlderPendingTeardownRecord?
    }

    /// Round 2 Medium (DaemonJournal.swift:210): a legacy mark journals a reserved id, so an older reader decodes the
    /// record (and a log replay of it). The id is no version 4 UUID, so no generated profile id equals it, and this
    /// reader reads it back as no profile: never a stop or retry target.
    @Test
    func `a legacy mark journals a reserved id that an older reader decodes`() throws {
        var document = DaemonJournalDocument()
        document.pendingTeardown = PendingTeardownRecord(
            profileID: nil, dnsGenerations: [Generation(rawValue: 3)], natSources: [L.source], natInterfaces: ["en0"],
        )
        let data = try JSONEncoder().encode(document)
        let older = try JSONDecoder().decode(OlderJournalDocument.self, from: data)
        #expect(older.pendingTeardown?.profileID == PendingTeardownRecord.legacyProfileID)
        #expect(older.pendingTeardown?.natSources == [L.source] && older.pendingTeardown?.dnsGenerations == [Generation(rawValue: 3)])
        let current = try JSONDecoder().decode(DaemonJournalDocument.self, from: data)
        #expect(current.pendingTeardown == document.pendingTeardown && current.pendingTeardown?.profileID == nil)
        let reserved = PendingTeardownRecord.legacyProfileID.uuid
        #expect(reserved.6 >> 4 != 4 || reserved.8 >> 6 != 0b10, "no version 4 id equals the reserved id")
        let named = PendingTeardownRecord(profileID: UUID(), dnsGenerations: [])
        #expect(named.profileID != nil && named.profileID != PendingTeardownRecord.legacyProfileID)
    }
}
