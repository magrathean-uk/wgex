// SPDX-License-Identifier: MIT
import Foundation
import Testing
import WGEXCore
@testable import WGEXDaemonCore
import WGEXDaemonProtocol

/// M08-T19c: the journalled teardown mark, its migration from journals written before it, and its life over one stop.
@Suite(.timeLimit(.minutes(1)))
private struct PendingTeardownJournalTests {
    typealias L = PortNATFixture
    typealias S = PortNATStopTests
    typealias T = PortNATDisconnectTableTests

    /// A journal checkpoint written before the mark existed has no `pendingTeardown` key: it opens as no teardown pending,
    /// and a mark written afterwards survives a reopen.
    @Test
    func `a journal written before the teardown mark opens with no teardown pending`() throws {
        let harness = try ControllerHarness()
        var legacy = DaemonJournalDocument()
        legacy.pfPolicy = .disconnecting; legacy.pfNATSources = [L.source]
        var fields = try #require(
            JSONSerialization.jsonObject(with: JSONEncoder().encode(JournalCheckpoint(document: legacy, sequence: 7))) as? [String: Any],
        )
        fields.removeValue(forKey: "pendingTeardown")
        try harness.directory.replace("journal.json", with: JSONSerialization.data(withJSONObject: fields), durable: true)
        try harness.directory.truncate("journal.log", to: 0, durable: true)
        let journal = try DaemonJournal(directory: StateDirectory(root: harness.root))
        #expect(journal.snapshot().pendingTeardown == nil)
        #expect(journal.snapshot().pfPolicy == .disconnecting && journal.snapshot().pfNATSources == [L.source])
        let mark = PendingTeardownRecord(profileID: harness.profile.id, dnsGenerations: [.initial], natSources: [L.source])
        try journal.mutate(generation: nil) { $0.pendingTeardown = mark }
        #expect(try DaemonJournal(directory: StateDirectory(root: harness.root)).snapshot().pendingTeardown == mark)
    }

    /// The stop journals its mark (profile, DNS generation, NAT record) before it begins; a failed DNS removal keeps it,
    /// and the retry that completes the teardown clears it.
    @Test
    func `a stop journals its teardown mark before it begins and clears it only when finished`() async throws {
        let rig = try await S.rig()
        let controller = rig.harness.controller
        let generations = rig.harness.journal.snapshot().resources.map(\.generation)
        rig.harness.trace.fail(at: "dns.remove", repeating: true)
        #expect(await !S.stop(rig))
        let mark = try #require(rig.harness.journal.snapshot().pendingTeardown)
        #expect(mark.profileID == rig.harness.profile.id && mark.rollbackOf == nil)
        #expect(mark.dnsGenerations == generations && mark.natSources == [L.source])
        await T.heal(rig)
        await T.tick(rig, controller)
        #expect(await T.check(rig, controller, translated: true, "retry"))
        #expect(rig.harness.journal.snapshot().pendingTeardown == nil)
        #expect(await controller.pendingTeardownProfileID == nil)
    }
}
