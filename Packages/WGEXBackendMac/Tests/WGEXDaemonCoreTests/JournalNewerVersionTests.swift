// SPDX-License-Identifier: MIT
import CryptoKit
import Foundation
import Testing
import WGEXCore
@testable import WGEXDaemonCore
import WGEXDaemonProtocol

/// #224: a newer version may have dropped or changed fields, so its files need not decode here at all. They are refused and stay as
/// they are; only damage is repaired.
@Suite(.timeLimit(.minutes(1)))
private struct JournalNewerVersionTests {
    @Test(arguments: [false, true], [false, true])
    func `a newer checkpoint is refused before its other fields are decoded`(incompatible: Bool, repairing: Bool) throws {
        let harness = try ControllerHarness()
        try harness.journal.mutate(generation: nil) { $0.settings.captiveWindowSeconds = 60 }
        var newer = DaemonJournalDocument(); newer.schemaVersion = 4
        var fields = try #require(JSONSerialization.jsonObject(with: JSONEncoder().encode(newer)) as? [String: Any])
        if incompatible { fields["entries"] = nil }
        let checkpoint = try JSONSerialization.data(withJSONObject: fields)
        try harness.directory.replace("journal.json", with: checkpoint)
        let log = try #require(try harness.directory.read("journal.log"))
        #expect(!log.isEmpty)
        #expect(throws: DaemonFailure.journalInvalidVersion) {
            _ = try DaemonJournal(directory: harness.directory, repairingDamage: repairing)
        }
        try Self.expectUntouched(harness, checkpoint: checkpoint, log: log)
    }

    /// A version can also rise in the log, after a checkpoint this build reads (as version three does with an IPv6 router).
    /// Such a record can lack a field or hold an entry this build does not know.
    @Test(arguments: [false, true], [false, true])
    func `a log that moves on to a newer version is refused before its fields are decoded`(unknownStep: Bool, repairing: Bool) throws {
        let harness = try ControllerHarness()
        _ = try harness.journal.allocate(intent: nil)
        let checkpoint = try #require(try harness.directory.read("journal.json"))
        var record: [String: Any] = ["sequence": harness.journal.sequence + 1, "durable": true, "set": ["schemaVersion": 4]]
        if unknownStep {
            record["entries"] = [["generation": 1, "step": "aLaterStep", "kind": "didApply"]]
        } else {
            record["removed"] = ["settings"]
        }
        let body = try JSONSerialization.data(withJSONObject: record)
        var log = Data((0 ..< 4).map { UInt8(truncatingIfNeeded: body.count >> ($0 * 8)) })
        log.append(body); log.append(contentsOf: SHA256.hash(data: body))
        try harness.directory.replace("journal.log", with: log)
        #expect(throws: DaemonFailure.journalInvalidVersion) {
            _ = try DaemonJournal(directory: harness.directory, repairingDamage: repairing)
        }
        try Self.expectUntouched(harness, checkpoint: checkpoint, log: log)
    }

    private static func expectUntouched(_ harness: ControllerHarness, checkpoint: Data, log: Data) throws {
        #expect(try harness.directory.read("journal.json") == checkpoint)
        #expect(try harness.directory.read("journal.log") == log)
        #expect(try !harness.directory.filenames().contains { $0.hasSuffix(".damaged") })
    }
}
