// SPDX-License-Identifier: MIT
import Foundation
import Testing
import WGEXCore
@testable import WGEXDaemonCore
import WGEXDaemonProtocol

/// Cross-language journal fixtures shared with Engine/go/wgexd/journal (see TestGoWrittenFixtures and
/// TestSwiftWrittenFixtures there). The files live in the Go package's testdata and are referenced, never copied.
/// Regenerate the Swift-written set with `WGEX_UPDATE_FIXTURES=1`.
@Suite(.timeLimit(.minutes(1)))
private struct JournalFixtureTests {
    private static let testdata = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent() // .../Packages/WGEXBackendMac
        .deletingLastPathComponent().deletingLastPathComponent() // repository root
        .appendingPathComponent("Engine/go/wgexd/journal/testdata", isDirectory: true)

    private static func fixture(_ name: String) throws -> Data {
        try Data(contentsOf: testdata.appendingPathComponent(name))
    }

    private static func root() throws -> URL {
        try StateDirectory.temporaryRoot().appendingPathComponent("wgex-fixture-" + UUID().uuidString)
    }

    @Test
    func `a Go-written checkpoint and log replay to the Go-expected document`() throws {
        let root = try Self.root(); defer { try? FileManager.default.removeItem(at: root) }
        let directory = try StateDirectory(root: root)
        try directory.replace("journal.json", with: Self.fixture("go-checkpoint.json"))
        let log = try Self.fixture("go-journal.bin")
        try directory.replace("journal.log", with: log)
        let journal = try DaemonJournal(directory: directory)
        let expected = try JSONDecoder().decode(JournalCheckpoint.self, from: Self.fixture("go-expected.json"))
        #expect(expected.sequence == 7)
        #expect(journal.sequence == expected.sequence)
        #expect(journal.snapshot() == expected.document)
        #expect(journal.snapshot().generation.rawValue == 3)
        #expect(try directory.read("journal.log") == log) // a whole log is never truncated
        // The journal stays writable on top of Go's frames.
        try journal.mutate(generation: nil) { $0.settings.lockdown.toggle() }
        #expect(try DaemonJournal(directory: StateDirectory(root: root)).snapshot() == journal.snapshot())
    }

    @Test
    func `a torn Go-written tail is repaired to the last whole frame`() throws {
        let root = try Self.root(); defer { try? FileManager.default.removeItem(at: root) }
        let directory = try StateDirectory(root: root)
        try directory.replace("journal.json", with: Self.fixture("go-checkpoint.json"))
        let log = try Self.fixture("go-journal.bin")
        try directory.replace("journal.log", with: log.dropLast(5))
        #expect(try DaemonJournal(directory: directory).sequence == 6)
    }

    /// Synthetic, deterministic: generation bumps, a trial and its cutover removal, an uninstall marker, plain deltas.
    private static func writeSwiftFixtures() throws {
        let root = try Self.root(); defer { try? FileManager.default.removeItem(at: root) }
        let directory = try StateDirectory(root: root)
        let journal = try DaemonJournal(directory: directory)
        let generation = try journal.allocate(intent: nil)
        try journal.mutate(generation: generation) { $0.settings.lockdown = true }
        let profileID = try #require(UUID(uuidString: "00000000-0000-4000-8000-000000000001"))
        try journal.mutate(generation: nil) {
            $0.cutover = CutoverRecord(
                profileID: profileID, ownerUID: 501,
                deadline: Date(timeIntervalSince1970: 1_000_000), awakeDeadline: .seconds(60),
            )
        }
        try journal.mutate(generation: nil) { $0.cutover = nil }
        _ = try journal.allocate(intent: nil)
        try journal.mutate(generation: nil) {
            $0.entries.append(DaemonJournalEntry(generation: $0.generation, step: .blocking, action: .didApply))
        }
        try journal.mutate(generation: nil) { $0.uninstall = UninstallRecord(purgeState: false, finished: [.admission]) }
        // Plain deltas after the last checkpoint, so journal.bin is non-empty.
        try journal.mutate(generation: nil) { $0.pfToken = "synthetic"; $0.settings.lockdown = false }
        try journal.mutate(generation: nil) {
            $0.entries.append(DaemonJournalEntry(generation: $0.generation, step: .installRoutes, action: .willApply))
        }
        try journal.mutate(generation: nil) { $0.lastGoodAddresses["synthetic"] = ["192.0.2.1"] }
        let encoder = JSONEncoder(); encoder.outputFormatting = [.sortedKeys]
        let expected = try encoder.encode(JournalCheckpoint(document: journal.snapshot(), sequence: journal.sequence)) + Data("\n".utf8)
        try #require(try directory.read("journal.log")?.isEmpty == false)
        try (directory.read("journal.json") ?? Data()).write(to: testdata.appendingPathComponent("swift-written-checkpoint.json"))
        try (directory.read("journal.log") ?? Data()).write(to: testdata.appendingPathComponent("swift-written-journal.bin"))
        try expected.write(to: testdata.appendingPathComponent("swift-written-expected.json"))
    }

    @Test
    func `Swift fixtures regenerate on request and reopen to the same document`() throws {
        if ProcessInfo.processInfo.environment["WGEX_UPDATE_FIXTURES"] == "1" { try Self.writeSwiftFixtures() }
        let root = try Self.root(); defer { try? FileManager.default.removeItem(at: root) }
        let directory = try StateDirectory(root: root)
        try directory.replace("journal.json", with: Self.fixture("swift-written-checkpoint.json"))
        try directory.replace("journal.log", with: Self.fixture("swift-written-journal.bin"))
        let journal = try DaemonJournal(directory: directory)
        let expected = try JSONDecoder().decode(JournalCheckpoint.self, from: Self.fixture("swift-written-expected.json"))
        #expect(journal.sequence == expected.sequence)
        #expect(journal.snapshot() == expected.document)
        #expect(journal.snapshot().uninstall != nil)
    }
}
