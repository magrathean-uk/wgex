// SPDX-License-Identifier: MIT
import Darwin
import Foundation
import Synchronization
import Testing
import WGEXCore
@testable import WGEXDaemonCore
import WGEXDaemonProtocol

/// Disposable temp directories only; every fault is injected through `StateDirectory`'s test seams.
@Suite(.timeLimit(.minutes(1)))
private struct JournalCheckpointFaultTests {
    private enum Kind: CaseIterable { case allocation, trial, removal }
    private enum Fault { case afterPublish, beforePublish, noSpace, logClear }

    private final class Armed: Sendable {
        private let value = Mutex<Fault?>(nil)
        func withLock<R>(_ body: (inout sending Fault?) -> sending R) -> sending R { value.withLock(body) }
    }

    private final class Rig: Sendable {
        let root: URL
        let armed = Armed()
        let directory: StateDirectory
        init() throws {
            let root = try StateDirectory.temporaryRoot().appendingPathComponent("wgex-fault-" + UUID().uuidString)
            self.root = root
            let armed = armed
            directory = try StateDirectory(root: root, observingWrites: { write in
                let fault = armed.withLock { $0 }
                switch fault {
                case .beforePublish where write.name == "journal.json":
                    armed.withLock { $0 = nil }; throw DaemonFailure.stateSystem(EIO)
                case .noSpace where write.name == "journal.json":
                    armed.withLock { $0 = nil }; throw DaemonFailure.stateSystem(ENOSPC)
                default: break
                }
            }, afterPublish: { name in
                if name == "journal.json", armed.withLock({ $0 }) == .afterPublish {
                    armed.withLock { $0 = nil }; throw DaemonFailure.stateSystem(EIO)
                }
            }, beforeTruncate: { name in
                if name == "journal.log", armed.withLock({ $0 }) == .logClear {
                    armed.withLock { $0 = nil }; throw DaemonFailure.stateSystem(EIO)
                }
            })
        }

        deinit { try? FileManager.default.removeItem(at: root) }
        func reopen() throws -> DaemonJournal { try DaemonJournal(directory: StateDirectory(root: root)) }
    }

    private static func cutover() -> CutoverRecord {
        CutoverRecord(profileID: UUID(), ownerUID: 501, deadline: Date(timeIntervalSince1970: 100), awakeDeadline: .seconds(60))
    }

    /// Performs the checkpointing change of `kind`; `removal` needs a prior trial.
    private static func change(_ kind: Kind, _ journal: DaemonJournal) throws {
        switch kind {
        case .allocation: _ = try journal.allocate(intent: nil)
        case .trial: try journal.mutate(generation: nil) { $0.cutover = cutover() }
        case .removal: try journal.mutate(generation: nil) { $0.cutover = nil }
        }
    }

    private static func prepare(_ kind: Kind, _ journal: DaemonJournal) throws {
        _ = try journal.allocate(intent: nil)
        if kind == .removal { try journal.mutate(generation: nil) { $0.cutover = cutover() } }
    }

    private func files(_ rig: Rig) throws -> [String: Data] {
        var found: [String: Data] = [:]
        for name in ["journal.json", "journal.log"] { found[name] = try rig.directory.read(name) }
        return found
    }

    @Test
    func `publication before a failed directory sync is adopted by the next distinct mutation`() throws {
        for kind in Kind.allCases {
            let rig = try Rig()
            let journal = try DaemonJournal(directory: rig.directory)
            try Self.prepare(kind, journal)
            rig.armed.withLock { $0 = .afterPublish }
            #expect(throws: DaemonFailure.self) { try Self.change(kind, journal) }
            #expect(try rig.directory.read("journal.json") != nil)
            try journal.mutate(generation: nil) { $0.settings.lockdown.toggle() }
            let expected = journal.snapshot()
            #expect(expected.settings.lockdown)
            switch kind {
            case .allocation: #expect(expected.generation.rawValue == 2)
            case .trial: #expect(expected.cutover != nil)
            case .removal: #expect(expected.cutover == nil)
            }
            for _ in 0 ..< 2 {
                let reopened = try rig.reopen()
                #expect(reopened.snapshot() == expected)
                #expect(reopened.sequence == journal.sequence)
            }
        }
    }

    @Test
    func `a stale generation is rechecked against the adopted document`() throws {
        let rig = try Rig()
        let journal = try DaemonJournal(directory: rig.directory)
        let first = try journal.allocate(intent: nil)
        rig.armed.withLock { $0 = .afterPublish }
        #expect(throws: DaemonFailure.self) { _ = try journal.allocate(intent: nil) }
        #expect(throws: DaemonFailure.journalStaleGeneration) {
            try journal.mutate(generation: first) { $0.settings.lockdown.toggle() }
        }
        #expect(journal.snapshot().generation.rawValue == 2)
        try journal.mutate(generation: Generation(rawValue: 2)) { $0.settings.lockdown.toggle() }
        #expect(try rig.reopen().snapshot() == journal.snapshot())
    }

    @Test
    func `a failed re-read refuses with an existing failure and a later re-read recovers`() throws {
        let rig = try Rig()
        let journal = try DaemonJournal(directory: rig.directory)
        rig.armed.withLock { $0 = .afterPublish }
        #expect(throws: DaemonFailure.self) { _ = try journal.allocate(intent: nil) }
        let published = try #require(try rig.directory.read("journal.json"))
        try rig.directory.replace("journal.json", with: Data("not json".utf8))
        #expect(throws: DaemonFailure.stateInvalidDocument) { try journal.mutate(generation: nil) { $0.settings.lockdown.toggle() } }
        #expect(throws: DaemonFailure.stateInvalidDocument) { _ = try journal.allocate(intent: nil) }
        #expect(journal.snapshot().generation.rawValue == 0) // nothing adopted, nothing applied
        try rig.directory.replace("journal.json", with: published)
        try journal.mutate(generation: nil) { $0.settings.lockdown.toggle() }
        #expect(journal.snapshot().generation.rawValue == 1)
        let expected = journal.snapshot()
        for _ in 0 ..< 2 { #expect(try rig.reopen().snapshot() == expected) }
    }

    @Test
    func `pre publication failures and a full volume leave the journal usable and the old checkpoint intact`() throws {
        for fault in [Fault.beforePublish, .noSpace] {
            for kind in Kind.allCases {
                let rig = try Rig()
                let journal = try DaemonJournal(directory: rig.directory)
                try Self.prepare(kind, journal)
                let before = try files(rig)
                rig.armed.withLock { $0 = fault }
                #expect(throws: DaemonFailure.self) { try Self.change(kind, journal) }
                #expect(try files(rig) == before)
                try journal.mutate(generation: nil) { $0.settings.lockdown.toggle() }
                let expected = journal.snapshot()
                for _ in 0 ..< 2 { #expect(try rig.reopen().snapshot() == expected) }
            }
        }
    }

    @Test
    func `a failed log clear keeps the checkpoint and later writes survive`() throws {
        for kind in Kind.allCases {
            let rig = try Rig()
            let journal = try DaemonJournal(directory: rig.directory)
            try Self.prepare(kind, journal)
            // A record in the log that the failed clear leaves behind.
            try journal.mutate(generation: nil) { $0.settings.lockdown.toggle() }
            let stale = try #require(try rig.directory.read("journal.log"))
            #expect(!stale.isEmpty)
            rig.armed.withLock { $0 = .logClear }
            try Self.change(kind, journal) // truncation failure is tolerated: stale records are skipped by sequence
            #expect(rig.armed.withLock { $0 } == nil, "the log clear never reached the fault")
            #expect(try rig.directory.read("journal.log") == stale)
            let checkpoint = try JSONDecoder().decode(
                JournalCheckpoint.self, from: #require(try rig.directory.read("journal.json")),
            ).document
            #expect(checkpoint.settings.lockdown)
            switch kind {
            case .allocation: #expect(checkpoint.generation.rawValue == 2)
            case .trial: #expect(checkpoint.cutover != nil)
            case .removal: #expect(checkpoint.cutover == nil)
            }
            let later = UUID()
            try journal.mutate(generation: nil) { $0.pendingSecretDeletions.insert(later) }
            let expected = journal.snapshot()
            #expect(expected.settings.lockdown && expected.pendingSecretDeletions.contains(later))
            for _ in 0 ..< 2 {
                let reopened = try rig.reopen()
                #expect(reopened.snapshot() == expected)
                #expect(reopened.sequence == journal.sequence)
            }
        }
    }

    @Test
    func `a torn tail is repaired on reopen and acknowledged state survives`() throws {
        let rig = try Rig()
        let journal = try DaemonJournal(directory: rig.directory)
        let generation = try journal.allocate(intent: nil)
        try journal.mutate(generation: generation) { $0.settings.lockdown.toggle() }
        let expected = journal.snapshot()
        let log = try #require(try rig.directory.read("journal.log"))
        try rig.directory.replace("journal.log", with: log + log.prefix(log.count / 2))
        for _ in 0 ..< 2 { #expect(try rig.reopen().snapshot() == expected) }
        #expect(try rig.directory.read("journal.json") != nil)
    }
}
