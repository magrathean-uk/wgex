// SPDX-License-Identifier: MIT
// swiftformat:disable redundantInternal
import Foundation
import Synchronization
import Testing
import WGEXCore
@testable import WGEXDaemonCore
import WGEXDaemonProtocol

/// The journal faults of the M08-T19d teardown rows (`PortNATTeardownMediumTests`, `PortNATUninstallOutageTests`).
internal final class TeardownFaultSwitch: Sendable {
    internal let on = Mutex(false)
}

/// The controller's daemon journal fails, while the switch is on, every write `fails` picks from the document before
/// and after it, and every generation allocation when `allocating` is set (M08-T19d); every other write goes through.
internal final class TeardownJournalFault: DaemonJournalling {
    internal let base: DaemonJournal, fault: TeardownFaultSwitch, allocating: Bool
    internal let fails: @Sendable (DaemonJournalDocument, DaemonJournalDocument) -> Bool
    internal init(
        _ base: DaemonJournal, _ fault: TeardownFaultSwitch, allocating: Bool = false,
        fails: @escaping @Sendable (DaemonJournalDocument, DaemonJournalDocument) -> Bool,
    ) {
        self.base = base; self.fault = fault; self.allocating = allocating; self.fails = fails
    }

    internal func snapshot() -> DaemonJournalDocument {
        base.snapshot()
    }

    internal func allocate(intent: TunnelIntent?, deletingSecretsOf: UUID?) throws -> Generation {
        if allocating, fault.on.withLock({ $0 }) {
            throw HostTestError.injected
        }
        return try base.allocate(intent: intent, deletingSecretsOf: deletingSecretsOf)
    }

    internal func mutate(generation: Generation?, _ body: (inout DaemonJournalDocument) throws -> Void) throws {
        // One mutation inside the journal's transaction: the fault judges exactly what would be committed, and a refused
        // or stale write never runs the body a second time.
        try base.mutate(generation: generation) { document in
            let armed = fault.on.withLock { $0 }
            let before = armed ? document : nil
            try body(&document)
            if let before, fails(before, document) {
                throw HostTestError.injected
            }
        }
    }

    internal func purgeStateFiles() throws {
        try base.purgeStateFiles()
    }

    /// Every write that sets a teardown mark.
    internal static func markWrites(_ base: DaemonJournal, _ fault: TeardownFaultSwitch) -> TeardownJournalFault {
        TeardownJournalFault(base, fault) { before, after in
            after.pendingTeardown != nil && after.pendingTeardown != before.pendingTeardown
        }
    }

    /// Every write of the rollback's record: its state, `rollbackPending`, or a mark naming the trial.
    internal static func rollbackWrites(_ base: DaemonJournal, _ fault: TeardownFaultSwitch) -> TeardownJournalFault {
        TeardownJournalFault(base, fault) { before, after in
            after.cutover?.state != before.cutover?.state || after.cutover?.rollbackPending != before.cutover?.rollbackPending
                || (after.pendingTeardown?.rollbackOf != nil && after.pendingTeardown != before.pendingTeardown)
        }
    }
}

/// The enforcer's ownership journal fails the NAT record writes while the switch is on; with `shrinking` only those
/// that shrink the record to nothing with no pending disconnect (a finished disconnect's, M08-T19d).
internal final class TeardownNATRecordFault: PFTokenJournalling {
    internal let base: DaemonPFTokenJournal, fault: TeardownFaultSwitch, shrinking: Bool
    internal init(_ journal: DaemonJournal, _ fault: TeardownFaultSwitch, shrinking: Bool = false) {
        base = DaemonPFTokenJournal(journal: journal); self.fault = fault; self.shrinking = shrinking
    }

    internal func readState() -> PFTokenState {
        base.readState()
    }

    internal func writeState(_ state: PFTokenState) throws {
        try base.writeState(state)
    }

    internal func readToken() -> String? {
        base.readToken()
    }

    internal func writeNATRecovery(sources: [String], interfaces: [String], emptyPending: Bool) throws {
        if fault.on.withLock({ $0 }), !shrinking || (sources.isEmpty && !emptyPending) {
            throw DaemonFailure.pfJournal
        }
        try base.writeNATRecovery(sources: sources, interfaces: interfaces, emptyPending: emptyPending)
    }
}

@Suite(.timeLimit(.minutes(1)))
private struct TeardownJournalFaultTests {
    @Test
    func `an armed fault runs each mutation once and keeps a refused one off disk`() throws {
        let harness = try ControllerHarness(), fault = TeardownFaultSwitch()
        let kept = UUID(), refused = UUID()
        let journal = TeardownJournalFault(harness.journal, fault) { _, after in after.pendingSecretDeletions.contains(refused) }
        fault.on.withLock { $0 = true }
        var runs = 0
        func insert(_ id: UUID, generation: Generation?) throws {
            try journal.mutate(generation: generation) { runs += 1; $0.pendingSecretDeletions.insert(id) }
        }
        try insert(kept, generation: nil)
        #expect(runs == 1)
        #expect(throws: HostTestError.self) { try insert(refused, generation: nil) }
        #expect(runs == 2)
        let stale = Generation(rawValue: journal.snapshot().generation.rawValue + 1)
        #expect(throws: DaemonFailure.journalStaleGeneration) { try insert(kept, generation: stale) }
        #expect(runs == 2, "the journal refuses a stale generation before the body")
        let reopened = try DaemonJournal(directory: StateDirectory(root: harness.root))
        #expect(reopened.snapshot().pendingSecretDeletions == [kept])
    }
}
