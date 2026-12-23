// SPDX-License-Identifier: MIT
import Foundation
import Testing
@testable import WGEXDaemonCore
import WGEXDaemonProtocol

/// The packet filter reference in the daemon's own journal. Links, owners and modes of its files are in `StateStorageTests`.
private struct PFJournalStorageTests {
    @Test
    func `the daemon's journal keeps the token across a restart and clears it`() throws {
        let harness = try ControllerHarness(), boot = UUID()
        let journal = DaemonPFTokenJournal(journal: harness.journal)
        #expect(journal.readToken() == nil)
        try journal.writeState(PFTokenState(token: "98765", bootSession: boot, pid: 123))
        let reopened = try DaemonPFTokenJournal(journal: DaemonJournal(directory: harness.directory))
        #expect(reopened.readState() == PFTokenState(token: "98765", bootSession: boot, pid: 123))
        try reopened.writeToken(nil)
        #expect(try DaemonPFTokenJournal(journal: DaemonJournal(directory: harness.directory)).readState() == PFTokenState())
    }

    /// `pfctl -X` takes the stored token, and the release refuses a malformed one: the reference would then never be given back.
    @Test(arguments: ["-X all", "", "12a", " 99", "99999999999999999999999"])
    func `a malformed token is refused and the stored one stays`(malformed: String) throws {
        let harness = try ControllerHarness()
        let journal = DaemonPFTokenJournal(journal: harness.journal)
        try journal.writeToken("98765")
        #expect(throws: DaemonFailure.pfToken) { try journal.writeToken(malformed) }
        #expect(throws: DaemonFailure.pfToken) { try journal.writeState(PFTokenState(token: malformed)) }
        #expect(journal.readToken() == "98765")
        #expect(try DaemonJournal(directory: harness.directory).snapshot().pfToken == "98765")
    }
}
