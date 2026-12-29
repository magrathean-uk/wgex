// SPDX-License-Identifier: MIT
import Foundation
import Testing
import WGEXCore
import WGEXUI

/// #27, #28 and #38: the pure decisions behind the iPhone and iPad screens.
private struct IOSEditDeleteImportTests {
    private func profile(_ name: String, protection: ProtectionPolicy = ProtectionPolicy(ipv6Policy: .tunnel)) -> TunnelProfile {
        var profile = TunnelProfile(name: name)
        profile.protection = protection
        return profile
    }

    // MARK: #27

    @Test
    func `two profiles keep their own protection drafts`() {
        var a = ProtectionPolicy(ipv6Policy: .tunnel)
        a.dnsPolicy = .systemDefault
        var b = ProtectionPolicy(ipv6Policy: .tunnel)
        b.dnsPolicy = .split(["b.example"])
        let first = IOSProtectionDraft(profile: profile("A", protection: a))
        let second = IOSProtectionDraft(profile: profile("B", protection: b))
        #expect(first.dnsPolicy == .systemDefault)
        #expect(second.dnsPolicy == .split(["b.example"]))
        #expect(second.splitText == "b.example")
        #expect(first.profileID != second.profileID)
        #expect(!first.isDirty && !second.isDirty)
    }

    @Test
    func `a comma and a second domain keep the first entry and the separator`() {
        var policy = ProtectionPolicy(ipv6Policy: .tunnel)
        policy.dnsPolicy = .split(["a.example"])
        var draft = IOSProtectionDraft(profile: profile("A", protection: policy))
        draft.splitText = "a.example,"
        #expect(draft.splitText == "a.example,")
        #expect(draft.committed.dnsPolicy == .split(["a.example"]))
        draft.splitText = "a.example, "
        #expect(draft.splitText == "a.example, ")
        draft.splitText = "a.example, b.example"
        #expect(draft.committed.dnsPolicy == .split(["a.example", "b.example"]))
        #expect(draft.isDirty)
    }

    @Test
    func `a draft the save would refuse is not valid, so Save stays disabled for it`() {
        var draft = IOSProtectionDraft(profile: profile("A"))
        #expect(draft.isValid)
        #expect(draft.splitProblem == nil)
        // Split DNS with an empty field, and with a domain that is not one: the page says which.
        draft.dnsPolicy = .split([])
        #expect(!draft.isValid)
        #expect(draft.splitProblem == PlatformStrings.splitDomainsNeeded)
        draft.splitText = "corp.example, not a domain"
        #expect(!draft.isValid)
        #expect(draft.splitProblem == PlatformStrings.splitDomainInvalid("not a domain"))
        // The entry named is the wrong one, wherever it stands.
        draft.splitText = (1 ... 63).map { "d\($0).example" }.joined(separator: ", ") + ", not a domain"
        #expect(!draft.isValid)
        #expect(draft.splitProblem == PlatformStrings.splitDomainInvalid("not a domain"))
        draft.splitText = "corp.example"
        #expect(draft.isValid)
        #expect(draft.splitProblem == nil)
    }

    @Test
    func `reverting a draft restores its tunnel's saved policy and leaves another draft alone`() {
        var other = ProtectionPolicy(ipv6Policy: .tunnel)
        other.dnsPolicy = .systemDefault
        let untouched = IOSProtectionDraft(profile: profile("B", protection: other))
        var draft = IOSProtectionDraft(profile: profile("A"))
        draft.includeAllNetworks = true
        draft.dnsPolicy = .split([])
        draft.splitText = "x.example"
        #expect(draft.isDirty)
        draft.revert()
        #expect(!draft.isDirty)
        #expect(draft.committed == ProtectionPolicy(ipv6Policy: .tunnel))
        #expect(draft.splitText.isEmpty)
        #expect(!untouched.isDirty)
        #expect(untouched.dnsPolicy == .systemDefault)
    }

    // MARK: #28

    @Test
    func `the switch request names both tunnels`() {
        let request = IOSSwitchRequest(runningName: "Office", incomingName: "Home")
        #expect(request.title.contains("Home"))
        #expect(request.message.contains("Office") && request.message.contains("Home"))
        #expect(request.confirmTitle.contains("Home"))
        #expect(request.message.hasSuffix("“Home” saved and started."))
        // A tunnel that is in the list already is not saved again.
        let listed = IOSSwitchRequest(runningName: "Office", incomingName: "Home", savesIncoming: false)
        #expect(listed.message.hasSuffix("“Office” will be turned off and “Home” started."))
    }

    @Test
    func `a message about one tunnel shows on its own page and is named in the list`() {
        let home = UUID(), office = UUID()
        let message = "The tunnel could not start. Try again."
        #expect(IOSOperationMessage.shown(message, about: home, on: home) == message)
        #expect(IOSOperationMessage.shown(message, about: home, on: office) == nil)
        #expect(IOSOperationMessage.shown(message, about: home, on: nil) == nil)
        #expect(IOSOperationMessage.shown(message, about: nil, on: office) == message)
        #expect(IOSOperationMessage.listed(message, name: "Home") == "“Home”: \(message)")
        #expect(IOSOperationMessage.listed(message, name: nil) == message)
        #expect(IOSOperationMessage.listed(nil, name: "Home") == nil)
        #expect(IOSOperationMessage.listed(IOSEditFeedback.restartFailed("Home"), name: "Home") == IOSEditFeedback.restartFailed("Home"))
    }

    @Test
    func `saving and starting are reported separately`() {
        var outcome = IOSImportOutcome(profileID: UUID(), name: "Home", start: .starting)
        #expect(outcome.savedLine == "“Home” was saved.")
        #expect(outcome.startLine == "Starting “Home”…")
        #expect(!outcome.isFinished)
        outcome.start = .connecting
        #expect(outcome.startLine == "Connecting…")
        outcome.start = .started
        #expect(outcome.startLine == "“Home” is active.")
        #expect(outcome.isFinished)
        outcome.start = .failed(connection: IOSImportOutcome.connectionNote(previous: "Office", stoppedPrevious: true, stopFailed: false))
        #expect(outcome.startLine.contains("could not be started"))
        #expect(outcome.startLine.contains("saved"))
        #expect(outcome.startLine.contains("“Office” was turned off"))
        #expect(outcome.savedLine == "“Home” was saved.")
        outcome.start = .notStarted(connection: "“Office” is still connected.")
        #expect(outcome.isFinished && !outcome.isAwaited)
        #expect(outcome.startLine == "“Home” was not started. It stays in the list. “Office” is still connected.")
    }

    @Test
    func `a requested start is confirmed or failed only by live status`() {
        let generation = Generation(rawValue: 1)
        var outcome = IOSImportOutcome(profileID: UUID(), name: "Home", start: .connecting, previousName: "Office")
        // A late idle from the tunnel that was stopped for the switch does not fail the start.
        outcome.observe(.idle)
        #expect(outcome.start == .connecting)
        outcome.observe(.preparing(generation))
        #expect(outcome.start == .connecting)
        outcome.observe(.idle)
        guard case let .failed(connection) = outcome.start else { Issue.record("expected a failed start"); return }
        #expect(connection.contains("“Office” was turned off"))
        var active = IOSImportOutcome(profileID: UUID(), name: "Home", start: .connecting)
        active.observe(.active(generation))
        // On says only that the settings are applied; a handshake says that the server answered.
        #expect(active.start == .connecting && active.awaitsReply)
        active.answered()
        #expect(active.startLine == "“Home” is active.")
        // A failure that names its cause says it, before what is connected now.
        var failed = IOSImportOutcome(profileID: UUID(), name: "Home", start: .connecting)
        failed.observe(.failed(.timedOut, blockedByPolicy: false, needsSecrets: false))
        #expect(failed.startLine.contains("The network did not answer in time."))
        #expect(failed.startLine.hasSuffix("Nothing is connected."))
        // A settled outcome is not rewritten by later status.
        active.observe(.idle)
        #expect(active.start == .started)
    }

    @Test
    func `the tunnel that ran before going down is no failure of the new one`() {
        let before = Generation(rawValue: 1), after = Generation(rawValue: 2)
        var outcome = IOSImportOutcome(profileID: UUID(), name: "Office", start: .connecting, previousName: "Home")
        outcome.observe(.stopping(before, reason: .userRequested))
        outcome.observe(.idle)
        #expect(outcome.start == .connecting && !outcome.sawProgress)
        outcome.observe(.preparing(after))
        outcome.observe(.active(after))
        #expect(outcome.awaitsReply)
        outcome.observe(.stopping(after, reason: .userRequested))
        outcome.observe(.idle)
        guard case .failed = outcome.start else { Issue.record("its own end counts"); return }
    }

    @Test
    func `a tunnel that is on without a handshake is never reported as active`() {
        let generation = Generation(rawValue: 1)
        var outcome = IOSImportOutcome(profileID: UUID(), name: "Home", start: .connecting)
        // Nothing is said about the server before the tunnel is on.
        outcome.unanswered(quiet: false)
        #expect(outcome.start == .connecting && !outcome.awaitsReply)
        outcome.observe(.active(generation))
        outcome.unanswered(quiet: false)
        #expect(outcome.startLine.contains("has not answered") && !outcome.startLine.contains("active"))
        // A late handshake still counts.
        #expect(outcome.awaitsReply)
        outcome.answered()
        #expect(outcome.start == .started)

        var ended = IOSImportOutcome(profileID: UUID(), name: "Home", start: .connecting)
        ended.observe(.active(generation))
        ended.unanswered(quiet: true)
        #expect(ended.startLine.contains("no reply yet") && !ended.startLine.contains("active"))
        ended.observe(.idle)
        guard case .failed = ended.start else { Issue.record("expected a failed start"); return }
    }

    @Test
    func `only a split tunnel without a keepalive is expected to stay quiet`() throws {
        func tunnel(_ routes: [String], keepalive: UInt16? = nil) throws -> TunnelProfile {
            var tunnel = profile("Home")
            tunnel.peers = try [PeerConfiguration(
                publicKey: tunnel.interface.publicKey, allowedIPs: routes.map { try IPAddressRange($0) }, persistentKeepalive: keepalive,
            )]
            return tunnel
        }
        #expect(try IOSImportOutcome.staysQuiet(tunnel(["10.0.0.0/24"])))
        #expect(try !IOSImportOutcome.staysQuiet(tunnel(["10.0.0.0/24"], keepalive: 25)))
        #expect(try !IOSImportOutcome.staysQuiet(tunnel(["0.0.0.0/0"])))
        #expect(try !IOSImportOutcome.staysQuiet(tunnel(["0.0.0.0/1", "128.0.0.0/1"])))
    }

    @Test
    func `the connection note follows what happened to the running tunnel`() {
        #expect(IOSImportOutcome.connectionNote(previous: "A", stoppedPrevious: false, stopFailed: false) == "“A” is still connected.")
        #expect(IOSImportOutcome.connectionNote(previous: "A", stoppedPrevious: false, stopFailed: true).contains("may still be connected"))
        #expect(IOSImportOutcome.connectionNote(previous: nil, stoppedPrevious: false, stopFailed: false) == "Nothing is connected.")
    }

    // MARK: #37 copy

    @Test
    func `edit feedback names the tunnel and whether it was saved`() {
        #expect(IOSEditFeedback.notSaved("Home").contains("“Home” was not saved"))
        #expect(IOSEditFeedback.unconfirmed("Home").contains("not confirmed that the edit to “Home” was saved"))
        #expect(IOSEditFeedback.interrupted("Home").contains("“Home”"))
        #expect(IOSEditFeedback.savedAfterWaiting("Home").contains("was saved"))
        #expect(IOSEditFeedback.notSavedAfterWaiting("Home", reason: "Disk full.").contains("was not saved: Disk full."))
    }

    // MARK: #38

    @Test
    func `deleting a running tunnel warns about the interruption from any route`() {
        let home = profile("Home"), office = profile("Office")
        let running = IOSDeletionRequest(profiles: [home], runningIDs: [home.id])
        #expect(running.title == MacStrings.deleteTunnelTitle("Home"))
        #expect(running.message.contains(MacStrings.tunnelWillBeDeactivatedFirst("Home")))
        let idle = IOSDeletionRequest(profiles: [office], runningIDs: [home.id])
        #expect(idle.message == MacStrings.deleteCannotBeUndone)
        let both = IOSDeletionRequest(profiles: [home, office], runningIDs: [home.id])
        #expect(both.title == "Delete 2 tunnels?")
        #expect(both.message.contains("Home"))
        #expect(!both.message.contains("Office"))
    }

    @Test
    func `a failed deletion names the item, the reason and that it stays`() {
        let text = IOSDeletionRequest.failureMessage(names: ["Home"], reason: "The tunnel could not be stopped.")
        #expect(text.contains("“Home” could not be deleted: The tunnel could not be stopped."))
        #expect(text.hasSuffix("It is still in the list."))
    }

    @Test
    func `removing the selected row selects its neighbour and never an empty list`() {
        let ids = (0 ..< 3).map { _ in UUID() }
        // Middle row removed: the row that moved up takes its place.
        #expect(IOSSelectionRecovery.replacement(removed: ids[1], oldIDs: ids, newIDs: [ids[0], ids[2]]) == ids[2])
        // Last row removed: the new last row.
        #expect(IOSSelectionRecovery.replacement(removed: ids[2], oldIDs: ids, newIDs: [ids[0], ids[1]]) == ids[1])
        // First row removed.
        #expect(IOSSelectionRecovery.replacement(removed: ids[0], oldIDs: ids, newIDs: [ids[1], ids[2]]) == ids[1])
        // Final item removed: genuinely empty.
        #expect(IOSSelectionRecovery.replacement(removed: ids[0], oldIDs: [ids[0]], newIDs: []) == nil)
        // The selection survived.
        #expect(IOSSelectionRecovery.replacement(removed: ids[0], oldIDs: ids, newIDs: ids) == nil)
    }
}

/// #202: the tunnel was on, and its connection ended or changed before the server had answered.
private extension IOSEditDeleteImportTests {
    @Test
    func `another tunnel that takes over ends the wait once this one was on`() {
        let generation = Generation(rawValue: 1), other = Generation(rawValue: 2)
        var outcome = IOSImportOutcome(profileID: UUID(), name: "Office", start: .connecting, previousName: "Home")
        // Before Office was on, a report about Home is late and says nothing about Office.
        outcome.observeOther(.active(generation), name: "Home")
        outcome.observe(.preparing(other))
        outcome.observeOther(.active(generation), name: "Home")
        #expect(outcome.start == .connecting)
        outcome.observe(.active(other))
        outcome.observeOther(.stopping(generation, reason: .userRequested), name: "Home")
        #expect(outcome.awaitsReply)
        for reply in [false, true] {
            var ended = outcome
            if reply { ended.unanswered(quiet: false) }
            ended.observeOther(.preparing(Generation(rawValue: 3)), name: "Cafe")
            #expect(!ended.isAwaited && ended.isFinished)
            #expect(ended.startLine == "“Office” was on, then the connection changed to “Cafe”.")
            // A reply that was under way, or the end of the wait, changes nothing afterwards.
            ended.answered()
            ended.unanswered(quiet: false)
            #expect(ended.start == .replaced(by: "Cafe"))
        }
        // A tunnel that is not in the list has no name to give.
        var unnamed = outcome
        unnamed.observeOther(.active(Generation(rawValue: 3)), name: nil)
        #expect(unnamed.startLine == "“Office” was on, then the connection changed to another tunnel.")
        // An answered result is settled.
        outcome.answered()
        outcome.observeOther(.active(Generation(rawValue: 3)), name: "Cafe")
        #expect(outcome.start == .started)
    }

    @Test(arguments: [false, true])
    func `a tunnel that was on and went off is not called never started`(afterNoReply: Bool) {
        let generation = Generation(rawValue: 1), other = Generation(rawValue: 2)
        var outcome = IOSImportOutcome(profileID: UUID(), name: "Office", start: .connecting)
        outcome.observe(.active(generation))
        if afterNoReply { outcome.unanswered(quiet: false) }
        outcome.observe(.stopping(generation, reason: .userRequested))
        outcome.observe(.idle)
        #expect(!outcome.isAwaited)
        #expect(outcome.startLine == "“Office” was on, then it went off. It is saved and stays in the list. Nothing is connected.")
        // The system can report the end before the tunnel that takes over.
        outcome.observeOther(.preparing(other), name: "Cafe")
        #expect(outcome.start == .replaced(by: "Cafe"))
        // A tunnel that never came on did not start, whatever runs afterwards.
        var never = IOSImportOutcome(profileID: UUID(), name: "Office", start: .connecting)
        never.observe(.preparing(generation))
        never.observe(.idle)
        never.observeOther(.active(other), name: "Cafe")
        #expect(never.startLine.contains("could not be started"))
    }
}

/// The decisions behind the Protection page's discard alert and Restart button.
private struct IOSProtectionDecisionTests {
    @Test
    func `only a dirty protection page asks before it is left`() {
        #expect(IOSProtectionDecisions.navigation(dirty: true, leavesPage: true) == .askToDiscard)
        #expect(IOSProtectionDecisions.navigation(dirty: false, leavesPage: true) == .select)
        #expect(IOSProtectionDecisions.navigation(dirty: true, leavesPage: false) == .select)
    }

    @Test
    func `the restart button shows for its own tunnel and is disabled while busy`() {
        let home = UUID(), office = UUID()
        #expect(IOSProtectionDecisions.showsRestart(restartID: home, profileID: home))
        #expect(!IOSProtectionDecisions.showsRestart(restartID: home, profileID: office))
        #expect(!IOSProtectionDecisions.showsRestart(restartID: nil, profileID: home))
        #expect(IOSProtectionDecisions.restartEnabled(isBusy: false))
        #expect(!IOSProtectionDecisions.restartEnabled(isBusy: true))
    }
}
