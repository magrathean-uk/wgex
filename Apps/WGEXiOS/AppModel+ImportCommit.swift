// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal
import Foundation
import NetworkExtension
import Observation
import SwiftUI
import WGEXAppComposition
import WGEXCore
import WGEXNEClient
import WGEXProfileStore
import WGEXUI
#if DEBUG || WGEX_LAB_BUILD
    import WGEXTesting
#endif

/// Files opened from another app while an import is being saved. They wait in order: the save's own review must stay in the queue
/// until it is finished, and a file taken in its place would be lost, because its staged copy is already deleted.
internal struct HeldImports {
    internal enum Item {
        case file(Data, name: String, isArchive: Bool)
        /// The file could not be read; its message is shown when its turn comes.
        case refused(String)
    }

    /// True from the start of an import's save to its end.
    internal var saving = false
    internal var items: [Item] = []
}

/// An Add and Activate that waits until the person agrees to turn off `outgoing`, the tunnel its question names. The agreement
/// covers that tunnel only: when another one is running by then, the question is asked again.
internal struct StagedSwitch {
    internal enum Step {
        /// Nothing is saved yet. `source` is the review the tunnel was prepared from, so its save is reported there.
        case save(ProfileEditorModel, source: ImportReviewModel?)
        /// The tunnel is saved and only its start is left.
        case start(UUID)
    }

    internal let step: Step
    internal let outgoing: UUID
}

/// Committing an imported tunnel, and the switch and outcome rows that follow it.
internal extension AppModel {
    /// Saves the reviewed profile, then (when asked) starts that profile. Saving and starting are separate outcomes: a failed
    /// start leaves the saved profile in the list and `importOutcome` says what is connected now.
    /// `source` is the review being saved: it reports saving, failed (with the reason, kept for a retry) and saved, and
    /// is removed from the queue only once saved, so an item already added is never submitted again.
    /// `approved` is the running tunnel the person agreed to turn off; any other one is asked about first.
    func commitImport(
        _ prepared: ProfileEditorModel, connect: Bool, source: ImportReviewModel? = nil, approved: UUID? = nil,
    ) async {
        guard !isBusy else { return }
        if connect, let running = runningTunnel(), running != approved {
            askToSwitch(.save(prepared, source: source ?? review), named: prepared.draft.name, outgoing: running)
            return
        }
        isBusy = true
        heldImports.saving = true
        defer { heldImports.saving = false; isBusy = false }
        importOutcome = nil
        let source = source ?? review
        source?.markSaving()
        let saved: TunnelProfile
        do {
            let profile = try prepared.validatedProfile()
            saved = try await persist(profile, model: prepared)
        } catch {
            // A refused VPN permission is the person's to fix, so it is named; any other failure is the generic text.
            let message = (error as? TunnelError) == .permissionDenied ? IOSFailureCopy.permissionNeeded : Self.importSaveFailed
            source?.markFailed(message)
            operationMessage = message
            return
        }
        source?.markSaved()
        // Set before the list changes, so the Add sheet shows the outcome instead of closing on the new row.
        if connect {
            importOutcome = IOSImportOutcome(profileID: saved.id, name: saved.name, start: .starting)
        }
        migration?.added(saved.id)
        profiles.append(saved)
        selectedProfileID = saved.id
        finishReview(source)
        operationMessage = nil
        await savePreferences()
        guard connect else { return }
        await startImported(saved.id, approved: approved)
    }

    /// The tunnel that is on now, other than `incoming`: the one a start of `incoming` turns off.
    func runningTunnel(besides incoming: UUID? = nil) -> UUID? {
        activeProfileID.flatMap { $0 != incoming && isTunnelOn($0) ? $0 : nil }
    }

    /// Names the running tunnel and waits for `confirmSwitch` or `cancelSwitch`.
    func askToSwitch(_ step: StagedSwitch.Step, named incoming: String, outgoing: UUID) {
        let saves = if case .save = step { true } else { false }
        stagedSwitch = StagedSwitch(step: step, outgoing: outgoing)
        switchRequest = IOSSwitchRequest(
            runningName: profileName(outgoing), incomingName: incoming, savesIncoming: saves, runningID: outgoing,
        )
    }

    /// Starts the tunnel an Add and Activate saved. The running tunnel can have changed during the save, so it is read again
    /// here, with no wait before the switch. The caller owns `isBusy`.
    private func startImported(_ id: UUID, approved: UUID?) async {
        if followIfOn(id) { return }
        let running = runningTunnel(besides: id)
        if let running, running != approved {
            // Nothing is asked of the system until the person agrees.
            noteNotStarted(id)
            askToSwitch(.start(id), named: profileName(id), outgoing: running)
            return
        }
        let previous = running.map(profileName)
        importOutcome = IOSImportOutcome(profileID: id, name: profileName(id), start: .starting, previousName: previous)
        guard let backend else {
            importOutcome?.start = .failed(connection: IOSImportOutcome.connectionNote(
                previous: previous,
                stoppedPrevious: false,
                stopFailed: false,
            ))
            operationMessage = backendMessage
            return
        }
        let before = status
        switch await startTunnel(id, using: backend) {
        case .started:
            // Only the request was accepted; live status decides whether the tunnel came up. The status of the tunnel that ran
            // before is not about this one, although it may still be the latest.
            importOutcome?.start = .connecting
            if status.phase != before.phase || status.activeProfileID == id {
                observeImportOutcome(status)
            }
        case let .failed(stoppedPrevious, stopFailed, reason):
            let note = IOSImportOutcome.connectionNote(previous: previous, stoppedPrevious: stoppedPrevious, stopFailed: stopFailed)
            importOutcome?.start = .failed(connection: IOSImportOutcome.explained(stopFailed ? nil : reason, note))
        }
    }

    static let importSaveFailed = "The tunnel could not be saved. Try again."

    /// Follows live status for the tunnel an Add and Activate asked to start.
    func observeImportOutcome(_ update: TunnelStatus) {
        guard let outcome = importOutcome else { return }
        if let other = update.activeProfileID, other != outcome.profileID {
            importOutcome?.observeOther(update.phase, name: profiles.first { $0.id == other }?.name)
            return
        }
        guard outcome.isAwaited, update.activeProfileID != nil || requestedProfileID == outcome.profileID else { return }
        importOutcome?.observe(update.phase)
        guard importOutcome?.awaitsReply == true, watch.replyWatch == nil else { return }
        watch.replyWatch = Task {
            while let outcome = importOutcome, outcome.awaitsReply {
                await followReply(outcome.profileID)
            }
            watch.replyWatch = nil
        }
    }

    /// The system calls a tunnel connected once its settings are applied. Only a handshake shows that the server answered, and
    /// a sample holds none but the running session's. It looks until one comes, the tunnel ends, another tunnel takes over or
    /// the result is dismissed; after `replyTiming.limit` the result says that no reply has come yet.
    private func followReply(_ id: UUID) async {
        let deadline = ContinuousClock.now.advanced(by: watch.replyTiming.limit)
        while let outcome = importOutcome, outcome.profileID == id, outcome.awaitsReply {
            let epoch = statisticsEpoch
            let sample = try? await readStatistics()
            // The connection can have changed during the read. The reply is then about an earlier session, even if this tunnel is
            // on again: neither outcome is published, and a result that is still open starts a new wait.
            guard epoch == statisticsEpoch, let current = importOutcome, current.profileID == id, current.awaitsReply else { return }
            let isOn = isTunnelOn(id)
            if isOn, let sample, sample.peers.contains(where: { $0.lastHandshake != nil }) {
                importOutcome?.answered()
                return
            }
            if isOn, ContinuousClock.now >= deadline, importOutcome?.start == .connecting {
                let quiet = profiles.first(where: { $0.id == id }).map { IOSImportOutcome.staysQuiet($0) } ?? false
                importOutcome?.unanswered(quiet: quiet)
            }
            try? await Task.sleep(for: watch.replyTiming.poll)
        }
    }

    func confirmSwitch() async {
        guard let staged = stagedSwitch else { return }
        guard !isBusy else {
            cancelSwitch()
            operationMessage = IOSEditFeedback.busy
            return
        }
        stagedSwitch = nil
        switchRequest = nil
        switch staged.step {
        case let .save(prepared, source):
            await commitImport(prepared, connect: true, source: source, approved: staged.outgoing)
        case let .start(id):
            isBusy = true
            defer { isBusy = false }
            await startImported(id, approved: staged.outgoing)
        }
    }

    /// Starts nothing. A tunnel that was saved before the question stays, and its result says what is connected now.
    func cancelSwitch() {
        if case let .start(id) = stagedSwitch?.step, !followIfOn(id) { noteNotStarted(id) }
        stagedSwitch = nil
        switchRequest = nil
    }

    private func noteNotStarted(_ id: UUID) {
        importOutcome?.start = .notStarted(connection: IOSImportOutcome.connectionNote(
            previous: runningTunnel(besides: id).map(profileName), stoppedPrevious: false, stopFailed: false,
        ))
    }

    /// The saved tunnel itself came up meanwhile, from Settings or on demand: there is nothing to start or to decline, and the
    /// result follows it as after a start from here. False when it is not on.
    private func followIfOn(_ id: UUID) -> Bool {
        guard isTunnelOn(id) else { return false }
        importOutcome?.start = .connecting
        observeImportOutcome(status)
        return true
    }

    func dismissImportOutcome() {
        importOutcome = nil
    }
}
