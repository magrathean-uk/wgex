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

/// Committing an imported tunnel, and the switch and outcome rows that follow it.
internal extension AppModel {
    /// Saves the reviewed profile, then (when asked) starts that profile. Saving and starting are separate outcomes: a failed
    /// start leaves the saved profile in the list and `importOutcome` says what is connected now.
    /// `source` is the review being saved: it reports saving, failed (with the reason, kept for a retry) and saved, and
    /// is removed from the queue only once saved, so an item already added is never submitted again.
    func commitImport(_ prepared: ProfileEditorModel, connect: Bool, source: ImportReviewModel? = nil) async {
        guard !isBusy else { return }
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
        let previous = activeProfileID.flatMap { isTunnelOn($0) ? $0 : nil }.map(profileName)
        // Set before the list changes, so the Add sheet shows the outcome instead of closing on the new row.
        if connect {
            importOutcome = IOSImportOutcome(profileID: saved.id, name: saved.name, start: .starting, previousName: previous)
        }
        profiles.append(saved)
        selectedProfileID = saved.id
        finishReview(source)
        operationMessage = nil
        await savePreferences()
        guard connect else { return }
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
        switch await startTunnel(saved.id, using: backend) {
        case .started:
            // Only the request was accepted; live status decides whether the tunnel came up. The status of the tunnel that ran
            // before is not about this one, although it may still be the latest.
            importOutcome?.start = .connecting
            if status.phase != before.phase || status.activeProfileID == saved.id {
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
        guard let outcome = importOutcome, outcome.isAwaited else { return }
        if let other = update.activeProfileID, other != outcome.profileID {
            importOutcome?.observeOther(update.phase, name: profiles.first { $0.id == other }?.name)
            return
        }
        guard update.activeProfileID != nil || requestedProfileID == outcome.profileID else { return }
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
        guard let prepared = stagedSwitch else { return }
        let source = stagedSwitchReview
        stagedSwitch = nil
        stagedSwitchReview = nil
        switchRequest = nil
        guard !isBusy else {
            operationMessage = IOSEditFeedback.busy
            return
        }
        await commitImport(prepared, connect: true, source: source)
    }

    func cancelSwitch() {
        stagedSwitch = nil
        stagedSwitchReview = nil
        switchRequest = nil
    }

    func dismissImportOutcome() {
        importOutcome = nil
    }
}
