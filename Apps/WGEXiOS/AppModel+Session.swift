// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal
import Foundation
import WGEXCore
import WGEXNEClient
import WGEXUI

/// What the system said about the running session in the write that is under way: a write goes through sendable closures,
/// so the answer is kept here for the save that asked. `AppModel` is busy for the whole save, so one save owns it at a time.
internal actor SessionOutcome {
    internal private(set) var predates = false

    internal func reset() {
        predates = false
    }

    internal func note(_ value: Bool) {
        predates = predates || value
    }
}

/// Pending marks around a write: set before it, settled by what the system says, and ended when the session changes.
internal extension AppModel {
    /// Stops a tunnel; true when on-demand could not be turned off first (the settings could not be read), so the saved rules
    /// may bring the tunnel back. A backend without that answer stops as it always did.
    func stopReportingOnDemand(_ id: UUID, using backend: any TunnelBackend) async throws -> Bool {
        guard let stop = applied.access.stop else {
            try await backend.stop(id)
            return false
        }
        return try await stop(id) == .onDemandMayRestart
    }

    /// Marks the tunnel pending, and saves the mark, before a write that changes protection while the app sees the tunnel on:
    /// if the app ends in the middle of the write, the change is still known to be waiting for a restart. Returns whether the
    /// tunnel was marked before, for `restoreMark`.
    @discardableResult
    func markBeforeWrite(_ id: UUID, changed: Bool, running: Bool) -> Bool {
        let was = applied.pending.contains(id)
        if running, changed, !was {
            applied.pending.insert(id)
            persistPending()
        }
        return was
    }

    /// Puts a mark back as it was after a write that failed.
    func restoreMark(_ id: UUID, was: Bool) {
        guard applied.pending.contains(id) != was else { return }
        if was { applied.pending.insert(id) } else { applied.pending.remove(id) }
        persistPending()
    }

    /// Settles the mark after the write. Where a system answers, it decides whether the session predates the write (the app's
    /// own idea of the status only stands in for a backend without one). A write that finds the tunnel idle takes the mark
    /// back, except while a Pause for Sign-In window is open on the tunnel: the window's own mark is never ended by a save.
    func settleMark(_ id: UUID, changed: Bool, running: Bool, predates: Bool) async {
        let sessionPredates = applied.access.hasSystem ? predates : running
        if sessionPredates {
            if changed { applied.pending.insert(id) }
        } else if applied.signInPause?.profileID != id {
            applied.pending.remove(id)
        }
        if applied.pending.contains(id), sessionPredates {
            await recordMarkedSession(id)
        }
    }

    /// Notes when the provider says the running session began, as the one the mark stands for. No answer (the provider is not up
    /// yet or does not reply) keeps whatever was known, which may be nothing: the first answer later is then that session's.
    func recordMarkedSession(_ id: UUID) async {
        if let start = await applied.access.sessionStart(id), applied.pending.contains(id) {
            applied.markedSession[id] = start
        }
    }

    /// A tunnel seen up whose provider reports a different start than the one the mark was set under is a new session, which
    /// read the saved configuration: the mark ends. The provider's start does not change when the tunnel reasserts on a network
    /// change, so a reassert keeps the mark; neither does the connected date of the system matter. No answer keeps the mark. The
    /// first start seen for a mark that has none (set while connecting) is that session's.
    func compareSession(_ id: UUID) async {
        guard applied.pending.contains(id), let start = await applied.access.sessionStart(id),
              applied.pending.contains(id) else { return }
        guard let marked = applied.markedSession[id] else {
            applied.markedSession[id] = start
            persistPending()
            return
        }
        guard marked != start else { return }
        applied.pending.remove(id)
        persistPending()
    }

    /// An idle that follows no other state seen by this process (the first status after a launch is a replayed idle) ends a
    /// mark only if the system confirms the tunnel is idle.
    func confirmIdleMarks() async {
        let marked = applied.pending
        guard !marked.isEmpty, let saved = await applied.access.tunnels() else { return }
        let ended = marked.intersection(saved.filter(\.isIdle).map(\.profileID))
        guard !ended.isEmpty, !applied.pending.isDisjoint(with: ended) else { return }
        applied.pending.subtract(ended)
        persistPending()
    }

    /// The edit's save with its mark: written first while the tunnel is seen on, taken back if the save fails, and settled by
    /// what the system says about the running session (it was coming up or going down, so it was not restarted, and that tunnel
    /// waits for a restart). Where no system answers, the protection change decides.
    func persistEdit(
        _ profile: TunnelProfile, model: ProfileEditorModel, previous: TunnelProfile?, running: Bool,
    ) async throws -> TunnelProfile {
        let changed = previous.map { $0.protection != profile.protection } ?? false
        let markedBefore = markBeforeWrite(profile.id, changed: changed, running: running)
        await applied.outcome.reset()
        let stored: TunnelProfile
        do { stored = try await persist(profile, model: model) }
        catch {
            restoreMark(profile.id, was: markedBefore)
            throw error
        }
        let predates = await applied.outcome.predates
        await settleMark(profile.id, changed: applied.access.hasSystem || changed, running: running, predates: predates)
        persistPending()
        return stored
    }
}
