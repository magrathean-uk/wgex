// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal
import Foundation
import WGEXCore
import WGEXNEClient
import WGEXUI

/// Pending marks around a write: set before it, taken back when nothing turned out to wait, and ended when the session changes.
internal extension AppModel {
    /// Marks the tunnel pending, and saves the mark, before a write that changes protection while the app sees the tunnel on:
    /// if the app ends in the middle of the write, the change is still known to be waiting for a restart. Returns whether the
    /// tunnel was marked before, for `withdrawMark`.
    @discardableResult
    func markBeforeWrite(_ id: UUID, changed: Bool, running: Bool) -> Bool {
        let was = applied.pending.contains(id)
        if running, changed, !was {
            applied.pending.insert(id)
            persistPending()
        }
        return was
    }

    /// Takes back the mark `markBeforeWrite` set: the write failed, or nothing waits after it. A mark that was there before
    /// stays as it is, and one that ended meanwhile is not set again.
    func withdrawMark(_ id: UUID, markedBefore: Bool) {
        guard !markedBefore, applied.pending.contains(id) else { return }
        applied.pending.remove(id)
        persistPending()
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

    /// The edit's save with its mark, written first while the tunnel is seen on. The save restarts a running tunnel for what
    /// it did not take, so the early mark is taken back once it returns; the caller marks a tunnel it left on an older session.
    func persistEdit(
        _ profile: TunnelProfile, model: ProfileEditorModel, previous: TunnelProfile?, running: Bool,
    ) async throws -> TunnelProfile {
        let changed = previous.map { $0.protection != profile.protection } ?? false
        let markedBefore = markBeforeWrite(profile.id, changed: changed, running: running)
        defer { withdrawMark(profile.id, markedBefore: markedBefore) }
        return try await persist(profile, model: model)
    }
}
