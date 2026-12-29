// SPDX-License-Identifier: MIT

/// Status events waiting for one reader, held per manager: a repeated status adds nothing, so the adapter's repeats of every
/// saved manager never push a change out, as a bounded stream of single events did. Of one manager's changes the newest
/// `changeLimit` are kept in order, so its latest status is never lost.
@MainActor
package final class StatusMailbox {
    package static let changeLimit = 8

    private var pending: [VPNStatusEvent] = []
    private var reader: CheckedContinuation<VPNStatusEvent?, Never>?
    package private(set) var isClosed = false

    package init() {}

    package func put(_ event: VPNStatusEvent) {
        guard !isClosed else { return }
        if let reader {
            self.reader = nil
            reader.resume(returning: event)
            return
        }
        let same = pending.indices.filter { pending[$0].managerID == event.managerID }
        if let last = same.last, pending[last].status == event.status {
            return
        }
        if same.count >= Self.changeLimit, let oldest = same.first {
            pending.remove(at: oldest)
        }
        pending.append(event)
    }

    /// The next event, waiting for one; nil once the mailbox is closed or the reading task is cancelled.
    package func next() async -> VPNStatusEvent? {
        if !pending.isEmpty {
            return pending.removeFirst()
        }
        return await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                if isClosed || Task.isCancelled {
                    continuation.resume(returning: nil)
                } else {
                    reader = continuation
                }
            }
        } onCancel: {
            Task { @MainActor in self.close() }
        }
    }

    package func close() {
        isClosed = true
        pending = []
        reader?.resume(returning: nil)
        reader = nil
    }

    /// The mailbox as a stream; it closes when its reading task is cancelled.
    package func stream() -> AsyncStream<VPNStatusEvent> {
        AsyncStream(unfolding: { await self.next() })
    }
}
