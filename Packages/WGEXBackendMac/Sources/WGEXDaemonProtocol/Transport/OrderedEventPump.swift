// SPDX-License-Identifier: MIT
import Foundation
import Synchronization

/// One bounded FIFO and one consumer per connection. Overflow delivers an explicit loss marker.
package final class OrderedEventPump: Sendable {
    private struct State {
        var lost = false
        var closed = false
    }

    /// The bytes are passed on unread; the pump marks its own loss marker, apart from one it received to forward.
    private struct Entry: Sendable {
        let bytes: Data
        var isOwnLossMarker = false
    }

    private final class PumpState: Sendable { let value = Mutex(State()) }
    private let state: PumpState
    private let continuation: AsyncStream<Entry>.Continuation
    private let task: Task<Void, Never>

    package init(deliver: @escaping @Sendable (Data) async -> Void) {
        let state = PumpState()
        self.state = state
        let pair = AsyncStream<Entry>.makeStream(bufferingPolicy: .bufferingNewest(DaemonDispatcher.maximumQueuedEvents))
        continuation = pair.continuation
        task = Task {
            for await entry in pair.stream {
                guard !Task.isCancelled else { return }
                if entry.isOwnLossMarker {
                    state.value.withLock { $0.lost = false }
                }
                await deliver(entry.bytes)
            }
        }
    }

    /// Returns false once delivery has overflowed; the subscription must be renewed.
    @discardableResult
    package func enqueue(_ bytes: Data) -> Bool {
        state.value.withLock { state in
            guard !state.closed, !state.lost else { return false }
            if case .dropped = continuation.yield(Entry(bytes: bytes)) {
                state.lost = true
                if let marker = try? WireCodec.encode(Event.subscriptionLost) {
                    continuation.yield(Entry(bytes: marker, isOwnLossMarker: true))
                }
                return false
            }
            return true
        }
    }

    package func close() {
        state.value.withLock { $0.closed = true }
        continuation.finish()
        task.cancel()
    }

    deinit { continuation.finish(); task.cancel() }
}
