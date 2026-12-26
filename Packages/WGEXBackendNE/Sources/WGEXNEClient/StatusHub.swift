// SPDX-License-Identifier: Apache-2.0 AND MIT

// Adapted from firezone swift/apple FirezoneKit/Sources/FirezoneKit/Managers/VPNConfigurationManager.swift at
// 3b2e7a6225277f50fa3dc5e6572c9041f7c26bb7, Apache-2.0
// Copyright Firezone, Inc. Licensed under Apache-2.0; see Vendor/firezone/NOTICE and LICENSE.
import Foundation
import Synchronization
import WGEXCore

/// Broadcasts ordered snapshots; each subscriber receives the current state first.
package final class StatusHub: Sendable {
    private struct State {
        var latest = TunnelStatus.idle
        var subscribers: [UUID: AsyncStream<TunnelStatus>.Continuation] = [:]
    }

    private let state = Mutex(State())
    package func stream() -> AsyncStream<TunnelStatus> {
        let id = UUID()
        let (stream, continuation) = AsyncStream<TunnelStatus>.makeStream(bufferingPolicy: .bufferingNewest(64))
        state.withLock { state in
            state.subscribers[id] = continuation
            continuation.yield(state.latest)
        }
        continuation.onTermination = { [weak self] _ in
            self?.state.withLock { _ = $0.subscribers.removeValue(forKey: id) }
        }
        return stream
    }

    package func publish(_ status: TunnelStatus) {
        state.withLock { state in
            state.latest = status
            for subscriber in state.subscribers.values {
                subscriber.yield(status)
            }
        }
    }
}
