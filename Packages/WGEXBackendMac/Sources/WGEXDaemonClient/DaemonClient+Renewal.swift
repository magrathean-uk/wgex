// SPDX-License-Identifier: MIT
import Foundation
import WGEXCore
import WGEXDaemonProtocol

/// Asking for the events again after the service ended this connection's subscription. It belongs to one connection.
package struct SubscriptionRenewal {
    package var task: Task<Void, Never>?
    /// The service said that the subscription is gone, and no request for a new one has been accepted since.
    package var isLost = false

    package mutating func end() {
        task?.cancel()
        self = Self()
    }
}

package extension DaemonClient {
    /// Longest pause between two requests: another client may hold the last place for a while.
    private static let renewalCeiling = 30.0

    /// One renewal at a time; a loss that is reported while it runs is taken up by it.
    func renewSubscription() {
        renewal.isLost = true
        guard renewal.task == nil else { return }
        let connection = epoch
        renewal.task = Task { await self.renewSubscription(on: connection) }
    }

    /// Subscribes again, then reads the status once for what was missed. A refusal that can pass (the places are taken, the
    /// service is busy) is asked again on the same connection, because nothing else would: no interruption follows it, and a
    /// place that becomes free is not announced. Any other failure ends it, and a lost connection subscribes when it is back.
    private func renewSubscription(on connection: Int) async {
        defer {
            if epoch == connection { renewal.task = nil }
        }
        var seconds = 1.0
        while renewal.isLost, epoch == connection, !Task.isCancelled {
            renewal.isLost = false
            do {
                _ = try await exchange(.subscribeEvents(includeLogs: false), on: connection)
            } catch let error as DaemonError where [.subscriptionLimit, .busy, .rateLimited, .recovering].contains(error) {
                guard epoch == connection else { return }
                renewal.isLost = true
                do { try await clock.sleep(.seconds(min(Self.renewalCeiling, seconds * max(0.8, min(1.2, jitter()))))) } catch { return }
                seconds = min(Self.renewalCeiling, seconds * 2)
                continue
            } catch { return }
            // The events are back whether or not this read succeeds; the staleness clock judges the status by itself.
            if case let .status(status)? = try? await exchange(.status, on: connection) {
                acceptStatus(status, requestEpoch: connection)
            }
        }
    }
}
