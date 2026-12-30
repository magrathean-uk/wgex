// SPDX-License-Identifier: MIT
import Foundation
import Synchronization
import WGEXCore
@testable import WGEXDaemonCore
import WGEXDaemonProtocol
import WGEXEngineInterface

/// A synchronous gate: callers of `wait` block their thread until `open`, as a hung call into the engine would.
package final class BlockingGate: Sendable {
    private let semaphore = DispatchSemaphore(value: 0)
    private let waiting = Mutex(0)
    package init() {}
    package func wait() {
        waiting.withLock { $0 += 1 }
        semaphore.wait()
        semaphore.signal() // Stays open for every later caller.
    }

    package var waiters: Int {
        waiting.withLock { $0 }
    }

    package func open() {
        semaphore.signal()
    }
}

package extension StepGate {
    /// `release()` for a `defer`, which cannot await: a test that leaves early, cancelled or not, parks nothing for good.
    nonisolated func releaseOnExit() {
        parking.release()
    }
}
