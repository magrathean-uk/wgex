// SPDX-License-Identifier: MIT
import Synchronization

/// Resumes its continuation exactly once, whichever caller comes first.
package final class ResumeOnce<Value: Sendable>: Sendable {
    private let continuation: Mutex<CheckedContinuation<Value, Never>?>
    package init(_ continuation: CheckedContinuation<Value, Never>) { self.continuation = Mutex(continuation) }
    @discardableResult
    package func finish(_ value: Value) -> Bool {
        guard let taken = continuation.withLock({ held -> CheckedContinuation<Value, Never>? in
            let taken = held; held = nil
            return taken
        }) else { return false }
        taken.resume(returning: value)
        return true
    }
}
