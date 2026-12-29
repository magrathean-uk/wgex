// SPDX-License-Identifier: MIT
// swiftformat:disable redundantInternal

#if os(macOS)
    import Testing

    /// Holds the first preference write before it reaches `MacPersistence`, so a test can remove the app data under it.
    /// A cancelled wait for that write returns, and lets whatever is held or arrives later go through.
    @MainActor internal final class PreferenceGate {
        private var held: CheckedContinuation<Void, Never>?
        private var arrival: CheckedContinuation<Void, Never>?
        private var arrived = false
        private var abandoned = false

        internal func enter() async {
            guard !arrived, !abandoned else { return }
            arrived = true
            arrival?.resume()
            arrival = nil
            await withCheckedContinuation { held = $0 }
        }

        internal func waitForWrite() async {
            await withTaskCancellationHandler {
                await withCheckedContinuation { continuation in
                    if arrived {
                        continuation.resume()
                    } else if Task.isCancelled {
                        abandoned = true
                        continuation.resume()
                    } else {
                        arrival = continuation
                    }
                }
            } onCancel: {
                Task { @MainActor in self.abandon() }
            }
        }

        internal func release() {
            held?.resume()
            held = nil
        }

        private func abandon() {
            abandoned = true
            arrival?.resume()
            arrival = nil
            release()
        }
    }

    @MainActor @Suite(.timeLimit(.minutes(1)))
    private struct PreferenceGateTests {
        @Test func `a cancelled wait for a write that never comes returns and lets a late writer through`() async {
            let gate = PreferenceGate()
            let wait = Task { await gate.waitForWrite() }
            await Task.yield()
            wait.cancel()
            await wait.value
            await gate.enter()
        }
    }
#endif
