// SPDX-License-Identifier: MIT

#if os(macOS)
    /// Holds the first preference write before it reaches `MacPersistence`, so a test can remove the app data under it.
    /// A cancelled wait for that write returns, and lets whatever is held or arrives later go through.
    @MainActor final class PreferenceGate {
        private var held: CheckedContinuation<Void, Never>?
        private var arrival: CheckedContinuation<Void, Never>?
        private var arrived = false
        private var abandoned = false

        func enter() async {
            guard !arrived, !abandoned else { return }
            arrived = true
            arrival?.resume()
            arrival = nil
            await withCheckedContinuation { held = $0 }
        }

        func waitForWrite() async {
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

        func release() {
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
#endif
