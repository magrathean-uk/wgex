// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import Testing
    import WGEXUI

    @MainActor
    private struct MacSamplingTests {
        @Test(.timeLimit(.minutes(1))) func `sampling requires both visibility and an active tunnel`() async throws {
            let clock = SamplingClock()
            var requests = 0
            let sampler = MacStatisticsSampler(sleep: { await clock.wait() }, sample: { requests += 1 })
            defer {
                sampler.update(visible: false, active: false)
                clock.release()
            }
            sampler.update(visible: false, active: true)
            await clock.advance()
            #expect(requests == 0)
            sampler.update(visible: true, active: false)
            await clock.advance()
            #expect(requests == 0)
            sampler.update(visible: true, active: true)
            try await clock.nextWait()
            #expect(requests == 1)
            await clock.advance()
            try await clock.nextWait()
            #expect(requests == 2)
            sampler.update(visible: false, active: true)
            await clock.advance()
            #expect(requests == 2)
            sampler.update(visible: true, active: false)
            await clock.advance()
            #expect(requests == 2)
        }

        @Test(.timeLimit(.minutes(1))) func `waiting for a sleep that never comes ends on cancellation`() async {
            let clock = SamplingClock()
            let waiting = Task { try await clock.nextWait() }
            await Task.yield()
            waiting.cancel()
            await #expect(throws: CancellationError.self) { try await waiting.value }
        }
    }

    @MainActor
    private final class SamplingClock {
        private var sleeper: CheckedContinuation<Void, Never>?
        private var observer: CheckedContinuation<Void, any Error>?

        func wait() async {
            await withCheckedContinuation { continuation in
                sleeper = continuation
                observer?.resume(); observer = nil
            }
        }

        /// Throws when the waiting task is cancelled, as the test's time limit does.
        func nextWait() async throws {
            if sleeper != nil {
                return
            }
            try await withTaskCancellationHandler {
                try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, any Error>) in
                    if Task.isCancelled {
                        continuation.resume(throwing: CancellationError())
                    } else {
                        observer = continuation
                    }
                }
            } onCancel: {
                Task { @MainActor in self.cancelObserver() }
            }
        }

        private func cancelObserver() {
            observer?.resume(throwing: CancellationError()); observer = nil
        }

        func release() {
            sleeper?.resume(); sleeper = nil
        }

        func advance() async {
            sleeper?.resume(); sleeper = nil
            await Task.yield()
        }
    }
#endif
