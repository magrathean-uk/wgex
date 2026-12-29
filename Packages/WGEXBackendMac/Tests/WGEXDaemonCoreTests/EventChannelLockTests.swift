// SPDX-License-Identifier: MIT
import Foundation
import Synchronization
import Testing
@testable import WGEXDaemonCore
import WGEXDaemonProtocol

/// M1-29 R3: `DaemonEventChannel.yield` held the observer lock while it resumed the subscribers' consumer tasks. Dropping a
/// subscriber cancels its consumer task, and the cancellation runs the stream's termination handler, which takes the same
/// lock while the canceller holds the task's status-record lock; the publisher meanwhile waits for that status-record lock.
/// Both threads then block in an unfair lock for good, which no Swift Testing time limit can break.
@Suite(.timeLimit(.minutes(1)))
private struct EventChannelLockTests {
    @Test
    func `dropping a status subscriber while the controller publishes never deadlocks`() async throws {
        let harness = try ControllerHarness()
        let controller = harness.controller
        let publishing = Mutex(true), stopping = Mutex(false), dropped = Mutex(0), finished = Mutex(false)
        // The publisher is the controller's own publication path (`wireEvents.yield`); the dropper is a plain thread, so a
        // lock inversion blocks the threads that cause it and nothing the cooperative pool needs.
        let publisher = Task {
            var marker: UInt64 = 0xFD00_0000
            while publishing.withLock({ $0 }) {
                marker += 1
                await controller.publishFence(marker)
                await Task.yield()
            }
        }
        defer { publishing.withLock { $0 = false }; stopping.withLock { $0 = true } }
        let wires = controller.wireEvents
        // A subscriber that stays shows that publications really arrive, before the churn and while it runs.
        let witness = StatusRecorder(wires.observe())
        try await waitForCondition { !witness.statuses.isEmpty }
        let before = witness.statuses.count
        let dropper = Thread {
            var drops = 0
            while drops < 2000 || witness.statuses.count < before + 100, !stopping.withLock({ $0 }) {
                let recorder = StatusRecorder(wires.observe())
                _ = recorder.statuses
                drops += 1
            }
            dropped.withLock { $0 = drops }
            finished.withLock { $0 = true }
        }
        dropper.start()
        // A deadlock here never finishes; the suite's time limit reports it.
        try await waitForCondition { finished.withLock { $0 } }
        #expect(dropped.withLock { $0 } >= 2000)
        #expect(witness.statuses.count >= before + 100, "publications during the churn")
        publishing.withLock { $0 = false }
        await publisher.value
    }
}
