// SPDX-License-Identifier: MIT
import Foundation
import Synchronization
import Testing
import WGEXCore
@testable import WGEXDaemonCore

/// Waits for a condition with no wall-clock deadline. A deadline here only measures how loaded the machine is; a condition
/// that never comes true is a hang, and every caller's suite `.timeLimit` reports it. The 1 ms sleep is a polling interval.
package func waitForCondition(_ condition: @Sendable () async -> Bool) async throws {
    while await !condition() {
        try await Task.sleep(for: .milliseconds(1))
    }
}

@Suite(.timeLimit(.minutes(1)))
private struct ControllerConditionsTests {
    @Test func `condition wait tolerates delayed publication`() async throws {
        let polls = Mutex(0)
        try await waitForCondition { polls.withLock { $0 += 1; return $0 > 50 } }
        #expect(polls.withLock { $0 } == 51)
    }

    @Test func `a cancelled wait ends and opens the gate deferred around it`() async throws {
        let gate = StepGate(point: .createEngine)
        let parked = Task { try await gate.adapterCall(.createEngine, generation: Generation(rawValue: 1)) }
        await gate.wait()
        let waiter = Task {
            defer { gate.releaseOnExit() }
            try await waitForCondition { false }
        }
        waiter.cancel()
        await #expect(throws: CancellationError.self) { try await waiter.value }
        try await parked.value
    }
}

package struct ControllerRecoveryObservation: Sendable {
    package let status: TunnelStatus
    package let retryAt: Duration?
    package let inFlight: Bool
    package let underlay: UnderlaySnapshot
    package var active: Bool {
        if case .active = status.phase {
            true
        } else {
            false
        }
    }
}

package extension TunnelController {
    func recoveryObservation() -> ControllerRecoveryObservation {
        .init(status: snapshot, retryAt: maintenanceState.retryAt, inFlight: operation != nil, underlay: underlay)
    }
}
