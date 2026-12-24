// SPDX-License-Identifier: MIT
import Foundation
import Testing
import WGEXCore
@testable import WGEXDaemonCore
import WGEXDaemonProtocol
import WGEXEngineInterface

package actor StatusLog {
    package var reasons: [RecoveryFailureReason?] = []
    package var phases: [TunnelPhase] = []
    package func add(_ status: TunnelStatus) {
        reasons.append(status.recoveryFailureReason)
        phases.append(status.phase)
    }

    package nonisolated func observe(_ events: AsyncStream<DaemonServiceEvent>) -> Task<Void, Never> {
        Task {
            for await event in events {
                if case let .status(status) = event.event {
                    await self.add(status)
                }
            }
        }
    }
}

package struct SupersessionSteps: DaemonStepObserving {
    package let predecessor = StepGate(point: .verify)
    package let successor = StepGate(point: .validateSecrets)

    package func before(_ step: DaemonStep, generation: Generation) async throws {
        if generation.rawValue == 1 {
            try await predecessor.before(step, generation: generation)
        } else {
            try await successor.before(step, generation: generation)
        }
    }

    package func checkRollback(_ harness: ControllerHarness, enforcer: PolicyEnforcer) async {
        await successor.wait()
        #expect(await enforcer.current() == .error)
        #expect(await enforcer.verification() == .blocked)
        #expect(harness.journal.snapshot().resources.isEmpty)
        #expect(harness.trace.calls.filter { $0 == "engine.shutdown" }.count == 1)
        await successor.release()
    }
}
