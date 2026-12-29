// SPDX-License-Identifier: MIT
import Testing
import WGEXCore
@testable import WGEXDaemonCore
import WGEXDaemonCoreTesting

/// Fails until it is given an underlay to report.
private actor ScriptedUnderlayRead {
    private(set) var count = 0
    private var event: UnderlayEvent?
    func report(_ snapshot: UnderlaySnapshot) {
        event = UnderlayEvent(snapshot: snapshot, satisfied: true)
    }

    func read() throws -> UnderlayEvent {
        count += 1
        guard let event else { throw HostTestError.injected }
        return event
    }
}

@Suite(.timeLimit(.minutes(1)))
private struct NetworkEventRetryTests {
    @Test
    func `a network change that arrives during the retry of an earlier one is applied`() async throws {
        let harness = try ControllerHarness(); try await harness.install(); _ = try await harness.start()
        let first = UnderlaySnapshot(v4: 14, v6: nil, resolvers: ["192.0.2.54"], interfaceNames: ["underlay-test"])
        let second = UnderlaySnapshot(v4: 24, v6: nil, resolvers: ["192.0.2.55"], interfaceNames: ["underlay-test"])
        let underlay = FakeUnderlayMonitor(), reader = ScriptedUnderlayRead(), gate = StepGate(point: .resolve)
        let monitors = DaemonNetworkMonitoring(
            controller: harness.controller, routes: FakeRouteMonitor(), underlay: underlay,
            power: FakePowerMonitor(), login: FakeLoginSessionMonitor(), ownPID: 77, clock: harness.clock,
            readUnderlay: { try await reader.read() },
        )
        try await monitors.start()
        // The first change fails on its read and waits for the retry.
        underlay.send(.init(snapshot: first, satisfied: true))
        try await waitForCondition { harness.clock.pendingSleeps.contains(.milliseconds(500)) }
        harness.clock.advance(.milliseconds(500))
        try await waitForCondition {
            let reads = await reader.count
            let reconciling = await monitors.reconciliationInFlight
            return reads == 1 && !reconciling
        }
        // The retry resolves names for the first change when the second one arrives.
        await harness.ports.suspend(using: gate)
        await reader.report(first)
        harness.clock.advance(.seconds(5))
        let retry = Task { await monitors.retryPending() }
        await gate.wait()
        await reader.report(second)
        underlay.send(.init(snapshot: second, satisfied: true))
        try await waitForCondition { await monitors.pendingUnderlay == second }
        #expect(await reader.count == 2)
        await gate.release()
        await retry.value
        #expect(await harness.controller.underlay == first)

        try await waitForCondition { harness.clock.pendingSleeps.contains(.milliseconds(500)) }
        harness.clock.advance(.milliseconds(500))
        try await waitForCondition { await harness.controller.underlay == second }
        await monitors.stop()
        await harness.controller.cancelBackgroundWork()
    }
}
