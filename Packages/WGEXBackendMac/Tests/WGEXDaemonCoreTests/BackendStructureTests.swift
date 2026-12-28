// SPDX-License-Identifier: MIT
import Foundation
import Synchronization
import Testing
import WGEXCore
@testable import WGEXDaemonCore
import WGEXDaemonCoreTesting

private typealias MaintenanceBody = @Sendable (isolated TunnelController, Generation) async throws -> Void

private extension TunnelController {
    /// `maintenance` as it would be without its drain: it takes the slot whether or not an operation holds it.
    func maintenanceWithoutDrain(_ body: @escaping MaintenanceBody) async throws {
        let current = generation
        let task = Task { [self] in try await body(self, current) }
        operation = task
        try await awaitOperation(task, generation: current)
    }
}

@Suite(.timeLimit(.minutes(1)))
private struct BackendStructureTests {
    @Test
    func `reality reads the requested DNS key rather than echoing journal ownership`() async throws {
        let harness = try NetworkPortHarness(), session = FakeDNSSession(), kernel = FakeRouteKernel()
        await kernel.setIdentity(harness.identity)
        let routes = RouteTable(journal: harness.journal, kernel: kernel, identities: kernel, pid: 123)
        let dns = DNSConfigurator(journal: harness.journal, session: session)
        try await dns.apply(harness.configuration, generation: harness.generation)
        let inspector = NetworkRealityInspector(routes: routes, dns: dns, identities: kernel)
        let matching = try await inspector.inspect(harness.resources)
        #expect(DaemonReconciliation.ownedResources(harness.resources, observed: matching).dnsKey == harness.resources.dnsKey)
        var wrong = harness.resources
        wrong.dnsKey = DNSConfigurator.key(profileID: UUID())
        let observed = try await inspector.inspect(wrong)
        #expect(observed.dnsKey == nil)
        #expect(DaemonReconciliation.ownedResources(wrong, observed: observed).dnsKey == nil)
        #expect(await session.values.count == 1)
    }

    @Test
    func `concurrent maintenance queues behind the lifecycle slot`() async throws {
        let queued = try await secondMaintenance { try await $0.maintenance($1) }
        #expect(queued.slotKept, "the second call took the slot while the first body was running")
        #expect(queued.calls == ["first enters", "first leaves", "second enters"])
    }

    /// The control for the test above: the same steps notice a second call that does not wait for the slot.
    @Test
    func `maintenance that skips the drain is seen taking the occupied slot`() async throws {
        let overlapping = try await secondMaintenance { try await $0.maintenanceWithoutDrain($1) }
        #expect(!overlapping.slotKept)
    }

    /// Parks a first maintenance body, sends a second one through `call`, and lets the first go only once the second has
    /// reached the occupied slot, however late it starts. `slotKept` tells whether the slot was still the first call's then.
    private func secondMaintenance(
        through call: @escaping @Sendable (TunnelController, @escaping MaintenanceBody) async throws -> Void,
    ) async throws -> (slotKept: Bool, calls: [String]) {
        let watchdog = HostClock()
        let harness = try ControllerHarness(watchdogClock: watchdog)
        try await harness.install(); _ = try await harness.start()
        let gate = StepGate(point: .verify)
        let trace = HostTrace()
        let first = Task {
            try await harness.controller.maintenance { _, epoch in
                try trace.record("first enters")
                try await gate.before(.verify, generation: epoch)
                try trace.record("first leaves")
            }
        }
        await gate.wait()
        let slot = await harness.controller.operationID
        let second = Task {
            try await call(harness.controller) { _, _ in try trace.record("second enters") }
        }
        // Every wait on an operation arms a 60 s watchdog. The first call has one for its own operation, so the second is the
        // second call's: in the drain, or for a body of its own, which may also have ended by now.
        try await waitForCondition {
            watchdog.pendingSleeps.filter { $0 == .seconds(60) }.count == 2 || trace.calls.contains("second enters")
        }
        let slotKept = await harness.controller.operationID == slot
        await gate.release()
        try await first.value; try await second.value
        return (slotKept, trace.calls)
    }

    @Test @MainActor
    func `adapter slot removes a cancelled waiter without blocking its successor`() async throws {
        let slot = SerialOperationSlot(), trace = HostTrace()
        let (entered, signal) = AsyncStream.makeStream(of: Void.self)
        try await slot.acquire()
        // Both tasks use this actor; acquire stays on its caller's executor until the queued continuation suspends.
        // Receiving this signal therefore resumes the test only after registration, rather than racing task entry.
        let queued = Task {
            signal.yield(())
            try await slot.acquire(); defer { slot.release() }
            try trace.record("queued")
        }
        for await _ in entered {
            break
        }
        queued.cancel()
        await #expect(throws: CancellationError.self) { try await queued.value }
        #expect(trace.calls.isEmpty)
        slot.release()
        try await slot.acquire()
        slot.release()
    }

    @Test(arguments: [false, true])
    func `adapter slot admits a caller that is already cancelled on entry`(occupied: Bool) async throws {
        let slot = SerialOperationSlot(), trace = HostTrace()
        if occupied {
            try await slot.acquire()
        }
        let rollback = Task {
            while !Task.isCancelled {
                await Task.yield()
            }
            try await slot.acquire(); defer { slot.release() }
            try trace.record("rollback")
        }
        rollback.cancel()
        if occupied {
            for _ in 0 ..< 20 {
                await Task.yield()
            }
            #expect(trace.calls.isEmpty)
            slot.release()
        }
        try await rollback.value
        #expect(trace.calls == ["rollback"])
        try await slot.acquire()
        slot.release()
    }

    @Test
    func `runtime SIGTERM cancels heartbeat and delegates orderly shutdown once`() async throws {
        let clock = HostClock(), trace = HostTrace()
        let runtimeWithClock = DaemonRuntime(clock: clock)
        await runtimeWithClock.run(ports: .init(
            startListener: { try? trace.record("listen") }, setRecovering: { _ in },
            reconcile: {}, startMonitors: {}, block: { _ in }, shouldRetry: { true },
            shutdown: { try trace.record("shutdown") }, heartbeat: { try trace.record("heartbeat") },
        ))
        try await waitForCondition { clock.pendingSleeps.contains(.seconds(5)) }
        clock.advance(.seconds(5))
        try await waitForCondition { trace.calls.contains("heartbeat") }
        try await runtimeWithClock.shutdown()
        clock.advance(.seconds(30))
        #expect(trace.calls == ["listen", "heartbeat", "shutdown"])
        #expect(clock.pendingSleeps.isEmpty)
    }

    @Test
    func `controller start measures canary and a failed canary prevents active protection`() async throws {
        let harness = try ControllerHarness()
        try await harness.install()
        harness.trace.fail(at: "pf.canary", repeating: true)
        await #expect(throws: (any Error).self) { _ = try await harness.start() }
        #expect(await harness.ports.canaryChecks > 0)
        #expect(await harness.controller.status.protection != .protected)
    }
}
