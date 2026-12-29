// SPDX-License-Identifier: MIT
import Foundation
import Synchronization
import Testing
import WGEXCore
@testable import WGEXDaemonCore
import WGEXDaemonProtocol

@Suite(.timeLimit(.minutes(1)))
private struct OperationQueueRegressionTests {
    @Test
    func `captive timer close waits for maintenance instead of being dropped`() async throws {
        let harness = try ControllerHarness(), gate = StepGate(point: .verify)
        try await harness.install(); _ = try await harness.start()
        try await harness.controller.openCaptiveWindow(seconds: 10, connectionUID: 501)
        try await waitForCondition { harness.clock.pendingSleeps.contains(.seconds(10)) }
        let timer = try #require(await harness.controller.captiveTask)
        let maintenance = Task {
            try await harness.controller.maintenance { _, epoch in try await gate.before(.verify, generation: epoch) }
        }
        await gate.wait()
        let ended = Mutex(false)
        let watch = Task {
            await timer.value
            ended.withLock { $0 = true }
        }
        do {
            // The maintenance's own deadline first, so that only a later one can show a full minute after the advance.
            try await waitForCondition { harness.clock.pendingSleeps.contains(.seconds(60)) }
            harness.clock.advance(.seconds(10))
            // A close that waits for the maintenance drains it under a deadline of its own.
            try await waitForCondition { harness.clock.pendingSleeps.contains(.seconds(60)) || ended.withLock { $0 } }
        } catch {
            await gate.release()
            _ = await maintenance.result
            throw error
        }
        #expect(!ended.withLock { $0 }, "the timer's close did not wait for the maintenance")
        #expect(harness.journal.snapshot().captiveWindow != nil)
        await gate.release(); try await maintenance.value; await watch.value
        #expect(harness.journal.snapshot().captiveWindow == nil)
        #expect(await harness.controller.status.phase == .active(harness.journal.snapshot().generation))
    }

    @Test(arguments: [false, true])
    func `start during removal waits then reports the resulting registration`(anotherProfile: Bool) async throws {
        let gate = StepGate(point: .removeDNS), harness = try ControllerHarness(gate: gate)
        try await harness.install(); _ = try await harness.start()
        let other = try ControllerHarness.makeProfile()
        if anotherProfile {
            _ = try await harness.registry.installProfile(other, expectedRevision: nil, connectionUID: 501)
            try await harness.store.saveBundle(ControllerHarness.bundle().wireBytes(), profileID: other.id)
        }
        let fixture = CompositionFixture(harness: harness); try await fixture.connect()
        let removal = Task { try await fixture.call(.removeProfile(harness.profile.id, purgeSecrets: false)) }
        await gate.wait()
        let requested = anotherProfile ? other.id : harness.profile.id
        let ended = Mutex(false)
        let start = Task {
            defer { ended.withLock { $0 = true } }
            return try await fixture.call(.startIntent(profileID: requested, transport: nil, hasSecrets: false))
        }
        // While the removal is held, the other profile's start waits for its stop; the removed profile's is refused at once.
        do {
            try await waitForCondition {
                let waiting = await !harness.controller.stopWaiters.isEmpty
                return waiting || ended.withLock { $0 }
            }
        } catch {
            await gate.release()
            _ = await removal.result
            _ = await start.result
            throw error
        }
        #expect(ended.withLock { $0 } == !anotherProfile)
        await gate.release()
        #expect(try await removal.value == .ok)
        let reply = try await start.value
        if anotherProfile {
            guard case .started = reply else { Issue.record("Queued start did not succeed"); return }
            #expect(await harness.controller.activeProfileID() == other.id)
        } else {
            #expect(reply == .error(.profileNotFound(requested)))
            #expect(DaemonError.profileNotFound(requested).presentation.cliExitCode == 11)
        }
    }
}
