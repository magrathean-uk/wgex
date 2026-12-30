// SPDX-License-Identifier: MIT
// swiftformat:disable redundantInternal
import Foundation
import Testing
import WGEXCore
@testable import WGEXDaemonCore
import WGEXDaemonProtocol

/// The service's side of More Time: the status says whether the open window was extended, and asking never opens a window.
@Suite(.timeLimit(.minutes(1)))
private struct SignInExtensionTests {
    private func extended(_ harness: ControllerHarness) async throws -> Bool? {
        try await harness.controller.publicationMeasurement(nextSequence: { 1 }).status.captiveWindowExtended
    }

    @Test
    func `status reports the window's single extension from the journal and nothing without a window`() async throws {
        let harness = try ControllerHarness(); try await harness.install(); _ = try await harness.start()
        #expect(try await extended(harness) == nil)
        try await harness.controller.openCaptiveWindow(seconds: 10, connectionUID: ControllerHarness.uid)
        #expect(try await extended(harness) == false)
        try await harness.controller.openCaptiveWindow(seconds: 10, connectionUID: ControllerHarness.uid, extendOnly: true)
        #expect(try await extended(harness) == true)
        // A replacement controller reads the same journal, as an app relaunch reads the same service.
        #expect(try await harness.replacementController().publicationMeasurement(nextSequence: { 2 }).status
            .captiveWindowExtended == true)
        try await harness.controller.closeCaptiveWindow()
        #expect(try await extended(harness) == nil)
    }

    @Test
    func `the first timer, waiting behind a slow extension, leaves the extended window open until its own deadline`() async throws {
        let harness = try ControllerHarness(); try await harness.install(); _ = try await harness.start()
        let controller = harness.controller
        try await controller.openCaptiveWindow(seconds: 10, connectionUID: ControllerHarness.uid)
        try await waitForCondition { harness.clock.pendingSleeps.contains(.seconds(10)) }
        harness.clock.advance(.seconds(9))

        let gate = StepGate(point: .openCaptive)
        await harness.ports.suspend(using: gate)
        let moreTime = Watched {
            try await controller.openCaptiveWindow(seconds: 10, connectionUID: ControllerHarness.uid, extendOnly: true)
        }
        defer { moreTime.cancel(); Task { await gate.release() } }
        _ = try await Watched { await gate.wait() }.outcome()
        harness.clock.advance(.seconds(1)) // The first deadline: its timer now waits for the extension.
        for _ in 0 ..< 1000 {
            await Task.yield()
        }
        await gate.release()
        _ = try await moreTime.outcome().get()
        try await waitForCondition { harness.clock.pendingSleeps.contains(.seconds(9)) }
        for _ in 0 ..< 1000 {
            await Task.yield()
        }
        #expect(harness.journal.snapshot().captiveWindow != nil)
        #expect(await controller.status.protection != .protected)

        harness.clock.advance(.seconds(9))
        try await waitForCondition { harness.journal.snapshot().captiveWindow == nil }
        try await waitForCondition { await controller.operation == nil }
        #expect(await controller.status.protection == .protected)
    }

    @Test
    func `asking for more time with no window open refuses and leaves protection alone`() async throws {
        let harness = try ControllerHarness(); try await harness.install(); _ = try await harness.start()
        await #expect(throws: DaemonFailure.captiveClosed) {
            try await harness.controller.openCaptiveWindow(seconds: 10, connectionUID: ControllerHarness.uid, extendOnly: true)
        }
        #expect(harness.journal.snapshot().captiveWindow == nil)
        #expect(await harness.controller.status.protection == .protected)
        #expect(!harness.trace.calls.contains("routes.remove"))
    }

    @Test
    func `the flag crosses the wire, and an absent flag decodes as unknown, never as not extended`() throws {
        for flag in [true, false, nil] as [Bool?] {
            var status = TunnelStatus.idle
            status.captiveWindowExtended = flag
            let decoded = try WireCodec.decode(Reply.self, from: WireCodec.encode(Reply.status(status)))
            guard case let .status(received) = decoded else { Issue.record("not a status reply"); return }
            #expect(received.captiveWindowExtended == flag)
        }
    }
}

internal extension PacketFilterPolicy {
    /// The step at which the host fake lets a test hold the application of this policy.
    var suspendableStep: DaemonStep? {
        switch self {
        case .error: .reconcileBlocking
        case .connected: .connected
        case .captiveWindow: .openCaptive
        default: nil
        }
    }
}
