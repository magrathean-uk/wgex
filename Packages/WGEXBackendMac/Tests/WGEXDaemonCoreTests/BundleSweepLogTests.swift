// SPDX-License-Identifier: MIT
import Foundation
import Testing
import WGEXCore
@testable import WGEXDaemonCore
import WGEXDaemonProtocol

@Suite(.timeLimit(.minutes(1)))
private struct BundleSweepLogTests {
    /// The operation log is written to the system log as public text.
    @Test
    func `the startup sweep logs counts and no profile identifier`() async throws {
        let harness = try ControllerHarness()
        let orphans = [UUID(), UUID()]
        for id in orphans {
            try await harness.store.saveBundle(ControllerHarness.bundle().wireBytes(), profileID: id)
        }
        let sink = OperationLogSink()
        let replacement = try harness.replacementController(operationLog: sink.append)
        try await replacement.reconcileAtStartup()
        #expect(sink.lines.filter { $0.hasPrefix("bundle sweep:") } == ["bundle sweep: removed=2 unreadable=0 failed=0"])
        #expect(!sink.lines.contains { line in orphans.contains { line.contains($0.uuidString) } })
    }
}
