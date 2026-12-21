// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import Testing
    import WGEXCore
    import WGEXTesting
    @testable import WGEXUI

    /// The shell lists every interrupted save that is still pending and never presents a failed retry as a repair.
    @MainActor @Suite(.timeLimit(.minutes(2)))
    private struct MacRepairRowsTests {
        private func shell(_ profiles: [TunnelProfile] = []) -> MacShellModel {
            MacShellModel(
                dependencies: .init(backend: FakeTunnelBackend(), service: FakeServiceController(), simulated: true),
                profiles: profiles,
            )
        }

        @Test func `a retry that finishes the repair clears the row`() async {
            let model = shell()
            let id = UUID()
            model.showPendingRepairs([id])
            model.retryRepairs = { [] }
            await model.retryPendingRepairs()
            #expect(model.pendingRepairs.isEmpty)
            #expect(model.repairFailure == nil)
        }

        @Test func `a retry that cannot finish keeps the row and says so`() async {
            let model = shell()
            let (first, second) = (UUID(), UUID())
            model.showPendingRepairs([first, second])
            model.retryRepairs = { [second] }
            await model.retryPendingRepairs()
            #expect(model.pendingRepairs == [second], "only the repair that is still pending stays listed")
            #expect(model.repairFailure == MacStrings.repairStillPending)
            model.retryRepairs = { throw TunnelError.backendUnavailable }
            await model.retryPendingRepairs()
            #expect(model.pendingRepairs == [second])
            #expect(model.repairFailure != nil)
            #expect(!model.repairRetrying)
        }

        @Test func `a retry that throws after resolving some saves re-reads the list`() async {
            let model = shell()
            let (first, second) = (UUID(), UUID())
            model.showPendingRepairs([first, second])
            model.retryRepairs = { throw TunnelError.backendUnavailable }
            model.readRepairs = { [second] }
            await model.retryPendingRepairs()
            #expect(model.pendingRepairs == [second], "the resolved tunnel's row is gone")
            #expect(model.repairFailure != nil)
        }

        @Test func `a repair with no saved document is still named`() {
            let model = shell()
            #expect(model.repairTitle(UUID()) == MacStrings.repairUnnamedTunnel)
        }
    }
#endif
