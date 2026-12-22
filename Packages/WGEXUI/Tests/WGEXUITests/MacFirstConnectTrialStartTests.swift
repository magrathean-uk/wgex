// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import Testing
    import WGEXCore
    import WGEXTesting
    @testable import WGEXUI

    /// A migrated tunnel's first connection is the trial itself: one start, through the self-test seam, never an ordinary start
    /// followed by a stop and a second start.
    @MainActor @Suite(.timeLimit(.minutes(1)))
    private struct MacFirstConnectTrialStartTests {
        private actor Seam: FirstConnectSelfTesting {
            private(set) var starts: [UUID] = []
            private(set) var runs: [UUID] = []
            let outcome: FirstConnectSelfTestOutcome
            init(_ outcome: FirstConnectSelfTestOutcome) { self.outcome = outcome }
            func start(profileID: UUID) async -> FirstConnectSelfTestOutcome { starts.append(profileID); return outcome }
            func run(profileID: UUID) async -> FirstConnectSelfTestOutcome { runs.append(profileID); return outcome }
        }

        private let profile = TunnelProfile(name: "Home")

        private func make(awaitingTest: Bool, plain: Bool = false, seam: Seam) -> (MacShellModel, FakeTunnelBackend) {
            let backend = FakeTunnelBackend()
            let shell = MacShellModel(
                dependencies: MacShellDependencies(backend: backend, service: FakeServiceController(initial: .enabled), simulated: true),
                profiles: [profile],
            )
            shell.receiveService(.enabled)
            // A fresh report of an idle service: without one the primary control asks to check again instead of connecting.
            var idle = TunnelStatus.idle
            idle.measuredAt = Date()
            shell.receive(idle, at: Date())
            shell.selectedProfileID = profile.id
            shell.migration.selfTest = seam
            if awaitingTest { shell.preferences.migration.firstConnectIDs = [profile.id] }
            if plain { shell.preferences.migration.plainFirstConnectIDs = [profile.id] }
            return (shell, backend)
        }

        private func ordinaryStarts(_ backend: FakeTunnelBackend) -> Int {
            backend.calls.filter { if case .start = $0 { true } else { false } }.count
        }

        @Test func `activating a tunnel that awaits its test sends one trial start and no ordinary start`() async {
            let seam = Seam(.passed)
            let (shell, backend) = make(awaitingTest: true, seam: seam)
            await shell.toggleConnection()
            #expect(await seam.starts == [profile.id])
            #expect(await seam.runs.isEmpty)
            #expect(ordinaryStarts(backend) == 0)
            #expect(!backend.calls.contains { if case .stop = $0 { true } else { false } })
            #expect(shell.preferences.migration.firstConnectIDs.isEmpty)
        }

        @Test func `a failed trial ends disconnected, says why, and is not attempted again`() async {
            let seam = Seam(.failed(reason: "no handshake with the server"))
            let (shell, backend) = make(awaitingTest: true, seam: seam)
            await shell.toggleConnection()
            #expect(await seam.starts == [profile.id])
            #expect(ordinaryStarts(backend) == 0)
            #expect(shell.migration.selfTestFailure == MigrationCopy.selfTestFailed("no handshake with the server"))
            #expect(shell.preferences.migration.firstConnectIDs == [profile.id])
            #expect(shell.status.phase == .idle)
        }

        @Test func `a tunnel not brought in by the setup guide starts as usual`() async {
            let seam = Seam(.passed)
            let (shell, backend) = make(awaitingTest: true, plain: true, seam: seam)
            await shell.toggleConnection()
            #expect(await seam.starts.isEmpty)
            #expect(ordinaryStarts(backend) == 1)
        }

        @Test func `a tunnel that is not waiting for its test starts as usual`() async {
            let seam = Seam(.passed)
            let (shell, backend) = make(awaitingTest: false, seam: seam)
            await shell.toggleConnection()
            #expect(await seam.starts.isEmpty)
            #expect(ordinaryStarts(backend) == 1)
        }
    }
#endif
