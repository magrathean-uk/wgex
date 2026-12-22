// SPDX-License-Identifier: MIT
#if os(macOS)
    import Foundation
    import WGEXCore
    import WGEXDaemonClient
    import WGEXDaemonProtocol
    import WGEXUI

    /// The real conformer for the onboarding seam (docs/design/migration.md section 4). It only asks the daemon, which owns
    /// the trial, the probes and the rollback on failure; the app holds no tunnel sockets and keeps no timer, so nothing here
    /// can leave a tunnel half-tested if the app dies (the daemon's trial rollback is the safety net).
    public struct MacSelfTestClient: Sendable {
        private let run: @Sendable (UUID, Int) async throws -> FirstConnectOutcome

        public init(run: @escaping @Sendable (UUID, Int) async throws -> FirstConnectOutcome) {
            self.run = run
        }

        /// Starts `profileID` as a trial and tests it with the daemon's budget (`deadlineSeconds`, clamped to 10...300).
        public func firstConnect(_ profileID: UUID, deadlineSeconds: Int = 120) async -> MacSelfTestOutcome {
            do {
                switch try await run(profileID, deadlineSeconds) {
                case let .confirmed(result): return .passed(result)
                case let .failed(result): return .failed(result)
                }
            } catch {
                return .couldNotRun(MacAppErrorCopy.resolve(error))
            }
        }
    }

    @MainActor
    public extension MacAppModel {
        /// The client the onboarding seam's conformer wraps; without a daemon (fake service, host guard) the flow cannot run.
        var selfTestClient: MacSelfTestClient {
            guard let client = daemon?.client, !shell.hostGuarded else {
                return MacSelfTestClient { _, _ in throw DaemonError.disconnected }
            }
            return MacSelfTestClient { id, seconds in try await client.firstConnectWithSelfTest(id, deadlineSeconds: seconds) }
        }

        /// First connect with self-test: starts `profileID` as a cutover trial, runs the test bound to that trial, confirms the
        /// trial on a pass, and on a failure lets the daemon's abort run. This is what the migration onboarding calls.
        func runSelfTest(profileID: UUID, deadlineSeconds: Int = 120) async -> MacSelfTestOutcome {
            await selfTestClient.firstConnect(profileID, deadlineSeconds: deadlineSeconds)
        }

        private func refreshShellStatus() async {
            try? await shell.daemonHooks.refreshStatus?()
        }

        /// Ends the test's trial by its own id, or stops the tunnel when no trial is armed any more. Bound to the status the daemon
        /// reports now; never a blind abort, and never anything of another app.
        private func endTrialOrStop(_ client: DaemonClient) async {
            if case let .status(status)? = try? await client.request(.status), case .armed = status.cutover,
               let trial = status.cutoverTrialID
            {
                try? await client.endCutoverTrial(trial)
            } else {
                try? await client.stopCurrent()
            }
        }

        /// Installs the daemon-backed self-test. Without a daemon (fake service, host guard) the no-op stays.
        func installFirstConnectSelfTest() {
            guard !shell.simulated, !shell.hostGuarded, let client = daemon?.client else { return }
            let selfTest = selfTestClient
            shell.migration.selfTest = MacFirstConnectSelfTest(
                prepare: { try? await client.stopCurrent() },
                trial: { await selfTest.firstConnect($0) },
                finish: { [weak self] in await self?.refreshShellStatus() },
                end: { [weak self] in await self?.endTrialOrStop(client) },
            )
        }
    }
#endif
