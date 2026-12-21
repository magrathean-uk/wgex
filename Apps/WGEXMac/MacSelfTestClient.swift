// SPDX-License-Identifier: MIT
#if os(macOS)
    import Foundation
    import WGEXDaemonClient
    import WGEXDaemonProtocol
    import WGEXUI

    /// What the first connect with self-test came to, for the onboarding step that asked for it.
    public enum MacSelfTestOutcome: Sendable {
        /// Every needed step passed and the trial is confirmed: the tunnel stays up.
        case passed(SelfTestResult)
        /// A step failed. The daemon rolled the trial back (`SelfTestResult.disconnected` says it did) as a normal abort, which
        /// removed the trial's own blocks; the caller shows the per-step outcomes and the instruction to switch the other
        /// WireGuard app back on.
        case failed(SelfTestResult)
        /// The flow did not complete (no daemon, a refusal, a dropped connection, a trial that changed). Nothing is known
        /// about the tunnel's state from this beyond that the daemon ended or will end its trial at its deadline, so the caller
        /// reads the status as it does after any failed request.
        case couldNotRun(MacErrorCopy)
    }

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
    }
#endif
