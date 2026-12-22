// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal

#if os(macOS)
    import Foundation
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

    /// The daemon-backed conformer of the migration flow's first-connect seam (docs/design/migration.md section 4). The first
    /// connection of a migrated tunnel is the trial: `start` asks the daemon to start the tunnel as the cutover trial, so there
    /// is no ordinary start before it and no stop and restart. A pass confirms the trial and the tunnel stays up; a failure is
    /// rolled back by the daemon. `finish` reads the status the daemon now has, so the window shows what is true. The app keeps
    /// no timer: if it dies, the daemon rolls an unconfirmed trial back by itself.
    ///
    /// `run` is for a tunnel the service already brought up (login, on demand). The daemon arms a trial only for a tunnel it
    /// starts itself, and stopping the live connection to do that is not allowed, so `run` tests nothing and touches nothing.
    public struct MacFirstConnectSelfTest: FirstConnectSelfTesting {
        private let trial: @Sendable (UUID) async -> MacSelfTestOutcome
        private let finish: @Sendable () async -> Void
        private let end: @Sendable () async -> Void

        /// `end` ends what the test has going, bound to this test: the armed trial by its id (the daemon rolls it back and
        /// disconnects), or the tunnel itself once no trial is armed any more. It never touches another app's VPN.
        public init(
            trial: @escaping @Sendable (UUID) async -> MacSelfTestOutcome,
            finish: @escaping @Sendable () async -> Void,
            end: @escaping @Sendable () async -> Void = {},
        ) {
            self.trial = trial; self.finish = finish; self.end = end
        }

        /// Cancel Test cancels the task this runs in (the flow's `cancelFirstConnectTest`), so the answer is per run and nothing
        /// is left over for the next one.
        public func start(profileID: UUID) async -> FirstConnectSelfTestOutcome {
            // Cancel Test before the trial began: it is never started.
            if Task.isCancelled { await finish(); return .cancelled }
            let outcome = await trial(profileID)
            // Cancel Test during the trial ended it, or came too late to find it: either way the tunnel must not stay up.
            if Task.isCancelled {
                await end()
                await finish()
                return .cancelled
            }
            await finish()
            return Self.outcome(outcome)
        }

        /// The connection is already up and stays as it is. No verdict: the flow then waits for the tunnel's own handshake
        /// before it applies anything that blocks traffic.
        public func run(profileID _: UUID) async -> FirstConnectSelfTestOutcome { .notRun }

        public func cancel(profileID _: UUID) async {
            await end()
        }

        /// What the flow is told. Only a pass keeps the tunnel; a failed step the daemon rolled back is `.failed`; anything
        /// else (no verdict, or a failure whose rollback the daemon did not report) is `.interrupted`, which makes no claim
        /// that nothing changed beyond what the daemon guarantees by ending the trial.
        internal static func outcome(_ outcome: MacSelfTestOutcome) -> FirstConnectSelfTestOutcome {
            switch outcome {
            case .passed: .passed
            case let .failed(result):
                result.disconnected ? .failed(reason: reason(result)) : .interrupted(reason: reason(result))
            // The service refused the start itself (the trial was rolled back by the daemon): another VPN's routes are in the way.
            case let .couldNotRun(copy): copy == MacErrorCopy(.anotherVPN) ? .anotherVPNActive : .interrupted(reason: copy.title)
            }
        }

        /// The first step that failed, in the order the daemon runs them.
        internal static func reason(_ result: SelfTestResult) -> String {
            for step in [result.handshake, result.dns, result.traffic, result.fallback] {
                if case let .failed(failure) = step { return text(failure) }
            }
            return "the connection did not prove itself"
        }

        private static func text(_ failure: SelfTestFailure) -> String {
            switch failure {
            case .noHandshake: "no handshake with the server"
            case .dnsNoAnswer: "the tunnel's DNS didn't answer"
            case .noTraffic: "no traffic came back through the tunnel"
            case .timedOut: "the test ran out of time"
            case .tunnelDown: "the tunnel stopped during the test"
            }
        }
    }

#endif
