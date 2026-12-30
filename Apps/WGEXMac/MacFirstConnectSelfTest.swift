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
        /// The daemon armed no trial (Lockdown is on, or a tunnel starts before login), so nothing was tested; the tunnel was
        /// started the ordinary way.
        case notArmed
        /// The flow did not complete (no daemon, a refusal, a dropped connection, a trial that changed). Nothing is known
        /// about the tunnel's state from this beyond that the daemon ended or will end its trial at its deadline, so the caller
        /// reads the status as it does after any failed request.
        case couldNotRun(MacErrorCopy)
    }

    /// The daemon-backed conformer of the migration flow's first-connect seam (docs/design/migration.md section 4). The
    /// migration calls it once a migrated tunnel is up from an ordinary start; the daemon only arms a cutover trial for a
    /// tunnel it starts itself, so `prepare` first stops that tunnel and `run` starts it again as the trial. A pass confirms the
    /// trial and the tunnel stays up; a failure is rolled back by the daemon. `finish` reads the status the daemon now has, so the
    /// window shows what is true. The app keeps no timer: if it dies, the daemon rolls an unconfirmed trial back by itself.
    public struct MacFirstConnectSelfTest: FirstConnectSelfTesting {
        private let prepare: @Sendable () async -> Void
        private let trial: @Sendable (UUID) async -> MacSelfTestOutcome
        private let finish: @Sendable () async -> Void
        private let end: @Sendable (UUID) async -> Void

        /// `end` ends what the test of that tunnel has going: the armed trial by its id (the daemon rolls it back and
        /// disconnects), or the tunnel itself when no trial of it is armed. It never touches another app's VPN.
        public init(
            prepare: @escaping @Sendable () async -> Void,
            trial: @escaping @Sendable (UUID) async -> MacSelfTestOutcome,
            finish: @escaping @Sendable () async -> Void,
            end: @escaping @Sendable (UUID) async -> Void = { _ in },
        ) {
            self.prepare = prepare; self.trial = trial; self.finish = finish; self.end = end
        }

        /// Cancel Test cancels the task this runs in (the flow's `cancelFirstConnectTest`), so the answer is per run and nothing
        /// is left over for the next one. The clean-up runs in a task of its own: a request from a cancelled task is dropped before
        /// it reaches the daemon.
        public func run(profileID: UUID) async -> FirstConnectSelfTestOutcome {
            await prepare()
            // Cancel Test during the stop of the earlier connection: the trial is never started.
            if Task.isCancelled {
                await Task { await finish() }.value
                return .cancelled
            }
            let outcome = await trial(profileID)
            // The last status read runs in a task of its own too: Cancel Test can come while it is under way.
            if !Task.isCancelled {
                await Task { await finish() }.value
            }
            // Cancel Test during the trial or that read ended it, or came too late to find it: either way the tunnel must not
            // stay up.
            if Task.isCancelled {
                await Task { await end(profileID); await finish() }.value
                return .cancelled
            }
            return Self.outcome(outcome)
        }

        public func cancel(profileID: UUID) async {
            await end(profileID)
        }

        /// What the flow is told. Only a pass keeps the tunnel; a failed step the daemon rolled back is `.failed`; anything
        /// else (no verdict, or a failure whose rollback the daemon did not report) is `.interrupted`, which makes no claim
        /// that nothing changed beyond what the daemon guarantees by ending the trial.
        internal static func outcome(_ outcome: MacSelfTestOutcome) -> FirstConnectSelfTestOutcome {
            switch outcome {
            case .passed: .passed
            case .notArmed: .notRun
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
