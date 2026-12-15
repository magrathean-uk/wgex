// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import WGEXCore

    /// M04-T37: the service refused a request sent "unless a cutover trial is armed": a trial is armed (`deadline` is its
    /// advisory deadline) and nothing changed. The app's daemon adapter maps the service's typed error to it.
    public struct MacTrialArmedRefusal: Error, Sendable, Equatable {
        public let deadline: Date
        /// The armed trial, which End Trial names (fix round 1).
        public let trial: UUID

        public init(deadline: Date, trial: UUID) {
            self.deadline = deadline
            self.trial = trial
        }
    }

    /// M04-T37 fix round 1: the service refused End Trial because the trial it named was confirmed, replaced or is gone, and
    /// nothing changed. The shell refreshes and sends nothing more.
    public struct MacTrialChangedRefusal: Error, Sendable, Equatable {
        public init() {}
    }

    /// M04-T37 fix round 1: how Register Again was admitted.
    package enum MacUnregisterAdmission: Equatable {
        /// The service granted its unregister lease; the unregister waits until the lease is confirmed still held.
        case leased
        /// Admitted without a lease: a service without the guard, or one that could not grant it.
        case withoutLease
    }

    /// M04-T37: the app's check of the last report (M04-T34) raced the CLI, which could arm a trial between the check and an
    /// app stop or unregister. The service now refuses those requests while a trial is armed, atomically, and the app asks
    /// only then; End Trial ends the trial it showed, by name (`endTrial`), and the request is sent again. Without the
    /// service's guard (previews, tests, a fake backend) the last report decides, as in M04-T34.
    package extension MacShellModel {
        /// Ask, end, resend: bounded, in case the CLI keeps arming new trials.
        private static let trialRounds = 3

        /// The service's guard is wired: the guarded requests are sent, and End Trial ends a trial explicitly.
        var hasTrialGuard: Bool {
            daemonHooks.endTrial != nil
        }

        /// The trial the last report shows armed (when the action can reach it, `applies`) is asked about first, so an older
        /// service that ignores the guard is still asked about (M04-T34); End Trial ends that trial where the guard is wired.
        /// True when no trial is reported or the user ended it; failures are reported.
        func admitsReportedTrial(applies: Bool = true) async -> Bool {
            guard applies, case let .armed(deadline) = status.cutover else { return true }
            do { return try await endTrialIfConfirmed(deadline, trial: status.cutoverTrialID) } catch {
                reportError(error)
                return false
            }
        }

        /// A stop or disarm that would end an armed trial's tunnel. With the guard, `guarded` is sent; on the service's refusal
        /// the user is asked, End Trial ends the trial and `guarded` is sent again, so no stop ends a trial on its own.
        /// Without the guard `unguarded` runs. `applies`: the last report's trial is asked about first (false when the caller
        /// already did). False when the user kept the trial or it changed.
        func stopAskingAboutTrial(
            applies: Bool = true, guarded: (() async throws -> Void)?, unguarded: () async throws -> Void,
        ) async throws -> Bool {
            if applies, await !admitsReportedTrial() {
                return false
            }
            guard let guarded, hasTrialGuard else {
                try await unguarded()
                return true
            }
            do { return try await sendAskingAboutTrial(guarded) } catch let failure as MacTrialEndFailure { throw failure.error }
        }

        /// Register Again, admitted up to the unregister itself (fix round 1): a lease the service granted is confirmed still
        /// held just before it (unexpired, by the same service process, renewed there now); a lease that lapsed or a service
        /// that restarted since is asked for again, bounded.
        /// M04-T38: once a lease was granted, a renewal or reacquisition that fails never falls back to a status read, which a
        /// trial armed after it would pass unseen: the user is asked explicitly, Cancel being the default.
        func admitsUnregisterNow() async -> Bool {
            var renewing = false
            for _ in 0 ..< Self.trialRounds {
                guard let admission = await admitsUnregister(renewing: renewing) else { return false }
                guard admission == .leased, let held = daemonHooks.unregisterLeaseHeld else { return true }
                if await held() {
                    return true
                }
                renewing = true
            }
            reportError(TunnelError.busy)
            return false
        }

        /// Register Again: `.leased` when the service granted its unregister lease, or the user ended the trial that refused
        /// it; nil when the user kept a trial or cancelled. Not granted for another reason (an older service, one not
        /// connected or recovering): a fresh read decides, and when that fails too the user is asked (fix round 1). When
        /// `renewing` (a lease was granted and is no longer held), the user is asked without the read (M04-T38).
        func admitsUnregister(renewing: Bool = false) async -> MacUnregisterAdmission? {
            guard let quiesce = daemonHooks.quiesceForUnregister, hasTrialGuard else {
                return await admitsEndingTrial() ? .withoutLease : nil
            }
            do {
                return try await sendAskingAboutTrial(quiesce) ? .leased : nil
            } catch is CancellationError {
                return nil
            } catch let failure as MacTrialEndFailure {
                reportError(failure.error)
                return nil
            } catch {
                if renewing {
                    return await confirmsRegisterAgainUnreached() ? .withoutLease : nil
                }
                return await admitsUnregisterWithoutLease() ? .withoutLease : nil
            }
        }

        /// No lease, for a reason other than a trial. A fresh read decides: a trial it shows is asked about and ended by name.
        /// When the read fails too, WGEX cannot know whether a trial is armed, so the user is asked explicitly, Cancel being
        /// the default (fix round 1); the last report never decides alone. Register Again stays a way out of a stuck service.
        private func admitsUnregisterWithoutLease() async -> Bool {
            guard let read = daemonHooks.currentStatus, let current = try? await read() else {
                return await confirmsRegisterAgainUnreached()
            }
            guard case let .armed(deadline) = current.cutover else { return true }
            do { return try await endTrialIfConfirmed(deadline, trial: current.cutoverTrialID) } catch {
                // M04-T38: End Trial did not end the trial, and the CLI may have armed another since the prompt showed this
                // one. Never unregister on the strength of an abort that did not succeed: the user is asked explicitly.
                return await confirmsRegisterAgainUnreached()
            }
        }

        /// WGEX cannot tell whether a trial is armed: the user is asked explicitly, Cancel being the default; without the
        /// dialog (previews, tests) the warning is shown and nothing is unregistered.
        private func confirmsRegisterAgainUnreached() async -> Bool {
            guard let confirm = confirmRegisterAgainUnreached else {
                operationMessage = MacStrings.registerAgainUnreachedWarning
                return false
            }
            return await confirm()
        }

        /// Sends `guarded`; on the service's refusal asks, ends the trial on End Trial and sends it again.
        private func sendAskingAboutTrial(_ guarded: () async throws -> Void) async throws -> Bool {
            for _ in 0 ..< Self.trialRounds {
                do {
                    try await guarded()
                    return true
                } catch let refusal as MacTrialArmedRefusal {
                    do {
                        guard try await endTrialIfConfirmed(refusal.deadline, trial: refusal.trial) else { return false }
                    } catch { throw MacTrialEndFailure(error: error) }
                }
            }
            operationMessage = MacStrings.trialRunning
            return false
        }

        /// Asks about the trial shown (`deadline`); on End Trial ends that trial by name (`trial`). When the service refuses
        /// because the trial changed, the status is refreshed, the user told, and nothing is sent again. Without the guard,
        /// or with a report that names no trial, nothing is ended here: the unguarded stop ends it (M04-T34), or the guarded
        /// request that follows is refused while a trial is armed and asks again with its name.
        private func endTrialIfConfirmed(_ deadline: Date, trial: UUID?) async throws -> Bool {
            guard await admitsEndingTrial(reported: .armed(deadline: deadline)) else { return false }
            guard let end = daemonHooks.endTrial, let trial else { return true }
            do { try await end(trial) } catch is MacTrialChangedRefusal {
                try? await daemonHooks.refreshStatus?()
                operationMessage = MacStrings.trialChanged
                return false
            }
            return true
        }
    }

    /// End Trial's `abortCutover` failed: reported as it is, never taken for a service without the lease.
    private struct MacTrialEndFailure: Error {
        let error: any Error
    }
#endif
