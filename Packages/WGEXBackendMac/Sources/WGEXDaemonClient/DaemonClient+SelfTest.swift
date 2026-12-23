// SPDX-License-Identifier: MIT
import Foundation
import WGEXCore
import WGEXDaemonProtocol

public extension DaemonClient {
    /// Asks the daemon to run the first-connect self-test of the tunnel of the armed cutover trial `trial`, started as
    /// `generation` (protocol 9), and returns its typed outcome per step. The request is bound to both: the daemon refuses with
    /// `cutoverTrialChanged` unless that trial is the armed one, and with a stale-generation error unless that tunnel is the
    /// current one, so a retried or late request never tests, or ends, anything else. The wait is the test's own budget (the
    /// daemon clamps `deadlineSeconds` to 10...300) plus the rollback a failed test performs. A failed test has already rolled
    /// the trial back (`SelfTestResult.disconnected`); nothing here touches it. A connection only exists after the hello agreed on
    /// the protocol version exactly, so a daemon that predates the request never receives it.
    func runSelfTest(trial: UUID, generation: Generation, deadlineSeconds: Int = 120) async throws -> SelfTestResult {
        try await ready()
        guard case let .selfTestResult(result) = try await exchange(
            .runSelfTest(deadlineSeconds: deadlineSeconds), expectedGeneration: generation, onlyCutoverTrial: trial,
        ) else { throw DaemonError.malformedMessage }
        return result
    }
}

/// How a first connect with its self-test ended, once the request itself completed.
public enum FirstConnectOutcome: Sendable, Equatable {
    /// Every needed step passed and the trial was confirmed: the tunnel stays up for good.
    case confirmed(SelfTestResult)
    /// A step failed. The daemon rolled the trial back (`SelfTestResult.disconnected`), removing the trial's own blocks.
    case failed(SelfTestResult)
    /// The daemon armed no trial (Lockdown is on, a tunnel of this Mac starts before login, or something else holds trials
    /// off), so nothing was tested. The tunnel was started the ordinary way instead.
    case notArmed
}

public extension DaemonClient {
    /// The "first connect with self-test" flow (docs/design/migration.md section 4): starts `profileID` as a cutover trial,
    /// runs the self-test bound to that trial and tunnel, and confirms the trial on a pass. The trial's confirm window covers
    /// the test budget plus a minute to confirm.
    ///
    /// Every end of the flow is bound to this trial by id, never to "whatever is armed": the trial id is read from a status
    /// that must show this start's generation, and nothing unbound is ever aborted. A failed test has been rolled back by the
    /// daemon (`SelfTestResult.disconnected`); if it was not (the rollback threw, or the tunnel was restarted), this trial is
    /// ended by id. An error before the verdict ends the trial by id and is rethrown. A pass is only reported once the confirm
    /// succeeds: a confirm refused as busy (a reassert at that moment) is retried for a short, bounded time while this trial is
    /// still armed; any other outcome ends the trial by id and throws, which the app shows as "could not run".
    ///
    /// A daemon that arms no trial answers busy before it starts anything. The caller has stopped the tunnel for the trial by
    /// then, so it is started the ordinary way: a test that cannot run never costs the person the connection.
    func firstConnectWithSelfTest(_ profileID: UUID, deadlineSeconds: Int = 120) async throws -> FirstConnectOutcome {
        let budget = min(max(deadlineSeconds, 10), 300)
        let generation: Generation
        do { generation = try await startCutover(profileID, confirmWithin: budget + 60) }
        catch DaemonError.busy {
            try await start(profileID, transport: nil)
            return .notArmed
        }
        // Another client's trial (or none) can be armed instead: only a status showing this start's tunnel names ours.
        guard case let .status(status) = try await request(.status), case .armed = status.cutover,
              status.phase.generation == generation, let trial = status.cutoverTrialID
        else { throw DaemonError.cutoverTrialChanged }
        let result: SelfTestResult
        do { result = try await runSelfTest(trial: trial, generation: generation, deadlineSeconds: budget) }
        catch {
            await endTestedTrial(trial)
            throw error
        }
        guard result.passed else {
            if !result.disconnected { await endTestedTrial(trial) }
            return .failed(result)
        }
        try await confirmPassedTrial(trial)
        return .confirmed(result)
    }

    /// Confirms `trial`, retrying a busy refusal while it is still armed and the window lasts; on failure ends it by id.
    private func confirmPassedTrial(_ trial: UUID) async throws {
        let clock = ContinuousClock()
        let giveUp = clock.now.advanced(by: confirmRetryWindow)
        while true {
            do { return try await confirmCutover(only: trial) }
            catch {
                guard (error as? DaemonError) == .busy, clock.now < giveUp, await trialIsArmed(trial) else {
                    await endTestedTrial(trial)
                    throw error
                }
            }
            do { try await Task.sleep(for: confirmRetryPause) }
            catch {
                await endTestedTrial(trial)
                throw error
            }
        }
    }

    /// Ends `trial` by id in a task of its own: Cancel Test cancels the task the flow runs in, and a request from a cancelled
    /// task is dropped before it is sent.
    private func endTestedTrial(_ trial: UUID) async {
        _ = await Task { try? await self.endCutoverTrial(trial) }.value
    }

    /// Cancel Test: ends what the first-connection test of `profileID` has going, bound to it. The armed trial goes by its id
    /// (the daemon rolls it back and disconnects). When no trial is armed, or the one just read was confirmed meanwhile and
    /// the abort is refused, the tunnel itself is stopped by name, which also withdraws a start the daemon has received and
    /// not carried out yet. Another tunnel's trial is left alone. Call it from a task that is not cancelled.
    func endFirstConnect(_ profileID: UUID) async {
        if case let .status(status)? = try? await request(.status), case .armed = status.cutover, let trial = status.cutoverTrialID,
           status.activeProfileID == nil || status.activeProfileID == profileID
        {
            do { return try await endCutoverTrial(trial) } catch { labLog("cancelled trial not ended by id") }
        }
        _ = try? await request(.stop(profileID: profileID, reason: .userRequested))
    }

    /// Shortens the retry of a busy confirm; tests only.
    package func useConfirmRetry(pause: Duration, window: Duration) {
        confirmRetryPause = pause; confirmRetryWindow = window
    }

    private func trialIsArmed(_ trial: UUID) async -> Bool {
        guard case let .status(status)? = try? await request(.status), case .armed = status.cutover else { return false }
        return status.cutoverTrialID == trial
    }
}
