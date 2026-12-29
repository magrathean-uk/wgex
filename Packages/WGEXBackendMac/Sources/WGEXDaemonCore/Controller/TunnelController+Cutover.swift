// SPDX-License-Identifier: MIT
import Foundation
import Synchronization
import WGEXCore
import WGEXDaemonProtocol
import WGEXEngineInterface
import WGEXPolicy

public extension TunnelController {
    /// Arms rollback durably before invoking the ordinary start path. System sleep pauses the deadline.
    @discardableResult
    func startCutover(
        profileID: UUID, connectionUID: UInt32, confirmWithin seconds: Int,
        secrets bundle: consuming SecretBundle? = nil, expectedGeneration: Generation? = nil, appSecrets: AppSecretsHandoff? = nil,
    ) async throws -> Generation {
        guard (60 ... 3600).contains(seconds) else { throw DaemonError.malformedMessage }
        let supplied = try Self.pendingSecrets(consume bundle)
        // One admission from receipt to reservation: the trial arming and the start both commit under it, so a stop of the
        // profile received during the checks below, or during the app's secrets handoff, supersedes the whole cutover.
        return try await withCommand(.cutover, profile: profileID, input: false) { admission in
            try await withAppSecrets(profileID, payload: supplied, handoff: appSecrets, admission: admission) { admission, payload in
                try await armCutover(
                    profileID: profileID, connectionUID: connectionUID, confirmWithin: seconds, payload: payload,
                    expectedGeneration: expectedGeneration, admission: admission,
                )
            }
        }
    }
}

private extension TunnelController {
    func armCutover(
        profileID: UUID, connectionUID: UInt32, confirmWithin seconds: Int, payload: PendingDaemonSecrets?,
        expectedGeneration: Generation?, admission: borrowing Admission,
    ) async throws -> Generation {
        try await requireSecureInstall()
        let record = try await registry.registrationForStart(profileID, connectionUID: connectionUID)
        try checkExpected(expectedGeneration)
        guard acceptingRequests, operation == nil, !needsRecovery, intended == nil, !settings.lockdown,
              !cutoverIsArmed, journal.snapshot().cutover?.rollbackPending != true else { throw DaemonFailure(code: .slotRefused) }
        try refuseArmingWhileHeld()
        // Missing secrets are requested from the running app before any trial effects are armed.
        if payload == nil {
            do { _ = try await storedBundle(for: record.registration.profile) }
            catch { throw DaemonError.secretsUnavailable }
        }
        guard try await registry.bootIntent() == nil,
              acceptingRequests, operation == nil, !needsRecovery, intended == nil, !settings.lockdown,
              !cutoverIsArmed, journal.snapshot().cutover?.rollbackPending != true else { throw DaemonFailure(code: .slotRefused) }
        // Checked again with no await before the arming write: a lease granted, or a guarded request admitted, during the
        // awaits above wins (M04-T37).
        try refuseArmingWhileHeld()
        try requireCurrentStart(admission, profileID: profileID, restarting: nil)
        let trial = CutoverRecord(
            profileID: profileID, ownerUID: record.ownerUID,
            deadline: clock.wallNow.addingTimeInterval(TimeInterval(seconds)),
            awakeDeadline: operationClock.now + .seconds(seconds),
            launchID: cutover.launchID,
        )
        try journal.mutate(generation: generation) { $0.cutover = trial; $0.protectionOwnerUID = record.ownerUID }
        refreshCutoverStatus()
        // A weak task has no controller retain cycle; the durable id makes confirmed/replaced timers inert.
        Task { [weak self, operationClock] in
            do {
                try await operationClock.sleep(for: max(.zero, trial.awakeDeadline - operationClock.now))
                try await self?.expireCutover(trial.id)
            } catch { /* The journal retains incomplete rollback for startup or an explicit abort retry. */ }
        }
        do {
            return try await start(
                profileID: profileID, connectionUID: connectionUID, payload: payload, transport: nil,
                expectedGeneration: expectedGeneration, origin: .manual, admission: admission,
            )
        } catch {
            if journal.snapshot().cutover?.id == trial.id, cutoverIsArmed {
                try? await rollbackCutover(reason: .startFailed)
            }
            throw error
        }
    }
}

public extension TunnelController {
    /// Commits only a completed active trial strictly before its awake-time deadline. `onlyTrial` (the first-connection
    /// test): only that trial; when another one took its place, or it is gone, the confirm is refused with
    /// `cutoverTrialChanged`, so a trial nobody tested never loses its automatic return.
    func confirmCutover(connectionUID: UInt32, onlyTrial: UUID? = nil) async throws {
        guard let trial = journal.snapshot().cutover else {
            throw onlyTrial == nil ? DaemonFailure(code: .slotRefused) : DaemonFailure(code: .cutoverTrialChanged)
        }
        try authoriseCutover(trial, uid: connectionUID)
        guard onlyTrial == nil || trial.id == onlyTrial else {
            operationLog("cutover kept: confirmCutover named another trial")
            throw DaemonError.cutoverTrialChanged
        }
        if trial.state == .rolledBack(reason: .timeout) {
            throw DaemonError.tunnel(.timedOut)
        }
        if trial.state == .confirmed {
            return
        }
        guard cutoverIsArmed, operation == nil, case .active = snapshot.phase else { throw DaemonFailure(code: .slotRefused) }
        guard operationClock.now < trial.awakeDeadline else {
            try await rollbackCutover(reason: .timeout)
            throw DaemonError.tunnel(.timedOut)
        }
        try journal.mutate(generation: generation) {
            $0.cutover?.state = .confirmed
            $0.cutover?.awakeDeadlineSeconds = 0; $0.cutover?.awakeDeadlineAttoseconds = 0
        }
        refreshCutoverStatus(); publish()
    }

    /// Reverts an armed trial. Retrying an incomplete rollback attempts every step again. A trial that is neither is left
    /// alone: once confirmed, its tunnel ends through an ordinary stop, and Lockdown only through the settings, so an abort
    /// is refused with `cutoverTrialChanged` and nothing changes; one already rolled back needs nothing. `request` is the
    /// request that ended the trial (an explicit abort, or a stop of the trial's profile), logged so a rollback is never
    /// silent (M04-T34: the rc9 sitting could not tell from the daemon's log that an app stop had ended the trial).
    /// `onlyTrial` (M04-T37 fix round 1, the app's End Trial): only that trial, and only while it is armed; confirmed,
    /// replaced or gone is refused with `cutoverTrialChanged` and nothing changes. Checked with no await before the rollback
    /// begins.
    func abortCutover(connectionUID: UInt32, via request: RequestKind = .abortCutover, onlyTrial: UUID? = nil) async throws {
        guard let trial = journal.snapshot().cutover else {
            if onlyTrial != nil {
                throw DaemonError.cutoverTrialChanged
            }
            return
        }
        try authoriseCutover(trial, uid: connectionUID)
        if let onlyTrial, trial.id != onlyTrial || !trial.isArmed {
            operationLog("cutover kept: abortCutover named a trial that is no longer armed")
            throw DaemonError.cutoverTrialChanged
        }
        guard trial.isArmed || cutoverRollbackUnfinished else {
            if case .rolledBack = trial.state {
                return
            }
            operationLog("cutover kept: abortCutover found no armed trial")
            throw DaemonError.cutoverTrialChanged
        }
        operationLog("cutover abort via \(request.rawValue)")
        try await rollbackCutover(reason: .aborted)
    }
}

package extension TunnelController {
    /// M04-T37: the app's Register Again unregisters this daemon, and its replacement rolls an armed trial back at startup.
    /// First the app asks for this lease: refused with `cutoverArmed` while a trial is armed (the app then asks the user),
    /// and once granted `startCutover` is refused until the unregister ends this process or the lease lapses. Held in memory
    /// only, by design: a restart never inherits it. A later grant replaces an earlier one.
    func quiesceForUnregister(seconds: Int) throws {
        guard (1 ... 60).contains(seconds) else { throw DaemonError.malformedMessage }
        if let trial = journal.snapshot().cutover, case let .armed(deadline) = trial.state {
            operationLog("cutover kept: quiesceForUnregister refused while the trial is armed")
            throw DaemonError.cutoverArmed(deadline: deadline, trial: trial.id)
        }
        cutover.unregisterLeaseEnds = operationClock.now + .seconds(seconds)
        operationLog("unregister lease granted for \(seconds)s")
    }

    /// The unregister lease is held: a trial is not armed until it lapses.
    var unregisterLeaseHeld: Bool {
        guard let ends = cutover.unregisterLeaseEnds else { return false }
        return operationClock.now < ends
    }

    /// The unregister lease, or a guarded request in flight (M04-T37 fix round 1), holds trial arming off.
    private func refuseArmingWhileHeld() throws {
        if unregisterLeaseHeld {
            operationLog("cutover start refused: unregister lease held")
            throw DaemonFailure(code: .slotRefused)
        }
        if cutover.guardedRequests > 0 {
            operationLog("cutover start refused: a guarded stop is in flight")
            throw DaemonFailure(code: .slotRefused)
        }
    }

    /// CAS installation bypasses handle, so it must enforce the pending-rollback admission barrier itself.
    func requireCutoverRegistryAdmission() throws {
        guard journal.snapshot().cutover?.rollbackPending != true else { throw DaemonFailure.registryBusy }
    }

    var cutoverNeedsRollback: Bool {
        cutoverIsArmed || journal.snapshot().cutover?.rollbackPending == true
    }

    /// A rollback that began and did not finish (M08-T19b R1, M08-T19c): journalled as pending, or, when every write of
    /// that record failed, a trial (armed or confirmed) whose rollback's teardown mark this process still holds.
    var cutoverRollbackUnfinished: Bool {
        guard let trial = journal.snapshot().cutover else { return false }
        return trial.rollbackPending || pendingTeardown?.rollbackOf == trial.id
    }

    /// The rollback's target written before any teardown (M08-T19b R1): the blocking text until the verified empty anchor
    /// replaces it, so a replay of the journalled policy never restores the trial's tunnel pass.
    static func recordRollbackTarget(_ document: inout DaemonJournalDocument) {
        if document.pfPolicy != .disconnected {
            document.pfPolicy = .disconnecting
        }
    }

    /// Uninstall (M05-T07): ends an armed trial, or retries a pending rollback, in the uninstall's own order. The trial's
    /// intent, network resources and engines go as in the ordinary rollback; its boot flag and bundle and the pf policy and
    /// reference are left to the uninstall's later steps, which release the kill switch before any storage step. Throws while
    /// the teardown is incomplete, and a retry attempts it again.
    /// Returns whether a trial was rolled back here; its teardown mark then stays for the uninstall's own steps (M08-T19d).
    @discardableResult
    func rollbackCutoverForUninstall() async throws -> Bool {
        guard cutoverNeedsRollback else { return false }
        try await rollbackCutover(reason: .aborted, forUninstall: true)
        return true
    }

    /// Refused serial admission returns normally inside maintenance, then reports busy outside its failure-policy handler.
    func cutoverAdmittedMaintenance(
        _ body: @escaping @Sendable (isolated TunnelController, Generation) async throws -> Bool,
    ) async throws {
        let admitted = Mutex(false)
        try await maintenance { controller, epoch in
            let accepted = try await body(controller, epoch)
            admitted.withLock { $0 = accepted }
        }
        guard admitted.withLock({ $0 }) else { throw DaemonFailure(code: .slotRefused) }
    }

    var cutoverIsArmed: Bool {
        if case .armed = journal.snapshot().cutover?.state {
            return true
        }
        return false
    }

    /// The status reports the outcome of the last trial only until it is superseded: a later ordinary start of any tunnel
    /// that has committed (`profileID` nil), or the removal of the trial's tunnel, ends it. A trial still armed or with its
    /// rollback pending is never dropped (its record guards the rollback), and a failed journal write keeps the report
    /// rather than hide it.
    func dropFinishedCutoverOutcome(of profileID: UUID? = nil) {
        guard let trial = journal.snapshot().cutover, profileID == nil || trial.profileID == profileID,
              !cutoverRollbackUnfinished, !cutoverIsArmed else { return }
        do { try journal.mutate(generation: nil) { $0.cutover = nil } } catch { return }
        refreshCutoverStatus(); publish()
    }

    func refreshCutoverStatus() {
        if cutoverIsArmed || journal.snapshot().cutover?.rollbackPending == true {
            revokeCommitAdmissions(DaemonFailure(code: .slotRefused))
        }
        snapshot.cutover = journal.snapshot().cutover?.state
        snapshot.cutoverTrialID = journal.snapshot().cutover?.id
        snapshot.cutoverRollbackFailures = journal.snapshot().cutover?.failures ?? []
    }

    /// Called before either startup blocking or normal reconciliation; reboot never restores trial intent.
    func reconcileCutoverAtStartup() async throws -> Bool {
        guard let trial = journal.snapshot().cutover else { return false }
        refreshCutoverStatus()
        guard trial.rollbackPending || (cutoverIsArmed && trial.launchID != cutover.launchID) else { return false }
        let reason: CutoverRollbackReason = if case let .rolledBack(previous) = trial.state {
            previous
        } else {
            .daemonRestart
        }
        do { try await rollbackCutover(reason: reason) }
        catch {
            // Pending cutover cleanup has its own retry/abort path and already published its measured failure.
            guard cutoverRollbackIsRecorded(trial.id) else { throw error }
        }
        guard cutoverRollbackIsRecorded(trial.id) else { throw DaemonError.protectionUnknown(reason: "cutoverRollbackIncomplete") }
        return true
    }

    private func cutoverRollbackIsRecorded(_ id: UUID) -> Bool {
        guard let trial = journal.snapshot().cutover, trial.id == id else { return false }
        if case .rolledBack = trial.state {
            return true
        }
        return trial.rollbackPending
    }

    func expireCutover(_ id: UUID) async throws {
        // Under the uninstall fence the trial is the uninstall's to roll back, in its own order.
        guard !uninstallFenced, let trial = journal.snapshot().cutover, trial.id == id else { return }
        if trial.rollbackPending, let operation {
            _ = await operation.result
            try requireCutoverRollbackComplete()
            return
        }
        guard cutoverIsArmed,
              operationClock.now >= trial.awakeDeadline else { return }
        try await rollbackCutover(reason: .timeout)
    }

    private func authoriseCutover(_ trial: CutoverRecord, uid: UInt32) throws {
        guard uid == 0 || uid == trial.ownerUID else { throw DaemonError.notAuthorised(.notOwner) }
    }

    /// `forUninstall` leaves the trial's boot flag and bundle, and the pf policy and reference, to the uninstall's own steps.
    /// Any rollback under the uninstall fence (a cutover start the fence revoked, say) takes that order too.
    private func rollbackCutover(reason: CutoverRollbackReason, forUninstall: Bool = false) async throws {
        guard let trial = journal.snapshot().cutover else { return }
        let uninstallOrder = forUninstall || uninstallFenced
        if trial.rollbackPending, let operation {
            _ = await operation.result
            try requireCutoverRollbackComplete()
            return
        }
        operationLog("cutover rollback begin reason=\(reason.rawValue)")
        // Suppress every automatic restart before draining the previous generation.
        startup.controlID = UUID(); startup.bootSelectionSuppressed = true
        settings.lockdown = false; intended = nil
        var failures = Array(trial.failures.suffix(32))
        let deletesSecrets: UUID? = uninstallOrder ? nil : trial.profileID
        // M08-T19c: the rollback's teardown is marked pending in the same write, before any destructive step. If the write
        // fails the mark stays in this process, so the retry still runs this rollback, never an ordinary stop.
        let teardown = teardownRecord(trial.profileID, rollbackOf: trial.id)
        do {
            try journal.mutate(generation: nil) {
                $0.cutover?.state = .rolledBack(reason: reason); $0.cutover?.rollbackPending = true
                $0.intent = nil; $0.settings.lockdown = false; $0.captiveWindow = nil
                if let deletesSecrets {
                    $0.pendingSecretDeletions.insert(deletesSecrets)
                }
                if !uninstallOrder {
                    Self.recordRollbackTarget(&$0)
                }
                $0.pendingTeardown = teardown
            }
            unjournalledTeardown = nil
        } catch { failures.append("cutoverIntent"); unjournalledTeardown = teardown }
        do { _ = try reserve(intent: nil, deletingSecretsOf: deletesSecrets) }
        catch { failures.append("generation") }
        let previous = operation
        previous?.cancel(); cancelBackgroundWork()
        let initialFailures = failures
        let task = Task<Void, any Error> { [self] in
            if let previous {
                _ = try? await boundedResult(previous)
            }
            await performCutoverRollback(trial, reason: reason, initialFailures: initialFailures, forUninstall: uninstallOrder)
        }
        operation = task
        let slot = operationID
        // Each production adapter already has a deadline. The ordinary watchdog's blocking fallback is inappropriate here.
        try await task.value
        if operationID == slot {
            operation = nil
        }
        try requireCutoverRollbackComplete()
    }

    private func requireCutoverRollbackComplete() throws {
        guard let trial = journal.snapshot().cutover, case .rolledBack = trial.state, !trial.rollbackPending else {
            throw DaemonError.protectionUnknown(reason: "cutoverRollbackIncomplete")
        }
    }

    /// The uninstall's rollback (`forUninstall`) runs only the intent, network and engine steps: the uninstall releases the
    /// kill switch (empty policy, then the reference) in its own later steps, before any storage step removes the boot flag
    /// and the bundle, so nothing here may write storage or skip past a failed release.
    private func performCutoverRollback(
        _ trial: CutoverRecord, reason: CutoverRollbackReason, initialFailures: [String], forUninstall: Bool,
    ) async {
        var failures = initialFailures
        var incomplete = false
        snapshot.phase = .stopping(generation, reason: .userRequested); snapshot.protection = .unknown
        refreshCutoverStatus(); publish()
        let hookBudget = makeHookBudget()
        await runDownHooks(.preDown, budget: hookBudget)
        incomplete = await cutoverStep(.cutoverIntent, failures: &failures) {
            // M08-T19d: the abort the rollback's first write lost (its record, the secret deletion and the mark) goes in
            // with this one, before any destructive step.
            let teardown = self.pendingTeardown
            try self.journal.mutate(generation: nil) {
                $0.cutover?.state = .rolledBack(reason: reason); $0.cutover?.rollbackPending = true
                $0.intent = nil; $0.loginSuspended = false; $0.settings.lockdown = false; $0.captiveWindow = nil
                if !forUninstall {
                    $0.pendingSecretDeletions.insert(trial.profileID)
                    Self.recordRollbackTarget(&$0)
                }
                $0.pendingTeardown = teardown
            }
            self.unjournalledTeardown = nil
        } || incomplete
        if !forUninstall {
            incomplete = await cutoverStep(.cutoverBootIntent, failures: &failures) {
                do { try await self.registry.setStartBeforeLogin(trial.profileID, enabled: false, connectionUID: trial.ownerUID) }
                catch DaemonFailure.registryNotFound { /* An absent registration has no boot intent left to disable. */ }
            } || incomplete
        }
        // The teardown gate (M08-T19b R1): a resource not proven removed (DNS first) keeps the blocking text and the
        // reference; the empty anchor and the release wait for the retry that removes it. M08-T19d: with the abort held in
        // this process only (both its writes failed), nothing is removed and the bundle stays, so a restart that reads the
        // trial's old record still finds its secrets. The blocking text goes in first, then the engine, so no retry or
        // monitor can reassert it and the connected anchor never stands over a torn-down tunnel; the rollback publishes
        // failed and its retry runs it again. The uninstall's rollback (no policy step of its own here, and no maintenance
        // retry behind the fence) keeps the engine when the blocking text is not proven, and the uninstall's retry runs it.
        let unjournalled = unjournalledTeardown != nil
        var resourcesFailed = true
        if unjournalled {
            _ = await holdCutoverBlocking(failures: &failures)
            let blocked = await ports.policy.verification() == .blocked
            if blocked || !forUninstall {
                _ = await retireCutoverEngines(failures: &failures)
            }
        } else {
            resourcesFailed = await rollbackCutoverResources(failures: &failures)
        }
        incomplete = resourcesFailed || incomplete
        var policyFailed = false
        if !forUninstall, !unjournalled {
            incomplete = await releaseCutoverPolicy(
                trial, holdBlocking: resourcesFailed, failures: &failures, policyFailed: &policyFailed,
            ) || incomplete
        }
        await runDownHooks(.postDown, budget: hookBudget)
        await finishCutoverRollback(reason: reason, failures: failures, incomplete: incomplete, retrying: !forUninstall)
    }

    /// The periodic retry of a rollback whose policy steps failed (M08-T19b): every step runs again, as an abort's would.
    /// A trial left armed because the rollback's record failed takes the reason the rollback published (M08-T19b R1).
    func retryCutoverRollback() async throws {
        guard !uninstallFenced, operation == nil, intended == nil, cutoverRollbackUnfinished,
              let trial = journal.snapshot().cutover else { return }
        let reason: CutoverRollbackReason = if case let .rolledBack(previous) = trial.state {
            previous
        } else if case let .rolledBack(published)? = snapshot.cutover {
            published
        } else {
            .aborted
        }
        try await rollbackCutover(reason: reason)
    }

    /// The ordinary rollback's tail: the empty policy, the reference release and the trial bundle's deletion. `holdBlocking`:
    /// a resource step failed, so the final step loads the blocking text instead and the reference stays (M08-T19b R1).
    /// An abort not journalled never comes here (M08-T19d): it holds the blocking text and the bundle stays for the retry.
    private func releaseCutoverPolicy(
        _ trial: CutoverRecord, holdBlocking: Bool, failures: inout [String], policyFailed: inout Bool,
    ) async -> Bool {
        var incomplete = holdBlocking ? await holdCutoverBlocking(failures: &failures)
            : await releaseCutoverAnchor(failures: &failures)
        // The empty anchor or the release is unproven: the enforcer kept (b) or its last load under the reference.
        policyFailed = incomplete
        incomplete = await cutoverStep(.deleteSecrets, failures: &failures) {
            // The trial leaves an armed profile armed, so its keys stay for the next automatic start (ADR-030 section 7).
            if await !self.armedRetains(trial.profileID) {
                try await self.secrets.deleteBundle(profileID: trial.profileID)
            }
            try self.journal.mutate(generation: nil) { $0.pendingSecretDeletions.remove(trial.profileID) }
        } || incomplete
        return incomplete
    }

    /// The final step while a resource of the trial is not proven removed: the blocking text, measured, under the reference.
    private func holdCutoverBlocking(failures: inout [String]) async -> Bool {
        await cutoverStep(.finalPolicy, failures: &failures) {
            try await self.ports.policy.apply(.disconnecting)
            // A doubt (another program's earlier rule, a filter that is off) changes what is claimed, never the text held here.
            if await self.policyDoubt(.disconnecting) != nil {
                try self.journal.mutate(generation: nil) { $0.pfPolicy = .disconnecting }
                return
            }
            if await self.ports.policy.verification() != .blocked {
                try await self.ports.policy.verifyEvaluation()
            }
            guard await self.ports.policy.verification() == .blocked else { throw DaemonFailure.pfVerification }
            try self.journal.mutate(generation: nil) { $0.pfPolicy = .disconnecting }
        }
    }

    /// The empty anchor, read back, then the reference release.
    private func releaseCutoverAnchor(failures: inout [String]) async -> Bool {
        let incomplete = await cutoverStep(.finalPolicy, failures: &failures) {
            // Journal failures must not prevent the empty anchor from being loaded.
            try await self.ports.policy.apply(.disconnected)
            guard await self.ports.policy.verification() == .unprotected else { throw DaemonFailure.pfVerification }
            try self.journal.mutate(generation: nil) { $0.pfPolicy = .disconnected }
        }
        return await cutoverStep(.releaseToken, failures: &failures) {
            if await self.ports.policy.verification() != .unprotected {
                try await self.ports.policy.apply(.disconnected)
            }
            if let token = self.journal.snapshot().pfToken {
                try await self.ports.policy.releaseToken(token)
            }
            guard await self.ports.policy.verification() == .unprotected else { throw DaemonFailure.pfVerification }
            try self.journal
                .mutate(generation: nil) { $0.pfToken = nil; $0.pfBootSession = nil; $0.pfTokenPID = nil; $0.pfEnableAttempted = nil }
            // M08-T19d: the NAT record the disconnect could not shrink after its release keeps the rollback pending (and its
            // mark), and the retry shrinks it.
            try await self.finishTeardownRecord()
        } || incomplete
    }

    private func rollbackCutoverResources(failures: inout [String]) async -> Bool {
        var incomplete = false
        let stillOwned = slotFence() // Blocking adapter calls run off the actor.
        for resource in journal.snapshot().resources {
            incomplete = await cutoverStep(.removeDNS, failures: &failures) {
                try await self.ports.dns.remove(generation: resource.generation)
            } || incomplete
            incomplete = await cutoverStep(.removeRoutes, failures: &failures) {
                try await self.ports.routes.removeRoutes(of: resource.generation)
            } || incomplete
            incomplete = await cutoverStep(.inspectReality, failures: &failures) {
                try await self.removeOwnedResources(resource, stillCurrent: stillOwned)
            } || incomplete
            if let identity = resource.identity {
                incomplete = await cutoverStep(.configureInterface, failures: &failures) {
                    try await self.offActor(.removeAddresses) {
                        try await OffActor.removeAddresses(self.ports.device, identity: identity, generation: resource.generation)
                    }
                    try stillOwned()
                } || incomplete
            }
        }
        return await retireCutoverEngines(failures: &failures) || incomplete
    }

    /// The trial's engines go down and leave the map, so nothing reasserts them; returns whether one failed to go down.
    private func retireCutoverEngines(failures: inout [String]) async -> Bool {
        var incomplete = false
        let retired = engines; engines = [:]
        for engine in retired.values {
            incomplete = await cutoverStep(.engineDown, failures: &failures) {
                do { try await engine.down() } catch EngineError.deviceClosed { /* Already down. */ }
            } || incomplete
            _ = await cutoverStep(.engineShutdown, failures: &failures) { await engine.shutdown() }
        }
        return incomplete
    }

    /// `retrying`: an incomplete rollback (any step: the record, the boot flag, DNS, routes, pf or the bundle) arms the
    /// periodic retry (M08-T19b, M08-T19c): until every step has completed, a tick runs the rollback again
    /// (`retryCutoverRollback`), so the admission barrier never stands without a timer. False: the uninstall owns the retry.
    private func finishCutoverRollback(reason: CutoverRollbackReason, failures: [String], incomplete: Bool, retrying: Bool) async {
        var failures = failures
        var incomplete = incomplete
        let pending = incomplete
        let recordedFailures = failures
        let teardown = pendingTeardown
        let recordFailed = await cutoverStep(.cutoverComplete, failures: &failures) {
            try self.journal.mutate(generation: nil) {
                $0.cutover?.state = .rolledBack(reason: reason); $0.cutover?.rollbackPending = pending
                $0.cutover?.awakeDeadlineSeconds = 0; $0.cutover?.awakeDeadlineAttoseconds = 0
                $0.cutover?.failures = recordedFailures
                if !pending {
                    $0.resources = []
                }
                // M08-T19c: the teardown mark goes only with the finished rollback, in the same write. M08-T19d: the
                // uninstall's rollback leaves the empty anchor, the NAT clean-up and the release to the uninstall's own
                // steps, so its mark stays until the uninstall's release (`uninstallReleaseReference`).
                $0.pendingTeardown = pending || !retrying ? teardown : nil
            }
            self.unjournalledTeardown = nil
        }
        incomplete = recordFailed || incomplete
        rotation.clearEndpoints()
        maintenanceState.retryAt = nil; startup.tickRetryAt = nil; maintenanceState.securePolicyPending = false; maintenanceState
            .stableActiveSince = nil
        if incomplete, retrying {
            scheduleMaintenanceRetry()
        }
        // Ordinary startup recovery deliberately blocks. A pending trial rollback must remain on its own abort path.
        needsRecovery = false; startup.reconciliationPending = false
        protectionFailureReason = nil
        snapshot.cutover = .rolledBack(reason: reason); snapshot.cutoverRollbackFailures = failures
        snapshot.phase = incomplete ? .failed(.backendUnavailable, blockedByPolicy: false, needsSecrets: false) : .idle
        snapshot.recoveryFailureReason = incomplete ? .reconciliationFailed : nil
        // As measured, and never protected: the trial's engine and routes are gone (M08-T19b R1).
        snapshot.protection = await measuredProtection()
        operationLog("cutover rollback end reason=\(reason.rawValue) \(incomplete ? "incomplete" : "complete")")
        publish()
        if !incomplete, retrying {
            scheduleOnDemand(.intentEnded) // The trial paused the armed rules; they decide again.
        }
    }

    /// Checkpoint and journal failures are recorded independently and never skip the effect. Each effect has one bounded retry.
    private func cutoverStep(_ step: DaemonStep, failures: inout [String], action: () async throws -> Void) async -> Bool {
        do { try await steps.before(step, generation: generation); try entry(step, .willApply, generation: generation, recovery: true) }
        catch { failures.append(step.rawValue + ":journal") }
        for attempt in 0 ... 1 {
            do {
                try await action()
                do { try entry(step, .didApply, generation: generation, recovery: true) }
                catch { failures.append(step.rawValue + ":journal") }
                return false
            } catch {
                failures.append(step.rawValue)
                if attempt == 1 {
                    return true
                }
            }
        }
        return true
    }
}
