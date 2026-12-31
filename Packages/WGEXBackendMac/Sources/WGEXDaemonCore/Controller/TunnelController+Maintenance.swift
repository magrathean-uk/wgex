// SPDX-License-Identifier: MIT
import Foundation
import Synchronization
import WGEXCore
import WGEXDaemonProtocol
import WGEXEngineInterface
import WGEXPolicy

extension TunnelController {
    /// Publication reads bookkeeping only; policy verification remains owned by the controller tick.
    package func publicationMeasurement(nextSequence: @Sendable () throws -> UInt64) throws -> StatusMeasurement {
        var status = snapshot
        status.activeProfileID = intended?.profileID
        status.operationInFlight = operation != nil
        status.measuredAt = clock.wallNow
        status.measuredAtContinuous = clock.continuousNow
        // One journal read serves every field of the measurement, so the policy, the token and the owner agree.
        let document = journal.snapshot()
        status.policyEnforcing = document.pfPolicy != .disconnected
        status.lockdownActive = settings.lockdown
        // What the applied filter blocks now, not the saved setting: the policy profile is read at connect, so a saved change
        // shows here only after the next start. Measured, not journalled: no policy applied, a sign-in window open (routes and
        // DNS withdrawn, web ports open), a failed verification or an unknown protection is not a kill switch in force.
        status.killSwitchActive = document.pfPolicy != .disconnected && policyBlocksTraffic && document.captiveWindow == nil
            && protectionFailureReason == nil && [ProtectionState.blocked, .protected].contains(snapshot.protection)
        status.logLinesTaken = diagnostics.logLinesTaken
        status.captiveWindowExtended = document.captiveWindow?.extended
        status.sequence = try nextSequence()
        let owner = intended?.ownerUID ?? document.protectionOwnerUID
        #if WGEX_LAB_BUILD
            var measurement = StatusMeasurement(
                status: status, ownerUID: owner, journalPolicy: JournalPolicyName(document.pfPolicy), ownerPFToken: document.pfToken,
            )
        #else
            var measurement = StatusMeasurement(status: status, ownerUID: owner, journalPolicy: JournalPolicyName(document.pfPolicy))
        #endif
        measurement.uninstall = reportedUninstall(document.uninstall)
        return measurement
    }

    package var endpointAddresses: [String] {
        Array(Set(rotation.candidates.values.flatMap { $0.map(\.stringRepresentation) })).sorted()
    }

    package var selectedEndpoints: [PublicKey: Endpoint] {
        var selected: [PublicKey: Endpoint] = [:]
        for peer in rotation.candidates.keys {
            selected[peer] = selectedEndpoint(of: peer)
        }
        return selected
    }

    /// The candidate one peer is on, without building the whole dictionary.
    package func selectedEndpoint(of peer: PublicKey) -> Endpoint? {
        guard let values = rotation.candidates[peer] else { return nil }
        let index = rotation.indices[peer] ?? 0
        return values.indices.contains(index) ? values[index] : nil
    }

    package func performResolve(
        _ profile: TunnelProfile, generation: Generation, allowLastGoodOnFailure: Bool = true,
    ) async throws -> [PublicKey: [Endpoint]] {
        var result: [PublicKey: [Endpoint]] = [:]
        snapshot.protectionNote = nil
        rotation.awaitingIPv6 = false
        for peer in profile.peers {
            guard let endpoint = peer.endpoint else { continue }
            let answer: UnderlayAnswer = if let literal = try? IPAddressRange(endpoint.host), !endpoint.host.contains("/") {
                UnderlayAnswer(addresses: [literal.address])
            } else {
                try await lookUp(endpoint.host, generation: generation, allowLastGoodOnFailure: allowLastGoodOnFailure)
            }
            let reachable = try reachableEndpoints(answer)
            guard !reachable.isEmpty else { continue }
            result[peer.publicKey] = try reachable.map {
                guard let literal = try? IPAddressRange($0), !$0.contains("/") else { throw DaemonFailure.portNoAnswer }
                return try Endpoint(validatingHost: literal.address, port: endpoint.port)
            }
        }
        rotation.awaitingIPv6 = rotation.awaitingIPv6 && result.isEmpty
        guard !result.isEmpty || profile.peers.allSatisfy({ $0.endpoint == nil }) else { throw DaemonFailure.portNoAnswer }
        try check(generation)
        for peer in profile.peers {
            rotation.hosts[peer.publicKey] = peer.endpoint?.host
        }
        return result
    }

    /// The addresses of a server name, the ones that worked last first. When the lookup failed, or failed for a family this
    /// network can use, the last known good addresses fill the gap.
    private func lookUp(_ host: String, generation: Generation, allowLastGoodOnFailure: Bool) async throws -> UnderlayAnswer {
        let cached = UnderlayResolver.validLiterals(journal.snapshot().lastGoodAddresses[host] ?? [])
        var answer: UnderlayAnswer
        do {
            answer = try await ports.resolver.answer(host: host, underlay: underlay)
            try check(generation)
            let fresh = answer.addresses
            let preferred = cached.filter { fresh.contains($0) }
            answer.addresses = preferred + Self.orderCandidates(fresh, prefersIPv6: underlay.ipv6DefaultRouteAvailable)
                .filter { !preferred.contains($0) }
            if !answer.complete, allowLastGoodOnFailure {
                answer.addresses += cached.filter { !fresh.contains($0) }
            }
        } catch {
            try check(generation)
            guard allowLastGoodOnFailure, !cached.isEmpty else { throw error }
            // What worked before says nothing about the addresses this lookup would have found.
            answer = UnderlayAnswer(addresses: cached, complete: false)
        }
        guard !answer.addresses.isEmpty else { throw DaemonFailure.portNoAnswer }
        return answer
    }

    /// The addresses this network can reach, in the order given. Only a complete answer proves that a server has IPv6 alone.
    private func reachableEndpoints(_ answer: UnderlayAnswer) throws -> [String] {
        let reachable = answer.addresses.filter { underlay.ipv6DefaultRouteAvailable || !$0.contains(":") }
        if reachable.isEmpty, !answer.addresses.isEmpty {
            guard answer.complete else { throw DaemonFailure.portNoAnswer }
            snapshot.protectionNote = .ipv6Unavailable
            rotation.awaitingIPv6 = true
        }
        return reachable
    }

    /// RFC 8305 family interleaving, preserving resolver order within each family and preferring IPv6 only on an IPv6 underlay.
    package static func orderCandidates(_ addresses: [String], prefersIPv6: Bool) -> [String] {
        UnderlayResolver.order(addresses, prefersIPv6: prefersIPv6)
    }

    public func pathChanged(_ underlay: UnderlaySnapshot, satisfied: Bool) async throws {
        try await requireSecureInstall()
        let epoch = generation
        do { try await maintenance { controller, _ in try await controller.performPathChanged(underlay, satisfied: satisfied) } }
        catch { await consumeEngineFailure(error, generation: epoch); throw error }
    }

    private func performPathChanged(_ underlay: UnderlaySnapshot, satisfied: Bool) async throws {
        let addressChanged = (self.underlay.v4 == nil) != (underlay.v4 == nil)
        self.underlay = underlay
        appliedPathSatisfied = satisfied
        let evaluation = health.updatePath(satisfied ? .satisfied : .unsatisfied)
        snapshot.health.level = healthLevel(evaluation)
        forgetSilentPeers(evaluation.requests)
        snapshot.record(TunnelEvent(date: clock.wallNow, kind: .pathChanged, generation: generation)); publish()
        // The DHCP pass depends on whether there is an IPv4 address. Without an engine nothing below loads the rules again.
        let policy = journal.snapshot().pfPolicy
        if addressChanged, engines[generation] == nil, policy != .disconnected, journal.snapshot().captiveWindow == nil {
            try await applyGated(policy, generation: generation)
        }
        guard satisfied else {
            // Whoever opens a sign-in window often joins the network it is for afterwards: a lost path does not end it.
            if signInWindowOpen {
                rotation.refreshPending = engines[generation] != nil
                try await renewCaptivePolicy(generation: generation)
                return
            }
            if intended != nil {
                throw DaemonFailure.controllerOperationFailed
            }
            return
        }
        guard let engine = engines[generation] else {
            try await renewCaptivePolicy(generation: generation)
            return
        }
        // Whatever step fails below, a maintenance retry still owes this network its endpoints; the close of a sign-in window
        // looks them up otherwise.
        rotation.refreshPending = true
        try await engine.bumpSockets(v4: underlay.socketV4, v6: underlay.socketV6)
        if let intended, let identity = resource(generation).identity {
            let registration = try await registry.profile(intended.profileID, connectionUID: intended.ownerUID)
            try await configureChangedUnderlay(registration.profile, identity: identity)
            if journal.snapshot().captiveWindow == nil {
                try await ports.routes.install(resource(generation).routes, generation: generation)
            }
        }
        // Captive windows must retain withdrawn routes and DNS throughout path changes; only their rules follow the network.
        guard journal.snapshot().captiveWindow == nil else {
            try await renewCaptivePolicy(generation: generation)
            return
        }
        try await performRefreshEndpoints(generation: generation)
    }
}

public extension TunnelController {
    /// A daemon bookkeeping tick, independent of UI statistics subscriptions. It never resolves successful peers on a timer.
    /// It publishes changes only: the dispatcher's own timer reports the status at rest.
    func tick() async throws {
        guard !uninstallFenced else { return } // Inert during and after an uninstall (M05-T07).
        try await requireSecureInstallOnTick()
        if needsRecovery || startup.reconciliationPending {
            try await retryStartupOnTick()
            return
        }
        guard operation == nil else { return }
        if let due = maintenanceState.retryAt {
            if clock.now >= due {
                _ = try await retryMaintenanceIfDue()
            } else {
                try await maintenance { controller, _ in
                    if await controller.liveness.shouldVerify(
                        trigger: .periodic,
                        enforcing: controller.journal.snapshot().pfPolicy != .disconnected,
                        now: controller.clock.now,
                    ) {
                        try await controller.verifyPolicy(refresh: true)
                    }
                }
            }
            return
        }
        if let captive = journal.snapshot().captiveWindow {
            if CaptiveWindowModel.isExpired(captive, continuous: clock.now) {
                try await closeCaptiveWindow()
            } else {
                try await maintenance { controller, _ in try await controller.verifyPolicy(refresh: true) }
            }
            return
        }
        let epoch = generation
        do { try await maintenance { controller, _ in try await controller.performTick() } }
        catch { await consumeEngineFailure(error, generation: epoch); throw error }
    }
}

extension TunnelController {
    package func performTick() async throws {
        let epoch = generation
        let before = snapshot
        try await verifyPeriodically(epoch: epoch)
        guard let engine = engines[generation] else {
            publishIfChanged(from: before)
            return
        }
        snapshot.health.level = healthLevel(health.evaluate())
        try await checkPeerLost(epoch: epoch)
        publishIfChanged(from: before)
        // Excluded names resolve through the tunnel's DNS only once the tunnel is active, and again when due.
        try await refreshTunnelExclusions(generation: epoch)
        try await rotateOverduePeers(engine: engine, epoch: epoch)
    }

    /// Periodic verification runs on the liveness cadence; a connected engine also gets the full verifier.
    private func verifyPeriodically(epoch: Generation) async throws {
        guard await liveness.shouldVerify(
            trigger: .periodic, enforcing: journal.snapshot().pfPolicy != .disconnected, now: clock.now,
        ) else { return }
        try await verifyPolicy(refresh: true)
        if let engine = engines[epoch], resource(epoch).identity != nil, journal.snapshot().captiveWindow == nil {
            // The kernel drops the local route with the link: put it back before its absence reads as a lost route.
            if resource(epoch).canaryRoute?.localRoute != nil {
                try await reconcileLocalRoute(generation: epoch)
            }
            try await verifyOffActor(ProtectionExpectation(
                resources: resource(epoch), policy: journal.snapshot().pfPolicy, engine: engine, periodic: true,
            ))
            try check(epoch)
        }
    }

    private func publishIfChanged(from previous: TunnelStatus) {
        if !snapshot.hasSameState(as: previous) {
            publish()
        }
    }
}

package extension TunnelController {
    /// Caller cancellation never completes this wait or relinquishes the serial slot.
    func boundedResult(_ task: Task<Void, any Error>) async throws {
        let id = operationID
        let result: Result<Void, any Error> = await withCheckedContinuation { continuation in
            let completion = ControllerCompletion(continuation)
            let deadline = Task { [weak self, operationClock] in
                do {
                    try await operationClock.sleep(for: .seconds(60)); try Task.checkCancellation()
                    guard let waiter = completion.take() else { return }
                    // Once the deadline wins, only this task owns expiry and the continuation.
                    (operationClock as? any DaemonDeadlineObserving)?.deadlineClaimed()
                    let expired = await self?.operationExpired(id: id) ?? true
                    // A stage that handed its slot over inside its own turn has ended its work: its deadline is no expiry, and
                    // the stage's own result (its task returns at once) is what the waiter receives (M1-29 R1).
                    if !expired, await self?.deadlineFollowedHandOver(of: id) == true {
                        await waiter.resume(returning: task.result)
                        return
                    }
                    waiter.resume(returning: .failure(DaemonFailure.controllerOperationFailed))
                } catch { /* The completed operation cancels its own deadline. */ }
            }
            Task {
                let result = await task.result
                guard let waiter = completion.take() else { return }
                deadline.cancel(); waiter.resume(returning: result)
            }
        }
        try result.get()
    }

    /// The watchdog's only publication. pf holds, or is reloaded with, the blocking policy first; protection is claimed
    /// `blocked` only when the policy port measured it (as `publishStartFailure` does), never from the expiry alone. The
    /// abandoned generation's utun and addresses stay journalled: `needsRecovery` makes the next reconciliation inspect and
    /// remove them before any new start. An engine whose creation was still in flight is shut down when that stale call
    /// returns (`startEngine`). An engine abandoned after it was created stays up, with its utun, routes and DNS key,
    /// behind the pf `.error` the expiry loads, until the next `reconcileStartupResources` shuts every engine down; that
    /// reconciliation now runs behind the 5/15/60 s backoff. Returns whether it ended the operation: false when `id` is no
    /// longer the serial slot (the stage handed over, or a control replaced it), in which case nothing changed.
    @discardableResult
    func operationExpired(id: UUID) async -> Bool {
        guard operation != nil, operationID == id else { return false }
        operationLog("operation expired, last step=\(lastStep?.rawValue ?? "none")")
        // A stop marks its teardown when it begins (M08-T19c); one that expired before it began (still waiting for the
        // operation it replaced) is marked here, so the expiry below holds its blocking text too.
        if let stoppingProfile, stoppingProfile.generation == generation {
            markTeardownPending(stoppingProfile.id)
        }
        needsRecovery = true
        abandonedGenerations.insert(generation)
        abandonedGenerations.formUnion(journal.snapshot().resources.map(\.generation))
        operation?.cancel(); operation = nil
        // The abandoned stage's reserved boot start dies with it; the slot and the reservation are cleared together.
        startup.bootStart = nil
        cancelBackgroundWork()
        startup.expiredControlID = startup.controlID
        startup.controlID = UUID()
        snapshot.recoveryFailureReason = .reconciliationFailed
        // A stop that expires with its teardown pending (DNS removal outstanding) holds its blocking text (M08-T19b R1).
        let blocking = intended != nil || settings.lockdown || teardownGateHeld
        // Every fence above is already in place, so this read can suspend safely. Protection is claimed `blocked` from a
        // measurement only: the interim status never says `unknown` while pf measures blocked, and never says `blocked`
        // when it does not.
        let expired = generation
        var measuredProtection = ProtectionState.unknown
        if blocking {
            measuredProtection = await measuredBlockingProtection()
        }
        guard expired == generation else { return true }
        transition(
            .failed(.backendUnavailable, blockedByPolicy: measuredProtection == .blocked, needsSecrets: false),
            protection: measuredProtection, measured: true,
        )
        var emergencyGeneration = generation
        do {
            let epoch = try reserve(intent: intended)
            emergencyGeneration = epoch
            try withdrawCaptiveException()
            snapshot.recoveryFailureReason = .reconciliationFailed
            try await applyGated(failurePolicy, generation: epoch)
            guard epoch == generation else { return true }
            measuredProtection = .unknown
            if blocking {
                measuredProtection = await measuredBlockingProtection()
            }
        } catch { measuredProtection = .unknown /* Unknown is retained even if the emergency policy cannot be loaded. */ }
        guard emergencyGeneration == generation else { return true }
        transition(
            .failed(.backendUnavailable, blockedByPolicy: measuredProtection == .blocked, needsSecrets: false),
            protection: measuredProtection, measured: true,
        )
        return true
    }

    /// Whether `id` was the slot of a stage that has since handed its work over (the boot start's task took the slot inside
    /// the stage's own turn). Says so once, in fixed words, so a run can tell this from an expiry.
    func deadlineFollowedHandOver(of id: UUID) -> Bool {
        guard startup.handedOver?.stage1Slot == id else { return false }
        operationLog("startup stage deadline fired after its hand-over; not an expiry")
        return true
    }

    func maintenanceFailed(generation epoch: Generation, reason: RecoveryFailureReason = .reconciliationFailed) async {
        scheduleMaintenanceRetry()
        let note = snapshot.protectionNote ?? .verificationFailed
        do {
            try withdrawCaptiveException()
            // Through the teardown gate (M08-T19b R1): a pending stop or rollback keeps its blocking text.
            let policy = try await applyGated(failurePolicy, generation: epoch)
            guard epoch == generation else { return }
            snapshot.recoveryFailureReason = reason
            snapshot.protectionNote = note
            // One source for the word and for `blockedByPolicy`: the loaded text really blocks (S2).
            let loadedBlocks = await ports.policy.blocksTraffic()
            let blocks = policy != .disconnected && loadedBlocks
            transition(
                .failed(.backendUnavailable, blockedByPolicy: blocks, needsSecrets: false),
                protection: blocks ? .blocked : .unprotected, measured: true,
            )
        } catch {
            guard epoch == generation else { return }
            snapshot.recoveryFailureReason = .blockingPolicyFailed
            transition(.failed(.backendUnavailable, blockedByPolicy: false, needsSecrets: false), protection: .unknown)
        }
    }

    func scheduleMaintenanceRetry() {
        resetMaintenanceBackoffIfStable()
        maintenanceState.stableActiveSince = nil
        let delay = [5, 15, 60][min(maintenanceState.retryAttempt, 2)]
        maintenanceState.retryAttempt = min(maintenanceState.retryAttempt + 1, 3)
        maintenanceState.retryAt = clock.now + .seconds(delay)
    }

    func retryStartupOnTick() async throws {
        guard operation == nil else { return }
        if let due = startup.tickRetryAt, clock.now < due {
            try await verifyRecoveryProtection()
            return
        }
        try await reconcileAtStartup()
    }

    func requestStartupRetry() {
        guard let retry = startup.retry else { return }
        Task { await retry() }
    }
}

/// The continuation has exactly one owner, even when completion and deadline race.
package final class ControllerCompletion<Value: Sendable>: Sendable {
    private let continuation: Mutex<CheckedContinuation<Result<Value, any Error>, Never>?>
    package init(_ continuation: CheckedContinuation<Result<Value, any Error>, Never>) {
        self.continuation = Mutex(continuation)
    }

    package func take() -> CheckedContinuation<Result<Value, any Error>, Never>? {
        continuation.withLock { value in
            let result = value; value = nil; return result
        }
    }
}

/// Watchdog time excludes system sleep; captive expiry deliberately retains the continuous clock.
package struct SuspendingDaemonClock: DaemonClock {
    private let origin = SuspendingClock.now
    package var now: Duration {
        origin.duration(to: SuspendingClock.now)
    }

    package var wallNow: Date {
        Date()
    }

    package func sleep(for duration: Duration) async throws {
        try await SuspendingClock().sleep(for: duration)
    }
}

package extension TunnelController {
    /// The entire peer list shares twelve seconds of awake time, leaving time to roll back before the 30 s client deadline.
    func resolve(
        _ profile: TunnelProfile, generation: Generation, allowLastGoodOnFailure: Bool = true,
    ) async throws -> [PublicKey: [Endpoint]] {
        let task = Task { try await performResolve(profile, generation: generation, allowLastGoodOnFailure: allowLastGoodOnFailure) }
        let result = await boundedLookup(task, seconds: 12)
        do { return try result.get() }
        catch {
            if generation == self.generation, !(error is CancellationError) {
                snapshot.recoveryFailureReason = .resolverUnavailable
            }
            throw error
        }
    }

    /// Waits for a name lookup no longer than `seconds` of awake time, and no longer than its caller: a stop that cancels the
    /// start or refresh behind the lookup goes on at once, although the resolver itself ignores cancellation. Its late answer
    /// is refused by the generation check, as it is after the deadline.
    func boundedLookup<Value: Sendable>(_ task: Task<Value, any Error>, seconds: Int) async -> Result<Value, any Error> {
        let wait = LookupWait<Value>()
        let deadline = Task { [operationClock] in
            do { try await operationClock.sleep(for: .seconds(seconds)) } catch { return }
            if !Task.isCancelled, wait.finish(.failure(DaemonFailure.portTimedOut)) {
                task.cancel()
            }
        }
        Task { await wait.finish(task.result) }
        let result = await withTaskCancellationHandler {
            await wait.result()
        } onCancel: {
            if wait.finish(.failure(CancellationError())) {
                task.cancel()
            }
        }
        deadline.cancel()
        return result
    }
}

/// One lookup's outcome, whichever comes first: its answer, its deadline or its caller's cancellation. The first result wins,
/// also when it arrives before anyone waits.
package final class LookupWait<Value: Sendable>: Sendable {
    private struct State {
        var outcome: Result<Value, any Error>?
        var waiter: CheckedContinuation<Result<Value, any Error>, Never>?
    }

    private let state = Mutex(State())
    package init() {}

    /// Returns whether this result was the first one.
    @discardableResult
    package func finish(_ outcome: Result<Value, any Error>) -> Bool {
        let (first, waiter) = state.withLock { state -> (Bool, CheckedContinuation<Result<Value, any Error>, Never>?) in
            guard state.outcome == nil else { return (false, nil) }
            state.outcome = outcome
            defer { state.waiter = nil }
            return (true, state.waiter)
        }
        waiter?.resume(returning: outcome)
        return first
    }

    package func result() async -> Result<Value, any Error> {
        await withCheckedContinuation { continuation in
            let ready = state.withLock { state -> Result<Value, any Error>? in
                if state.outcome == nil {
                    state.waiter = continuation
                }
                return state.outcome
            }
            if let ready {
                continuation.resume(returning: ready)
            }
        }
    }
}
