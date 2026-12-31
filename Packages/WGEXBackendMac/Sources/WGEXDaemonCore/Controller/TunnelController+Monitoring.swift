// SPDX-License-Identifier: MIT
import Foundation
import Synchronization
import WGEXCore
import WGEXDaemonProtocol
import WGEXEngineInterface
import WGEXPolicy

public extension TunnelController {
    /// Notification adapters wait for an in-flight lifecycle transaction, then enter the same serial slot.
    func networkChanged(trigger: ProtectionTrigger, underlay event: UnderlayEvent? = nil) async throws {
        guard !uninstallFenced else { // Inert during and after an uninstall (M05-T07); the event is kept (M05-T16).
            recordFencedUnderlay(event); return
        }
        // A path change is an on-demand input from its receipt: no decision taken before it reaches the lifecycle.
        if event != nil {
            onDemandInputReceived()
        }
        defer {
            if event != nil {
                onDemandInputApplied(.inputSettled)
            }
        }
        try await requireSecureInstall()
        if let event, try await applyUnderlay(event, trigger: trigger) {
            return
        }
        guard await liveness.shouldVerify(
            trigger: trigger, enforcing: journal.snapshot().pfPolicy != .disconnected, now: clock.now,
        ) else { return }
        await drainLifecycle()
        if maintenanceState.retryAt != nil {
            return
        }
        try await maintenance { controller, epoch in
            try await controller.verifyPolicy(refresh: true)
            guard controller.journal.snapshot().captiveWindow == nil,
                  let engine = controller.engines[epoch], controller.resource(epoch).identity != nil else { return }
            try await controller.revisitLocalNetworkRoutes(generation: epoch)
            let resources = controller.resource(epoch)
            // Install is ownership-checked and idempotent; foreign replacement is a failure, never a takeover.
            try await controller.ports.routes.install(resources.routes, generation: epoch)
            try controller.check(epoch)
            if let dns = resources.dns {
                do { try await controller.ports.dns.verify(resources) }
                catch { try await controller.ports.dns.apply(dns, generation: epoch) }
            }
            // Last: the install does not say that the system refused the local route, and the check needs every recorded one.
            try await controller.reconcileLocalRoute(generation: epoch)
            try await controller.verifyOffActor(ProtectionExpectation(
                resources: controller.resource(epoch), policy: controller.journal.snapshot().pfPolicy, engine: engine,
            ))
            try controller.check(epoch)
            if case .active = controller.snapshot.phase {
                controller.transition(.active(epoch), protection: .protected)
            }
        }
    }

    private func applyUnderlay(_ event: UnderlayEvent, trigger: ProtectionTrigger) async throws -> Bool {
        await drainLifecycle()
        let restored = restoresUnderlay(event)
        underlayMTU = event.mtu
        if restored, let due = maintenanceState.retryAt {
            maintenanceState.retryAttempt = 0; maintenanceState.retryAt = min(due, clock.now)
        }
        // The list of interface addresses alone is no path change (an IPv6 temporary address comes and goes): it is recorded for
        // the kill by source and nothing else runs, so excluded connections are not reset by a rule set reload.
        guard !event.snapshot.samePath(as: underlay) || event.mtu != appliedUnderlayMTU || event.satisfied != appliedPathSatisfied else {
            underlay = event.snapshot
            return false
        }
        // The addresses and the IPv6 router matter only to the port translation (M08-T19 R1, M08-T20): without listed
        // ports a change of only these is recorded and nothing else runs, as before they joined the snapshot. Recording
        // it keeps the ledger's comparison true for a later start with listed ports (R2 rule 4). M08-T19d: the observation
        // is deduplicated there, as the monitor drops an unchanged snapshot, so it never reaches the PF, route and DNS
        // checks; a route notification batched with it still verifies, as it would with the same snapshot, and so does the
        // monitor's retry after a failed read, whose recovery would otherwise publish the cached protection unverified.
        if policyExclusionPorts.isEmpty, event.snapshot.replacingTranslationTargets(from: underlay) == underlay,
           event.mtu == appliedUnderlayMTU, event.satisfied == appliedPathSatisfied
        {
            underlay = event.snapshot
            return trigger != .route && protectionFailureReason != Self.monitorFailureMessage
        }
        appliedUnderlayMTU = event.mtu; appliedPathSatisfied = event.satisfied
        defer { scheduleOnDemand(.underlay) }
        try await pathChanged(event.snapshot, satisfied: event.satisfied)
        if restored {
            _ = try await retryMaintenanceIfDue()
        }
        return true
    }

    /// Applies power observations on the serial consumer and skips superseded observations at entry.
    func powerChanged(_ event: PowerEvent, isCurrent: @escaping @Sendable () -> Bool = { true }) async throws {
        guard !uninstallFenced else { return }
        guard event != .sleep else {
            var ignored = false
            return try await applyPower(event, isCurrent: isCurrent, woke: &ignored)
        }
        // Wake is an on-demand input from its receipt; it invalidates only once it is current.
        onDemandInputReceived()
        var woke = false
        defer { onDemandInputApplied(woke ? .wake : .inputSettled) }
        try await applyPower(event, isCurrent: isCurrent, woke: &woke)
    }

    private func applyPower(_ event: PowerEvent, isCurrent: @escaping @Sendable () -> Bool, woke: inout Bool) async throws {
        let receivedAt = clock.now
        let wallReceivedAt = clock.wallNow
        try await requireSecureInstall()
        await drainLifecycle()
        guard isCurrent() else { return }
        if event == .sleep {
            powerModel.sleep(at: receivedAt); return
        }
        woke = true
        if let window = journal.snapshot().captiveWindow, CaptiveWindowModel.isExpired(window, continuous: clock.now) {
            try await closeCaptiveWindow()
        }
        let decision = powerModel.wake(at: receivedAt, wallNow: wallReceivedAt, lastHandshake: snapshot.health.lastHandshake)
        try await maintenance { controller, epoch in
            guard isCurrent() else { return }
            guard let engine = controller.engines[epoch] else {
                if controller.journal.snapshot().pfPolicy != .disconnected {
                    try await controller.verifyPolicy(refresh: true)
                }
                return
            }
            try await engine.bumpSockets(v4: controller.underlay.socketV4, v6: controller.underlay.socketV6)
            if decision.forceHandshake {
                controller.doubtEveryPeer()
                try await engine.forceHandshake()
                if controller.journal.snapshot().captiveWindow == nil {
                    try await controller.applyPolicy(.connecting(
                        resolvers: controller.underlay.resolvers,
                        endpoints: controller.endpointAddresses,
                    ), generation: epoch)
                    controller.transition(.reasserting(epoch, reason: .wake), protection: .blocked)
                }
            }
            try await controller.verifyPolicy(refresh: true)
            if controller.journal.snapshot().captiveWindow == nil {
                let resources = controller.resource(epoch)
                try await controller.ports.routes.install(resources.routes, generation: epoch)
                if let dns = resources.dns {
                    try await controller.ports.dns.apply(dns, generation: epoch)
                }
                try await controller.reconcileLocalRoute(generation: epoch)
                try await controller.verifyOffActor(ProtectionExpectation(
                    resources: controller.resource(epoch), policy: controller.journal.snapshot().pfPolicy, engine: engine,
                ))
            }
        }
    }

    /// Commits a console observation only after its decision and durable logout reservation succeed.
    func consoleUserChanged(_ uid: UInt32?, isCurrent: @escaping @Sendable () -> Bool = { true }) async throws {
        guard isCurrent(), !uninstallFenced else { return }
        onDemandInputReceived()
        defer { onDemandInputApplied(.consoleChanged) }
        consoleObservationRevision &+= 1
        let revision = consoleObservationRevision
        try await requireSecureInstall()
        await drainLifecycle()
        guard isCurrent(), revision == consoleObservationRevision else { return }
        var next = LoginSessionMonitorModel(consoleUID: uid == 0 ? nil : uid)
        guard let intent = intended else { loginModel = next; consoleSnapshotReceived = true; return }
        if !consoleWasOwned(by: intent.ownerUID) {
            loginModel = next; consoleSnapshotReceived = true; return
        }
        guard !needsRecovery else { throw DaemonFailure.controllerRecoveryRequired }
        let record = try await registry.registrationForStart(intent.profileID, connectionUID: intent.ownerUID)
        // This is the last await before reserving teardown. New receipt and direct controller calls both fence it.
        guard isCurrent(), revision == consoleObservationRevision, intended == intent else { return }
        guard operation == nil else { throw DaemonFailure.controllerOperationFailed }
        let boot = record.startBeforeLoginOverride ?? record.registration.profile.macOptions.startBeforeLogin
        guard next.receive(uid, ownerUID: intent.ownerUID, startBeforeLogin: boot) else {
            loginModel = next; consoleSnapshotReceived = true; return
        }
        let allocated = try reserve(intent: intent)
        try journal.mutate(generation: allocated) { $0.loginSuspended = true }
        loginModel = next; consoleSnapshotReceived = true
        // Keep durable intent and secrets; logout without lockdown deliberately leaves traffic unprotected (ADR-026).
        intended = nil
        cancelBackgroundWork()
        let task = Task { [self] in
            try await performStop(profileID: intent.profileID, reason: .logout, explicit: false, generation: allocated)
        }
        operation = task
        try await awaitOperation(task, generation: allocated)
    }

    private func consoleWasOwned(by uid: UInt32) -> Bool {
        consoleSnapshotReceived && loginModel.consoleUID == uid
    }

    package func restoresUnderlay(_ event: UnderlayEvent, previous: UnderlayEvent? = nil) -> Bool {
        UnderlayRestoration.isRestored(
            event, previous: previous ?? UnderlayEvent(snapshot: underlay, satisfied: appliedPathSatisfied),
            awaitingIPv6: rotation.awaitingIPv6,
        )
    }

    package func drainLifecycle() async {
        while let operation {
            let slot = operationID
            try? await boundedResult(operation)
            if operationID == slot {
                self.operation = nil
            }
        }
    }

    /// Clears only the monitor-owned failure after a successful read and reconciliation.
    func monitoringRecovered() async {
        guard protectionFailureReason == Self.monitorFailureMessage else { return }
        protectionFailureReason = nil
        snapshot.protection = await measuredProtection()
        publish()
    }

    private static var monitorFailureMessage: String {
        "WGEX cannot verify network changes. Restart WGEX."
    }

    func monitoringFailed() {
        protectionFailureReason = Self.monitorFailureMessage
        snapshot.protection = .unknown; publish()
    }
}

extension TunnelController {
    /// Engine events drive health; engine log lines go only to the redacting diagnostics ring of `profileID` (the Mac log
    /// view's tunnel log). Both loops end with the engine's streams or when `eventTask` is cancelled.
    package func observeEvents(_ engine: any EngineControlling, generation: Generation, profileID: UUID? = nil) {
        let diagnostics = diagnostics
        eventTask = Task { [weak self] in
            await withDiscardingTaskGroup { group in
                group.addTask {
                    // The engine logs one error per batch it cannot send: equal lines would push everything else out.
                    var repeats = LogLineCoalescer()
                    for await line in await engine.logs {
                        guard !Task.isCancelled else { break }
                        if let text = repeats.admit(line.message, at: line.date.timeIntervalSinceReferenceDate) {
                            diagnostics.recordEngine(text, date: line.date, profileID: profileID)
                        }
                    }
                    for owed in repeats.drain() {
                        diagnostics.recordEngine(owed, date: Date(), profileID: profileID)
                    }
                }
                for await event in await engine.events {
                    guard !Task.isCancelled else { break }
                    await self?.consume(event, generation: generation)
                }
                group.cancelAll()
            }
        }
    }

    /// Also serves as the deterministic host seam for engine callback delivery.
    public func consume(_ event: EngineEvent, generation: Generation) async {
        guard generation == self.generation, engines[generation] != nil else { return }
        if case let .engine(lifecycle) = event {
            await consumeLifecycle(lifecycle, generation: generation)
            return
        }
        pendingEvents.append((event, generation)); pendingEvents = Array(pendingEvents.suffix(32))
        await deliverPendingEvents()
    }

    /// The one way an event leaves the queue: oldest first, one at a time, while no operation runs, so that a later arrival
    /// never overtakes an earlier one. Events of a replaced tunnel are dropped.
    package func deliverPendingEvents() async {
        while operation == nil, !pendingEvents.isEmpty {
            let (event, epoch) = pendingEvents.removeFirst()
            guard epoch == generation, engines[epoch] != nil else { continue }
            await deliver(event, generation: epoch)
        }
    }

    private func deliver(_ event: EngineEvent, generation: Generation) async {
        let (evaluation, kind) = evaluate(event)
        if case let .handshakeCompleted(peer, _) = event {
            powerModel.handshakeCompleted()
            recordLastGood(peer, generation: generation)
            armAwaitedLockdown(generation: generation)
        }
        snapshot.health = TunnelHealth(level: healthLevel(evaluation), lastHandshake: evaluation.lastHandshake, rxRate: 0, txRate: 0)
        if let kind {
            snapshot.record(TunnelEvent(date: clock.wallNow, kind: kind, generation: generation))
        }
        if !evaluation.requests.isEmpty {
            await askSilentPeers(evaluation.requests, generation: generation)
            armPeerLossCheck(generation: generation)
        }
        try? await restoreAfterHandshake(generation)
        guard generation == self.generation else { return }
        publish()
    }

    /// The address a server just answered at is tried first next time.
    private func recordLastGood(_ peer: PublicKey, generation: Generation) {
        guard let host = rotation.hosts[peer], (try? IPAddressRange(host)) == nil, let endpoint = selectedEndpoint(of: peer) else { return }
        try? journal.mutate(generation: generation) { document in
            document.lastGoodAddresses[host] = Array(([endpoint.host] + (document.lastGoodAddresses[host] ?? [])
                    .filter { $0 != endpoint.host }).prefix(32))
        }
    }

    /// Asks for the handshakes the health evaluation wants: only with the peer that fell silent, so that the sessions of the
    /// servers that answer go on.
    private func askSilentPeers(_ requests: [HealthEvaluation.Request], generation: Generation) async {
        for request in requests {
            do {
                switch request {
                case .forceHandshake: try await engines[generation]?.forceHandshake()
                case let .forceHandshakeWith(peer): try await engines[generation]?.forceHandshake(with: peer)
                }
            } catch { await consumeEngineFailure(error, generation: generation) }
        }
    }

    /// Until a server has answered, a tunnel that asked one is neither healthy nor idle, and silence is nothing new: it waits,
    /// and the status says so. A tunnel whose peers all dial in has asked nobody.
    package func healthLevel(_ evaluation: HealthEvaluation) -> TunnelHealth.Level {
        guard evaluation.lastHandshake == nil, !rotation.candidates.isEmpty else { return evaluation.level }
        switch evaluation.level {
        case .healthy, .idle, .degraded, .unresponsive: return .degraded(reason: TunnelHealth.awaitingFirstHandshake)
        case .offline: return .offline
        }
    }

    /// The first txWithoutRx window is not proof of a dead peer: a healthy idle tunnel with PersistentKeepalive (or a socket
    /// bump after wake) sends keepalives the peer never answers, so tx grows without rx. The forced handshake is already on
    /// its way. Its retransmission leaves at RekeyTimeout (5 s) plus up to 334 ms of jitter, so `peerLossGrace` is
    /// RekeyTimeout + 2 s: a peer that answers the first retransmission wins the race against the check. The check runs at
    /// its due time (a task on the controller clock); the 5 s main-loop tick is only the backstop.
    ///
    /// Bounds (1 s engine sampling): with traffic or failing sends the first window opens 15 s after the last reply and the
    /// peer is declared lost 7 s later unless a handshake completes, about 22 to 23 s in all; idle with PersistentKeepalive k
    /// about k + 22 s; idle without keepalive at the next traffic. Failing sends never open the window early.
    ///
    /// While another server answers nothing is armed: the silent one is tried at its other addresses (`rotateOverduePeers`)
    /// and the tunnel stays as it is.
    private func armPeerLossCheck(generation: Generation) {
        guard generation == self.generation, case .active = snapshot.phase, !rotation.answered,
              rotation.peerLossCheckAt == nil else { return }
        rotation.peerLossCheckAt = clock.now + Self.peerLossGrace
        rotation.peerLossTask?.cancel()
        rotation.peerLossTask = Task { [weak self, clock] in
            do { try await clock.sleep(for: Self.peerLossGrace) } catch { return }
            await self?.peerLossCheckDue()
        }
    }

    /// RekeyTimeout (5 s) plus 2 s: see `armPeerLossCheck`.
    package static let peerLossGrace = Duration.seconds(7)

    private func peerLossCheckDue() async {
        rotation.peerLossTask = nil
        try? await tick()
    }

    /// Runs inside `maintenance` (from `performTick`). A silent peer leaves `rotation.handshakePeers` when its window opens
    /// (see `evaluate`) and returns with its next handshake, so no answer means no handshake since the last peer left. The
    /// peers that were silent before it are looked for again with it, at once and not at the end of their longer back-off.
    package func checkPeerLost(epoch: Generation) async throws {
        guard let due = rotation.peerLossCheckAt, clock.now >= due else { return }
        rotation.peerLossCheckAt = nil
        guard !rotation.answered, case .active = snapshot.phase, engines[epoch] != nil else { return }
        stopLookingForPeers()
        try await applyPolicy(.connecting(resolvers: underlay.resolvers, endpoints: endpointAddresses), generation: epoch)
        transition(.reasserting(epoch, reason: .endpointRotation), protection: .blocked)
    }

    private func evaluate(_ event: EngineEvent) -> (HealthEvaluation, TunnelEvent.Kind?) {
        let evaluation: HealthEvaluation
        let kind: TunnelEvent.Kind?
        switch event {
        case .engine:
            evaluation = health.evaluate(); kind = nil // Lifecycle is consumed before health queuing.
        case let .handshakeCompleted(peer, at):
            rotation.handshakePeers.insert(peer); rotation.peerLossCheckAt = nil
            rotation.peerLossTask?.cancel(); rotation.peerLossTask = nil
            rotation.askedAt.removeValue(forKey: peer); rotation.exhausted.remove(peer)
            // The answer of one server never shortens the back-off of another: only the last missing one ends it.
            if rotation.silentPeers.isEmpty {
                stopLookingForPeers()
            }
            evaluation = health.consume(.handshakeCompleted(peer: peer, at: at)); kind = .handshakeCompleted
        case let .txWithoutRx(peer, since):
            let age = max(0, clock.wallNow.timeIntervalSince(since))
            evaluation = health.consume(.txWithoutRx(peer: peer, since: clock.now - .seconds(age)))
            // The engine repeats itself every 15 s for as long as a peer is silent; beside a server that answers, once is enough.
            kind = evaluation.requests.isEmpty && rotation.answered ? nil : .txWithoutRx
        case .rx:
            evaluation = health.consume(.rx); kind = nil
        case .endpointChanged:
            evaluation = health.evaluate(); kind = .endpointChanged
        case let .transport(event):
            switch event {
            case .carrierConnected: evaluation = health.updateCarrier(.connected)
            case .carrierDisconnected, .authFailed, .certificateMismatch: evaluation = health.updateCarrier(.disconnected)
            }
            kind = nil
        }
        doubt(evaluation.requests)
        return (evaluation, kind)
    }

    /// The peers a new handshake is asked of: their old one proves nothing any more, and their ten seconds start now.
    private func doubt(_ requests: [HealthEvaluation.Request]) {
        for request in requests {
            let peers: [PublicKey] = switch request {
            case .forceHandshake: Array(rotation.candidates.keys)
            case let .forceHandshakeWith(peer): [peer]
            }
            if request == .forceHandshake {
                rotation.handshakePeers = []
            }
            for peer in peers {
                rotation.handshakePeers.remove(peer); rotation.askedAt[peer] = clock.now
            }
        }
    }

    private func consumeLifecycle(_ event: EngineLifecycleEvent, generation: Generation) async {
        let failure: TunnelError
        switch event {
        case .deviceClosed: failure = .engine(code: -9)
        case .socketsBumped(ok: false): failure = .engine(code: -5)
        case .configRestored:
            #if WGEX_LAB_BUILD
                DaemonDiagnostics.configurationRestored()
            #endif
            return // The previous configuration is still live; never publish the rejected desired configuration.
        case .socketsBumped(ok: true): return
        }
        // Fence immediately, before any await: neither queued callbacks nor a suspended start may publish active.
        guard let retired = engines.removeValue(forKey: generation) else { return }
        let previous = operation
        previous?.cancel(); cancelBackgroundWork()
        snapshot.protection = .unknown; publish()
        let fenced: Generation
        do { fenced = try reserve(intent: intended) }
        catch {
            await retired.shutdown()
            if generation == self.generation {
                needsRecovery = true
                transition(.failed(failure, blockedByPolicy: false, needsSecrets: false), protection: .unknown)
            }
            return
        }
        let task = Task<Void, any Error> { [self] in
            if let previous {
                _ = await previous.result
            }
            // A superseding user operation owns cleanup now, but this handle is always retired exactly once.
            guard fenced == self.generation else { await retired.shutdown(); return }
            _ = await failStart(failure, generation: fenced, cleanupGeneration: generation, retiredEngine: retired)
        }
        operation = task
        try? await awaitOperation(task, generation: fenced)
    }

    package func consumeEngineFailure(_ error: any Error, generation: Generation) async {
        guard (error as? EngineError) == .deviceClosed, generation == self.generation, engines[generation] != nil else { return }
        await consumeLifecycle(.deviceClosed(.unknown), generation: generation)
    }

    private func restoreAfterHandshake(_ generation: Generation) async throws {
        guard generation == self.generation, !powerModel.awaitingHandshake else { return }
        if case .reasserting = snapshot.phase, rotation.answered {
            do {
                try await maintenance { controller, epoch in
                    guard let identity = controller.resource(epoch).identity, let engine = controller.engines[epoch] else {
                        throw DaemonFailure.controllerNotActive
                    }
                    try await controller.applyPolicy(
                        .connected(interfaceName: identity.name, endpoints: controller.endpointAddresses),
                        generation: epoch,
                    )
                    // The check below needs every recorded route, and the kernel may have just dropped the local one.
                    try await controller.reconcileLocalRoute(generation: epoch)
                    try await controller.verifyOffActor(ProtectionExpectation(
                        resources: controller.resource(epoch), policy: controller.journal.snapshot().pfPolicy, engine: engine,
                    ))
                    try await controller.verifyPolicy(refresh: false)
                    try controller.check(epoch)
                    controller.recordPolicyVerification()
                    controller.transition(.active(epoch), protection: .protected)
                }
            } catch { /* Maintenance publishes a blocking failure or unknown protection. */ }
        }
    }
}
