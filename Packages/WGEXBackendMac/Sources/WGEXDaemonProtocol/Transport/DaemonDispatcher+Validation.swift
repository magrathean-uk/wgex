// SPDX-License-Identifier: MIT
import Foundation
import WGEXCore

package extension DaemonDispatcher {
    func validateRecoveryRequest(_ request: Request) async throws {
        switch request {
        case .status, .statusTelemetry, .protectionReasons, .secureInstallStatus, .performSecureInstall, .subscribeEvents, .stop,
             .stopCurrent, .abortCutover,
             .removeProfile, .disarmOnDemand,
             .installProfile, .installProfileCAS, .profileRevision,
             .quiesceForUnregister, // Only adds a refusal (M04-T37); Register Again is a way out of a stuck service.
             .uninstall: return // Uninstall is also the way out of a recovery that cannot finish (M05-T07).
        case .setStartBeforeLoginIntent(_, false): return
        case let .setGlobalSettings(requested):
            let current = await service.currentSettings()
            guard AuthorisationTable.recoveryAllows(from: current, to: requested),
                  (1 ... 3600).contains(requested.captiveWindowSeconds) else { throw DaemonError.recovering }
        default: throw DaemonError.recovering
        }
    }

    /// The longest a start waits for a recovery in progress before it is refused with `recovering`.
    static let recoveryWait: Duration = .seconds(10)

    /// What a held start leaves of its client budget for the start itself (app-secrets handoff, resolution, pf).
    static let startMargin: Duration = .seconds(15)

    /// A start or cutover start is the user's intent to connect: right after a daemon restart it waits for the restore to
    /// finish (bounded) instead of being refused at once; every other recovery-gated request keeps its immediate answer.
    static func waitsForRecovery(_ request: Request) -> Bool {
        switch request {
        case .startIntent, .startCutover: true
        default: false
        }
    }

    private static func seconds(_ duration: Duration) -> TimeInterval {
        TimeInterval(duration.components.seconds) + TimeInterval(duration.components.attoseconds) / 1e18
    }

    /// Requests that end the user's intent to be connected. A start held while one arrives must not run after it. An abort
    /// that names no trial (`wgex cutover abort`) is one: the trial it means can be the start still held here. An abort that
    /// names a trial is only about that one, which is already armed.
    static func endsIntent(_ request: Request, namesTrial: Bool = false) -> Bool {
        switch request {
        case .stop, .stopCurrent, .disarmOnDemand, .uninstall: true
        case .abortCutover: !namesTrial
        default: false
        }
    }

    /// While recovering (or before the first publication) a start holds, then every request is checked as before. One deadline
    /// is fixed when the request arrives: the client's budget, at most 30 s of it, minus `startMargin`. The fence wait and the
    /// recovery wait (at most `recoveryWait`) share it, so the start still has its margin when it runs and the client gets a
    /// reply in time. A start that wakes to a stop, cancel, abort, disarm or uninstall that arrived after it is refused with
    /// `recovering` and never reaches the service: it would otherwise run after the user's later intent, because its admission
    /// is taken then.
    func gateRecovery(_ request: Request, uid: uid_t, namesTrial: Bool = false) async throws {
        if Self.endsIntent(request, namesTrial: namesTrial) { hold.stopEpochs[uid, default: 0] += 1 }
        if Self.waitsForRecovery(request) {
            let epoch = hold.stopEpochs[uid, default: 0]
            let ceiling = min(RequestDeadline.duration(for: request), .seconds(30))
            let deadline = clock.now() + Self.seconds(ceiling - Self.startMargin)
            func remaining() throws -> Duration {
                let left = deadline - clock.now()
                guard left > 0 else { throw DaemonError.recovering }
                return .seconds(left)
            }
            if let fence = startupFence, !fence.isOpen {
                let bound = try remaining()
                guard await fence.wait(bound: bound, clock: clock) else { throw DaemonError.recovering }
            }
            if recovering {
                let bound = try min(Self.recoveryWait, remaining())
                try await waitForRecovery(bound: bound)
            }
            guard hold.stopEpochs[uid, default: 0] == epoch else { throw DaemonError.recovering }
        }
        if recovering { try await validateRecoveryRequest(request) }
    }

    /// Returns when recovery has finished; throws `recovering` if it has not within `bound`. The start runs afterwards in the
    /// normal way, so the order of the daemon's own recovery and the user's start is unchanged.
    func waitForRecovery(bound: Duration) async throws {
        guard recovering else { return }
        let id = UUID()
        let timer = Task { [weak self, clock] in
            do { try await clock.sleep(bound) } catch { return }
            await self?.expireRecoveryWait(id)
        }
        defer { timer.cancel() }
        let finished = await withCheckedContinuation { (continuation: CheckedContinuation<Bool, Never>) in
            if recovering { hold.waiters[id] = continuation } else { continuation.resume(returning: true) }
        }
        guard finished else { throw DaemonError.recovering }
    }

    private func expireRecoveryWait(_ id: UUID) {
        hold.waiters.removeValue(forKey: id)?.resume(returning: false)
    }

    /// Installs and closes the run's first-publication fence (DEC-011), before the listener starts.
    func armStartupFence(_ fence: StartupFence) {
        startupFence = fence
        fence.arm()
    }

    /// Publishes the run's first status to subscribers, then opens the fence: held requests proceed only after it (DEC-011),
    /// and held status reads measure their own current sample. The fence keeps the publication as qualified here, the same
    /// status a subscriber receives, for the rest of the run (DEC-018).
    func openStartupFence(first: StatusMeasurement?) async {
        guard let fence = startupFence else { return }
        var record = first
        if let first {
            let qualified = await service.qualifyStatus(first.status, profileID: first.status.activeProfileID)
            if let status = try? await measured(qualified.status) {
                record = first.replacing(status: status)
            }
        }
        if let record, hasSubscribers {
            await publish(.status(record.status), profileID: record.status.activeProfileID, ownerUID: record.ownerUID)
        }
        fence.open(first: record)
    }

    /// Before the first publication only the handshake, subscriptions and plain reads pass. A status read waits briefly, then
    /// answers `recovering`; any other request waits for the publication within its client budget, at most the stop budget, then
    /// answers `recovering` unserved, so a client is never left without a reply while startup restores the policy. The longer
    /// budgets of an uninstall or an update are for their work, not for this wait.
    func holdForFirstPublication(_ request: Request) async throws {
        guard let fence = startupFence, !fence.isOpen else { return }
        let bound: Duration
        switch request {
        case .hello, .subscribeEvents, .secureInstallStatus, .profileRevision: return
        case .status, .statusTelemetry, .protectionReasons: bound = StartupFence.statusHold
        default: bound = min(RequestDeadline.duration(for: request), .seconds(30)) - .seconds(1)
        }
        guard await fence.wait(bound: bound, clock: clock) else { throw DaemonError.recovering }
    }

    /// Used only after an authorised start reports missing daemon-store secrets.
    func requestSecrets(profileID: UUID, uid: uid_t) async throws -> SecretBundle {
        guard await service.ownerUID(for: profileID) == uid else { throw DaemonError.unauthorised }
        let deadline = clock.now() + 5
        var refusal: DaemonFailure?
        for candidate in connections.values where candidate.peer.uid == uid && candidate.clientBuild != nil && candidate.subscribed {
            guard await authorisation.isConsoleUser(candidate.peer) else { continue }
            do {
                try Task.checkCancellation()
                let remaining = deadline - clock.now()
                guard remaining > 0 else { throw DaemonError.tunnel(.timedOut) }
                let data = try await SecretsCallback.wait(
                    profileID: profileID, callback: candidate.callbacks.provideSecrets, clock: clock, remaining: .seconds(remaining),
                )
                defer { SecretsWireLayout.wipeReceived(data) }
                return try decodeAppSecrets(data)
            } catch {
                let failure = SecretsCallback.failure(error)
                secretFailure(failure)
                if failure.kind != .secretsUnavailable || refusal == nil {
                    refusal = failure
                }
                if failure.kind == .tunnelTimedOut || failure.kind == .tunnelCancelled {
                    throw failure
                }
            }
        }
        let failure = refusal ?? DaemonFailure(wire: .secretsUnavailable)
        if refusal == nil {
            secretFailure(failure)
        }
        throw failure
    }

    private func decodeAppSecrets(_ data: Data) throws -> SecretBundle {
        guard !data.isEmpty else { throw DaemonError.secretsUnavailable }
        guard data.count <= Self.maximumPayloadSize else { throw DaemonError.messageTooLarge(data.count) }
        do { return try SecretsWireLayout.decodeReceived(data) }
        catch { throw DaemonError.malformedMessage }
    }

    /// Hands the request to the service. A start, cutover or arm sent without secrets gets the requester's app's secrets
    /// inside the service's own command when the service owns the handoff, otherwise through the dispatcher's retry.
    func serve(_ request: Request, context: DaemonRequestContext, secrets bundle: consuming SecretBundle?) async throws -> Reply {
        let owned = service.ownsAppSecretHandoff
        var context = context
        if owned, Self.mayRequestAppSecrets(request) {
            context.appSecrets = appSecretsHandoff(uid: context.peer.uid)
        }
        let reply = await service.handle(request, context: context, secrets: bundle)
        if !owned, reply == .error(.secretsUnavailable), let supplied = try await startUsingAppSecrets(request, context: context) {
            return supplied
        }
        return reply
    }

    /// A start, cutover or arm sent without secrets: the service may ask the requester's app for them.
    static func mayRequestAppSecrets(_ request: Request) -> Bool {
        switch request {
        case .startCutover(_, _, false), .startIntent(_, _, false), .armOnDemand(_, false): true
        default: false
        }
    }

    /// The handoff a service that owns it calls inside its command (`requestSecrets`, for the requester's uid).
    func appSecretsHandoff(uid: uid_t) -> AppSecretsHandoff {
        AppSecretsHandoff { [weak self] profileID in
            guard let self else { throw DaemonError.disconnected }
            return try await requestSecrets(profileID: profileID, uid: uid)
        }
    }

    /// The dispatcher's retry for a service that does not own the handoff.
    func startUsingAppSecrets(_ request: Request, context: DaemonRequestContext) async throws -> Reply? {
        switch request {
        case let .startCutover(profileID, seconds, false):
            let supplied = try await requestSecrets(profileID: profileID, uid: context.peer.uid)
            return await service.handle(
                .startCutover(profileID: profileID, confirmWithin: seconds, hasSecrets: true), context: context, secrets: supplied,
            )
        case let .startIntent(profileID, transport, false):
            let supplied = try await requestSecrets(profileID: profileID, uid: context.peer.uid)
            return await service.handle(
                .startIntent(profileID: profileID, transport: transport, hasSecrets: true), context: context, secrets: supplied,
            )
        case let .armOnDemand(profileID, false):
            let supplied = try await requestSecrets(profileID: profileID, uid: context.peer.uid)
            return await service.handle(.armOnDemand(profileID: profileID, hasSecrets: true), context: context, secrets: supplied)
        default: return nil
        }
    }

    func validateSecretMethod(_ request: Request, secrets: Data) throws {
        switch request {
        case let .startIntent(_, _, hasSecrets), let .startCutover(_, _, hasSecrets), let .armOnDemand(_, hasSecrets):
            guard hasSecrets == !secrets.isEmpty else { throw DaemonError.malformedMessage }
        case let .setStartBeforeLoginIntent(_, enabled):
            guard enabled || secrets.isEmpty else { throw DaemonError.malformedMessage }
        default:
            guard secrets.isEmpty else { throw DaemonError.malformedMessage }
        }
        try validateBounds(request)
    }

    private func validateBounds(_ request: Request) throws {
        if case let .logs(_, limit) = request, !(0 ... 1024).contains(limit) {
            throw DaemonError.malformedMessage
        }
        switch request {
        case let .startCutover(_, seconds, _):
            guard (60 ... 3600).contains(seconds) else { throw DaemonError.malformedMessage }
        case let .openCaptiveWindow(seconds), let .extendCaptiveWindow(seconds):
            guard (1 ... 3600).contains(seconds) else { throw DaemonError.malformedMessage }
        case let .setHooksConsent(_, hash?):
            // A SHA-256 as lowercase hex; nothing else is ever a hash the daemon could match.
            guard hash.utf8.count == 64, hash.utf8.allSatisfy({ ($0 >= 0x30 && $0 <= 0x39) || ($0 >= 0x61 && $0 <= 0x66) }) else {
                throw DaemonError.malformedMessage
            }
        case let .reportWiFiNetwork(observation):
            guard observation.isWellFormed else { throw DaemonError.malformedMessage }
        default: break
        }
    }
}

/// Starts that arrived while recovery was running (released when it finishes or their bound passes), and per user a counter
/// bumped by every request that ends the intent to be connected.
package struct RecoveryHold {
    package var waiters: [UUID: CheckedContinuation<Bool, Never>] = [:]
    package var stopEpochs: [uid_t: UInt64] = [:]

    /// Recovery finished: every held start continues.
    package mutating func release() {
        let waiting = waiters
        waiters = [:]
        for waiter in waiting.values { waiter.resume(returning: true) }
    }
}
