// SPDX-License-Identifier: MIT
import Foundation
import os
import WGEXCore
import WGEXDaemonProtocol

extension DaemonClient {
    /// `requestEpoch` is the connection epoch the request was sent on; a reply from an earlier connection is dropped.
    package func acceptStatus(_ incoming: TunnelStatus, requestEpoch: Int? = nil) {
        // A reply that outlives its connection cannot revive a claim: nothing ages a status while disconnected, and the
        // disconnect already published the unavailable snapshot.
        guard connected, requestEpoch.map({ $0 == epoch }) ?? true else { return }
        // A replay cannot change the evidence attached to an already accepted publication.
        let status = sameInstanceEvidence ? (lastMeasuredStatus.flatMap { $0.sequence == incoming.sequence ? $0 : nil } ?? incoming) :
            incoming
        guard let measured = status.measuredAtContinuous, measured.isFinite, status.measuredAt != nil, status.sequence > 0 else {
            statuses.publish(.unreported)
            return
        }
        guard status.sequence >= sequenceFloor else { return }
        sequenceFloor = status.sequence
        sameInstanceEvidence = true
        lastMeasuredStatus = status
        armStalenessClock()
        if !(0 ..< 15).contains(clock.now() - measured) || !status.hasRequiredPolicyEvidence(at: clock.now()) {
            evaluateStaleness()
        } else {
            var reported = status
            reported.serviceResponding = true
            statuses.publish(reported)
        }
    }

    /// Checks reporting and policy age without awaiting XPC.
    package func evaluateStaleness() {
        guard connected else { return }
        let responding = lastMeasuredStatus?.measuredAtContinuous.map { (0 ..< 15).contains(clock.now() - $0) } ?? false
        if responding, let status = lastMeasuredStatus, status.hasRequiredPolicyEvidence(at: clock.now()) {
            return
        }
        var unknown = unavailableSnapshot()
        unknown.serviceResponding = responding
        unknown.verificationExpired = responding
        if !responding {
            unknown.notReportingSince = lastMeasuredStatus?.measuredAt ?? connectionStartedAt
        }
        statuses.publish(unknown)
    }

    private func unavailableSnapshot() -> TunnelStatus {
        var unknown = lastMeasuredStatus ?? .unreported
        unknown.protection = .unknown
        unknown.lastReportedAt = lastMeasuredStatus?.measuredAt
        unknown.measuredAt = nil
        unknown.measuredAtContinuous = nil
        unknown.sequence = 0
        unknown.serviceResponding = false
        return unknown
    }

    package func publishUnavailable() {
        var unknown = unavailableSnapshot()
        unknown.reportingUnavailable = true
        unknown.notReportingSince = lastMeasuredStatus?.measuredAt ?? connectionStartedAt
        statuses.publish(unknown)
    }

    /// Requests one daemon measurement, also when it has to connect first; a replayed response retains its original
    /// measurement times.
    public func refreshStatus() async throws {
        try await readyWithoutStatusRead()
        let sentEpoch = epoch
        guard case let .status(status) = try await exchange(.status) else { throw DaemonError.malformedMessage }
        acceptStatus(status, requestEpoch: sentEpoch)
    }

    /// Cancels the daemon's current intent, independent of the app selection or outstanding start.
    public func stopCurrent(switchingTo: UUID? = nil) async throws {
        pendingIntent = UUID()
        try await ready()
        _ = try await exchange(.stopCurrent(reason: .userRequested), switchingTo: switchingTo)
    }

    /// The command line's stop. It ends whatever start is outstanding, and nothing but the connection comes before it.
    package func requestStop(_ request: Request) async throws -> Reply {
        pendingIntent = UUID()
        try await readyWithoutStatusRead()
        return try await exchange(request)
    }

    /// Current connection metadata, without changing connectivity.
    public func currentConnectionState() -> DaemonConnectionState {
        connectionStateSnapshot()
    }

    /// Visibility gates automatic reconnection (see `keepsReconnecting`); explicit user requests can still connect.
    public func setSurfaceVisible(_ visible: Bool) {
        let appeared = visible && !surfaceVisible
        surfaceVisible = visible
        // A retry with nothing on screen may be a minute away: ending it starts the shorter waits at once.
        if appeared || !keepsReconnecting { reconnectTask?.cancel() }
        if !connected { scheduleReconnect() }
    }

    /// Whether a lost connection is taken up again without a request: while something shows the status, and with nothing on
    /// screen when the armed on-demand rule of the last status needs the Wi-Fi name. Only this app can report the name to a
    /// service that restarted (ADR-030), and on an unchanged network nothing else would bring it back.
    private var keepsReconnecting: Bool {
        guard !stopped else { return false }
        if surfaceVisible { return true }
        guard let onDemand = lastMeasuredStatus?.onDemand, onDemand.armedProfileID != nil else { return false }
        return onDemand.ssid != .notRequired
    }

    package func scheduleReconnect() {
        guard reconnectTask == nil, keepsReconnecting else { return }
        reconnectTask = Task { await self.reconnect() }
    }

    /// Longest pause between reconnect attempts. The daemon asks the app for secrets only over a live, subscribed connection,
    /// so after a daemon restart the first `up` works only once the app is back: a 30 s ceiling (1, 2, 4, 8, 16, 30 s, about a
    /// minute in total) left `secretsUnavailable` for that long. A refused connection costs one local XPC attempt.
    package static let reconnectCeiling = 5.0

    /// The same with nothing on screen: a restarted service is back within seconds, so the first attempts find it, and one
    /// that stays away costs an attempt a minute.
    package static let hiddenReconnectCeiling = 60.0

    package func reconnect() async {
        defer {
            reconnectTask = nil
            if Task.isCancelled, !connected {
                scheduleReconnect()
            }
        }
        var seconds = 1.0
        while keepsReconnecting, !Task.isCancelled {
            let ceiling = surfaceVisible ? Self.reconnectCeiling : Self.hiddenReconnectCeiling
            do {
                try await clock.sleep(.seconds(min(ceiling, seconds * max(0.8, min(1.2, jitter())))))
                guard keepsReconnecting, !Task.isCancelled else { return }
                _ = try await connect()
                return
            } catch {
                guard !Task.isCancelled else { return }
                if error is DaemonClientError { return }
                if let error = error as? DaemonError {
                    switch error {
                    // Not `downgradeDetected`: a service below the floor ends by itself, and the installed one answers next.
                    case .unsupportedProtocolVersion, .unauthorised: return
                    default: break
                    }
                }
                seconds = min(ceiling, seconds * 2)
            }
        }
    }
}

public extension DaemonClient {
    /// The status with its telemetry (M03-T01). A connection this call opens takes no status read of its own, so a fresh
    /// client's first observation is this one: after a daemon restart, the run's first publication (DEC-011). The status comes
    /// back as it may be claimed now (`TunnelStatus.claimable`), so the command line never says more than the app does.
    func statusTelemetry() async throws -> StatusTelemetry {
        if !connected {
            _ = try await connect(observing: false)
        }
        try await ready()
        let sentEpoch = epoch
        var telemetry = try await exchangeTelemetry()
        acceptStatus(telemetry.status, requestEpoch: sentEpoch)
        telemetry.status = telemetry.status.claimable(at: clock.now())
        return telemetry
    }
}

package extension DaemonClient {
    /// Connection setup's subscription; false while the service is recovering, when `ready()` asks again later.
    func subscribeUnlessRecovering() async throws -> Bool {
        do { _ = try await exchange(.subscribeEvents(includeLogs: false)) } catch DaemonError.recovering { return false }
        return true
    }

    /// Connection setup's status read; nil while startup restores the policy, when the daemon answers `recovering` within
    /// the request budget instead of a publication (DEC-011), so setup spends no sequence number and the run's first
    /// publication reaches this client as an event or a later read.
    func initialStatus() async throws -> TunnelStatus? {
        do {
            guard case let .status(status) = try await exchange(.status) else { throw DaemonError.malformedMessage }
            return status
        } catch DaemonError.notAuthorised(.notOwner) {
            // A verified non-owner may still inspect secure install; never disclose the active owner's status.
            var unknown = TunnelStatus.idle; unknown.protection = .unknown
            return unknown
        } catch DaemonError.recovering {
            return nil
        }
    }

    /// One telemetry read. An older protocol-8 daemon cannot decode the message (ADR-030 section 8 keeps one exact version)
    /// and answers `malformedMessage`: the client then reads the ordinary status once, its telemetry fields unavailable, and
    /// asks that daemon instance for the ordinary status from then on.
    func exchangeTelemetry() async throws -> StatusTelemetry {
        if !telemetryUnsupported {
            let reply: Reply
            do { reply = try await exchange(.statusTelemetry) } catch DaemonError.malformedMessage {
                telemetryUnsupported = true
                return try await exchangeTelemetry()
            }
            guard case let .statusTelemetry(telemetry) = reply else { throw DaemonError.malformedMessage }
            return telemetry
        }
        guard case let .status(status) = try await exchange(.status) else { throw DaemonError.malformedMessage }
        return StatusTelemetry(status: status)
    }

    static func map(_ error: any Error) -> TunnelError {
        (error as? DaemonError)?.tunnelError ?? .backendUnavailable
    }
}

public extension DaemonClient {
    nonisolated func statusUpdates() -> AsyncStream<TunnelStatus> {
        statuses.stream()
    }

    func statistics() async throws(TunnelError) -> TunnelStatistics {
        do {
            guard case let .statistics(sample) = try await request(.statistics) else { throw DaemonError.malformedMessage }
            return sample
        } catch { throw Self.map(error) }
    }

    /// The daemon's redacted tunnel and daemon log lines at or after `since`, oldest first, through the existing
    /// read-only `logs` request (the daemon scopes them to the caller's profiles and bounds the reply).
    func logs(since: Date?, limit: Int = 512) async throws -> [RedactedLogLine] {
        guard case let .logs(lines) = try await request(.logs(since: since, limit: max(0, min(limit, 512)))) else {
            throw DaemonError.malformedMessage
        }
        return lines
    }
}

package extension DaemonClient {
    /// Replaces the staleness pacing; call before connecting.
    func useStalenessSleep(_ sleep: @escaping @Sendable (Duration) async throws -> Void) {
        stalenessSleep = sleep
    }

    /// A connection begins: with no status yet, "not reporting" is said after a second.
    func beginStalenessClock() {
        armStalenessClock(first: 1)
    }

    /// One wait until the last accepted status expires, set again for each new one. The ages are fixed (a report counts for
    /// 15 s, its policy verification for 20 s), so nothing needs to look in between and the app sleeps while it is hidden.
    func armStalenessClock(first: TimeInterval? = nil) {
        stalenessTask?.cancel()
        stalenessTask = nil
        guard connected, let delay = first ?? secondsUntilExpiry() else { return }
        stalenessTask = Task { [weak self] in
            guard let sleep = await self?.stalenessSleep else { return }
            // A hair past the limit, so the look finds the status expired.
            do { try await sleep(.seconds(delay + 0.01)) } catch { return }
            await self?.statusExpiryReached()
        }
    }

    private func statusExpiryReached() {
        guard !Task.isCancelled else { return }
        evaluateStaleness()
        armStalenessClock()
    }

    /// The next moment at which `evaluateStaleness` can change its answer about the last status; nil when none is left.
    private func secondsUntilExpiry() -> TimeInterval? {
        guard let status = lastMeasuredStatus, let measured = status.measuredAtContinuous else { return nil }
        let now = clock.now()
        var limits = [measured + 15]
        if status.requiresPolicyVerification, let verified = status.verifiedAtContinuous {
            limits.append(verified + TunnelStatus.policyVerificationMaximumAge)
        }
        return limits.map { $0 - now }.filter { $0 > 0 && $0.isFinite }.min()
    }
}

package extension DaemonClient {
    /// Lab builds only: fixed phrases and enum case labels, never payloads. The message is built lazily.
    nonisolated func labLog(_ text: @autoclosure () -> String) {
        #if WGEX_LAB_BUILD
            let message = text()
            Logger(subsystem: "com.magrathean.WGEXApp.lab", category: "client").log("\(message, privacy: .public)")
        #endif
    }
}
