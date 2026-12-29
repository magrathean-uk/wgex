// SPDX-License-Identifier: MIT
// swiftformat:disable redundantInternal

import Foundation
import WGEXCore

/// What the provider says of its running session that the system's status cannot: which exclusions it does not apply.
internal struct ProviderReport: Sendable, Equatable {
    internal var unresolvedExclusions: [String]
    internal var unsupportedExclusionPorts: [String]
    internal var forceAllIgnoredExclusions: [String]
    /// When the app read it.
    internal var readAt: Date

    internal init(_ status: TunnelStatus, readAt: Date) {
        unresolvedExclusions = status.unresolvedExclusions
        unsupportedExclusionPorts = status.unsupportedExclusionPorts
        forceAllIgnoredExclusions = status.forceAllIgnoredExclusions
        self.readAt = readAt
    }

    internal func says(theSameAs other: ProviderReport) -> Bool {
        var dated = other
        dated.readAt = readAt
        return self == dated
    }
}

public extension NEManagerClient {
    /// Asks the running tunnel's provider for its own status and publishes what is new in it: exclusions it does not apply, and
    /// handshakes for the Log. The client asks once per connection and reload; the app asks again while the Log is open. An
    /// answer that never comes leaves the exclusions unknown (`measuredAt` stays nil).
    func refreshProviderReport() async {
        guard let manager = focus, let asked = published, asked.manager == manager, Self.isRunning(asked.status) else { return }
        let session = generation, reloaded = reloads
        // Nobody holds a request open for this answer, so it is timed by the clock itself, not by the injected timer.
        guard let exchange = try? send(manager, .status),
              case let .status(report)? = try? await awaitReply(exchange, sleep: { try await Task.sleep(for: $0) }),
              generation == session, reloads == reloaded, focus == manager,
              let published, published.manager == manager, Self.isRunning(published.status) else { return }
        let fresh = ProviderReport(report, readAt: Date())
        let changed = providerReport.map { !$0.says(theSameAs: fresh) } ?? true
        if changed {
            providerReport = fresh
        }
        if mergeEvents(report.recentEvents) || changed {
            republish()
        }
    }
}

internal extension NEManagerClient {
    /// The status as published: the system's state, the provider's report while its session runs, and the events so far.
    func composed(_ status: VPNStatus) -> TunnelStatus {
        var snapshot = Self.status(status, generation: generation)
        if Self.isRunning(status), let report = providerReport {
            snapshot.unresolvedExclusions = report.unresolvedExclusions
            snapshot.unsupportedExclusionPorts = report.unsupportedExclusionPorts
            snapshot.forceAllIgnoredExclusions = report.forceAllIgnoredExclusions
            snapshot.measuredAt = report.readAt
        }
        for event in events {
            snapshot.record(event)
        }
        return snapshot
    }

    func publish(_ status: VPNStatus, for manager: UUID) {
        let isNew = published?.manager != manager || published?.status != status
        // A report belongs to one session: it ends with it, and with a switch to another tunnel.
        if published?.manager != manager || !Self.isRunning(status) {
            providerReport = nil
        }
        published = (manager, status)
        if isNew {
            note(Self.eventKind(status))
        }
        republish()
        if isNew, Self.isRunning(status), providerReport == nil {
            Task { [weak self] in await self?.refreshProviderReport() }
        }
    }

    /// Publishes the current status again, with whatever has been learned since.
    func republish() {
        guard let (manager, status) = published else { return }
        var snapshot = composed(status)
        // An idle snapshot names no tunnel, as the daemon's does.
        snapshot.activeProfileID = status == .disconnected ? nil : profileIDs[manager] ?? manager
        hub.publish(snapshot)
    }

    /// A reload has replaced the session's settings: what the provider said before it no longer counts, so it is asked again.
    func providerReloaded(_ manager: UUID) {
        guard focus == manager else { return }
        reloads &+= 1
        if providerReport != nil {
            providerReport = nil
            republish()
        }
        Task { [weak self] in await self?.refreshProviderReport() }
    }

    /// Replaces the idle report of a tunnel that failed to start by one that says why. Dropped when anything newer
    /// has happened to that manager meanwhile, so a later start or stop is never overwritten. The system only repeating
    /// that the manager is down is not newer.
    func reportStartFailure(_ id: UUID, reason: TunnelError, of attempt: UInt64?) {
        guard attempts[id] == attempt, statuses[id] == .disconnected, focus == id,
              published?.manager == id, published?.status == .disconnected else { return }
        note(.failed(reason))
        var snapshot = composed(.disconnected)
        snapshot.phase = .failed(reason, blockedByPolicy: false, needsSecrets: reason == .secretsUnavailable)
        hub.publish(snapshot)
    }

    /// A start, stop or remove of this tunnel has arrived: a reason still being looked up belongs to the attempt before it.
    func endAttempt(ofProfile id: UUID) {
        for (manager, profile) in profileIDs where profile == id {
            attempts[manager, default: 0] &+= 1
        }
    }

    /// Keeps one more event for the Log, dropping the oldest beyond the bound.
    func note(_ kind: TunnelEvent.Kind) {
        events.append(TunnelEvent(date: Date(), kind: kind, generation: generation))
        if events.count > TunnelStatus.recentEventLimit {
            events.removeFirst()
        }
    }

    /// Adds the provider's events that are not held yet, in order of time. False when nothing was added.
    func mergeEvents(_ added: [TunnelEvent]) -> Bool {
        let known = Set(events)
        let all = (events + added.filter { !known.contains($0) }).sorted { $0.date < $1.date }
        let merged = Array(all.suffix(TunnelStatus.recentEventLimit))
        guard merged != events else { return false }
        events = merged
        return true
    }
}
