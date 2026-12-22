// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal
import Foundation
import Observation
import WGEXAppComposition
import WGEXCore
import WGEXNEClient
import WGEXProfileStore
import WGEXUI

/// What the app knows about saved protection against what the running session took.
@MainActor @Observable
internal final class ProtectionApplyState {
    /// When each tunnel's protection was last saved with a change (persisted in `ios-shell.json`).
    internal var changedAt: [UUID: Date] = [:]
    /// The system's connected date of each running tunnel's current connection; absent while unknown.
    internal var sessionStart: [UUID: Date] = [:]
    /// True while the kill switch is being turned on by a restart of the tunnel.
    internal var killSwitchRestarting = false
    /// The system's saved configurations; tests substitute fixed values.
    @ObservationIgnored internal var access = SavedConfigurationAccess.none
    @ObservationIgnored internal var fetching: Set<UUID> = []
    @ObservationIgnored internal var reconciling = false
    /// How long a restart for the kill switch waits for the tunnel to be up again. Tests shorten it.
    @ObservationIgnored internal var settleTimeout: Duration = .seconds(45)

    internal init() {}

    internal func forget(_ id: UUID) {
        changedAt[id] = nil
        sessionStart[id] = nil
    }
}

internal extension AppModel {
    /// The running tunnel whose saved protection its session has not taken. Derived from the saved change and the
    /// connection's own start, so it holds after the app is relaunched while the tunnel keeps running. While the start is
    /// unknown a saved change counts as waiting.
    var protectionRestartID: UUID? {
        guard let id = activeProfileID, isTunnelOn(id), let changed = applied.changedAt[id] else { return nil }
        guard let start = applied.sessionStart[id] else { return id }
        return changed > start ? id : nil
    }

    var killSwitchRestarting: Bool { applied.killSwitchRestarting }

    func connectedDate(of id: UUID) async -> Date? { await applied.access.connectedDate(id) }

    /// Follows the connection each status report belongs to: a new connection's start is read from the system, an ended
    /// one is forgotten, and a tunnel that went down gets its saved configuration checked once more.
    func noteSession(previous: TunnelPhase, update: TunnelStatus) {
        switch update.phase {
        case .active, .reasserting:
            if let id = update.activeProfileID, applied.sessionStart[id] == nil {
                Task { await refreshSessionStart(id) }
            }
        case .idle, .failed:
            if !applied.sessionStart.isEmpty { applied.sessionStart = [:] }
            if !Self.isIdle(previous) {
                Task { await reconcileSoon() }
            }
        default:
            break
        }
    }

    private static func isIdle(_ phase: TunnelPhase) -> Bool {
        switch phase {
        case .idle, .failed: true
        default: false
        }
    }

    func refreshSessionStart(_ id: UUID) async {
        guard applied.fetching.insert(id).inserted else { return }
        defer { applied.fetching.remove(id) }
        guard let date = await applied.access.connectedDate(id) else { return }
        applied.sessionStart[id] = date
        // A change older than this connection was read by it: nothing waits any more.
        if let changed = applied.changedAt[id], changed <= date {
            applied.changedAt[id] = nil
        }
    }

    /// The check after a disconnect: the disconnect often arrives while the stop that caused it still holds `isBusy`, so it
    /// waits (up to five seconds) for that to end instead of being skipped.
    func reconcileSoon() async {
        for _ in 0 ..< 50 where isBusy || applied.reconciling {
            try? await Task.sleep(for: .milliseconds(100))
        }
        await reconcileInstalledConfigurations()
    }

    /// Every tunnel whose saved system configuration differs from what its profile builds is written again, whether or not
    /// it runs: the write never starts, stops or restarts anything, and never creates a configuration. Where the flags the
    /// system reads at connect differ, a running session did not take them, so a restart is offered. Skipped while another
    /// change is under way, which saves its own result; the next launch or disconnect checks again.
    func reconcileInstalledConfigurations() async {
        guard backend != nil, profilesUnavailable == nil, !restorationPending, !isBusy, !applied.reconciling else { return }
        applied.reconciling = true
        isBusy = true
        defer { isBusy = false; applied.reconciling = false }
        for profile in profiles {
            guard let saved = await applied.access.installed(profile.id) else { continue }
            let wanted = ProtocolConfigurationBuilder.build(profile, platform: .iOS)
            guard saved != wanted else { continue }
            do { try await applied.access.write(profile) }
            catch { continue }
            if saved.ios != wanted.ios {
                applied.changedAt[profile.id] = Date()
            }
        }
    }

    /// Writes a changed protection policy to the system's configuration at once, also while the tunnel runs: the running
    /// session keeps what it started with, and every later start reads the saved change.
    func persistProtection(_ updated: TunnelProfile, previous: TunnelProfile, whileRunning: Bool) async throws -> TunnelProfile {
        let write = applied.access.write
        if let profileRepository {
            let installNow = installProfile
            let install: @Sendable (TunnelProfile) async throws -> Void = whileRunning ? write : installNow
            let manager = MobileProfileRepository.Manager(install: install, remove: profileManager.remove)
            return try await profileRepository.saveKeepingKeys(updated, previous: previous, manager: manager)
        }
        guard whileRunning else { return try await saveKeepingKeys(updated, previous: previous) }
        try await store.save(updated)
        do { try await write(updated) }
        catch {
            try? await store.save(previous)
            throw error
        }
        return updated
    }

    /// The kill switch for a tunnel that has just proved itself: saved, and then really in force. A tunnel that is up is
    /// restarted (stop, start) and waited for, with one status line. If the restart fails the tunnel is left as the failure
    /// handling defines (stopped, or stopped and reported) and the person is told the kill switch is on at the next connect.
    func armKillSwitch(_ policy: ProtectionPolicy, for id: UUID) async -> Bool {
        guard await saveProtection(policy, for: id) else { return false }
        guard protectionRestartID == id else { return true }
        applied.killSwitchRestarting = true
        defer { applied.killSwitchRestarting = false }
        await restartTunnel(id)
        let up = await waitUntilUp(id)
        if operationMessage != nil || !up {
            operationMessage = PlatformStrings.killSwitchNextConnect
        }
        return true
    }

    /// True once `id` reports active again after a restart; false when it fails, goes idle for good or the wait runs out.
    private func waitUntilUp(_ id: UUID) async -> Bool {
        let deadline = ContinuousClock.now.advanced(by: applied.settleTimeout)
        while ContinuousClock.now < deadline {
            if activeProfileID == id, Self.isActive(status.phase) { return true }
            if case .failed = status.phase { return false }
            try? await Task.sleep(for: .milliseconds(100))
        }
        return false
    }
}
