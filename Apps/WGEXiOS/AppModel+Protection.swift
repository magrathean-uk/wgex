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
    /// The tunnels whose session started before a saved protection change. A change written while a tunnel is in any state
    /// other than idle is pending for that tunnel until that session ends (it is seen idle) or the app starts a new session
    /// after the write. No clock is compared. Persisted in `ios-shell.json`, in the same step as the change.
    internal var pending: Set<UUID> = []
    /// The tunnel being restarted to turn its kill switch on; nil otherwise.
    internal var killSwitchRestartingID: UUID?
    /// The system's saved configurations; tests substitute fixed values.
    @ObservationIgnored internal var access = SavedConfigurationAccess.none
    @ObservationIgnored internal var reconciling = false
    /// How long a restart for the kill switch waits for the tunnel to be up again. Tests shorten it.
    @ObservationIgnored internal var settleTimeout: Duration = .seconds(45)

    /// The tunnels whose last install left a session running that lacks the saved flags, until the save that made it asks.
    @ObservationIgnored private var olderSessions: Set<UUID> = []

    internal init() {}

    internal func forget(_ id: UUID) {
        pending.remove(id)
        olderSessions.remove(id)
    }

    internal func noteInstall(_ id: UUID, leftOlderSession: Bool) {
        guard leftOlderSession else {
            olderSessions.remove(id)
            return
        }
        olderSessions.insert(id)
    }

    internal func takeOlderSession(_ id: UUID) -> Bool {
        olderSessions.remove(id) != nil
    }
}

/// How a restart for a protection change ended.
internal enum RestartResult: Equatable {
    /// The tunnel was stopped and a start was requested.
    case started
    /// The request was refused before anything was done, or the stop was not confirmed in time: the tunnel may still run with
    /// the settings it had, or go down later.
    case unchanged
    /// The tunnel was stopped and the start was refused or failed: it is off.
    case off
}

/// The one writer of a profile's `protection`: `saveProtection`, which writes the document, the VPN configuration (through the
/// backend's client) and the pending mark together. Others: the editor's save and the first save of an imported tunnel go
/// through `install`, which writes the configuration and restarts a running tunnel for what it did not take.
internal extension AppModel {
    /// The running tunnel whose saved protection its session has not taken.
    var protectionRestartID: UUID? {
        guard let id = activeProfileID, isTunnelOn(id), applied.pending.contains(id) else { return nil }
        return id
    }

    var killSwitchRestartingID: UUID? { applied.killSwitchRestartingID }

    func connectedDate(of id: UUID) async -> Date? { await applied.access.connectedDate(id) }

    /// A tunnel that is seen idle has ended its session: nothing waits any more, and the next session reads the saved
    /// configuration. A tunnel that went down also gets its saved configuration checked once more.
    func noteSession(previous: TunnelPhase, update: TunnelStatus) {
        switch update.phase {
        case .idle, .failed:
            if !applied.pending.isEmpty {
                applied.pending = []
                persistPending()
            }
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

    /// A change written while the session is older than the write is pending for it; one written with no session under way
    /// is read by the next start and clears any mark.
    func notePending(_ id: UUID, changed: Bool, sessionPredates: Bool) {
        if sessionPredates {
            if changed { applied.pending.insert(id) }
        } else {
            applied.pending.remove(id)
        }
    }

    /// Writes the pending marks to `ios-shell.json` now, not with the next preference save. Ignored before the stored state
    /// is read or when it cannot be trusted, as every preference write is.
    @discardableResult
    func persistPending() -> Bool {
        guard profilesUnavailable == nil, !restorationPending else { return true }
        do { try writeShellPreferences(); return true }
        catch { return false }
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
    /// it runs: the write goes through the client, never starts, stops or restarts anything, and never creates a
    /// configuration. Where the flags the system reads at connect differ and the tunnel was not idle, its session did not take
    /// them, so a restart is offered. A mark kept from an earlier launch ends when the system says the tunnel is idle. Skipped
    /// while another change is under way, which saves its own result; the next launch or disconnect checks again.
    func reconcileInstalledConfigurations() async {
        guard backend != nil, profilesUnavailable == nil, !restorationPending, !isBusy, !applied.reconciling,
              !profiles.isEmpty || !applied.pending.isEmpty else { return }
        applied.reconciling = true
        isBusy = true
        defer { isBusy = false; applied.reconciling = false }
        // One read of the system for every tunnel: the connection switch is off for as long as this takes.
        guard let tunnels = await applied.access.tunnels() else { return }
        let installed = Dictionary(tunnels.map { ($0.profileID, $0) }, uniquingKeysWith: { first, _ in first })
        var marks = applied.pending.filter { installed[$0]?.isIdle == false }
        for profile in profiles {
            guard let saved = installed[profile.id]?.configuration else { continue }
            let wanted = ProtocolConfigurationBuilder.build(profile, platform: .iOS)
            guard saved != wanted, let predates = try? await applied.access.write(profile) else { continue }
            if predates, saved.ios != wanted.ios {
                marks.insert(profile.id)
            }
        }
        if marks != applied.pending {
            applied.pending = marks
            if !persistPending() { operationMessage = "Settings could not be saved." }
        }
    }

    /// Writes a changed protection policy to the system's configuration at once, also while the tunnel runs: the running
    /// session keeps what it started with, and every later start reads the saved change. `predates` is true when the system
    /// had the tunnel in any state other than idle at the write.
    func persistProtection(
        _ updated: TunnelProfile, previous: TunnelProfile, whileRunning: Bool,
    ) async throws -> (profile: TunnelProfile, predates: Bool) {
        let outcome = WriteOutcome()
        let write = applied.access.write
        let installNow = installProfile
        let writeNow: @Sendable (TunnelProfile) async throws -> Void = { profile in
            let predates = try await write(profile)
            await outcome.note(predates)
        }
        let install: @Sendable (TunnelProfile) async throws -> Void = whileRunning ? writeNow : installNow
        if let profileRepository {
            let manager = MobileProfileRepository.Manager(install: install, remove: profileManager.remove)
            let saved = try await profileRepository.saveKeepingKeys(updated, previous: previous, manager: manager)
            return await (saved, outcome.predates)
        }
        guard whileRunning else { return try await (saveKeepingKeys(updated, previous: previous), false) }
        try await store.save(updated)
        do { try await install(updated) }
        catch {
            try? await store.save(previous)
            throw error
        }
        return await (updated, outcome.predates)
    }

    /// The kill switch for a tunnel that has just proved itself: saved, and then really in force. A tunnel that is up is
    /// restarted (stop, start) and waited for, with one status line. If the restart fails the tunnel is left as the failure
    /// handling defines (stopped, or stopped and reported) and the person is told whether it is off, and that the kill switch
    /// is on at the next connect.
    func armKillSwitch(_ policy: ProtectionPolicy, for id: UUID) async -> Bool {
        guard await saveProtection(policy, for: id) else { return false }
        guard protectionRestartID == id else { return true }
        applied.killSwitchRestartingID = id
        defer { applied.killSwitchRestartingID = nil }
        switch await performRestart(id) {
        case .started:
            let up = await waitUntilUp(id)
            if operationMessage != nil || !up {
                operationMessage = isTunnelOn(id) ? PlatformStrings.killSwitchNextConnect : PlatformStrings.killSwitchTunnelOff
            }
        case .off:
            // The start was refused: nothing is coming up, so nothing is waited for.
            operationMessage = PlatformStrings.killSwitchTunnelOff
        case .unchanged:
            operationMessage = PlatformStrings.killSwitchNextConnect
        }
        return true
    }

    /// Restarts a running tunnel so a saved protection change reaches the system: it is stopped and started, and the start
    /// reads the configuration that was saved.
    func restartTunnel(_ id: UUID) async {
        _ = await performRestart(id)
    }

    func performRestart(_ id: UUID) async -> RestartResult {
        guard !isBusy else {
            operationMessage = IOSEditFeedback.busy
            return .unchanged
        }
        guard let backend else {
            operationMessage = backendMessage
            return .unchanged
        }
        isBusy = true
        defer { isBusy = false }
        let name = profileName(id)
        manualStopRequested = true
        do { try await backend.stop(id) }
        catch {
            operationMessage = IOSEditFeedback.restartFailed(name)
            // The stop turned connect on demand off before it asked the tunnel to go down, which can still happen. The saved
            // rules, always-on lockdown among them, are armed again so that they bring it back; a newer start or stop decides
            // for itself.
            if Self.reason(error) != .cancelled, await followOnDemandRules(id) == nil {
                operationMessage = IOSEditFeedback.restartFailedOnDemandOff(name)
            }
            return .unchanged
        }
        if case .failed = await startTunnel(id, using: backend) {
            operationMessage = IOSEditFeedback.restartFailed(name)
            return .off
        }
        operationMessage = nil
        return .started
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

/// Whether the system had a tunnel running when a write went through; the write closure is sendable, so it reports here.
private actor WriteOutcome {
    private(set) var predates = false

    func note(_ value: Bool) {
        predates = predates || value
    }
}
