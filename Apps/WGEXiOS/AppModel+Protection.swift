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
    internal var pending: Set<UUID> = [] {
        didSet { markedSession = markedSession.filter { pending.contains($0.key) } }
    }

    /// When the provider started the session a mark was set under; a different start later means a new session. Stored with the
    /// mark (ios-shell.json), so a relaunch still knows which session it stands for.
    @ObservationIgnored internal var markedSession: [UUID: Date] = [:]
    /// What the system said about the running session in the write that is under way (AppModel+Session.swift).
    @ObservationIgnored internal let outcome = SessionOutcome()
    /// True while the kill switch is being turned on by a restart of the tunnel.
    internal var killSwitchRestarting = false
    /// The Pause for Sign-In window that is open (saved with the preferences; AppModel+SignInPause.swift).
    internal var signInPause: IOSSignInPause?
    /// The ordinary text of the notification that ends a pause (scheduled and removed through this seam; tests substitute it).
    @ObservationIgnored internal var pauseNotices: any SignInPauseNotifying = SystemSignInPauseNotices()
    /// The tunnel whose window ended while the app was not running: it restarts once it is seen up.
    @ObservationIgnored internal var restartForEndedPause: UUID?
    @ObservationIgnored internal var signInTimer: Task<Void, Never>?
    /// The clock and the check interval of the window; tests substitute them.
    @ObservationIgnored internal var signInNow: @Sendable () -> Date = { Date() }
    @ObservationIgnored internal var signInPoll: Duration = .seconds(1)
    /// How long an end that was skipped or failed waits for its first new try, and between the tries after it. Tests shorten them.
    @ObservationIgnored internal var signInRetryFirst: Duration = .seconds(5)
    @ObservationIgnored internal var signInRetryEvery: Duration = .seconds(30)
    /// The system's saved configurations; tests substitute fixed values.
    @ObservationIgnored internal var access = SavedConfigurationAccess.none
    @ObservationIgnored internal var reconciling = false
    /// How long a restart for the kill switch waits for the tunnel to be up again. Tests shorten it.
    @ObservationIgnored internal var settleTimeout: Duration = .seconds(45)

    internal init() {}

    /// The profile as its VPN configuration is written now: the saved one, or its paused copy while a window is open on it.
    internal func effective(_ profile: TunnelProfile) -> TunnelProfile {
        signInPause?.profileID == profile.id ? IOSSignInPause.paused(profile) : profile
    }

    internal func forget(_ id: UUID) {
        pending.remove(id)
    }
}

/// How a restart for a protection change ended.
internal enum RestartResult: Equatable {
    /// The tunnel was stopped and a start was requested.
    case started
    /// The tunnel could not be stopped, or the request was refused before anything was done: it runs as it did.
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

    var killSwitchRestarting: Bool { applied.killSwitchRestarting }

    func connectedDate(of id: UUID) async -> Date? { await applied.access.connectedDate(id) }

    /// A tunnel that is seen idle has ended its session: nothing waits any more, and the next session reads the saved
    /// configuration. A tunnel that went down also gets its saved configuration checked once more.
    func noteSession(previous: TunnelPhase, update: TunnelStatus) {
        switch update.phase {
        case .active:
            restartIfPauseEnded(update)
            if let id = update.activeProfileID, applied.pending.contains(id) {
                Task { await compareSession(id) }
            }
        case .reasserting:
            restartIfPauseEnded(update)
        case .idle, .failed:
            if !Self.isIdle(previous) {
                if !applied.pending.isEmpty {
                    applied.pending = []
                    persistPending()
                }
                Task { await reconcileSoon() }
            } else if !applied.pending.isEmpty {
                Task { await confirmIdleMarks() }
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
        guard backend != nil, profilesUnavailable == nil, !restorationPending, !isBusy, !applied.reconciling else { return }
        // Nothing is saved yet and nothing waits: there is nothing to read, and the app is not made busy for it.
        guard !profiles.isEmpty || !applied.pending.isEmpty else { return }
        applied.reconciling = true
        isBusy = true
        defer { isBusy = false; applied.reconciling = false }
        // One read of the system gives every saved configuration and whether its tunnel is idle.
        guard let saved = await applied.access.tunnels() else { return }
        var marks = applied.pending
        for id in marks where saved.first(where: { $0.profileID == id })?.isIdle ?? true {
            marks.remove(id)
        }
        let started = await rewriteDifferent(saved)
        marks.formUnion(started)
        let changed = marks != applied.pending
        applied.pending = marks
        for id in started {
            await recordMarkedSession(id)
        }
        if changed || !started.isEmpty {
            if !persistPending() { operationMessage = "Settings could not be saved." }
        }
    }

    /// Writes again every tunnel whose saved configuration differs from its profile's; returns those whose running session did not
    /// take flags the system reads at connect.
    private func rewriteDifferent(_ saved: [SavedTunnel]) async -> Set<UUID> {
        var started: Set<UUID> = []
        for profile in profiles {
            guard let current = saved.first(where: { $0.profileID == profile.id })?.configuration else { continue }
            // While a Pause for Sign-In window is open the configuration is meant to differ from the saved setting.
            let effective = effectiveConfigurationProfile(profile)
            let wanted = ProtocolConfigurationBuilder.build(effective, platform: .iOS)
            guard current != wanted, let predates = try? await applied.access.write(effective) else { continue }
            if predates, current.ios != wanted.ios { started.insert(profile.id) }
        }
        return started
    }

    /// Writes a changed protection policy to the system's configuration at once, also while the tunnel runs: the running
    /// session keeps what it started with, and every later start reads the saved change. Where the tunnel has a manager the
    /// write is the client's `saveConfiguration`, whatever the app's own idea of its status; its answer says whether the
    /// session predates the write (the system had the tunnel in any state other than idle).
    func persistProtection(
        _ updated: TunnelProfile, previous: TunnelProfile, whileRunning: Bool,
    ) async throws -> (profile: TunnelProfile, predates: Bool) {
        let write = applied.access.write
        let installNow = installProfile
        let state = applied
        let hasSystem = applied.access.hasSystem
        let writeNow: @Sendable (TunnelProfile) async throws -> Void = { profile in
            // A window open on this tunnel keeps its configuration paused; the saved setting is what changes.
            let configured = await state.effective(profile)
            try await state.outcome.note(write(configured))
        }
        let install: @Sendable (TunnelProfile) async throws -> Void = { profile in
            guard whileRunning || hasSystem else { return try await installNow(profile) }
            do { try await writeNow(profile) }
            // No manager yet: the install creates it (disabled) and cannot find a session that runs.
            catch TunnelError.profileNotFound where hasSystem { try await installNow(profile) }
        }
        await state.outcome.reset()
        if let profileRepository {
            let manager = MobileProfileRepository.Manager(install: install, remove: profileManager.remove)
            let saved = try await profileRepository.saveKeepingKeys(updated, previous: previous, manager: manager)
            return await (saved, state.outcome.predates)
        }
        guard whileRunning || hasSystem else { return try await (saveKeepingKeys(updated, previous: previous), false) }
        try await store.save(updated)
        do { try await install(updated) }
        catch {
            try? await store.save(previous)
            throw error
        }
        return await (updated, state.outcome.predates)
    }

    /// The kill switch for a tunnel that has just proved itself: saved, and then really in force. A tunnel that is up is
    /// restarted (stop, start) and waited for, with one status line. If the restart fails the tunnel is left as the failure
    /// handling defines (stopped, or stopped and reported) and the person is told whether it is off, and that the kill switch
    /// is on at the next connect.
    func armKillSwitch(_ policy: ProtectionPolicy, for id: UUID) async -> Bool {
        guard await saveProtection(policy, for: id) else { return false }
        guard protectionRestartID == id else { return true }
        applied.killSwitchRestarting = true
        defer { applied.killSwitchRestarting = false }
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
            return .unchanged
        }
        if case .failed = await startTunnel(id, using: backend) {
            operationMessage = IOSEditFeedback.restartFailed(name)
            return .off
        }
        operationMessage = nil
        return .started
    }

    /// True once `id` reports active again after a restart; false when it fails, goes idle for good or the wait runs out. The
    /// first idle after "preparing" is a restart that ended with the tunnel off, with or without a reason.
    private func waitUntilUp(_ id: UUID) async -> Bool {
        let deadline = ContinuousClock.now.advanced(by: applied.settleTimeout)
        var sawPreparing = false
        while ContinuousClock.now < deadline {
            switch status.phase {
            case .active where activeProfileID == id: return true
            case .failed: return false
            case .preparing, .configuring: sawPreparing = true
            case .idle where sawPreparing: return false
            default: break
            }
            try? await Task.sleep(for: .milliseconds(100))
        }
        return false
    }
}
