// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal
import Foundation
import WGEXCore
import WGEXNEClient
import WGEXUI

/// Pause for Sign-In. A sign-in page on hotel or airport Wi-Fi cannot load while the kill switch is in force, so the VPN
/// configuration is written without it, the tunnel is restarted, and two minutes later (or at End Now) the saved setting is
/// written back and the tunnel is restarted again. The saved setting itself is never edited, so nothing that reads the
/// profile can see a pause. What can: the VPN configuration, which any start of the tunnel reads. Every write goes through
/// `NEManagerClient.saveConfiguration` (via `SavedConfigurationAccess.write`), the one writer, under its gate; a restart is
/// `stop` then `start`, each of which reloads before it writes. The "pending" mark of the tunnel is kept as the client reports
/// it: a write that finds the tunnel not idle marks it, a restart clears it, and the mark is saved in the same file write as
/// the window. The window is saved with the app's preferences so a relaunch finds it: an open window goes on, one that ended
/// meanwhile is ended at once, and the configuration is rewritten with the saved setting. While the app is suspended nothing
/// can end it (the warning says so); a local notification tells the person, and the window ends as soon as the app runs.
///
/// A window always ends: a skipped or failed end is tried again (after 5 s, then every 30 s) while the app runs, and a VPN
/// configuration that no longer exists leaves nothing to restore, so the window is dropped. Always-on lockdown is never paused: it
/// also connects the tunnel on every network, which the paused configuration would drop. A pause that ends for any reason other
/// than the person turning the tunnel off in WGEX arms on-demand again when the saved rules are not empty, up or not. The
/// restarts follow what the write reported about the session, never the app's own idea of the status.
internal extension AppModel {
    /// The profile as the VPN configuration should hold it now: the saved one, or its paused copy while a window is open.
    func effectiveConfigurationProfile(_ profile: TunnelProfile) -> TunnelProfile {
        applied.effective(profile)
    }

    var signInPause: IOSSignInPause? { applied.signInPause }

    /// Opens the window: notification permission is asked first (the clock has not started), then the window and the pending
    /// mark are saved in one write (so a relaunch finds them), the paused configuration is written, and the tunnel restarts
    /// only if that write found the session up: a pause never starts an idle tunnel.
    func startSignInPause(_ id: UUID) async {
        guard !isBusy else {
            report(IOSEditFeedback.busy, about: id)
            return
        }
        guard backend != nil, profilesUnavailable == nil, applied.signInPause == nil,
              let listed = profiles.first(where: { $0.id == id }) else { return }
        guard !listed.protection.alwaysOnLockdown else {
            report(PlatformStrings.signInPauseLockdown, about: id)
            return
        }
        guard IOSSignInPause.isOffered(for: listed, tunnelOn: isTunnelOn(id), pause: nil) else { return }
        // A refusal changes nothing else: the pause goes on without the notification.
        await applied.pauseNotices.askPermissionOnce()
        guard !isBusy, applied.signInPause == nil, isTunnelOn(id) else { return }
        isBusy = true
        let pause = IOSSignInPause(profileID: id, from: applied.signInNow())
        let marksBefore = applied.pending
        let sessionsBefore = applied.markedSession
        var predates = false
        do {
            // The stored document is the saved setting; the window never touches it.
            let saved = try await storedProfile(id) ?? listed
            applied.signInPause = pause
            // The running session will predate the write below; the mark is saved with the window.
            notePending(id, changed: true, sessionPredates: true)
            try writeShellPreferences()
            predates = try await applied.access.write(IOSSignInPause.paused(saved))
        } catch { predates = false }
        guard predates else {
            // Failed half-way, or the tunnel went idle meanwhile (there is nothing to pause): the saved setting is what the
            // system must hold, and nothing else changed. The window is dropped only once that setting is written back.
            let restored = await writeBackSaved(pause) != nil
            if restored {
                applied.signInPause = nil
                applied.pending = marksBefore
                applied.markedSession = sessionsBefore
                try? writeShellPreferences()
            }
            isBusy = false
            report(PlatformStrings.signInPauseFailed, about: id)
            // Nothing was taken down, so there is nothing to arm again.
            if !restored { await endSignInPause(restart: false, rearm: false) }
            return
        }
        await recordMarkedSession(id)
        persistPending()
        isBusy = false
        watchSignInPause(pause)
        await applied.pauseNotices.schedule(endingAt: pause.endsAt, now: applied.signInNow())
        operationMessage = nil
        await restartWhenIdle(id)
        // A restart that failed leaves the tunnel off; there is nothing to pause, so the saved setting goes back.
        if operationMessage != nil {
            await endSignInPause(restart: false)
        } else {
            // The new session read the paused configuration: nothing waits for it, and a relaunch must not say otherwise.
            persistPending()
        }
    }

    func endSignInPause() async {
        await endSignInPause(restart: true)
    }

    /// How one try at ending the window went.
    private enum EndOutcome {
        case nothingOpen
        /// Ended; `sessionUp` is what the write found: a session that read the paused configuration is still running.
        case ended(sessionUp: Bool)
        /// Skipped (the app was busy) or failed: the window stays recorded.
        case notEnded
    }

    /// Ends the window: the saved setting is written back, on-demand is armed again unless `rearm` is false (the person turned
    /// the tunnel off in WGEX) and, when asked and the write found the session up, the tunnel restarts so the kill switch is in
    /// force again. A try that is skipped or fails says so once and is tried again while the app runs. `onEnded` hears the write's
    /// answer whenever the window does end. Returns true when it ended now and a session that read the paused configuration runs.
    @discardableResult
    func endSignInPause(restart: Bool, rearm: Bool = true, onEnded: (@MainActor (Bool) -> Void)? = nil) async -> Bool {
        guard applied.signInPause != nil else { return false }
        // Kept with the window, so no later try (a foreground check, a relaunch) arms what the person turned off.
        if !rearm {
            applied.signInPause?.rearms = false
            try? writeShellPreferences()
        }
        applied.signInTimer?.cancel()
        applied.signInTimer = nil
        switch await attemptEnd(restart: restart, rearm: rearm) {
        case .nothingOpen:
            return false
        case let .ended(up):
            onEnded?(up)
            return up
        case .notEnded:
            report(PlatformStrings.signInPauseNotRestored, about: applied.signInPause?.profileID)
            keepTryingToEnd(restart: restart, rearm: rearm, onEnded: onEnded)
            return false
        }
    }

    private func attemptEnd(restart: Bool, rearm: Bool) async -> EndOutcome {
        guard let pause = applied.signInPause else { return .nothingOpen }
        for _ in 0 ..< 50 where isBusy {
            try? await Task.sleep(for: .milliseconds(100))
        }
        guard applied.signInPause?.endsAt == pause.endsAt, applied.signInPause?.profileID == pause.profileID else {
            return .nothingOpen
        }
        guard !isBusy else { return .notEnded }
        isBusy = true
        let id = pause.profileID
        guard let written = await writeBackSaved(pause) else {
            isBusy = false
            return .notEnded
        }
        let (saved, up) = written
        // Read after the write: the person may have turned the tunnel off while it was under way.
        let rearms = applied.signInPause?.rearms != false
        applied.signInPause = nil
        // The session that ran the window read the paused configuration, so a write that found it up leaves it pending until it
        // restarts or is seen idle. The window's end and the mark are one write of the file.
        if saved != nil {
            notePending(id, changed: true, sessionPredates: up)
            if up { await recordMarkedSession(id) }
        } else {
            applied.pending.remove(id)
        }
        if !persistPending() { operationMessage = Self.migrationFailedMessage }
        if rearm, rearms, let saved { await rearmOnDemand(for: saved) }
        isBusy = false
        await applied.pauseNotices.cancel()
        if restart, saved != nil, up {
            await restartWhenIdle(id)
            persistPending()
        }
        return .ended(sessionUp: up)
    }

    /// Writes the saved setting over the paused configuration. `saved` is nil when there is nothing left to restore (no saved
    /// tunnel, or the VPN configuration was removed in Settings or did not come with a restored backup); `up` is whether the
    /// write found the session up. Nil when the write failed and is to be tried again.
    private func writeBackSaved(_ pause: IOSSignInPause) async -> (saved: TunnelProfile?, up: Bool)? {
        let id = pause.profileID
        let listed = profiles.first { $0.id == id }
        guard let saved = await (try? storedProfile(id)) ?? listed else { return (nil, false) }
        do { return try await (saved, applied.access.write(saved)) }
        catch TunnelError.profileNotFound { return (nil, false) }
        catch { return nil }
    }

    /// The pause's restart took on-demand down; whatever ended the window, the saved rules are in force again.
    private func rearmOnDemand(for saved: TunnelProfile) async {
        guard !ProtocolConfigurationBuilder.build(saved, platform: .iOS).onDemandRules.isEmpty else { return }
        switch await followOnDemandRules(saved.id) {
        case .followed: break
        case .waitsForStart: report(IOSEditFeedback.onDemandWaits(profileName(saved.id)), about: saved.id)
        case nil: report(PlatformStrings.signInPauseNotRestored, about: saved.id)
        }
    }

    /// After a skipped or failed end: tries again after `signInRetryFirst`, then every `signInRetryEvery`, until the window is
    /// gone. Replaces the timer, which has done its work.
    private func keepTryingToEnd(restart: Bool, rearm: Bool, onEnded: (@MainActor (Bool) -> Void)?, after: Duration? = nil) {
        applied.signInTimer?.cancel()
        applied.signInTimer = Task { [weak self] in
            try? await Task.sleep(for: after ?? self?.applied.signInRetryFirst ?? .seconds(5))
            guard let self, !Task.isCancelled, applied.signInPause != nil else { return }
            // From here the try must run to its end, so nothing may cancel it: a restart cut short leaves the tunnel off.
            applied.signInTimer = nil
            switch await attemptEnd(restart: restart, rearm: rearm) {
            case .notEnded:
                // Unless another try has taken over meanwhile.
                if applied.signInTimer == nil {
                    keepTryingToEnd(restart: restart, rearm: rearm, onEnded: onEnded, after: applied.signInRetryEvery)
                }
            case let .ended(up):
                onEnded?(up)
            case .nothingOpen:
                break
            }
        }
    }

    /// A restart is refused while another change is under way (a check of the configurations that the last stop queued, say),
    /// so it waits for that to end, up to five seconds, instead of being lost.
    private func restartWhenIdle(_ id: UUID) async {
        for _ in 0 ..< 50 where isBusy {
            try? await Task.sleep(for: .milliseconds(100))
        }
        await restartTunnel(id)
    }

    /// At launch, before the configurations are checked: an open window goes on, one that ended while the app was not running
    /// is ended now. The tunnel's state is not known yet then, so a restart waits for the first report that shows it up, and
    /// only when the write found the session up (a tunnel found idle is never restarted by an old window).
    func resumeSignInPause() async {
        guard let pause = applied.signInPause else { return }
        let tunnelGone = !profiles.contains { $0.id == pause.profileID }
        guard pause.hasEnded(at: applied.signInNow()) || tunnelGone else {
            watchSignInPause(pause)
            return
        }
        applied.restartForEndedPause = nil
        await endSignInPause(restart: false) { [weak self] up in
            self?.applied.restartForEndedPause = up ? pause.profileID : nil
        }
    }

    /// The app is in the foreground again: a window whose time ran out while it was suspended ends now, not at the next tick.
    /// Not while the launch is still reading the stored state: `resumeSignInPause` handles the window then.
    func checkSignInPause() async {
        guard !restorationPending, let pause = applied.signInPause, pause.hasEnded(at: applied.signInNow()) else { return }
        await endSignInPause(restart: true)
    }

    /// The first report that shows the tunnel of an ended window up restarts it, once, so the saved kill switch is in force.
    func restartIfPauseEnded(_ update: TunnelStatus) {
        guard let id = applied.restartForEndedPause, update.activeProfileID == id else { return }
        switch update.phase {
        case .active, .reasserting:
            applied.restartForEndedPause = nil
            Task { await restartWhenIdle(id) }
        default:
            break
        }
    }

    /// Ends the window when its time is up. The clock is read each step, so a long suspension is seen as soon as the app runs.
    private func watchSignInPause(_ pause: IOSSignInPause) {
        applied.signInTimer?.cancel()
        applied.signInTimer = Task { [weak self] in
            while let self, !Task.isCancelled {
                if pause.hasEnded(at: applied.signInNow()) { break }
                try? await Task.sleep(for: applied.signInPoll)
            }
            guard let self, !Task.isCancelled else { return }
            applied.signInTimer = nil
            await endSignInPause(restart: true)
        }
    }

    /// Another tunnel is being started, so a window on any other one is over. `stopped` is the tunnel that start turned off:
    /// its window ends as for Disconnect. A tunnel that was down already was not turned off here, so it is armed again.
    func endSignInPauseForSwitch(to id: UUID, stopped: UUID?) {
        guard let paused = applied.signInPause?.profileID, paused != id else { return }
        let rearm = paused != stopped
        Task { await endSignInPause(restart: false, rearm: rearm) }
    }

    /// A tunnel the person turned off in the app has nothing left to pause: the saved setting
    /// goes back and nothing is restarted or armed.
    func endSignInPauseAfterStop(_ id: UUID) {
        guard applied.signInPause?.profileID == id else { return }
        Task { await endSignInPause(restart: false, rearm: false) }
    }
}
