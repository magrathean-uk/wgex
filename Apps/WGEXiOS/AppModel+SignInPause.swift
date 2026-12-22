// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal
import Foundation
import WGEXCore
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
internal extension AppModel {
    /// The profile as the VPN configuration should hold it now: the saved one, or its paused copy while a window is open.
    func effectiveConfigurationProfile(_ profile: TunnelProfile) -> TunnelProfile {
        applied.effective(profile)
    }

    var signInPause: IOSSignInPause? { applied.signInPause }

    /// Opens the window: notification permission is asked first (the clock has not started), then the window and the pending
    /// mark are saved in one write (so a relaunch finds them), the paused configuration is written, and the tunnel restarts.
    func startSignInPause(_ id: UUID) async {
        guard !isBusy else {
            operationMessage = IOSEditFeedback.busy
            return
        }
        guard backend != nil, profilesUnavailable == nil, applied.signInPause == nil,
              let listed = profiles.first(where: { $0.id == id }),
              IOSSignInPause.isOffered(for: listed, tunnelOn: isTunnelOn(id), pause: nil) else { return }
        // A refusal changes nothing else: the pause goes on without the notification.
        await applied.pauseNotices.askPermissionOnce()
        guard !isBusy, applied.signInPause == nil, isTunnelOn(id) else { return }
        isBusy = true
        let pause = IOSSignInPause(profileID: id, from: applied.signInNow())
        let marksBefore = applied.pending
        do {
            // The stored document is the saved setting; the window never touches it.
            let saved = try await storedProfile(id) ?? listed
            applied.signInPause = pause
            // The running session will predate the write below; the mark is saved with the window.
            notePending(id, changed: true, sessionPredates: true)
            try writeShellPreferences()
            let predates = try await applied.access.write(IOSSignInPause.paused(saved))
            if !predates {
                notePending(id, changed: true, sessionPredates: false)
                persistPending()
            }
        } catch {
            applied.signInPause = nil
            applied.pending = marksBefore
            try? writeShellPreferences()
            // A write that failed half-way is made good again; the saved setting is what the system must hold.
            _ = try? await applied.access.write(listed)
            isBusy = false
            operationMessage = PlatformStrings.signInPauseFailed
            return
        }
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

    /// Ends the window: the saved setting is written back, and (when asked and the tunnel is up) the tunnel restarts so the
    /// kill switch is in force again. A write that fails leaves the window recorded, so End Now and the next launch retry it.
    func endSignInPause(restart: Bool) async {
        guard let pause = applied.signInPause else { return }
        applied.signInTimer?.cancel()
        applied.signInTimer = nil
        for _ in 0 ..< 50 where isBusy {
            try? await Task.sleep(for: .milliseconds(100))
        }
        guard !isBusy, applied.signInPause == pause else { return }
        isBusy = true
        let id = pause.profileID
        let saved: TunnelProfile?
        do { saved = try await storedProfile(id) ?? profiles.first { $0.id == id } }
        catch { saved = profiles.first { $0.id == id } }
        var predates = false
        if let saved {
            do { predates = try await applied.access.write(saved) }
            catch {
                isBusy = false
                operationMessage = PlatformStrings.signInPauseNotRestored
                return
            }
        }
        applied.signInPause = nil
        // The session that ran the window read the paused configuration, so a write found it up leaves it pending until it
        // restarts or is seen idle. The window's end and the mark are one write of the file.
        if saved != nil {
            notePending(id, changed: true, sessionPredates: predates)
        }
        if !persistPending() { operationMessage = Self.migrationFailedMessage }
        isBusy = false
        await applied.pauseNotices.cancel()
        if restart, saved != nil, isTunnelOn(id) {
            await restartWhenIdle(id)
            persistPending()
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
    /// is ended now. The tunnel's state is not known yet then, so a restart waits for the first report that shows it up.
    func resumeSignInPause() async {
        guard let pause = applied.signInPause else { return }
        let tunnelGone = !profiles.contains { $0.id == pause.profileID }
        guard pause.hasEnded(at: applied.signInNow()) || tunnelGone else {
            watchSignInPause(pause)
            return
        }
        await endSignInPause(restart: false)
        if applied.signInPause == nil, !tunnelGone { applied.restartForEndedPause = pause.profileID }
    }

    /// The app is in the foreground again: a window whose time ran out while it was suspended ends now, not at the next tick.
    func checkSignInPause() async {
        guard let pause = applied.signInPause, pause.hasEnded(at: applied.signInNow()) else { return }
        await endSignInPause(restart: true)
    }

    /// The first report that shows the tunnel of an ended window up restarts it, once, so the saved kill switch is in force.
    func restartIfPauseEnded(_ update: TunnelStatus) {
        guard let id = applied.restartForEndedPause, update.activeProfileID == id else { return }
        switch update.phase {
        case .active, .reasserting:
            applied.restartForEndedPause = nil
            Task { await restartWhenIdle(id) }
        case .idle, .failed:
            applied.restartForEndedPause = nil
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

    /// A tunnel the person turned off in the app has nothing left to pause: the saved setting goes back.
    func endSignInPauseAfterStop(_ id: UUID) {
        guard applied.signInPause?.profileID == id else { return }
        Task { await endSignInPause(restart: false) }
    }
}
