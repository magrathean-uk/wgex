// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal
import Foundation
import UserNotifications
import WGEXUI

/// The one local notification of a Pause for Sign-In window: it tells the person, once, that the window has ended while the
/// app was suspended and nothing could turn the kill switch back on. Scheduled when the window starts, removed when it ends
/// any other way. Tests substitute a recorder.
internal nonisolated protocol SignInPauseNotifying: Sendable {
    /// Asks for permission the first time (and only then); a refusal has no other effect.
    func askPermissionOnce() async
    /// Schedules the notice for `date` when notifications are allowed; does nothing otherwise.
    func schedule(endingAt date: Date, now: Date) async
    /// Removes the pending notice and one already delivered.
    func cancel() async
}

internal nonisolated struct SystemSignInPauseNotices: SignInPauseNotifying {
    private static let identifier = "wgex.signInPause.end"

    internal func askPermissionOnce() async {
        let center = UNUserNotificationCenter.current()
        guard await center.notificationSettings().authorizationStatus == .notDetermined else { return }
        _ = try? await center.requestAuthorization(options: [.alert, .sound])
    }

    internal func schedule(endingAt date: Date, now: Date) async {
        let center = UNUserNotificationCenter.current()
        switch await center.notificationSettings().authorizationStatus {
        case .authorized, .provisional, .ephemeral: break
        default: return
        }
        let content = UNMutableNotificationContent()
        content.title = "WGEX"
        content.body = PlatformStrings.signInPauseEndedNotice
        content.sound = .default
        let trigger = UNTimeIntervalNotificationTrigger(timeInterval: max(1, date.timeIntervalSince(now)), repeats: false)
        try? await center.add(UNNotificationRequest(identifier: Self.identifier, content: content, trigger: trigger))
    }

    internal func cancel() async {
        let center = UNUserNotificationCenter.current()
        center.removePendingNotificationRequests(withIdentifiers: [Self.identifier])
        center.removeDeliveredNotifications(withIdentifiers: [Self.identifier])
    }
}

/// The fixture backend (UI tests, screenshots) asks the system for nothing: no permission alert may cover the screen.
internal nonisolated struct NoSignInPauseNotices: SignInPauseNotifying {
    internal func askPermissionOnce() async {}
    internal func schedule(endingAt _: Date, now _: Date) async {}
    internal func cancel() async {}
}
