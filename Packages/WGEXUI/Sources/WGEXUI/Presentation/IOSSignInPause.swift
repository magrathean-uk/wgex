// SPDX-License-Identifier: MIT
import Foundation
import WGEXCore

/// Pause for Sign-In on iPhone and iPad: a hotel or airport sign-in page cannot load while the kill switch blocks traffic outside
/// the tunnel, so the tunnel is restarted without the kill switch for a short window and again, with it, when the window ends.
/// The saved setting never changes. Only the VPN configuration does, and the app writes the saved setting back as soon as
/// the window ends or the app next runs, so what the next start of the tunnel by anyone reads is the saved setting.
public nonisolated struct IOSSignInPause: Codable, Hashable, Sendable {
    /// How long the window lasts: the Mac's sign-in window default (two minutes). iPhone and iPad have no setting for it.
    public static let length: TimeInterval = 120

    public let profileID: UUID
    public let endsAt: Date

    public init(profileID: UUID, from start: Date) {
        self.profileID = profileID
        endsAt = start.addingTimeInterval(Self.length)
    }

    /// Seconds left, never negative.
    public func remaining(at now: Date) -> TimeInterval {
        max(0, endsAt.timeIntervalSince(now))
    }

    public func hasEnded(at now: Date) -> Bool {
        now >= endsAt
    }

    /// "1:59": minutes and seconds left, rounded up so the last second reads 0:01 and the window never shows 0:00 while open.
    public func countdown(at now: Date) -> String {
        let seconds = Int(remaining(at: now).rounded(.up))
        return "\(seconds / 60):" + String(format: "%02d", seconds % 60)
    }

    /// The profile as the VPN configuration is written for the window: the kill switch, and lockdown, which implies it, are not
    /// in force, and nothing else changes. This copy is only ever written to the system, never saved.
    public static func paused(_ profile: TunnelProfile) -> TunnelProfile {
        var copy = profile
        copy.protection.killSwitch = false
        copy.protection.alwaysOnLockdown = false
        copy.protection.ios.includeAllNetworks = false
        return copy
    }

    /// The offer is made while the kill switch is in force on a tunnel that is on, and while no window is open: a tunnel that
    /// is off blocks nothing, and one window at a time is enough.
    public static func isOffered(for profile: TunnelProfile, tunnelOn: Bool, pause: IOSSignInPause?) -> Bool {
        pause == nil && tunnelOn && profile.protection.effectiveIOS.includeAllNetworks
    }
}

/// Words of Pause for Sign-In. The warning is the Mac's sentence, with the limit of a phone app that is suspended in the
/// background.
public nonisolated extension PlatformStrings {
    static let signInPause = "Pause for Sign-In"
    static let signInPauseEnd = "End Now"
    static let signInPauseWarning = [
        MacStrings.signInWindowWarning,
        "The kill switch stays off until WGEX is opened again: WGEX ends the pause after two minutes only while it is open.",
        "If you leave it, open WGEX again to turn the kill switch back on.",
    ].joined(separator: " ")
    static let signInPauseOpen = "Paused for sign-in. The kill switch is off until WGEX is opened again after the pause ends."
    /// The local notification that tells the person a pause ended while WGEX was in the background.
    static let signInPauseEndedNotice = "The sign-in pause has ended. Open WGEX to turn the kill switch back on."
    static let signInPauseFailed = "The pause could not be started. The kill switch is unchanged."
    static let signInPauseNotRestored = "The kill switch could not be restored. Choose End Now to try again; WGEX also tries whenever it opens."
}
