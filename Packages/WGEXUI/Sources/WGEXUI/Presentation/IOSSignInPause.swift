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
    /// False once the person turned the tunnel off during the window: whenever it ends, on-demand is not armed again.
    public var rearms: Bool?

    public init(profileID: UUID, from start: Date) {
        self.profileID = profileID
        endsAt = start.addingTimeInterval(Self.length)
    }

    /// Seconds left, never negative.
    public func remaining(at now: Date) -> TimeInterval {
        max(0, endsAt.timeIntervalSince(now))
    }

    public func hasEnded(at now: Date) -> Bool {
        // A clock set back must not stretch the window: more time left than a whole window means it is over.
        now >= endsAt || endsAt.timeIntervalSince(now) > Self.length
    }

    /// "1:59": minutes and seconds left, rounded up so the last second reads 0:01 and the window never shows 0:00 while open.
    public func countdown(at now: Date) -> String {
        let seconds = Int(remaining(at: now).rounded(.up))
        return "\(seconds / 60):" + String(format: "%02d", seconds % 60)
    }

    /// The profile as the VPN configuration is written for the window: only what the kill switch itself sets is off. On-demand
    /// rules and lockdown are never touched (a tunnel with lockdown on is not paused at all). Written to the system, never saved.
    public static func paused(_ profile: TunnelProfile) -> TunnelProfile {
        var copy = profile
        copy.protection.killSwitch = false
        copy.protection.ios.includeAllNetworks = false
        return copy
    }

    /// The offer is made while the kill switch is in force on a tunnel that is on, and while no window is open: a tunnel that
    /// is off blocks nothing, and one window at a time is enough. Never with always-on lockdown: it also connects the tunnel on
    /// every network, which a paused configuration would drop (the Mac has the same rule for its sign-in window).
    public static func isOffered(for profile: TunnelProfile, tunnelOn: Bool, pause: IOSSignInPause?) -> Bool {
        pause == nil && tunnelOn && !profile.protection.alwaysOnLockdown && profile.protection.effectiveIOS.includeAllNetworks
    }

    /// The one line that says why the pause is not offered, while lockdown holds it back on a tunnel that is on.
    public static func lockdownRefusal(for profile: TunnelProfile, tunnelOn: Bool, pause: IOSSignInPause?) -> String? {
        pause == nil && tunnelOn && profile.protection.alwaysOnLockdown ? PlatformStrings.signInPauseLockdown : nil
    }
}

/// What the Protection page shows for the Kill switch while a window is open on its tunnel (and not otherwise).
public nonisolated struct IOSKillSwitchPausePresentation: Equatable, Sendable {
    public let pause: IOSSignInPause?

    public init(pause: IOSSignInPause?, profileID: UUID?) {
        self.pause = pause?.profileID == profileID ? pause : nil
    }

    public var isPaused: Bool { pause != nil }
    /// The control is drawn disabled: it holds the saved value, which is not what is in force.
    public var switchDisabled: Bool { isPaused }
    /// "Blocks traffic outside the tunnel…" is false while the window is open.
    public var showsKillSwitchNote: Bool { !isPaused }

    /// "Saved: on. Paused for sign-in, 1:23 left"; nil when no window is open.
    public func caption(savedOn: Bool, at now: Date) -> String? {
        pause.map { PlatformStrings.signInPauseSaved(on: savedOn, countdown: $0.countdown(at: now)) }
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
    static let signInPauseOpen = "Paused for sign-in. WGEX turns the kill switch back on when the countdown ends, if WGEX is open."
    static let signInPauseLockdown = "No sign-in pause while always-on lockdown is on. Turn lockdown off to sign in to this network, then turn it back on."
    static func signInPauseSaved(on: Bool, countdown: String) -> String {
        "Saved: \(on ? "on" : "off"). Paused for sign-in, \(countdown) left"
    }

    /// The local notification that tells the person a pause ended while WGEX was in the background. It names no tunnel or server.
    static let signInPauseEndedNotice = "The sign-in time is over, but the kill switch is still off. Open WGEX to turn it back on."
    static let signInPauseFailed = "The pause could not be started. The kill switch is unchanged."
    static let signInPauseNotRestored = "The kill switch could not be restored yet. WGEX keeps trying while it is open. You can also choose End Now."
}
