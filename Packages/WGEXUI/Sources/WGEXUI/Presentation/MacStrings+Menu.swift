// SPDX-License-Identifier: MIT

import Foundation
import WGEXCore

/// Copy for the standard Mac status menu.
public nonisolated extension MacStrings {
    static let menuUnknown = StatusWords.unknown
    static let menuOpenWGEX = "Open WGEX…"
    static let manageTunnels = "Manage Tunnels…"
    static let importTunnelsFromFile = "Import Tunnels from File…"
    static let menuSignInConfirmation = "Sign In to This Network"
    static let menuSignInWarning = "Opening a sign-in window temporarily allows unprotected web traffic."
    static let menuSignIn = "Sign In to This Network…"
    static let menuEndSignIn = "End Sign-In Now"
    static let menuBlocked = "Kill switch is blocking traffic"
    static let menuSignInMayHelp = "A Wi-Fi sign-in page may be in the way"
    /// The one line the tunnel page and the menu give where the sign-in offer would be, while Lockdown is on.
    static let signInLockdownLine = "No sign-in window while Lockdown is on."
    /// The service's refusal of a window under Lockdown, as the app shows it (`SignInLockdownCopy.message` in full).
    static let signInLockdownTitle = "Lockdown is on, so there is no sign-in window"
    static let signInLockdownConsequence = SignInLockdownCopy.nextStep
    static let menuMoreTime = "More Time"
    static let signInExtendedOnce = "This window was extended once."
    static let menuSignInOpen = "Sign-in window is open"
    static let menuServiceUnavailable = "Background service is not answering"
    static let menuWaiting = "Waiting for the server to answer"
    static let menuActivating = StatusWords.activating
    static let menuReconnecting = StatusWords.reconnectingState
    static let menuTrafficBlocked = StatusWords.trafficBlocked
    static let menuNotProtected = StatusWords.notProtected
    static let menuInterface = "Interface"
    static let menuAddress = "Address"
    static let menuIPv6Address = "IPv6 Address"
    static let menuHandshake = "Handshake"
    static let menuKillSwitch = "Kill Switch"
    static let menuKillSwitchOn = "On"
    static let endTrialTitle = "End the Cutover Trial?"
    static let endTrialKeep = "Keep Trial"
    static let endTrialConfirm = "End Trial"
    static let trialRunning = "A cutover trial is running. Keep this tunnel with wgex cutover confirm, or end the trial with wgex cutover abort."
    static let trialChanged = "The cutover trial changed before it could be ended, so nothing was stopped. Check its state, then try again."
    static let registerAgainUnreachedTitle = "Register WGEX Again?"
    static let registerAgainUnreachedWarning = "WGEX cannot reach its service. If a cutover trial is armed, registering again rolls it back."

    static func menuStatus(_ value: String) -> String {
        "Status: \(value)"
    }

    static func menuUnprotected(_ remaining: TimeInterval) -> String {
        "Unprotected for \(UIFormat.countdown(remaining))"
    }

    /// The status line when only an old report is left: the meaning stays "Unknown", with the report's age.
    static func menuStatusLastReport(_ value: String, age: String) -> String {
        "Status: \(value), last report \(age)"
    }

    /// The deadline counts awake time. The terminal's `wgex status` says the same, so both agree across sleep.
    static let trialAwakeTime = "awake time"
    static let trialSleepPauses = "sleep pauses the timer"

    /// The armed trial's line under the status line (M04-T34).
    static func menuCutoverTrial(until deadline: Date) -> String {
        "Cutover trial: confirm by \(deadline.formatted(date: .omitted, time: .shortened)) (\(trialAwakeTime))"
    }

    /// Hover text for the trial line.
    static let menuCutoverTrialHelp =
        "The deadline counts awake time only: \(trialSleepPauses), so the clock time moves later while the Mac sleeps. "
            + "Keep the tunnel with wgex cutover confirm, or end the trial with wgex cutover abort."

    /// Why ending the trial is asked first: the rollback restores the network from before the trial, without the tunnel.
    static func endTrialWarning(until deadline: Date?) -> String {
        let window = deadline
            .map { " until \($0.formatted(date: .omitted, time: .shortened)) (\(trialAwakeTime); \(trialSleepPauses))" } ?? ""
        return "This tunnel is on trial\(window). Ending the trial now rolls the network back to how it was before the trial: "
            + "the tunnel goes down and traffic leaves without it. To keep the tunnel, run wgex cutover confirm."
    }

    static func menuDetail(_ label: String, _ value: String) -> String {
        "\(label): \(value)"
    }

    static func menuTransfer(rate: Double?, total: UInt64?) -> String {
        let current = rate.map(UIFormat.rate) ?? unavailable
        let bytes = total.map(UIFormat.bytes) ?? unavailable
        return "\(current) (\(bytes))"
    }
}
