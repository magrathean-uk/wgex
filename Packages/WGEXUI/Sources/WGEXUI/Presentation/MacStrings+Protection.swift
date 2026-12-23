// SPDX-License-Identifier: MIT

import Foundation
import WGEXCore

/// Enforcement controls, captive windows, exclusions and policy consequences.
public nonisolated extension MacStrings {
    /// Copy used in Mac Settings.
    static let text5Minutes = "5 minutes"
    /// Copy used in Mac Settings.
    static let text10Minutes = "10 minutes"
    /// Copy used in Mac Settings.
    static let unprotectedWebTrafficIsAllowed = "Unprotected web traffic is allowed for this duration when you open a sign-in window."
    /// Final confirmation action; entry points retain their ellipsis because they open this sheet.
    static let confirmOpenCaptiveWindow = "Open Sign-In Window"
    /// Copy used in the Mac details grid and the Mac protection controls.
    static let killSwitch = "Kill switch"
    /// Copy used in the Mac onboarding flow and the Mac protection controls.
    static let lockdown = "Lockdown"
    /// Copy used in the Mac protection controls and the shared profile editor string facade.
    static let allowLocalNetwork = "Allow local network"
    /// Explains the remaining unprotected network sign-in duration.
    static func captiveWindowDuration(_ duration: String) -> String {
        "Unprotected for \(duration) to sign in to this network"
    }

    /// Copy used in elapsed-time and byte formatting.
    static let captiveWindowEndedRestoring = "Sign-in window ended. Restoring protection"
    /// Copy used in the routing-policy warning sheet.
    static let readToTheEndToContinue = "Read to the end to continue."
    /// Copy used in the routing-policy warning sheet.
    static let turnOn = "Turn on"
    /// Copy used in the routing-policy warning sheet.
    static let keepOff = "Keep off"
}
