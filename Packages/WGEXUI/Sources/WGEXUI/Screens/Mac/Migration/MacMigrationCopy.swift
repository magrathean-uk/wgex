// SPDX-License-Identifier: MIT

import Foundation

/// Copy of the guided migration off the official WireGuard app (docs/design/migration.md section 2.6). It lives here and
/// not in `MacStrings` because the shared catalogue keeps the word "On-Demand" out, and this copy has to use the label
/// the official app shows. English only.
public nonisolated enum MigrationCopy {
    // MARK: Words

    public static let and = " and "
    public static let unnamedTunnel = "an unnamed tunnel"
    public static func andMore(_ count: Int) -> String { " and \(count) more" }

    // MARK: Step: bring your tunnels

    public static let bringTitle = "Bring your WireGuard tunnels"
    public static let bringMessage = "Choose the .conf files you exported from the WireGuard app, or the zip it creates. You can also drag them onto this window."
    public static let bringExportHint = "To export: in the WireGuard app choose Manage Tunnels, then the menu, then Export Tunnels to Zip."
    public static let chooseFiles = "Choose Files…"
    public static let chooseMoreFiles = "Choose More Files…"
    public static let skip = "Skip"
    public static let nothingImportedYet = "Nothing imported yet. You can skip this step and add tunnels later."

    public static func imported(_ count: Int) -> String {
        count == 1 ? "Imported 1 tunnel." : "Imported \(count) tunnels."
    }

    // MARK: Step: turn off WireGuard

    public static let turnOffTitle = "Turn off WireGuard"
    public static let turnOffMessage = "WGEX never switches off another app's VPN, so please do it yourself. In the WireGuard app, disconnect every tunnel that is on, then turn off On-Demand for each one. You can leave the app open."
    public static let checkAgain = "Check Again"
    public static let back = "Back"
    public static let continueAnyway = "Continue Anyway…"
    public static let continueAnywayTitle = "Continue with WireGuard still on?"
    public static let continueAnywayWarning = "WireGuard may take traffic back: a tunnel that is on, or On-Demand that is still armed, can switch itself on while WGEX is connected."
    public static let continueAnywayConfirm = "Continue Anyway"
    public static let stopMigration = "Stop Migration"
    public static let finishLater = "Finish Later"
    public static let finishSetup = "Finish setting up"
    public static let finishSetupAction = "Finish Setting Up…"
    public static let finishSetupNotice = "Moving your WireGuard tunnels is not finished. Your imported tunnels are saved."
    public static let checking = "Checking WireGuard…"
    public static let clear = "WireGuard is off, and nothing there will turn it back on."
    public static let unverified = "WGEX can't tell whether WireGuard's On-Demand is off. Check each tunnel in the WireGuard app, then confirm below."
    public static let confirmOff = "I turned off every WireGuard tunnel and its On-Demand"

    public static func tunnelActive(_ names: String) -> String {
        "WireGuard still has a tunnel on: \(names). Disconnect it in the WireGuard app, then choose Check Again."
    }

    public static func onDemandArmed(_ names: String) -> String {
        "On-Demand is still on for \(names). WireGuard would turn the tunnel back on by itself. Turn On-Demand off in the WireGuard app, then choose Check Again."
    }

    // MARK: Step: kill switch

    public static let killSwitchTitle = "Choose your protection"
    public static let killSwitchMessage = "One last choice for the tunnels you brought in."
    public static let killSwitchToggle = "Block internet if the tunnel drops"
    public static let killSwitchTiming = "Applies after your first successful connection."

    // MARK: Warning when WireGuard comes back

    public static let dismiss = "Dismiss"
    public static let menuWarningTitle = "WireGuard is on again"

    public static func returnedActive(_ names: String) -> String {
        "WireGuard turned a tunnel on again (\(names)). Turn it off, and turn off On-Demand, or WGEX may lose its connection."
    }

    public static func returnedOnDemand(_ names: String) -> String {
        "On-Demand is on again in WireGuard for \(names). It can turn a tunnel on and conflict with WGEX. Turn On-Demand off in the WireGuard app."
    }

    // MARK: After the first connection

    public static let removeOldSetup = "Your tunnels work in WGEX. You can remove the old setup: delete your tunnels in the WireGuard app, or move the app to the Trash. WGEX won't do it for you."
    public static let killSwitchNotApplied = "WGEX couldn't turn on blocking. You can turn it on in Settings."

    public static func selfTestFailed(_ reason: String) -> String {
        "The test failed: \(reason). WGEX disconnected and removed its changes, so nothing on this Mac was changed. You can keep using the WireGuard app."
    }

    public static func selfTestInterrupted(_ reason: String) -> String {
        "WGEX couldn't finish the test: \(reason). WGEX ends an unfinished test by itself and removes its changes. You can keep using the WireGuard app."
    }
}
