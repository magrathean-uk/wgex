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
    /// The whole list, where leaving a name out could cost a tunnel or its rules.
    private static func everyName(_ names: [String]) -> String {
        names.map { $0.isEmpty ? unnamedTunnel : $0 }.joined(separator: ", ")
    }

    // MARK: Step: bring your tunnels

    public static let bringTitle = "Bring your WireGuard tunnels"
    public static let bringMessage = "Choose the .conf files you exported from the WireGuard app, or the zip it creates. You can also drag them onto this window."
    /// The same step on a Mac without the WireGuard app and its tunnels.
    public static let bringMessagePlain = "Choose the .conf files your VPN provider or your server's administrator gave you, or a zip of them. You can also drag them onto this window."
    public static let bringExportHint = "To export: in the WireGuard app choose Manage Tunnels, then the menu, then Export Tunnels to Zip."
    public static let chooseFiles = "Choose Files…"
    public static let chooseMoreFiles = "Choose More Files…"
    public static let skip = "Skip"
    public static let nothingImportedYet = "Nothing imported yet. You can skip this step and add tunnels later."

    /// Said once, where the imported tunnels are listed: the official app's export has no On-Demand settings.
    public static let onDemandNotInExport = "On-Demand rules are not in the export. Set them again on each tunnel's page."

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

    /// Said on the step while the tunnels are still set to connect by themselves, and after: the export does not carry it.
    public static func onDemandSeen(_ names: [String]) -> String {
        "On-Demand is or was on for \(everyName(names)). Note its Wi-Fi rules before you turn it off, because the export does not hold them. WGEX reminds you of these tunnels after setup."
    }

    // MARK: Reconciliation

    public static let stateOn = "on"
    public static let stateOff = "off"
    public static let stateOffOnDemand = "off, On-Demand on"
    public static let stateUnknown = "state unknown"
    public static let notImportedHint = "A tunnel you renamed while importing may still be listed here under its old name."

    public static func foundListing(_ items: [String]) -> String {
        "In WireGuard: " + items.joined(separator: ", ") + "."
    }

    public static func reconciled(found: Int, imported: Int) -> String {
        "\(found) found in WireGuard, \(imported) imported"
    }

    public static func notImported(_ names: String) -> String {
        "Not imported: \(names)."
    }

    // MARK: Step: kill switch

    public static let killSwitchTitle = "Choose your protection"
    public static let killSwitchMessage = "One last choice for the tunnels you brought in."
    public static let killSwitchToggle = "Block internet if the tunnel drops"
    public static let killSwitchTiming = "Applies after your first successful connection."
    /// Done only closes setup: nothing is connected by it.
    public static let connectNext = "Done does not connect anything. Afterwards choose \(MacStrings.activate) on a tunnel's page to connect and test it."
    public static let killSwitchOfferTitle = "Choose your protection"
    public static let killSwitchOfferMessage = "One choice for your first tunnel."
    public static let killSwitchOfferDone = "Done"

    // MARK: Warning when WireGuard comes back

    public static let dismiss = "Dismiss"
    public static let menuWarningTitle = "WireGuard is on again"

    public static func returnedActive(_ names: String) -> String {
        "WireGuard turned a tunnel on again (\(names)). Turn it off, and turn off On-Demand, or WGEX may lose its connection."
    }

    public static func returnedOnDemand(_ names: String) -> String {
        "On-Demand is on again in WireGuard for \(names). It can turn a tunnel on and conflict with WGEX. Turn On-Demand off in the WireGuard app."
    }

    public static let menuOtherVPNTitle = "Another VPN is on"

    public static func returnedOtherVPN(_ names: String) -> String {
        "Another VPN is on: \(names). Two VPNs fight over routes, so traffic can go the wrong way or WGEX can lose its connection. Turn it off in its own app, or disconnect WGEX."
    }

    // MARK: After the first connection

    public static let removeOldSetupTitle = "The tunnels you moved have connected in WGEX."
    public static let removeOldSetupKeys = "WireGuard deletes a tunnel's private key with the tunnel. If you may want to go back, export your tunnels there first and keep that file in a safe place."
    public static let removeOldSetupNotCompared = "WGEX could not see which tunnels WireGuard still has. Compare them with the tunnels in WGEX before you delete anything."
    public static let removeOldSetupNoneMissing = "WGEX has a tunnel with the name of every tunnel that WireGuard lists."
    public static let removeOldSetupSteps = [
        "Open the WireGuard app and choose Manage Tunnels.",
        "Select each tunnel that now works in WGEX and delete it. When nothing you need is left there, you can move the WireGuard app to the Trash.",
    ]

    public static func removeOldSetupKeep(_ names: [String]) -> String {
        "Keep these tunnels in WireGuard, because WGEX does not have them or cannot start them yet: \(everyName(names)). \(notImportedHint)"
    }

    public static let goBackTitle = "To go back to WireGuard:"
    public static let goBackSteps = [
        "Disconnect in WGEX.",
        "Open the WireGuard app and turn your tunnel on, and On-Demand if you used it. If you deleted it there, import it from your export first.",
    ]
    public static let removeOldSetupFooter = "WGEX keeps watching and warns you if another VPN comes back. It never changes the WireGuard app for you."

    /// The suggestion as one text: what must stay in WireGuard, numbered steps for removing the old tunnels, then for going
    /// back. `keep` names the tunnels WGEX does not have; nil when WireGuard's tunnels could not be read.
    public static func removeOldSetup(keep: [String]?) -> String {
        func numbered(_ steps: [String]) -> String {
            steps.enumerated().map { "\($0.offset + 1). \($0.element)" }.joined(separator: "\n")
        }
        let comparison = if let keep {
            keep.isEmpty ? removeOldSetupNoneMissing : removeOldSetupKeep(keep)
        } else {
            removeOldSetupNotCompared
        }
        return [
            removeOldSetupTitle, comparison, removeOldSetupKeys, numbered(removeOldSetupSteps),
            goBackTitle, numbered(goBackSteps), removeOldSetupFooter,
        ].joined(separator: "\n")
    }

    /// The reminder about tunnels that connected by themselves in WireGuard.
    public static func onDemandReminder(_ names: [String]) -> String {
        "On-Demand was on in WireGuard for: \(everyName(names)). In WGEX these tunnels do not connect by themselves until you set up \(MacStrings.onDemandSection) for each one."
    }

    public static func openTunnel(_ name: String) -> String { "Open \u{201C}\(name)\u{201D}" }

    public static let killSwitchNotApplied = "WGEX couldn't turn on blocking. To turn it on, open the tunnel's page, choose \(MacStrings.editEllipsis) and turn on \u{201C}\(MacStrings.killSwitchOption)\u{201D}."

    public static let openWireGuard = "Open WireGuard"
    private static let switchBack = "To get back online, open WireGuard and turn your tunnel back on, and On-Demand too if you used it. WGEX never starts or stops WireGuard for you."

    /// The advice on a Mac without WireGuard: there is no other app to go back to.
    private static let checkServer = "Check that the server is running, that its address and port are right and that the server knows this tunnel's public key. Then choose \(MacStrings.activate) to try again."

    public static func selfTestFailed(_ reason: String, fromWireGuard: Bool = true) -> String {
        "The test failed: \(reason). WGEX has disconnected and removed its changes. \(fromWireGuard ? switchBack : checkServer)"
    }

    public static func selfTestInterrupted(_ reason: String, fromWireGuard: Bool = true) -> String {
        "WGEX couldn't finish the test: \(reason). WGEX ends an unfinished test by itself and removes its changes. \(fromWireGuard ? switchBack : checkServer)"
    }

    // MARK: Another VPN is active (the service refused a start because routes that are not WGEX's are in the way)

    public static let anotherVPNTitle = "Another VPN is active"
    public static let anotherVPNConsequence = "Another VPN, or the official WireGuard app, seems to be connected on this Mac, so WGEX did not connect. Nothing was changed."
    public static let anotherVPNAction = "Turn the other VPN off first, then try again."
    /// The event line after "Activation failed: ".
    public static let anotherVPNEvent = "another VPN is active"
    /// The cause in the first-connection test's own words (design section 2.6).
    public static let anotherVPNCause = "another VPN is active on this Mac"
    /// The tunnel page's failed state, which says what to do about it.
    public static let anotherVPNFailedNote = "Another VPN, or the official WireGuard app, seems to be connected. Turn it off first, then choose Activate again."

    /// The first connection could not start because of another VPN. The test did not run, so nothing is "removed".
    public static let selfTestAnotherVPN = "The test could not start: another VPN, or the official WireGuard app, seems to be connected on this Mac. WGEX did not connect and changed nothing. Turn the other VPN off first, then connect again."

    // MARK: The first-connection test, while it runs

    public static let testingTitle = "Testing your connection"
    public static let testingMessage = "WGEX checks the handshake, a name lookup and a small secure web request through the tunnel. This takes up to two minutes."
    public static let testChecking = "Checking…"
    public static let testCancel = "Cancel Test"
    public static let testCancelling = "Cancelling…"
    /// After Cancel Test: the tunnel is off, kept and untested; the old setup was never touched.
    public static let selfTestCancelled = "You cancelled the test. WGEX disconnected and removed its changes. Your tunnel is saved, and the kill switch has not been turned on. WGEX never starts or stops WireGuard for you; to get back online, turn your tunnel on in the WireGuard app."
    /// The same without WireGuard on this Mac.
    public static let selfTestCancelledPlain = "You cancelled the test. WGEX disconnected and removed its changes. Your tunnel is saved, and the kill switch has not been turned on. Choose \(MacStrings.activate) to connect and test it again."
}
