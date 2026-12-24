// SPDX-License-Identifier: MIT

/// Guided migration off the official WireGuard app, iPhone and iPad. English only.
public nonisolated extension PlatformStrings {
    static let migrationBringTitle = "Bring your WireGuard tunnels"
    static let migrationBringBody = "If your tunnels are in the WireGuard app, choose Settings there, then Export Tunnels to Zip, save the zip to Files and choose it here. You can also pick .conf files, scan a QR code or paste a configuration. Tunnels are only added. Nothing connects yet."
    static let migrationChooseFiles = "Choose Files"
    static let migrationNoneAdded = "No tunnels added yet. You can skip this step."
    static let migrationSkip = "Skip"

    static func migrationAddedCount(_ count: Int) -> String {
        count == 1 ? "1 tunnel added." : "\(count) tunnels added."
    }

    /// The one question that decides whether the advice about the WireGuard app is shown.
    static let migrationOriginQuestion = "Did any of these tunnels come from the WireGuard app on this device?"
    static let migrationOriginYes = "Yes, from the WireGuard app"
    static let migrationOriginNo = "No"

    static let migrationTurnOffTitle = "Turn off WireGuard"
    static let migrationTurnOffBody = "iOS keeps one VPN active, and WGEX can't see or control another app's VPN. Connecting WGEX switches the other VPN off. Open the WireGuard app, turn off each tunnel, and turn off On-Demand for each tunnel, or WireGuard may take over again."
    static let migrationTunnelOffToggle = "I turned off every tunnel in the WireGuard app"
    static let migrationOnDemandOffToggle = "I turned off On-Demand for each tunnel"
    static let migrationVPNHint = "A VPN may be on. This is only a hint, and it can be wrong. If you just turned WireGuard off, wait a moment and choose Check Again."
    static let migrationCheckAgain = "Check Again"

    static let migrationKillSwitchTitle = "Block traffic if the tunnel drops"
    static let migrationKillSwitchBody = "The kill switch is optional and off by default. When it is on, traffic that does not use the tunnel is blocked while the tunnel is meant to be up. WGEX saves it for each tunnel only after that tunnel has connected once, so a tunnel that can't connect never blocks your traffic. WGEX then reconnects that tunnel once to turn the kill switch on."
    static let migrationKillSwitchToggle = "Kill switch"
    static let migrationKillSwitchWarning = "This blocks the local network too: printers, AirPlay, CarPlay and other local devices stop working while the tunnel is on. On hotel or airport Wi-Fi the sign-in page cannot load while the kill switch is on. Use Pause for Sign-In on the tunnel page."
    static let migrationKillSwitchNotSaved = "The kill switch could not be saved for every tunnel yet. WGEX tries again the next time you open it and a tunnel connects. You can also turn it on under Protection in WGEX."
    static let migrationKillSwitchNotSavedTitle = "Kill switch not saved"

    static let connectTitle = "Connect now"
    static let connectBody = "Turn on a tunnel to see that it works. WGEX tests its first connection and shows the result here. You can also finish now and connect later on the tunnel's page."

    static let migrationFinishLater = "Finish Later"
    static let migrationStop = "Stop Migration"
    static let migrationStopTitle = "Stop migration?"
    static let migrationStopMessage = "Tunnels you already added stay in WGEX. Nothing is changed in the WireGuard app. You can add tunnels any time with Add Tunnel… on the first screen."
    static let migrationFinish = "Finish setup"
    static let migrationFinishSettingUp = "Finish setting up"
    static let migrationUnfinishedTitle = "Setup is not finished"
    static let migrationUnfinishedDetail = "You left the setup for later. Pick up where you stopped."

    static let migrationCleanupTitle = "WGEX is connected"
    static let migrationCleanupBody = "You can now delete them in the WireGuard app, so that app can't take over the VPN. WGEX can't undo this for you."
    /// Only when nothing was left out: the app and the zip may then hold nothing that WGEX lacks.
    static let migrationCleanupFiles = "If you need nothing else from the WireGuard app or the exported zip in Files, delete them too. The zip contains your private keys."
    static let migrationCleanupKeep = "Keep the WireGuard app and the exported zip until you have added them or no longer need them. The zip contains your private keys."
    static let migrationReturnGuideTitle = "To go back to WireGuard:"
    static let migrationReturnStepTurnOff = "Turn off the WGEX tunnel, here or under VPN in the iOS Settings app."
    static let migrationReturnStepOpenWireGuard = "Open the WireGuard app and turn on its tunnel. That switches WGEX off."
    static let migrationReturnStepReinstall = "If you deleted the tunnels or the app, install WireGuard again and add your tunnels from your own backup."

    /// The three steps back, in order.
    static var migrationReturnSteps: [String] {
        [migrationReturnStepTurnOff, migrationReturnStepOpenWireGuard, migrationReturnStepReinstall]
    }

    /// The three steps back under their title, numbered.
    static var migrationReturnGuide: [String] {
        [migrationReturnGuideTitle] + migrationReturnSteps.enumerated().map { "\($0.offset + 1). \($0.element)" }
    }

    /// The alert's text: the tunnels that were tested, what may be deleted, what was left out and has to be kept, then the
    /// steps back.
    static func migrationCleanupMessage(tested: [String], leftOut: [String]) -> String {
        let passed = "These tunnels passed the connection test in WGEX: \(tested.joined(separator: ", "))."
        let rest = leftOut.isEmpty
            ? migrationCleanupFiles : "Not added to WGEX: \(leftOut.joined(separator: ", ")). \(migrationCleanupKeep)"
        return ([passed, migrationCleanupBody, rest] + migrationReturnGuide).joined(separator: "\n")
    }

    static let migrationCleanupDismiss = "OK"

    static let migrationCatalogue: [String] = [
        migrationBringTitle, migrationBringBody, migrationChooseFiles, migrationNoneAdded, migrationSkip,
        migrationOriginQuestion, migrationOriginYes, migrationOriginNo, connectTitle, connectBody,
        migrationTurnOffTitle, migrationTurnOffBody, migrationTunnelOffToggle, migrationOnDemandOffToggle, migrationVPNHint,
        migrationCheckAgain, migrationKillSwitchTitle, migrationKillSwitchBody, migrationKillSwitchToggle,
        migrationKillSwitchWarning, migrationKillSwitchNotSaved, migrationKillSwitchNotSavedTitle, migrationFinishSettingUp,
        migrationUnfinishedTitle, migrationUnfinishedDetail, migrationReturnGuideTitle, migrationReturnStepTurnOff,
        migrationReturnStepOpenWireGuard, migrationReturnStepReinstall, migrationFinishLater, migrationStop, migrationStopTitle,
        migrationStopMessage, migrationFinish, migrationCleanupTitle, migrationCleanupBody, migrationCleanupFiles,
        migrationCleanupKeep, migrationCleanupDismiss,
    ]
}
