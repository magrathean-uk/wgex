// SPDX-License-Identifier: MIT

/// Guided migration off the official WireGuard app, iPhone and iPad. English only.
public nonisolated extension PlatformStrings {
    static let migrationBringTitle = "Bring your WireGuard tunnels"
    static let migrationBringBody = "In the WireGuard app, choose Settings, then Export Tunnels to Zip, and save the zip to Files. Then choose it here. You can also pick .conf files, scan a QR code or paste a configuration. Tunnels are only added. Nothing connects yet."
    static let migrationChooseFiles = "Choose Files"
    static let migrationNoneAdded = "No tunnels added yet. You can skip this step."
    static let migrationSkip = "Skip"
    static let migrationAddedHeader = "Added to WGEX"

    static func migrationAddedCount(_ count: Int) -> String {
        count == 1 ? "1 tunnel added." : "\(count) tunnels added."
    }

    static let migrationTurnOffTitle = "Turn off WireGuard"
    static let migrationTurnOffBody = "iOS keeps one VPN active, and WGEX can't see or control another app's VPN. Connecting WGEX switches the other VPN off. Open the WireGuard app, turn off each tunnel, and turn off On-Demand for each tunnel, or WireGuard may take over again."
    static let migrationTunnelOffToggle = "I turned off every tunnel in the WireGuard app"
    static let migrationOnDemandOffToggle = "I turned off On-Demand for each tunnel"
    static let migrationVPNHint = "A VPN may be on. This is only a hint, and it can be wrong. If you just turned WireGuard off, wait a moment and choose Check Again."
    static let migrationCheckAgain = "Check Again"

    static let migrationKillSwitchTitle = "Block traffic if the tunnel drops"
    static let migrationKillSwitchBody = "The kill switch is optional and off by default. When it is on, traffic that does not use the tunnel is blocked while the tunnel is meant to be up. WGEX saves it for each tunnel only after that tunnel has connected once, so a tunnel that can't connect never blocks your traffic. It takes effect the next time the tunnel starts."
    static let migrationKillSwitchToggle = "Kill switch"
    static let migrationKillSwitchWarning = "This blocks the local network too: printers, AirPlay, CarPlay and other local devices stop working while the tunnel is on. On hotel or airport Wi-Fi the sign-in page cannot load while the kill switch is on. Use Pause for Sign-In on the tunnel page."
    static let migrationKillSwitchNotSaved = "The kill switch could not be saved for every tunnel yet. WGEX tries again the next time you open it and a tunnel connects. You can also turn it on in Settings > Protection."
    static let migrationKillSwitchNotSavedTitle = "Kill switch not saved"

    static let migrationFinishLater = "Finish Later"
    static let migrationStop = "Stop Migration"
    static let migrationStopTitle = "Stop migration?"
    static let migrationStopMessage = "Tunnels you already added stay in WGEX. Nothing is changed in the WireGuard app. You can add tunnels any time with the + button."
    static let migrationFinish = "Finish setup"
    static let migrationFinishSettingUp = "Finish setting up"
    static let migrationUnfinishedTitle = "Setup is not finished"
    static let migrationUnfinishedDetail = "You left moving your WireGuard tunnels for later. Pick up where you stopped."

    static let migrationCleanupTitle = "WGEX is connected"
    static let migrationCleanupBody = "You can now delete your tunnels in the WireGuard app, or the app itself, so it can't take over the VPN. Also delete the exported zip in Files, because it contains your private keys. WGEX can't undo this for you."
    static let migrationReturnGuideTitle = "To go back to WireGuard, follow these steps in Settings > VPN:"
    static let migrationReturnStepTurnOff = "Turn off the WGEX tunnel, here or in Settings > VPN."
    static let migrationReturnStepOpenWireGuard = "Open the WireGuard app and turn on its tunnel. That switches WGEX off."
    static let migrationReturnStepReinstall = "If you deleted the tunnels or the app, install WireGuard again and add your tunnels from your own backup."

    /// The three steps back, in order.
    static var migrationReturnSteps: [String] {
        [migrationReturnStepTurnOff, migrationReturnStepOpenWireGuard, migrationReturnStepReinstall]
    }

    /// The alert's text: what to clean up, then the three steps back, numbered.
    static var migrationCleanupMessage: String {
        let steps = migrationReturnSteps.enumerated().map { "\($0.offset + 1). \($0.element)" }
        return ([migrationCleanupBody, migrationReturnGuideTitle] + steps).joined(separator: "\n")
    }

    static let migrationCleanupDismiss = "OK"

    static let migrationCatalogue: [String] = [
        migrationBringTitle, migrationBringBody, migrationChooseFiles, migrationNoneAdded, migrationSkip, migrationAddedHeader,
        migrationTurnOffTitle, migrationTurnOffBody, migrationTunnelOffToggle, migrationOnDemandOffToggle, migrationVPNHint,
        migrationCheckAgain, migrationKillSwitchTitle, migrationKillSwitchBody, migrationKillSwitchToggle,
        migrationKillSwitchWarning, migrationKillSwitchNotSaved, migrationKillSwitchNotSavedTitle, migrationFinishSettingUp,
        migrationUnfinishedTitle, migrationUnfinishedDetail, migrationReturnGuideTitle, migrationReturnStepTurnOff,
        migrationReturnStepOpenWireGuard, migrationReturnStepReinstall, migrationFinishLater, migrationStop, migrationStopTitle,
        migrationStopMessage, migrationFinish, migrationCleanupTitle, migrationCleanupBody,
        migrationCleanupDismiss,
    ]
}
