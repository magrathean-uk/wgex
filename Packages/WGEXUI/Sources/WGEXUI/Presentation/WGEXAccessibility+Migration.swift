// SPDX-License-Identifier: MIT

/// Identifiers of the guided migration: the three setup steps and the notices shown in the main window.
public nonisolated extension WGEXAccessibility {
    static let migrationEntries: [Entry] = [
        Entry(screen: .onboarding, id: "wgex.onboarding.chooseFiles", requiredAtLaunch: false),
        Entry(screen: .onboarding, id: "wgex.onboarding.skipImport", requiredAtLaunch: false),
        Entry(screen: .onboarding, id: "wgex.onboarding.importedSummary", requiredAtLaunch: false),
        Entry(screen: .onboarding, id: "wgex.onboarding.wireGuardState", requiredAtLaunch: false),
        Entry(screen: .onboarding, id: "wgex.onboarding.checkAgain", requiredAtLaunch: false),
        Entry(screen: .onboarding, id: "wgex.onboarding.reconciliation", requiredAtLaunch: false),
        Entry(screen: .onboarding, id: "wgex.onboarding.confirmOff", requiredAtLaunch: false),
        Entry(screen: .onboarding, id: "wgex.onboarding.killSwitch", requiredAtLaunch: false),
        Entry(screen: .onboarding, id: "wgex.onboarding.finish", requiredAtLaunch: false),
        Entry(screen: .onboarding, id: "wgex.onboarding.turnOffBack", requiredAtLaunch: false),
        Entry(screen: .onboarding, id: "wgex.onboarding.continueAnyway", requiredAtLaunch: false),
        Entry(screen: .onboarding, id: "wgex.onboarding.stopMigration", requiredAtLaunch: false),
        Entry(screen: .onboarding, id: "wgex.onboarding.finishLater", requiredAtLaunch: false),
        Entry(screen: .onboarding, id: "wgex.onboarding.openWireGuard", requiredAtLaunch: false),
        Entry(screen: .onboarding, id: "wgex.onboarding.notNow", requiredAtLaunch: false),
        Entry(screen: .main, id: "wgex.main.finishSetup", requiredAtLaunch: false),
        Entry(screen: .main, id: "wgex.main.openOnDemandTunnel", requiredAtLaunch: false),
        Entry(screen: .main, id: "wgex.main.migrationNotice", requiredAtLaunch: false),
        Entry(screen: .main, id: "wgex.main.migrationCheckAgain", requiredAtLaunch: false),
        Entry(screen: .main, id: "wgex.main.migrationDismiss", requiredAtLaunch: false),
        Entry(screen: .main, id: "wgex.main.openWireGuard", requiredAtLaunch: false),
        // The first-connection test while it runs, its Cancel Test, and the note on a failed tunnel page.
        Entry(screen: .main, id: "wgex.main.firstConnectTest", requiredAtLaunch: false),
        Entry(screen: .main, id: "wgex.main.cancelTest", requiredAtLaunch: false),
        Entry(screen: .main, id: "wgex.main.failedNote", requiredAtLaunch: false),
        Entry(screen: .main, id: "wgex.main.killSwitchOffer", requiredAtLaunch: false),
        Entry(screen: .main, id: "wgex.main.killSwitchOfferDone", requiredAtLaunch: false),
        // Rows for an interrupted tunnel save that is still pending, with Retry (shown above the page).
        Entry(screen: .main, id: "wgex.main.repairNotice", requiredAtLaunch: false),
        Entry(screen: .main, id: "wgex.main.retryRepair", requiredAtLaunch: false),
    ]
}
