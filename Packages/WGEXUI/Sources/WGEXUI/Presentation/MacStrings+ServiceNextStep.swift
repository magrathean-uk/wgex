// SPDX-License-Identifier: MIT

import Foundation

/// #41: one next step per background-service state, and the named removal decisions of the uninstall sheet.
public nonisolated extension MacStrings {
    /// Next step when nothing usable is registered or registration failed.
    static let nextStepRegistrationNeeded = "The background service is not registered with macOS. Register it to continue."
    /// Next step while macOS waits for the user to allow the service.
    static let nextStepApprovalPending = "macOS is waiting for your approval. Turn on WGEX in Login Items Settings, then come back."
    /// Next step while an allowed service has not yet started.
    static let nextStepStarting = "The background service is starting. This usually takes a few seconds. If it does not start, register it again."
    /// Next step while an update waits to finish.
    static let nextStepUpdatePending = "An update is waiting to finish. Finishing it restarts the background service. A running tunnel disconnects meanwhile and connects again afterwards, with any kill switch rules staying loaded."
    /// Next step text while the first registration or a check is still in progress.
    static let nextStepRegistering = "Setting up the background service…"
    /// Next step text when nothing is needed.
    static let nextStepReady = "The background service is allowed and running."

    /// Destructive uninstall button when tunnels and settings are also removed.
    static let uninstallAndRemoveTunnelsEllipsis = "Uninstall and Remove Tunnels…"
    /// Destructive retry button when tunnels and settings are also removed.
    static let tryAgainAndRemoveTunnels = "Try Again and Remove Tunnels"
    /// Destructive finish button when the earlier uninstall also removes tunnels.
    static let finishUninstallAndClearServiceData = "Finish Uninstall and Clear Service Data"
    /// Consequence line of a finish that clears the background service's data; the app's tunnels stay.
    static let finishUninstallConsequenceClear = "The background service's data will be cleared. Tunnels saved in WGEX stay on this Mac."
    /// Consequence line under the uninstall choice when tunnels stay.
    static let uninstallConsequenceKeep = "Your tunnels, keys and settings stay on this Mac."
    /// Consequence line under the uninstall choice when tunnels are removed.
    static let uninstallConsequenceRemove = "Your tunnels, keys and settings will be deleted from this Mac. This cannot be undone."
    /// The safe, default uninstall choice.
    static let uninstallKeepChoice = "Keep my tunnels and settings"
    /// Label of the uninstall choice group.
    static let uninstallAfterLabel = "After uninstalling"
    /// Explanation of a finish offer whose earlier uninstall also removes tunnels.
    static let finishUninstallRemovesExplanation = "An uninstall started from the command line is still open, and it also clears the background service's data. Finishing completes it. Tunnels saved in WGEX stay on this Mac. You will be asked for an administrator's approval."

    /// Static copy of this file, appended to ``catalogue``.
    static let serviceNextStepCatalogue: [String] = [
        nextStepRegistrationNeeded, nextStepApprovalPending, nextStepStarting, nextStepUpdatePending, nextStepRegistering, nextStepReady,
        uninstallAndRemoveTunnelsEllipsis, tryAgainAndRemoveTunnels, finishUninstallAndClearServiceData, finishUninstallConsequenceClear,
        uninstallConsequenceKeep, uninstallConsequenceRemove, uninstallKeepChoice, uninstallAfterLabel,
        finishUninstallRemovesExplanation,
    ]
}
