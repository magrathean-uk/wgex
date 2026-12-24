// SPDX-License-Identifier: MIT

import Foundation

/// The menu bar app shape: the background-service notice, Help, Quit, and the exclusions' explicit state.
public nonisolated extension MacStrings {
    /// Register Again under an active tunnel: the question, its consequence by the tunnel's name, and the confirming button.
    static let restartServiceTitle = "Restart the background service?"
    static func restartServiceWarning(tunnel: String) -> String {
        "Registering again restarts the background service. “\(tunnel)” disconnects and then reconnects, and what uses it is interrupted."
    }

    /// One line in the menu and the window while macOS has not approved the background service.
    /// After an update: the app is newer than the background service, which an administrator must update before connecting works.
    static let serviceNeedsUpdate = "WGEX was updated. The background service must be updated before a tunnel can connect."

    /// The line with the hand-off sentence, as the menu and the window show it.
    static func serviceNeedsUpdateLine(tunnelActive: Bool) -> String {
        tunnelActive ? serviceNeedsUpdate + " " + serviceUpdateReconnects : serviceNeedsUpdate
    }

    /// Added to that line while a tunnel is active: what the hand-off does to it.
    static let serviceUpdateReconnects = "The active tunnel disconnects while the service is replaced and connects again afterwards, with any kill switch rules staying loaded."
    /// The button for that line (asks for an administrator password).
    static let updateServiceEllipsis = "Update Service…"
    static let serviceNotApproved = "The background service is not approved yet."
    /// The same line when the service is not registered with macOS or cannot be found.
    static let serviceNotInstalled = "The background service is not installed."

    /// Help: opens the GitHub issues page; nothing is sent by WGEX.
    static let reportAProblemEllipsis = "Report a Problem…"
    static let reportAProblemHelp = "Opens the WGEX issues page on GitHub in your browser. WGEX sends nothing itself."
    static let revealInFinder = "Reveal in Finder"
    static let diagnosticsAttachNote = "WGEX does not upload this file. If you report a problem, attach it to your report yourself."

    /// Quit while a tunnel is up says what happens to it.
    static let quitWGEXTunnelStaysUp = "Quit WGEX (Tunnel Stays Up)"

    /// An exclusion's state on the tunnel page's list.
    static let exclusionApplied = "applied"
    static let exclusionAppliesWhenConnected = "applies when connected"
    static let exclusionReasonForceAll = "Force all traffic is on"
    static let exclusionReasonPortsUnsupported = "port exclusions are not supported here"
    static let exclusionReasonNotResolved = "the name could not be looked up, so its traffic stays in the tunnel"
    static let exclusionAppliedIPv4Only = "applied to IPv4 only, IPv6 traffic stays in the tunnel"

    /// "not applied: Force all traffic is on".
    static func exclusionNotAppliedBecause(_ reason: String) -> String {
        "not applied: \(reason)"
    }

    /// The Quit command's title: it names the tunnel's fate while one is up.
    static func quitCommandTitle(tunnelUp: Bool) -> String {
        tunnelUp ? quitWGEXTunnelStaysUp : quitWGEX
    }

    /// Static copy of this file, appended to ``catalogue``.
    static let menuBarShellCatalogue: [String] = [
        restartServiceTitle,
        serviceNeedsUpdate, serviceUpdateReconnects, updateServiceEllipsis, serviceNotApproved, serviceNotInstalled, reportAProblemEllipsis,
        reportAProblemHelp,
        revealInFinder, diagnosticsAttachNote,
        quitWGEXTunnelStaysUp, exclusionApplied, exclusionAppliesWhenConnected, exclusionReasonForceAll,
        exclusionReasonPortsUnsupported, exclusionReasonNotResolved, exclusionAppliedIPv4Only,
    ]
}
