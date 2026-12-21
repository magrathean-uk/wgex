// SPDX-License-Identifier: MIT

import Foundation

/// App updates (ADR-020): the menu command, the General switch and the install prompt.
public nonisolated extension MacStrings {
    static let checkForUpdates = "Check for Updates…"
    static let checkForUpdatesAutomatically = "Check for updates automatically"
    static let automaticUpdatesNote = "WGEX downloads an update in the background and installs it only while no tunnel is running, or when you choose to. Only the update server is contacted."
    static let installUpdateAndRestartEllipsis = "Install Update and Restart…"
    static let installAndRestart = "Install and Restart"
    static let later = "Later"
    static let updateInstallExplanation = "WGEX restarts to install it. A running tunnel stays connected; afterwards the background service asks for your approval to update."
    static let updateWaitsForTrial = "A tunnel trial is running. End or confirm the trial first; the update then installs."

    /// The install prompt's title; the version is Sparkle's display version, never user data.
    static func updateReadyTitle(_ version: String) -> String { "WGEX \(version) is ready to install" }
}
