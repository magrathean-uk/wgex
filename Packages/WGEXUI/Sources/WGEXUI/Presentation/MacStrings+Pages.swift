// SPDX-License-Identifier: MIT

/// The Mac app pages (SPEC 8): General, Protection, Background Service, Log and About.
public nonisolated extension MacStrings {
    // MARK: General

    /// General switch: the inverse of the stored Hide Dock icon preference.
    static let showWGEXInTheDock = "Show WGEX in the Dock"
    /// General footer.
    static let quittingDoesNotDisconnectTheTunnel = "Quitting WGEX does not deactivate the tunnel."

    // MARK: Protection

    /// Kill switch state row note.
    static let killSwitchNote = "A tunnel's own option, off by default. Turn it on under Protection when you edit the tunnel. "
        + "When on, blocks all traffic outside the tunnel, including the local network."
    /// Shown where a kill switch is turned on (owner decision 20 Dec 2026).
    static let killSwitchLocalNetworkWarning = "Printers, NAS and other local devices will be unreachable while this tunnel is active."
    /// The per-tunnel kill switch option in the editor (owner decision 20 Dec 2026).
    static let killSwitchOption = "Kill switch: block internet if the tunnel drops"
    /// The one-line explanation of the always-on lockdown option in the editor.
    static let alwaysOnLockdownSummary = "No traffic at all unless this tunnel is up, and it survives a restart."
    /// Editor note under Force all traffic while the kill switch or lockdown forces it on.
    static let forcedByKillSwitch = "On while the kill switch or always-on lockdown is on."
    /// Always-on lockdown option title (advanced, per tunnel, off by default).
    static let alwaysOnLockdown = "Always-on lockdown"
    /// Always-on lockdown option note, also the warning shown where it is turned on.
    static let alwaysOnLockdownNote = "No traffic at all unless this tunnel is up, even after a restart. Printers, NAS and other local devices will be unreachable."
    /// Shown while the sign-in window is open (owner decision 20 Dec 2026).
    static let signInWindowWarning = "Your traffic is not protected until the window ends. Use it only to sign in."
    /// Sign-in window length choice (the default).
    static let text2Minutes = "2 minutes"
    /// Lockdown switch note.
    static let lockdownNote = "No traffic at all unless a tunnel is up, even after a restart. Printers, NAS and other local devices will be unreachable."
    /// Allow local network switch note.
    static let allowLocalNetworkNote = "Printers, AirPlay and file sharing bypass the tunnel."
    /// Picker for how long protection pauses for a Wi-Fi sign-in page.
    static let signInWindow = "Sign-in window"
    /// Sign-in window picker note.
    static let signInWindowNote = "How long protection pauses for a Wi-Fi sign-in page."
    /// Heading of the limits group.
    static let whatWGEXCannotProtect = "What WGEX cannot protect"
    /// First limit.
    static let limitSignInWindow = "During a sign-in window, traffic is unprotected."
    /// Second limit on the Mac: there is no allow-LAN switch, the kill switch blocks the local network.
    static let limitMacDirectTraffic = "IPv4 outside split routes and a tunnel's exclusions go direct."
    /// Second limit on the iPhone and iPad, where Allow local network exists.
    static let limitLocalNetwork = "IPv4 outside split routes, allowed LAN traffic and exclusions go direct."
    /// Third limit.
    static let limitBeforeUnlock = "Before the disk is unlocked at start-up, WGEX is not running."

    // MARK: Background Service

    /// Fact row: whether the background service runs.
    static let serviceFact = "Service"
    /// Fact row: whether Login Items allows the background service.
    static let allowedInSystemSettings = "Allowed in System Settings"
    /// Fact row: the install check.
    static let installedInApplications = "Installed in Applications"
    /// Service fact: enabled, not answering.
    static let serviceNotRunning = "Not running"
    /// Service fact: waiting for the user in Login Items.
    static let serviceWaitingForApproval = "Waiting for approval"
    /// Service fact: not registered.
    static let serviceNotRegistered = "Not registered"
    /// Allowed fact: yes.
    static let factYes = "Yes"
    /// Allowed fact: no.
    static let factNo = "No"
    /// Install fact: verified.
    static let installVerified = "Verified"
    /// Install fact: the check runs.
    static let installChecking = "Checking…"
    /// Install fact: a problem; the reason shows under it.
    static let installNeedsAttention = "Needs attention"
    /// Opens Login Items in System Settings.
    static let openLoginItemsSettings = "Open Login Items Settings…"
    /// Registers the background service, or registers it again.
    static let registerAgain = "Register Again"
    /// Finishes an app update that needs the background service replaced.
    static let finishUpdateEllipsis = "Finish Update…"
    /// Heading of the uninstall group.
    static let uninstallGroup = "Uninstall"
    /// Footnote under Uninstall WGEX….
    static let uninstallFootnote = "Removes the background service from this Mac. Before anything is removed, you choose whether to keep your tunnels."

    // MARK: Log

    /// Segment showing the event list.
    static let logEvents = "Events"
    /// Segment showing the technical log.
    static let logRaw = "Raw"
    /// Log footer.
    static let logFooter = "Newest at the bottom. Diagnostics exports never include private keys."
    /// Events with nothing recorded.
    static let noEventsSinceWGEXStarted = "No events since WGEX started."
    /// Event category: the tunnel itself.
    static let categoryTunnel = "Tunnel"
    /// Event category: the server.
    static let categoryServer = "Server"
    /// Event category: protection.
    static let categoryProtection = "Protection"
    /// Event category: the network.
    static let categoryNetwork = "Network"

    // MARK: About

    /// About: the licence line.
    static let mitLicence = "MIT licence"
    /// About: opens the documentation address configured in the bundle.
    static let documentationLink = "Documentation"
    /// About: version when the bundle has none.
    static let versionDevelopment = "Development"

    /// "Version 1.2 (45)".
    static func versionWithBuild(_ version: String, _ build: String) -> String {
        "Version \(version) (\(build))"
    }
}
