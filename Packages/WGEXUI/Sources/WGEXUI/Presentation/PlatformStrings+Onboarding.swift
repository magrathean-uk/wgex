// SPDX-License-Identifier: MIT

import WGEXCore

/// First-run and install-request copy for iPhone and iPad. English only.
public nonisolated extension PlatformStrings {
    static let warningWhatChanges = "What changes"
    static let warningWhatCanGoWrong = "What can go wrong"
    static let warningHowToRecover = "How to recover"

    /// Shown immediately before the first operation that can make iOS ask to add a VPN configuration.
    static let installNoticeTitle = "iOS will ask to add a VPN"
    static let installNoticeBody = "Saving your first tunnel makes iOS ask to add a VPN configuration for WGEX. This lets WGEX route traffic through your own server. Allow it with Face ID, Touch ID or your passcode. You can remove it later under VPN in the iOS Settings app."
    static let installNoticeContinue = "Continue"
    static let installNoticeDefer = "Not Now"
    static let installNoticeDeferred = "Nothing was saved and iOS was not asked. Add a tunnel whenever you are ready."

    /// A returning user's launch while the stored tunnels are still being read.
    static let restoringTitle = "Restoring your tunnels"
    static let restoringBody = "Your tunnels are being read from this device. Setup is not needed again."

    /// The stored tunnels cannot be read yet (device locked before first unlock); nothing is shown as empty.
    static let lockedTitle = "Locked"
    static let lockedBody = "Your tunnels cannot be read while this device is locked. Unlock it to continue. Nothing was changed."

    /// A listed tunnel whose private-key item is not in the Keychain.
    static let keyMissing = "Key missing. Import the file again."

    /// A stored tunnel whose document this version cannot read, on the first screen.
    static let unreadableTunnelTitle = "Unreadable tunnel"
    static let unreadableTunnelNote = "This version of WGEX cannot read this tunnel, so WGEX cannot start or export it. If a newer version saved it, update WGEX. It is kept until you delete it."
    static let unreadableTunnelDelete = "Its VPN configuration, its keys and its saved data are deleted from this device. This cannot be undone."
    /// The app's own settings could not be read at launch and were set aside.
    static let settingsWereReset = "WGEX could not read its own settings, so they were reset. Your tunnels were not changed."

    /// A tunnel that was added without an address, a server or an AllowedIPs range. It is listed, cannot be switched on, and the
    /// editor finishes it. The reason names what is missing and is the same text on the list, the tunnel page and the switch.
    static let needsFinishing = "Needs finishing"
    static let needsFinishingAddressAndServer = "Add an address and a server in the editor before this tunnel can connect."
    static let needsFinishingAddress = "Add an address in the editor before this tunnel can connect."
    static let needsFinishingServer = "Add a server in the editor before this tunnel can connect."
    static let needsFinishingAllowedIPs = "Add an AllowedIPs range to a server in the editor before this tunnel can connect."

    static func needsFinishingReason(for profile: TunnelProfile) -> String {
        switch (profile.interface.addresses.isEmpty, profile.peers.isEmpty) {
        case (true, true): needsFinishingAddressAndServer
        case (true, false): needsFinishingAddress
        case (false, true): needsFinishingServer
        case (false, false): needsFinishingAllowedIPs
        }
    }

    /// A device build without the app group: nothing can be stored, so nothing is offered.
    static let storageUnavailableTitle = "This build cannot store tunnels."
    static let storageUnavailableBody = "WGEX cannot open its shared storage, so it cannot keep tunnels or keys. Install a build signed for this app: from TestFlight or the App Store, or from Xcode with your own team."

    /// The connect on demand page: what the rules do, and their limit.
    static let onDemandNote = "This tunnel can connect on its own on cellular, on Wi-Fi, or on chosen Wi-Fi networks. A hostile network can imitate a listed Wi-Fi name."

    /// A file opened from another app that WGEX refused; the reason is the alert's text.
    static let refusedFileTitle = "Nothing was imported"

    static let scanPreparing = "Preparing the camera…"
    static let scanGuide = "Fit the QR code inside the frame."
    static let scanDeniedTitle = "Camera access is off"
    static let scanDeniedBody = "Allow WGEX to use the camera in Settings, or add the tunnel from a file or by pasting it."
    static let scanUnavailableTitle = "No camera available"
    static let scanUnavailableBody = "This device cannot scan right now. Add the tunnel from a file or by pasting it."
    /// The system withholds the camera: another app uses it, or WGEX is beside another app on an iPad.
    static let scanInterruptedTitle = "The camera is paused"
    static let scanInterruptedBody = "Another app is using the camera, or WGEX is open beside another app. Scanning goes on when the camera is free. You can also add the tunnel from a file or by pasting it."
    static let scanUnreadableTitle = "That code could not be read"
    static let scanUnreadableBody = "Hold the camera steady, with the whole code in the frame, and try again."
    static let scanOpenSettings = "Open Settings"
    static let scanTryAgain = "Try Again"
    static let scanOtherSources = "Choose Another Source"

    static let onboardingCatalogue: [String] = [
        warningWhatChanges, warningWhatCanGoWrong, warningHowToRecover, installNoticeTitle, installNoticeBody,
        installNoticeContinue, installNoticeDefer, installNoticeDeferred, restoringTitle, restoringBody, lockedTitle, lockedBody,
        storageUnavailableTitle, storageUnavailableBody, keyMissing, onDemandNote, refusedFileTitle,
        unreadableTunnelTitle, unreadableTunnelNote, unreadableTunnelDelete, settingsWereReset,
        needsFinishing, needsFinishingAddressAndServer, needsFinishingAddress, needsFinishingServer, needsFinishingAllowedIPs,
        scanPreparing, scanGuide, scanDeniedTitle, scanDeniedBody, scanUnavailableTitle, scanUnavailableBody,
        scanInterruptedTitle, scanInterruptedBody,
        scanUnreadableTitle, scanUnreadableBody, scanOpenSettings, scanTryAgain, scanOtherSources,
    ]
}
