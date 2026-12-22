// SPDX-License-Identifier: MIT

import WGEXCore

/// First-run and install-request copy for iPhone and iPad. English only.
public nonisolated extension PlatformStrings {
    static let warningWhatChanges = "What changes"
    static let warningWhatCanGoWrong = "What can go wrong"
    static let warningHowToRecover = "How to recover"

    /// Shown immediately before the first operation that can make iOS ask to add a VPN configuration.
    static let installNoticeTitle = "iOS will ask to add a VPN"
    static let installNoticeBody = "Saving your first tunnel makes iOS ask to add a VPN configuration for WGEX. This lets WGEX route traffic through your own server. Allow it with Face ID, Touch ID or your passcode. You can remove it later in Settings > VPN."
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

    /// A review queued while the reader was busy elsewhere.
    static let pendingReviewTitle = "A configuration is waiting"

    static let scanPreparing = "Preparing the camera…"
    static let scanGuide = "Fit the QR code inside the frame."
    static let scanDeniedTitle = "Camera access is off"
    static let scanDeniedBody = "Allow WGEX to use the camera in Settings, or add the tunnel from a file or by pasting it."
    static let scanUnavailableTitle = "No camera available"
    static let scanUnavailableBody = "This device cannot scan right now. Add the tunnel from a file or by pasting it."
    static let scanUnreadableTitle = "That code could not be read"
    static let scanUnreadableBody = "Hold the camera steady, with the whole code in the frame, and try again."
    static let scanOpenSettings = "Open Settings"
    static let scanTryAgain = "Try Again"
    static let scanOtherSources = "Choose Another Source"

    static let onboardingCatalogue: [String] = [
        warningWhatChanges, warningWhatCanGoWrong, warningHowToRecover, installNoticeTitle, installNoticeBody,
        installNoticeContinue, installNoticeDefer, installNoticeDeferred, restoringTitle, restoringBody, lockedTitle, lockedBody,
        storageUnavailableTitle, storageUnavailableBody, keyMissing, needsFinishing, needsFinishingAddressAndServer,
        needsFinishingAddress, needsFinishingServer, needsFinishingAllowedIPs,
        pendingReviewTitle,
        scanPreparing, scanGuide, scanDeniedTitle, scanDeniedBody, scanUnavailableTitle, scanUnavailableBody,
        scanUnreadableTitle, scanUnreadableBody, scanOpenSettings, scanTryAgain, scanOtherSources,
    ]
}
