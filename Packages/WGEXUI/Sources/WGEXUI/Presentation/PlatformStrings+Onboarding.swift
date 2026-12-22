// SPDX-License-Identifier: MIT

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
        pendingReviewTitle,
        scanPreparing, scanGuide, scanDeniedTitle, scanDeniedBody, scanUnavailableTitle, scanUnavailableBody,
        scanUnreadableTitle, scanUnreadableBody, scanOpenSettings, scanTryAgain, scanOtherSources,
    ]
}
