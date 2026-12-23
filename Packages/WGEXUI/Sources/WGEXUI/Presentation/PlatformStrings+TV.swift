// SPDX-License-Identifier: MIT

/// TV-specific disclosures used by shared UI and platform screens.
public nonisolated extension PlatformStrings {
    /// Copy used in the shared protection presenter.
    static let appleTVCannotEnforceAKillSwitch = "Apple TV cannot enforce a kill switch"
    /// Copy used in the shared profile editor string facade.
    static let qrUnavailableOnTV = "QR export is unavailable on Apple TV."

    /// Shown on every screen and sheet of a build without a tunnel.
    static let tvUnavailableNotice = "Apple TV support is not finished. "
        + "This version cannot connect, and it cannot add or change profiles."
    /// Shown on every screen and sheet of a development build.
    static let tvSimulatedNotice = "Development build. The tunnel is simulated and no VPN configuration is installed."
    static let tvUnavailableFirstRun = "WGEX is a client for your own WireGuard server. "
        + "No accounts. No provided servers. No analytics. "
        + "This version cannot connect yet, and it sends nothing from this device."
    static let tvSimulatedFirstRun = "Import a configuration for your own WireGuard server. "
        + "No accounts. No provided servers. No analytics. "
        + "This build simulates the tunnel, so only local pairing messages leave this device."
    static let tvCannotConnect = "Cannot connect yet"
    static let tvNothingProtected = "WGEX does not protect any traffic on this Apple TV."
    static let tvFirstProfile = "Use a configuration made for this Apple TV."
    static let tvCannotAddProfile = "This version cannot add a profile yet."
    static let tvWorking = "Working on the last request"
    static let tvAllowLANMeaning = "Allow LAN keeps local network routes out of the tunnel, so local devices can be reached outside it."

    static let tvNoSender = "WGEX for iPhone and Mac cannot send a profile to Apple TV yet. "
        + "To add one now, choose Done and then Paste a configuration."
    static let tvSamplePairing = "This is a sample. The code belongs to no real pairing, and nothing can be received."
    static let tvAttemptNotFinished = "The last attempt did not finish. This code still works until it expires."
    static let tvAwaitingProfile = "Waiting for the profile from the other device"
    static let tvPairingCompleted = "Profile received and saved. Choose Done to see it."
    static let tvPairingExpired = "This code has expired. Choose New code to start again."
    static let tvPairingExhausted = "Three attempts were used. Choose New code to start again."
    static let tvPairingFailed = "Pairing could not continue. Choose New code to start again, or choose Done and paste a configuration."
    static let tvPairingStopped = "Pairing stopped. Choose New code to start again."
    static let tvReplaceProfile = "A profile with this public key already exists. Its keys, addresses and servers will be replaced. "
        + "Its name, always-on, Allow LAN and DNS policy stay."

    /// Static TV copy covered by the catalogue tests.
    static let tvCatalogue: [String] = [
        appleTVCannotEnforceAKillSwitch, qrUnavailableOnTV, tvUnavailableNotice, tvSimulatedNotice, tvUnavailableFirstRun,
        tvSimulatedFirstRun, tvCannotConnect, tvNothingProtected, tvFirstProfile, tvCannotAddProfile, tvWorking, tvAllowLANMeaning,
        tvNoSender, tvSamplePairing, tvAttemptNotFinished, tvAwaitingProfile, tvPairingCompleted, tvPairingExpired,
        tvPairingExhausted, tvPairingFailed, tvPairingStopped, tvReplaceProfile,
    ]
}
