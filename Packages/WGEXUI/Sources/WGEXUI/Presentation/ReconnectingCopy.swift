// SPDX-License-Identifier: MIT

/// Why names do not resolve while a tunnel is connecting, reconnecting or has failed, and how to get out. English only.
/// Kept apart from `MacStrings`: these two sentences state the by-design DNS block of `docs/protection-semantics.md`.
public nonisolated enum ReconnectingCopy {
    /// The Protection page, beside the kill switch explanation. True with the kill switch off too.
    public static let dnsBlockedWhileReconnecting = "Even with the kill switch off, other apps cannot look up names while a tunnel that should be up is connecting, reconnecting or has failed. This keeps names from leaking outside the tunnel."

    /// The tunnel page's failed state, when the Sign In window can be offered.
    public static let failedWayOutWithSignIn = "Other apps cannot look up names until the tunnel connects. Choose Deactivate to go back to normal, or Sign In to This Network… if this is a hotel or café Wi-Fi."

    /// The tunnel page's failed state otherwise.
    public static let failedWayOut = "Other apps cannot look up names until the tunnel connects. Choose Deactivate to go back to normal."

    /// The tunnel page when the service has no keys for this tunnel and the kill switch is off: it has stopped trying and
    /// lifted its name lookup block, so neither that block nor a hotel Wi-Fi is the problem.
    public static let failedWithoutKeys = "The background service does not have this tunnel's keys, so it cannot connect. Choose Deactivate, then Activate, to hand them over again."
}
