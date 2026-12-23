// SPDX-License-Identifier: MIT

/// Daemon-global Mac settings, not per profile (02 §3; XPC `setGlobalSettings`).
public struct MacGlobalSettings: Codable, Sendable, Hashable {
    /// Defaults for a new installation.
    public static let defaults = MacGlobalSettings(
        lockdown: false,
        allowLAN: true,
        captiveWindowSeconds: 120,
        notifications: true,
    )

    /// Lockdown (ADR-009).
    public var lockdown: Bool
    /// Not read by the packet filter any more: a kill switch blocks the local network (owner decision 20 Dec 2026). Kept so
    /// stored settings still decode.
    public var allowLAN: Bool
    /// Captive window length; default 120 (two minutes, owner decision 20 Dec 2026).
    public var captiveWindowSeconds: Int
    /// Not read by anything: WGEX sends no notifications (ADR-021). Kept because the service, its journal and stored settings
    /// carry the field, and an older build cannot decode settings without it.
    public var notifications: Bool

    /// Creates a settings value.
    public init(lockdown: Bool, allowLAN: Bool, captiveWindowSeconds: Int, notifications: Bool) {
        self.lockdown = lockdown
        self.allowLAN = allowLAN
        self.captiveWindowSeconds = captiveWindowSeconds
        self.notifications = notifications
    }
}
