// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal
import Foundation
import WGEXCore
import WGEXNEClient

/// What the app needs of the system's saved VPN configurations beyond starting and stopping: what a start by anyone will read,
/// a write of it that leaves a running session alone, whether the tunnel is idle, and when a connection began. Every call goes
/// through the one `NEManagerClient`, the only writer of VPN configurations; tests substitute fixed values or a client over a
/// fake system.
internal nonisolated struct SavedConfigurationAccess: Sendable {
    /// The saved configuration of a tunnel; nil when the system holds none for it (or it cannot be read).
    internal var installed: @Sendable (UUID) async -> ProtocolConfiguration?
    /// Writes the configuration the profile builds to the tunnel's existing manager and does nothing else: no start, stop,
    /// reload or restart, no change to enabled or on-demand. Validated as an install is. Returns true when the tunnel was in any
    /// state other than idle, so the session that runs predates the write. Throws when the tunnel has no manager.
    internal var write: @Sendable (TunnelProfile) async throws -> Bool
    /// True when the system has no live connection for the tunnel; nil when that cannot be read.
    internal var idle: @Sendable (UUID) async -> Bool?
    /// The system's connected date of the tunnel's current connection; nil when it is not connected or unknown.
    internal var connectedDate: @Sendable (UUID) async -> Date?

    /// The fixture backend and the simulator have no system configurations.
    internal static let none = SavedConfigurationAccess(
        installed: { _ in nil }, write: { _ in false }, idle: { _ in nil }, connectedDate: { _ in nil },
    )

    /// The access of the backend itself: its gate orders these calls with its starts, stops and installs.
    internal static func over(_ client: NEManagerClient) -> SavedConfigurationAccess {
        SavedConfigurationAccess(
            installed: { await client.savedConfiguration($0) },
            write: { try await client.saveConfiguration($0) },
            idle: { await client.isIdle($0) },
            connectedDate: { await client.connectedDate(of: $0) },
        )
    }
}
