// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal
import Foundation
import WGEXCore
import WGEXNEClient

/// What the app needs of the system's saved VPN configurations beyond starting and stopping: every saved configuration with
/// whether its tunnel is idle, a write of one that leaves a running session alone, an install that says whether the session
/// predates it, a stop that says whether on-demand could be turned off, when a connection began, and when the provider started its session. Every call goes through
/// the one `NEManagerClient`, the only writer of VPN configurations; tests substitute fixed values or a client over a fake
/// system.
internal nonisolated struct SavedConfigurationAccess: Sendable {
    /// Every saved tunnel configuration and whether its tunnel is idle, from one read; nil when the system cannot be read.
    internal var tunnels: @Sendable () async -> [SavedTunnel]?
    /// Writes the configuration the profile builds to the tunnel's existing manager and does nothing else: no start, stop,
    /// reload or restart, no change to enabled or on-demand. Validated as an install is. Returns true when the tunnel was in any
    /// state other than idle, so the session that runs predates the write. Throws when the tunnel has no manager.
    internal var write: @Sendable (TunnelProfile) async throws -> Bool
    /// The system's connected date of the tunnel's current connection; nil when it is not connected or unknown.
    internal var connectedDate: @Sendable (UUID) async -> Date?
    /// True when a system holds the configurations (not the fixture backend): its answers, not the app's status, decide.
    internal var hasSystem = false
    /// `install` that also says whether the running session predates the saved flags; nil: the backend's plain install.
    internal var install: (@Sendable (TunnelProfile) async throws -> Bool)?
    /// `stop` that also says whether on-demand may bring the tunnel back; nil: the backend's plain stop.
    internal var stop: (@Sendable (UUID) async throws -> StopOutcome)?
    /// When the provider says the running tunnel was started inside its process; nil when it is not running or does not answer.
    /// The session a pending mark stands for is told by this, never by the connected date.
    internal var sessionStart: @Sendable (UUID) async -> Date? = { _ in nil }

    /// The fixture backend and the simulator have no system configurations.
    internal static let none = SavedConfigurationAccess(
        tunnels: { nil }, write: { _ in false }, connectedDate: { _ in nil },
    )

    /// The access of the backend itself: its gate orders these calls with its starts, stops and installs.
    internal static func over(_ client: NEManagerClient) -> SavedConfigurationAccess {
        SavedConfigurationAccess(
            tunnels: { await client.savedTunnels() },
            write: { try await client.saveConfiguration($0) },
            connectedDate: { await client.connectedDate(of: $0) },
            hasSystem: true,
            install: { try await client.installProfile($0) },
            stop: { try await client.stopTunnel($0) },
            sessionStart: { await client.providerSessionStart(of: $0) },
        )
    }
}
