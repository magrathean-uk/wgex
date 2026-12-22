// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal
import Foundation
import NetworkExtension
import WGEXCore
import WGEXNEClient

/// What the app needs of the system's saved VPN configurations beyond the backend: the configuration a start by anyone will
/// read, a write of it that leaves a running session alone, and when a tunnel's connection began. Tests substitute fixed values.
internal nonisolated struct SavedConfigurationAccess: Sendable {
    /// The saved configuration of a tunnel; nil when the system holds none for it (or it cannot be read).
    internal var installed: @Sendable (UUID) async -> ProtocolConfiguration?
    /// Writes the configuration the profile builds to the tunnel's existing manager and does nothing else: no start, stop,
    /// reload or restart. Throws when the tunnel has no manager (a manager is never created here).
    internal var write: @Sendable (TunnelProfile) async throws -> Void
    /// The system's connected date of the tunnel's current connection; nil when it is not connected or unknown.
    internal var connectedDate: @Sendable (UUID) async -> Date?

    /// The fixture backend and the simulator have no system configurations.
    internal static let none = SavedConfigurationAccess(
        installed: { _ in nil }, write: { _ in }, connectedDate: { _ in nil },
    )

    /// The real adapter. `system` is the one the backend was made with, so a write here leaves the backend's own manager
    /// objects current: its next start reads the saved configuration.
    @MainActor
    internal static func system(_ system: NetworkExtensionManagerSystem) -> SavedConfigurationAccess {
        SavedConfigurationAccess(
            installed: { await Self.manager(for: $0)?.configuration },
            write: { profile in
                let records = try await system.loadAll()
                guard var record = records.first(where: { $0.configuration.profileID == profile.id }) else {
                    throw TunnelError.profileNotFound(profile.id)
                }
                record.configuration = ProtocolConfigurationBuilder.build(profile, platform: .iOS)
                record.name = profile.name
                try await system.save(record)
            },
            connectedDate: { await Self.manager(for: $0)?.connectedDate },
        )
    }

    private struct Found {
        let configuration: ProtocolConfiguration
        let connectedDate: Date?
    }

    @MainActor
    private static func manager(for profileID: UUID) async -> Found? {
        guard let managers = try? await NETunnelProviderManager.loadAllFromPreferences() else { return nil }
        for manager in managers {
            guard let proto = manager.protocolConfiguration as? NETunnelProviderProtocol,
                  let data = proto.providerConfiguration?["wgex.configuration"] as? Data,
                  let configuration = try? JSONDecoder().decode(ProtocolConfiguration.self, from: data),
                  configuration.profileID == profileID else { continue }
            return Found(configuration: configuration, connectedDate: manager.connection.connectedDate)
        }
        return nil
    }
}
