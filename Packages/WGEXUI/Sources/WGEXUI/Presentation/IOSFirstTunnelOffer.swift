// SPDX-License-Identifier: MIT
import Foundation

/// The kill switch offered once, at the first tunnel a person adds outside the guided migration (decision: one clear switch,
/// off by default). It is saved with the app's preferences, so the answer is asked for once. Like the migration's choice, the
/// switch is applied to the tunnel only after that tunnel's first successful connection. It holds no secrets.
public nonisolated struct IOSFirstTunnelOffer: Codable, Hashable, Sendable {
    /// The person's answer; false is the default.
    public private(set) var killSwitchChosen: Bool
    /// The tunnel still waiting for its first connection before the kill switch is saved.
    public private(set) var pending: [UUID]
    /// Pending tunnels whose save failed; they stay visible until a later launch saves them.
    public private(set) var failed: [UUID]

    /// The answer for `tunnel`. Off waits for nothing.
    public init(killSwitch: Bool, tunnel: UUID) {
        killSwitchChosen = killSwitch
        pending = killSwitch ? [tunnel] : []
        failed = []
    }

    public mutating func applied(to id: UUID) {
        pending.removeAll { $0 == id }
        failed.removeAll { $0 == id }
    }

    public mutating func failedSave(for id: UUID) {
        if pending.contains(id), !failed.contains(id) { failed.append(id) }
    }

    /// Whether to ask now. Asked once ever (`offer` is nil until answered), for a person who just added the first tunnel to an
    /// empty list: `sawEmptyList` says the list was empty after the stored tunnels were read, so a person who already has
    /// tunnels is never asked. Tunnels the migration brought in were offered the choice on its own step, and nothing is
    /// offered while the first-run screen, an add or an edit is open.
    public static func isDue(
        offer: IOSFirstTunnelOffer?, sawEmptyList: Bool, profileIDs: [UUID], migration: IOSMigrationProgress?,
        onboardingComplete: Bool, restorationPending: Bool, addSheetOpen: Bool, editorOpen: Bool,
    ) -> Bool {
        guard offer == nil, sawEmptyList, !profileIDs.isEmpty, onboardingComplete, !restorationPending,
              !addSheetOpen, !editorOpen else { return false }
        if let migration, migration.resumesOnLaunch || !migration.imported(in: profileIDs).isEmpty { return false }
        return true
    }
}
