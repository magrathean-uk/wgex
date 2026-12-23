// SPDX-License-Identifier: MIT
import Foundation

/// The kill switch offered once, at the first tunnel a person adds outside the guided migration (decision: one clear switch,
/// off by default). It is saved with the app's preferences, so the answer is asked for once. Like the migration's choice, the
/// switch is applied to the tunnel only after that tunnel's first successful connection. It holds no secrets.
public nonisolated struct IOSFirstTunnelOffer: Codable, Hashable, Sendable {
    /// The person's answer; false is the default.
    public private(set) var killSwitchChosen: Bool
    /// The tunnels still waiting for their first connection before the kill switch is saved.
    public private(set) var pending: [UUID]
    /// Pending tunnels whose save failed; they stay visible until a later launch saves them.
    public private(set) var failed: [UUID]

    /// The answer for `tunnels`. Off waits for nothing.
    public init(killSwitch: Bool, tunnels: [UUID]) {
        killSwitchChosen = killSwitch
        pending = killSwitch ? tunnels : []
        failed = []
    }

    /// The answer for `tunnel` alone.
    public init(killSwitch: Bool, tunnel: UUID) {
        self.init(killSwitch: killSwitch, tunnels: [tunnel])
    }

    /// The tunnels the question is about: the first one added, or all that a stopped set-up brought in.
    public static func tunnels(profileIDs: [UUID], migration: IOSMigrationProgress?) -> [UUID] {
        if let migration, migration.phase == .stopped {
            let brought = migration.imported(in: profileIDs)
            if !brought.isEmpty { return brought }
        }
        return Array(profileIDs.prefix(1))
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
    /// tunnels is never asked. Tunnels the migration brought in were offered the choice on its own step, unless the run was
    /// stopped, which drops that choice. Nothing is offered while the first-run screen, an add or an edit is open.
    public static func isDue(
        offer: IOSFirstTunnelOffer?, sawEmptyList: Bool, profileIDs: [UUID], migration: IOSMigrationProgress?,
        onboardingComplete: Bool, restorationPending: Bool, addSheetOpen: Bool, editorOpen: Bool,
    ) -> Bool {
        guard offer == nil, sawEmptyList, !profileIDs.isEmpty, onboardingComplete, !restorationPending,
              !addSheetOpen, !editorOpen else { return false }
        guard let migration, migration.phase != .stopped else { return true }
        return !migration.resumesOnLaunch && migration.imported(in: profileIDs).isEmpty
    }
}
