// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import WGEXCore

    /// The kill-switch choice for everyone: the same single switch the migration offers, shown once with the first tunnel a user
    /// adds outside the migration (file, paste or Create Empty Tunnel). Off unless the user turns it on; saved on that tunnel
    /// after its first successful connection, exactly as for a migrated tunnel (design section 4.4).
    public extension MacShellModel {
        /// A tunnel was added outside the migration. Offers the choice if it has not been made yet, nothing is being offered, and
        /// the tunnel does not already block.
        func tunnelAddedOutsideMigration(_ id: UUID) {
            guard !migrationRunActive, !preferences.migration.killSwitchOffered, migration.killSwitchOfferID == nil else { return }
            if profiles.first(where: { $0.id == id })?.protection.killSwitch == true {
                preferences.migration.killSwitchOffered = true // the editor already made the choice
                return
            }
            migration.killSwitchOfferChoice = false
            migration.killSwitchOfferID = id
        }

        /// "Done" on the offer. The choice is asked once: later tunnels never show it again. Only a "yes" leaves work behind, a
        /// first connection that is waited for, then the save.
        func finishKillSwitchOffer() {
            guard let id = migration.killSwitchOfferID else { return }
            migration.killSwitchOfferID = nil
            preferences.migration.killSwitchOffered = true
            guard migration.killSwitchOfferChoice else { return }
            if !preferences.migration.firstConnectIDs.contains(id) {
                preferences.migration.firstConnectIDs.append(id)
                preferences.migration.plainFirstConnectIDs.append(id)
            }
            if !preferences.migration.killSwitchPending.contains(id) { preferences.migration.killSwitchPending.append(id) }
            preferences.migration.killSwitchNotApplied = false
            migration.applyAttempted.remove(id)
        }
    }
#endif
