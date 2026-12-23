// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation

    /// What migration setup leaves for later launches. Stored in `MacPreferences`; holds identifiers, names and flags only.
    public struct MacMigrationRecord: Codable, Equatable, Sendable {
        // MARK: An unfinished setup run

        /// The setup step a run of the migration stopped on (`bringTunnels`, `turnOffWireGuard`, `killSwitch`). Nil when no run
        /// is open. A run opens when setup leaves the service step and closes at Done or when the import is skipped.
        public var setupStep: String?
        /// Tunnels the open run saved, in order, with the names the step lists.
        public var setupImportedIDs: [UUID] = []
        public var setupImportedNames: [String] = []
        /// "Block internet if the tunnel drops" as last set on the protection step.
        public var setupKillSwitchChoice = false
        /// Official tunnels the open run has seen with On-Demand on. The run has the person switch it off, so no later look
        /// can tell which ones they were.
        public var setupOnDemandNames: [String] = []

        // MARK: After Done

        /// Migrated tunnels whose first successful connection (and self-test) has not been handled yet. Nothing is applied to a
        /// tunnel that is not in this list or that is still in it, and nothing to a tunnel the migration did not import.
        public var firstConnectIDs: [UUID] = []
        /// Migrated tunnels the kill-switch choice is still to be saved on. An id leaves when its own save worked.
        public var killSwitchPending: [UUID] = []
        /// A save of the kill-switch choice failed and the user has not dismissed the notice.
        public var killSwitchNotApplied = false
        /// A migrated tunnel has passed its first connection and the "remove the old WireGuard setup" suggestion is not yet
        /// dismissed. It shows once no migrated tunnel is left waiting (`MacShellModel.showsOldSetupSuggestion`).
        public var suggestionPending = false
        /// The suggestion was shown and dismissed once; it never returns.
        public var suggestionDismissed = false

        /// The one-time kill-switch choice has been made, in migration setup or with the first tunnel added outside it.
        public var killSwitchOffered = false
        /// Tunnels in `firstConnectIDs` that were not migrated: they wait for a handshake of their own, with no self-test (there
        /// is no WireGuard setup to go back to) and no "remove the old setup" suggestion.
        public var plainFirstConnectIDs: [UUID] = []
        /// Official tunnels that connected by themselves, named in the reminder to set on-demand activation up again.
        public var onDemandReminder: [String] = []

        public init() {}

        public init(from decoder: any Decoder) throws {
            let values = try decoder.container(keyedBy: CodingKeys.self)
            setupStep = try values.decodeIfPresent(String.self, forKey: .setupStep)
            setupImportedIDs = try values.decodeIfPresent([UUID].self, forKey: .setupImportedIDs) ?? []
            setupImportedNames = try values.decodeIfPresent([String].self, forKey: .setupImportedNames) ?? []
            setupKillSwitchChoice = try values.decodeIfPresent(Bool.self, forKey: .setupKillSwitchChoice) ?? false
            setupOnDemandNames = try values.decodeIfPresent([String].self, forKey: .setupOnDemandNames) ?? []
            firstConnectIDs = try values.decodeIfPresent([UUID].self, forKey: .firstConnectIDs) ?? []
            killSwitchPending = try values.decodeIfPresent([UUID].self, forKey: .killSwitchPending) ?? []
            killSwitchNotApplied = try values.decodeIfPresent(Bool.self, forKey: .killSwitchNotApplied) ?? false
            suggestionPending = try values.decodeIfPresent(Bool.self, forKey: .suggestionPending) ?? false
            suggestionDismissed = try values.decodeIfPresent(Bool.self, forKey: .suggestionDismissed) ?? false
            killSwitchOffered = try values.decodeIfPresent(Bool.self, forKey: .killSwitchOffered) ?? false
            plainFirstConnectIDs = try values.decodeIfPresent([UUID].self, forKey: .plainFirstConnectIDs) ?? []
            onDemandReminder = try values.decodeIfPresent([String].self, forKey: .onDemandReminder) ?? []
        }
    }

    package extension MacOnboardingStep {
        /// The three steps a run can be saved on, by name (the raw value is never persisted).
        var storedName: String? {
            switch self {
            case .bringTunnels: "bringTunnels"
            case .turnOffWireGuard: "turnOffWireGuard"
            case .killSwitch: "killSwitch"
            case .welcome, .backgroundService, .addTunnel: nil
            }
        }

        init?(storedName: String?) {
            switch storedName {
            case "bringTunnels": self = .bringTunnels
            case "turnOffWireGuard": self = .turnOffWireGuard
            case "killSwitch": self = .killSwitch
            default: return nil
            }
        }
    }
#endif
