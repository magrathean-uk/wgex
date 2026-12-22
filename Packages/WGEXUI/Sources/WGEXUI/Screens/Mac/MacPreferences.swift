// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import WGEXCore

    public enum MacStartupOption: String, Codable, CaseIterable, Identifiable, Sendable {
        case off, login, boot
        public var id: Self {
            self
        }

        public var title: String {
            switch self {
            case .off: MacStrings.off
            case .login: MacStrings.connectAtLogin
            case .boot: MacStrings.connectAtBootBeforeLogin
            }
        }

        public init(options: MacProfileOptions) {
            self = options.startBeforeLogin ? .boot : (options.autoConnectAtLogin ? .login : .off)
        }

        public var profileOptions: MacProfileOptions {
            MacProfileOptions(startBeforeLogin: self == .boot, autoConnectAtLogin: self == .login)
        }
    }

    public struct MacPreferences: Codable, Equatable, Sendable {
        public var global: MacGlobalSettings = .defaults
        public var flags: FeatureFlags = .defaults
        public var onboardingComplete = false
        /// "Show WGEX in the Dock". Off by default: WGEX is a menu bar item and opens a window on demand. This replaces the
        /// earlier `hideDockIcon` key, which is deliberately not read: it was written as `false` for every user (the old
        /// default showed the Dock icon), so it cannot tell a user who chose the Dock from one who never touched it, and
        /// an old `false` must not keep the Dock icon the new default removes.
        public var showDockIcon = false
        /// "Open WGEX at login". Off by default: WGEX never adds a login item by itself. A tunnel set to connect at login
        /// also keeps the item, whatever this says.
        public var openAtLogin = false
        /// What the guided migration leaves for later launches (first connection, kill-switch choice, the one-time suggestion).
        public var migration = MacMigrationRecord()
        public init() {}

        /// Missing keys retain their individual defaults when preferences gain new fields.
        public init(from decoder: any Decoder) throws {
            let values = try decoder.container(keyedBy: CodingKeys.self)
            global = (try? values.decodeIfPresent(MacGlobalSettings.self, forKey: .global)) ?? .defaults
            flags = (try? values.decodeIfPresent(FeatureFlags.self, forKey: .flags)) ?? .defaults
            onboardingComplete = try values.decodeIfPresent(Bool.self, forKey: .onboardingComplete) ?? false
            showDockIcon = try values.decodeIfPresent(Bool.self, forKey: .showDockIcon) ?? false
            openAtLogin = try values.decodeIfPresent(Bool.self, forKey: .openAtLogin) ?? false
            migration = (try? values.decodeIfPresent(MacMigrationRecord.self, forKey: .migration)) ?? MacMigrationRecord()
        }
    }

    public enum MacSettingsTab: String, CaseIterable, Identifiable, Sendable {
        case general, protection, service, diagnostics, about
        public var id: Self {
            self
        }

        /// The five pages in the unified window.
        public static let sidebarPages: [Self] = [.general, .protection, .service, .diagnostics, .about]

        public var title: String {
            switch self {
            case .general: MacStrings.general
            case .protection: MacStrings.protection
            case .service: MacStrings.backgroundServicePage
            case .diagnostics: MacStrings.logPage
            case .about: MacStrings.about
            }
        }

        public var symbol: String {
            switch self {
            case .general: "gearshape"
            case .protection: "shield"
            case .service: "server.rack"
            case .diagnostics: "stethoscope"
            case .about: "info.circle"
            }
        }
    }

    /// First-run setup (SPEC 7). Welcome, background service, then the migration steps (bring tunnels, turn off WireGuard,
    /// protection); a skipped import ends on Add a Tunnel instead. The raw value is never persisted.
    public enum MacOnboardingStep: Int, CaseIterable, Identifiable, Sendable {
        case welcome, backgroundService, bringTunnels, turnOffWireGuard, killSwitch, addTunnel
        public static let ordered: [Self] = allCases
        public var id: Self {
            self
        }

        /// The steps the progress dots show: the migration path once tunnels were imported, otherwise the path that ends on
        /// Add a Tunnel.
        public static func path(imported: Bool) -> [Self] {
            imported ? [.welcome, .backgroundService, .bringTunnels, .turnOffWireGuard, .killSwitch]
                : [.welcome, .backgroundService, .bringTunnels, .addTunnel]
        }

        public var title: String {
            switch self {
            case .welcome: MacStrings.welcomeToWGEX
            case .backgroundService: MacStrings.allowWGEXInTheBackground
            case .bringTunnels: MigrationCopy.bringTitle
            case .turnOffWireGuard: MigrationCopy.turnOffTitle
            case .killSwitch: MigrationCopy.killSwitchTitle
            case .addTunnel: MacStrings.addATunnelTitle
            }
        }

        public var message: String {
            switch self {
            case .welcome: MacStrings.wgexConnectsThisMacToYourOwnServer
            case .backgroundService: MacStrings.wgexKeepsYourTunnelRunning
            case .bringTunnels: MigrationCopy.bringMessage
            case .turnOffWireGuard: MigrationCopy.turnOffMessage
            case .killSwitch: MigrationCopy.killSwitchMessage
            case .addTunnel: MacStrings.addATunnelMessage
            }
        }

        /// "Step 2 of 4", read by VoiceOver for the progress dots.
        public func progressLabel(in path: [Self]) -> String {
            OnboardingCopy.stepLabel(index: (path.firstIndex(of: self) ?? 0) + 1, count: path.count)
        }

        /// The word in the service step's Background service row: Needs approval, Starting…, Running or Unavailable.
        public static func serviceWord(state: ServiceState, running: Bool) -> String {
            switch state {
            case .notRegistered, .requiresApproval: MacStrings.needsApproval
            case .enabled: running ? MacStrings.running : MacStrings.startingEllipsis
            case .notFound: MacStrings.unavailable
            }
        }
    }

    public enum MacShellCopy {
        public static let hostGuard = MacStrings.hostGuardBackgroundService
    }
#endif
