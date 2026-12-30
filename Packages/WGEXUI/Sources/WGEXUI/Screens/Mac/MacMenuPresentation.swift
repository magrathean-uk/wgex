// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import WGEXCore

    /// What an open sign-in window offers beyond End: its one extension, or the note that it was used.
    public enum MacSignInExtension: Equatable, Sendable {
        case offered, used
    }

    /// What the status item shows, from the verdict and clock alone: the mark, the first menu line and the tooltip.
    /// It never builds the profile rows, so a status or clock change with the menu closed costs a few strings.
    public struct MacStatusSummary: Equatable {
        public let verdict: ProtectionVerdict
        public let icon: MenuBarIconState
        /// The mark carries the small attention dot: another VPN or the official app is back while a WGEX tunnel is wanted, or the
        /// background service must be updated. It clears when the warning is dismissed or fixed; nothing else is raised.
        public let needsAttention: Bool
        /// The menu's first line; also the accessibility label.
        public let title: String
        /// The title, plus the report's age when only an old report is left.
        public let toolTip: String
        /// The state behind the mark and word, for the menu's rows: read once, so they cannot disagree with the verdict.
        package let state: MacTunnelState

        public init(model: MacShellModel) {
            let presentation = model.presentation
            let verdict = presentation.verdict
            // Not `model.tunnelState`: it reads the clock again, and a report can expire between the two readings.
            let state = MacTunnelState(presentation: presentation, status: model.status)
            let word = state.word(now: model.now)
            self.state = state
            self.verdict = verdict
            // The mark follows the same state as the word, so "Inactive" never shows the unprotected slash.
            icon = switch state {
            case .active: .verified
            case .activating: .pending
            case .reconnecting: .reconnecting
            case .inactive: .idle
            case .blocked: .blocked
            case .signInWindow: .paused
            case .notProtected: .unprotected
            case .unknown: .unknown
            case .other: verdict.menuBarIcon
            }
            let attention = Self.attentionLines(model)
            needsAttention = !attention.isEmpty
            if verdict == .stale, let reported = model.lastReceivedReportAt {
                title = MacStrings.menuStatusLastReport(word, age: UIFormat.ago(reported, now: model.now))
            } else {
                title = MacStrings.menuStatus(word)
            }
            toolTip = ([verdict == .stale ? title + "\n" + presentation.secondary : title] + attention).joined(separator: "\n")
        }
    }

    private extension MacStatusSummary {
        /// What raises the attention dot, in words for the tooltip: the warning that another VPN or the official app is back,
        /// and the service update.
        static func attentionLines(_ model: MacShellModel) -> [String] {
            var lines: [String] = []
            if let returned = model.migration.returnWarning { lines.append(returned.menuTitle) }
            if model.serviceNotice?.action == .updateService { lines.append(MacStrings.serviceNeedsUpdate) }
            return lines
        }
    }

    /// Plain menu rows, with stable identities so AppKit can update an open menu in place.
    public struct MacMenuPresentation {
        public enum Command: Equatable {
            case tunnel(UUID), signIn, endSignIn, extendSignIn, open, manage, importFile, about, quit, finishSetup
            /// After an update: the administrator-approved hand-off to the matching background service.
            case updateService
            /// System Settings > General > Login Items & Extensions, for a background service that is not approved.
            case openLoginItems
            /// The Background Service page, for a service that is not installed or an app that is not secured yet.
            case openServicePage
            case checkForUpdates, reportProblem, exportDiagnostics
        }

        public struct Row: Equatable {
            public let id: String
            public var title: String
            public var command: Command?
            public var enabled = false
            public var checked = false
            public var indentation = 0
            public var separator = false
            /// What the row does, or the full text of a shortened title; part of the row's identity when a click is rechecked.
            public var help: String?
        }

        /// Longest tunnel name or value the menu shows in full; the window and the row's help show the rest.
        public static let titleLimit = 32

        public private(set) var rows: [Row] = []

        public init(model: MacShellModel) {
            let summary = MacStatusSummary(model: model)
            let unknown = summary.verdict == .unknown || summary.verdict == .stale
            headerRows(model, summary: summary)
            divider("tunnels")
            tunnelRows(model, summary: summary)
            // An official WireGuard tunnel, or its On-Demand, is on again while a WGEX tunnel is wanted: said here, no action. It
            // sits after the tunnel rows so a look that finishes while the menu is open never moves a row under the cursor.
            if !unknown { appendMigrationWarning(model) }
            if model.migrationSetupUnfinished, !model.showsOnboarding {
                rows.append(Row(
                    id: "finishSetup", title: MigrationCopy.finishSetup, command: .finishSetup, enabled: true,
                    help: MigrationCopy.finishSetupNotice,
                ))
            }
            divider("management")
            action("manage", MacStrings.manageTunnels, .manage)
            action("import", MacStrings.importTunnelsFromFile, .importFile)
            divider("app")
            action("about", MacStrings.aboutWGEX, .about)
            // Only a build with an update feed has the command; Debug and Lab builds never do.
            if let update = model.updateCommand {
                action("updates", update.title, .checkForUpdates, enabled: update.enabled)
            }
            divider("help")
            action("reportProblem", MacStrings.reportAProblemEllipsis, .reportProblem, help: MacStrings.reportAProblemHelp)
            action("exportDiagnostics", MacStrings.exportDiagnosticsEllipsis, .exportDiagnostics)
            divider("exit")
            // Quit never stops the tunnel: the background service owns it. The title says so while one is up.
            action(
                "quit", MacStrings.quitCommandTitle(tunnelUp: model.activeProfileID != nil), .quit,
                help: MacStrings.quittingDoesNotDisconnectTheTunnel,
            )
        }

        /// One row per tunnel, with the owner's measurements under it and a switch in flight named on its own line.
        private mutating func tunnelRows(_ model: MacShellModel, summary: MacStatusSummary) {
            let verdict = summary.verdict
            let unknown = verdict == .unknown || verdict == .stale
            let state = summary.state.word(now: model.now)
            let available = !model.hostGuarded && !model.busy && model.pendingAction == nil
            // One owner: the tunnel the daemon reports as running owns the tick and every measurement. A tunnel being switched
            // to is only named on its own line, so it never shows the owner's counters or status.
            let owner = model.activeProfileID
            var destination: UUID?
            if case let .connecting(id) = model.pendingAction, id != owner {
                destination = id
            }
            for profile in model.profiles {
                let isOwner = profile.id == owner
                let isDestination = profile.id == destination
                let ticked = isOwner && (unknown || verdict != .inactive && state != MacStrings.inactive)
                let incomplete = !isOwner && !isDestination && !model.canActivate(profile)
                let name = MacStrings.menuShortened(profile.name, limit: Self.titleLimit)
                let effectHelp = model.tunnelEffectHelp(profile)
                rows.append(Row(
                    id: profile.id.uuidString,
                    title: name,
                    command: .tunnel(profile.id),
                    enabled: !model.hostGuarded && !incomplete && (isOwner || isDestination
                        ? (available || model.pendingAction == .connecting(profile.id)) : (!unknown && available))
                        // Disarming needs the service: the last report still says armed after it has gone.
                        && (model.tunnelEffect(profile) != .disableOnDemandAndDeactivate || model.canRunTunnelEffect(profile)),
                    checked: ticked,
                    help: incomplete ? model.activationBlocker(profile) ?? MacStrings.activationNeedsAddressAndServer
                        : name == profile.name ? effectHelp : profile.name + "\n" + effectHelp,
                ))
                if incomplete {
                    rows.append(Row(id: Self.rowID(profile, "needsEditing"), title: MacStrings.menuNeedsEditing, indentation: 1))
                }
                if isDestination {
                    let title = owner == nil ? MacStrings.menuActivating(tunnel: name) : MacStrings.menuSwitching(to: name)
                    rows.append(Row(id: Self.rowID(profile, "switching"), title: title, indentation: 1))
                } else if ticked, verdict == .protected {
                    details(profile, model: model)
                } else if ticked, verdict == .connecting || verdict == .reasserting {
                    killSwitch(profile, model: model)
                    detail(profile, "endpoint", MacStrings.endpoint, MacLiveTunnelValues.pendingEndpoint(profile, sample: model.liveSample))
                    rows.append(Row(id: Self.rowID(profile, "waiting"), title: MacStrings.menuWaiting, indentation: 1))
                }
            }
        }

        private mutating func appendMigrationWarning(_ model: MacShellModel) {
            guard let warning = model.migration.returnWarning else { return }
            rows.append(Row(id: "migrationWarning", title: warning.menuTitle, help: warning.message))
        }

        /// The status line, an armed trial, and the one reason row with its action.
        private mutating func headerRows(_ model: MacShellModel, summary: MacStatusSummary) {
            let verdict = summary.verdict
            let unknown = verdict == .unknown || verdict == .stale
            rows.append(Row(id: "status", title: summary.title))
            // M04-T34: an armed cutover trial is shown, so a row click is not mistaken for an ordinary disconnect.
            if !unknown, case let .armed(deadline) = model.status.cutover {
                rows.append(Row(id: "trial", title: MacStrings.menuCutoverTrial(until: deadline), help: MacStrings.menuCutoverTrialHelp))
            }
            let available = !model.hostGuarded && !model.busy && model.pendingAction == nil
            let notice = model.serviceNotice
            // The service runs but needs one step first: its update, or securing the app. The row sits above the state rows and
            // does not replace them, so a sign-in offer or the Open row is still there.
            if let notice, model.serviceState == .enabled {
                let updates = notice.action == .updateService
                rows.append(Row(id: "updateReason", title: notice.line))
                action("updateAction", notice.button, updates ? .updateService : .openServicePage, enabled: available || !updates)
            }
            if let notice, model.serviceState != .enabled {
                // Not approved or not installed: one line and one button, whatever the verdict or the selection.
                rows.append(Row(id: "reason", title: notice.line))
                action("stateAction", notice.button, notice.action == .openApproval ? .openLoginItems : .openServicePage)
            } else if unknown {
                rows.append(Row(id: "reason", title: model.serviceObstacle.title))
                action("stateAction", MacStrings.menuOpenWGEX, .open)
            } else if model.signInOffered {
                rows.append(Row(id: "reason", title: verdict == .blocked ? MacStrings.menuBlocked : MacStrings.menuSignInMayHelp))
                action("stateAction", MacStrings.menuSignIn, .signIn, enabled: available)
            } else if model.signInHeldBackByLockdown {
                rows.append(Row(id: "reason", title: MacStrings.signInLockdownLine))
            } else if verdict == .captiveWindow {
                rows.append(Row(id: "reason", title: MacStrings.menuSignInOpen))
                action("stateAction", MacStrings.menuEndSignIn, .endSignIn, enabled: available)
                switch model.signInExtension {
                case .offered?: action("extendAction", MacStrings.menuMoreTime, .extendSignIn, enabled: available)
                case .used?: rows.append(Row(id: "extendedNote", title: MacStrings.signInExtendedOnce))
                case nil: break
                }
            }
        }

        /// Detail rows belong to one tunnel: their identity says which, so an item never moves between tunnels' groups.
        private static func rowID(_ profile: TunnelProfile, _ key: String) -> String {
            "\(profile.id.uuidString).\(key)"
        }

        private mutating func action(_ id: String, _ title: String, _ command: Command, enabled: Bool = true, help: String? = nil) {
            rows.append(Row(id: id, title: title, command: command, enabled: enabled, help: help))
        }

        private mutating func divider(_ id: String) {
            rows.append(Row(id: id, title: "", separator: true))
        }

        private mutating func detail(_ profile: TunnelProfile, _ key: String, _ label: String, _ value: String) {
            let shown = MacStrings.menuShortened(value, limit: Self.titleLimit)
            rows.append(Row(
                id: Self.rowID(profile, key), title: MacStrings.menuDetail(label, shown), indentation: 1,
                help: shown == value ? nil : value,
            ))
        }

        /// Whether traffic is blocked or leaking is the most important at-a-glance fact, so the owner always shows it.
        private mutating func killSwitch(_ profile: TunnelProfile, model: MacShellModel) {
            detail(profile, "killSwitch", MacStrings.menuKillSwitch, model.killSwitchWord(for: profile))
        }

        /// A few measurements of the owner. The kill switch comes first; addresses, DNS, MTU and the interface name are in the window.
        private mutating func details(_ profile: TunnelProfile, model: MacShellModel) {
            let sample = model.liveSample
            killSwitch(profile, model: model)
            if profile.peers.contains(where: { $0.endpoint != nil }) || sample?.peers.contains(where: { $0.endpoint != nil }) == true {
                detail(profile, "endpoint", MacStrings.endpoint, MacLiveTunnelValues.liveEndpoint(profile, sample: sample))
            }
            let handshake = MacLiveTunnelValues.handshake(sample)
            detail(
                profile, "handshake", MacStrings.menuHandshake,
                handshake.map { UIFormat.ago($0, now: model.now) } ?? MacStrings.unavailable,
            )
            let rates = model.liveRates(sample)
            detail(
                profile, "download", MacStrings.download,
                MacStrings.menuTransfer(rate: rates?.download, total: MacLiveTunnelValues.total(sample, received: true)),
            )
            detail(
                profile, "upload", MacStrings.upload,
                MacStrings.menuTransfer(rate: rates?.upload, total: MacLiveTunnelValues.total(sample, received: false)),
            )
        }
    }
#endif
