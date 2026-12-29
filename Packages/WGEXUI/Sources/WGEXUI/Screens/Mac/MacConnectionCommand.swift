// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import WGEXCore

    /// What choosing a tunnel (its menu row or its page button) does to that one tunnel.
    public enum MacTunnelEffect: Sendable, Equatable {
        case activate, deactivate, cancelActivation, disableOnDemandAndDeactivate
    }

    /// The Tunnel menu command with its target, wording and availability resolved together, so the title always names what
    /// the shortcut will do and to which tunnel.
    public struct MacConnectionCommand: Sendable, Equatable {
        public enum Operation: Sendable, Equatable {
            /// Stops the start in flight for the target; never touches an on-demand rule.
            case cancelActivation
            /// The primary control for the target (an ordinary action, or arming or disarming on-demand).
            case control(MacPrimaryControl)
            /// A command is already running; nothing is offered.
            case none
        }

        public let target: UUID?
        public let operation: Operation
        public let title: String
        public let help: String?
        public let enabled: Bool
    }

    public extension MacShellModel {
        /// The effect of choosing `profile` from the menu or its page. Armed and running means disarm and deactivate; a start
        /// in flight means cancel; the rest are one-off activate and deactivate.
        func tunnelEffect(_ profile: TunnelProfile) -> MacTunnelEffect {
            if pendingAction == .connecting(profile.id) {
                return .cancelActivation
            }
            if activeProfileID == profile.id {
                return isOnDemandArmed(profile.id) ? .disableOnDemandAndDeactivate : .deactivate
            }
            return .activate
        }

        /// Whether choosing `profile` can run now. Cancelling is offered for a start in flight; deactivating and on-demand
        /// commands wait for any other command.
        func canRunTunnelEffect(_ profile: TunnelProfile) -> Bool {
            guard !hostGuarded else { return false }
            switch tunnelEffect(profile) {
            case .cancelActivation: return true
            case .deactivate: return !busy && pendingAction == nil
            case .disableOnDemandAndDeactivate: return canChangeOnDemand
            case .activate:
                return ![ProtectionVerdict.unknown, .stale].contains(presentation.verdict)
                    && !busy && pendingAction == nil && canActivate(profile)
            }
        }

        /// The command's full wording, for a row's help text.
        func tunnelEffectHelp(_ profile: TunnelProfile) -> String {
            let name = profile.name
            return switch tunnelEffect(profile) {
            case .activate: MacStrings.helpActivate(tunnel: name, stopsOther: activeProfileID != nil && activeProfileID != profile.id)
            case .deactivate: MacStrings.helpDeactivate(tunnel: name)
            case .cancelActivation: MacStrings.helpCancelActivating(tunnel: name)
            case .disableOnDemandAndDeactivate: MacStrings.helpDisableOnDemandAndDeactivate(tunnel: name)
            }
        }

        /// The tunnel the Tunnel menu acts on: a start in flight first (so Cancel never names the tunnel being left), else the
        /// running tunnel, else the selected one. While on-demand is being armed or disarmed it is that tunnel, or none if it
        /// left the list: another tunnel's name must not stand in for it.
        var connectionCommandTarget: TunnelProfile? {
            switch pendingAction {
            case let .arming(id), let .disarming(id):
                return profiles.first { $0.id == id }
            case let .connecting(id):
                return profiles.first { $0.id == id } ?? activeProfile
            case .disconnecting, nil:
                return activeProfile
            }
        }

        /// The Tunnel menu's command, resolved from the same state its action runs on.
        var tunnelMenuCommand: MacConnectionCommand {
            let target = connectionCommandTarget
            let name = target?.name
            func titled(_ verb: String) -> String {
                name.map { MacStrings.commandTitle(verb, tunnel: $0) } ?? verb
            }
            if let target, case .connecting = pendingAction {
                return MacConnectionCommand(
                    target: target.id, operation: .cancelActivation,
                    title: MacStrings.commandCancelActivating(tunnel: target.name),
                    help: MacStrings.helpCancelActivating(tunnel: target.name), enabled: !hostGuarded,
                )
            }
            if let pending = pendingAction {
                // Another command is running: show it, disabled, instead of offering a Cancel that cannot cancel it.
                let words = switch pending {
                case .disconnecting: MacStrings.pendingDisconnecting
                case .arming: MacStrings.pendingArming
                case .disarming: MacStrings.pendingDisarming
                case .connecting: MacStrings.pendingConnecting
                }
                return MacConnectionCommand(
                    target: target?.id, operation: .none,
                    title: name.map { MacStrings.commandInFlight(words, tunnel: $0) } ?? words + "…", help: nil, enabled: false,
                )
            }
            let control = menuPrimaryControl
            let title: String
            let help: String?
            switch control {
            case let .action(action):
                switch action {
                case .checkAgain, .endCaptiveWindow: title = action.title; help = nil
                case .cancel:
                    title = name.map(MacStrings.commandCancelActivating(tunnel:)) ?? action.title
                    help = name.map(MacStrings.helpCancelActivating(tunnel:))
                case .connect, .reconnect:
                    title = titled(action.title)
                    help = name.map { MacStrings.helpActivate(tunnel: $0, stopsOther: false) }
                case .disconnect:
                    title = titled(action.title)
                    help = name.map(MacStrings.helpDeactivate(tunnel:))
                }
            case .enableOnDemand:
                title = name.map(MacStrings.commandEnableOnDemand(tunnel:)) ?? control.title
                help = name.map(MacStrings.helpEnableOnDemand(tunnel:))
            case .disableOnDemand:
                title = name.map(MacStrings.commandDisableOnDemand(tunnel:)) ?? control.title
                help = name.map(MacStrings.helpDisableOnDemand(tunnel:))
            case .disableOnDemandAndDeactivate:
                title = name.map(MacStrings.commandDisableOnDemandAndDeactivate(tunnel:)) ?? control.title
                help = name.map(MacStrings.helpDisableOnDemandAndDeactivate(tunnel:))
            }
            var enabled = canToggleActiveConnection
            // Cancel is only for a start the app can stop: a daemon-reported start with no command running, and not busy.
            if case .action(.cancel) = control {
                enabled = !hostGuarded && !busy
            }
            return MacConnectionCommand(target: target?.id, operation: .control(control), title: title, help: help, enabled: enabled)
        }

        /// A cancellable operation is in flight: the app's own start, or a start the service reports with nothing else running.
        var canCancelOperation: Bool {
            guard !hostGuarded else { return false }
            if case .connecting = pendingAction {
                return true
            }
            return pendingAction == nil && !busy && presentation.action == .cancel
        }

        /// Cancels the start in flight and nothing else: never arms, disarms or changes an on-demand rule.
        func cancelOperation() async {
            guard canCancelOperation, await admitsReportedTrial() else { return }
            await stopForCancel()
        }
    }
#endif
