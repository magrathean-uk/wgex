// SPDX-License-Identifier: MIT

#if os(macOS)
    import AppKit
    import Foundation
    import Observation
    import WGEXCore
    import WGEXUI

    /// App-owned status item, independent of window lifetime and application activation.
    @MainActor
    public final class MacStatusItemController {
        private let model: MacAppModel
        private var item: NSStatusItem?
        private var controller: MacTextMenuController?
        private var observing = false
        private let activate: () -> Void

        public init(model: MacAppModel, activate: @escaping () -> Void = { NSApplication.shared.activate() }) {
            self.model = model
            self.activate = activate
        }

        public func start() {
            guard item == nil else { return }
            let controller = MacTextMenuController(model: model.shell, visibility: { [weak model] visible in
                model?.uiWork?.visibility(visible, surface: "menu")
                // Opening the menu is one of the two moments WGEX looks for an official WireGuard tunnel coming back.
                if visible, let shell = model?.shell {
                    Task { await shell.menuOpened() }
                }
            }, perform: { [weak self] in self?.perform($0) })
            self.controller = controller
            // The menu, the window and deletion all ask through this before ending an armed cutover trial (M04-T34).
            model.shell.confirmEndingTrial = { deadline in Self.confirmEndingTrial(until: deadline) }
            // Register Again when the service answers neither its lease nor a status read (M04-T37 fix round 1).
            model.shell.confirmRegisterAgainUnreached = { Self.confirmRegisterAgainUnreached() }
            // Register Again under an active tunnel.
            model.shell.confirmServiceRestart = { tunnel in Self.confirmServiceRestart(tunnel: tunnel) }
            let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
            item.menu = controller.menu
            self.item = item
            observing = true
            track()
            Task { [model] in
                await model.start()
                model.uiWork?.visibility(controller.isOpen, surface: "menu")
                controller.refresh()
            }
        }

        private func track() {
            guard observing else { return }
            withObservationTracking {
                // Only the status summary is read here: the profile rows are built when the menu opens or refreshes.
                let summary = MacStatusSummary(model: model.shell)
                item?.button?.image = MacStatusImage.make(for: summary.icon, attention: summary.needsAttention)
                item?.button?.toolTip = summary.toolTip
                item?.button?.setAccessibilityIdentifier("wgex.menu.statusItem")
                item?.button?.setAccessibilityLabel(summary.toolTip)
                // Observed so a later queued open (an uninstall offer) runs; a no-op until a live view installs the action.
                model.dispatchPendingWindowOpens()
            } onChange: { [weak self] in
                Task { @MainActor in self?.track() }
            }
        }

        // swiftformat:disable:next redundantInternal
        internal func perform(_ command: MacMenuPresentation.Command) {
            switch command {
            case let .tunnel(id): Task { await model.shell.toggleMenuTunnel(id) }
            case .manage, .open: showMain()
            case .finishSetup:
                model.requestWindow(.setup)
                activate()
            case .importFile:
                showMain()
                model.chooseImportFile()
            case .about:
                model.requestWindow(.about)
                activate()
            case .quit:
                // An editor with unsaved changes asks in its own sheet: bring it forward.
                if !model.quit() { activate() }
            case .openLoginItems, .openServicePage, .updateService, .checkForUpdates, .reportProblem, .exportDiagnostics:
                performApp(command)
            case .signIn, .extendSignIn, .endSignIn: performSignIn(command)
            }
        }

        /// The commands of the sign-in pause.
        private func performSignIn(_ command: MacMenuPresentation.Command) {
            switch command {
            case .signIn: confirmSignIn()
            case .extendSignIn: Task { await model.shell.extendCaptiveWindow() }
            case .endSignIn: Task { await model.shell.closeCaptiveWindow() }
            default: break
            }
        }

        /// The commands that act on the app rather than on a tunnel: Login Items, updates and Help.
        private func performApp(_ command: MacMenuPresentation.Command) {
            switch command {
            case .openLoginItems: model.shell.openApproval()
            case .openServicePage:
                model.requestWindow(.settings)
                model.shell.windowSelection = .settings(.service)
                activate()
            case .updateService: Task { await model.shell.finishUpdate() }
            case .checkForUpdates: model.shell.runUpdateCommand?()
            case .reportProblem: model.reportProblem()
            case .exportDiagnostics:
                model.showDiagnosticsExport()
                activate()
            default: break
            }
        }

        private func showMain() {
            model.requestWindow(.manageTunnels)
            activate()
        }

        /// M04-T34 (rc9 sitting): ending an armed cutover trial rolls the network back without the tunnel. Return
        /// keeps the trial (the default button); only a click on End Trial ends it.
        private static func confirmEndingTrial(until deadline: Date?) -> Bool {
            NSApplication.shared.activate()
            let alert = NSAlert()
            alert.alertStyle = .warning
            alert.messageText = MacStrings.endTrialTitle
            alert.informativeText = MacStrings.endTrialWarning(until: deadline)
            alert.addButton(withTitle: MacStrings.endTrialKeep)
            let end = alert.addButton(withTitle: MacStrings.endTrialConfirm)
            end.hasDestructiveAction = true
            end.keyEquivalent = ""
            return alert.runModal() == .alertSecondButtonReturn
        }

        /// M04-T37 fix round 1: WGEX cannot tell whether a cutover trial is armed, and registering again would roll one back.
        /// Return cancels (the default button); only a click on Register Again proceeds.
        private static func confirmRegisterAgainUnreached() -> Bool {
            NSApplication.shared.activate()
            let alert = NSAlert()
            alert.alertStyle = .warning
            alert.messageText = MacStrings.registerAgainUnreachedTitle
            alert.informativeText = MacStrings.registerAgainUnreachedWarning
            alert.addButton(withTitle: MacStrings.cancel)
            let register = alert.addButton(withTitle: MacStrings.registerAgain)
            register.hasDestructiveAction = true
            register.keyEquivalent = ""
            return alert.runModal() == .alertSecondButtonReturn
        }

        /// Registering again takes an active tunnel down for a moment. Return cancels (the default button).
        private static func confirmServiceRestart(tunnel: String) -> Bool {
            NSApplication.shared.activate()
            let alert = NSAlert()
            alert.alertStyle = .warning
            alert.messageText = MacStrings.restartServiceTitle
            alert.informativeText = MacStrings.restartServiceWarning(tunnel: tunnel)
            alert.addButton(withTitle: MacStrings.cancel)
            let register = alert.addButton(withTitle: MacStrings.registerAgain)
            register.hasDestructiveAction = true
            register.keyEquivalent = ""
            return alert.runModal() == .alertSecondButtonReturn
        }

        private func confirmSignIn() {
            guard model.shell.signInOffered, !model.shell.busy,
                  !model.shell.hostGuarded else { return }
            NSApplication.shared.activate()
            let alert = NSAlert()
            alert.messageText = MacStrings.menuSignInConfirmation
            alert.informativeText = MacStrings.menuSignInWarning + "\n" +
                CaptiveWindowCopy.message(remaining: Double(model.shell.preferences.global.captiveWindowSeconds))
            alert.addButton(withTitle: MacStrings.cancel)
            alert.addButton(withTitle: MacStrings.menuSignInConfirmation)
            let consent = alert.runModal()
            model.shell.tick(at: Date())
            guard consent == .alertSecondButtonReturn, model.shell.signInOffered,
                  !model.shell.busy, model.shell.pendingAction == nil else { return }
            Task { await model.shell.openCaptiveWindow() }
        }
    }
#endif
