// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal
#if os(macOS)
    import AppKit
    import Observation
    import WGEXCore
    import WGEXPolicy
    import WGEXUI

    /// What the update machinery offers the app; the Sparkle implementation exists only in a Release build.
    @MainActor
    internal protocol MacUpdateEngine: AnyObject {
        var canCheckForUpdates: Bool { get }
        var automaticChecks: Bool { get set }
        func checkForUpdates()
    }

    /// App updates (ADR-020): Sparkle downloads on its own, and this controller installs only when the policy allows.
    ///
    /// Sparkle's silent flow hands over an immediate-install block once the download is ready. The block is held here and
    /// run when no tunnel needs the running app (``UpdateInstallPolicy``) and the user is not in the middle of an edit, or
    /// when the user chooses "Install Update and Restart…". Sparkle also installs when the user quits WGEX; quitting never
    /// stops a tunnel (the daemon keeps it), and the running daemon is replaced afterwards by the existing explicit
    /// "Update service" step, never by this controller.
    ///
    /// Sparkle has a silent flow only for an app the user may replace without an administrator. After secure install the
    /// bundle belongs to root: Sparkle downloads the update, does not start its installer silently and wants to show its
    /// window instead. The engine holds that window back and reports the update here (``updateOffered(version:)``); the
    /// menu then says "Install Update…", which opens the window, and the administrator is asked after Install there.
    @MainActor @Observable
    internal final class MacUpdateController {
        /// An update that is downloaded and waiting for a safe moment.
        internal struct Pending {
            internal let version: String
            internal let install: () -> Void
        }

        /// Nil in Debug and Lab builds, without a configured feed and key, and in simulation: such a build never checks.
        internal private(set) var engine: any MacUpdateEngine?
        internal private(set) var pending: Pending?
        internal private(set) var canCheckForUpdates = false
        /// An update that can only be installed from Sparkle's window, because installing it needs an administrator.
        internal private(set) var offeredVersion: String?
        /// Sparkle's own window already installed and now waits to relaunch; held while the policy waits (see `postponeRelaunch`).
        @ObservationIgnored private var postponedRelaunch: (() -> Void)?
        @ObservationIgnored private var lastStatus = TunnelStatus.unreported
        /// Bumped whenever an idle-install timer starts or is withdrawn; a timer fires only for the current value.
        @ObservationIgnored private var settleToken = 0
        @ObservationIgnored private var settling = false
        /// The install block has run and WGEX is still open (something refused the quit). The update stays on offer; the idle
        /// install tries again only after the next busy moment.
        @ObservationIgnored private var installAttempted = false
        @ObservationIgnored private let sheetIsOpen: @MainActor () -> Bool
        @ObservationIgnored private let idleDelay: Duration
        @ObservationIgnored private let after: @MainActor (Duration, @escaping @MainActor () -> Void) -> Void
        @ObservationIgnored private let discardRemnants: @MainActor () -> Void
        @ObservationIgnored private var userIsMidEdit = false
        @ObservationIgnored private var observation: Task<Void, Never>?
        @ObservationIgnored private let confirm: @MainActor (String) -> Bool
        @ObservationIgnored private let explain: @MainActor (String) -> Void

        /// The alerts, the idle timer and the uninstall cleanup are seams for tests; the defaults are native `NSAlert`s, a
        /// real delay and the removal of Sparkle's cache and waiting installer.
        internal init(
            idleDelay: Duration = .seconds(45),
            after: @escaping @MainActor (Duration, @escaping @MainActor () -> Void) -> Void = MacUpdateController.afterDelay,
            confirm: @escaping @MainActor (String) -> Bool = MacUpdateController.confirmInstall,
            explain: @escaping @MainActor (String) -> Void = MacUpdateController.explainWait,
            sheetIsOpen: @escaping @MainActor () -> Bool = MacUpdateController.windowShowsSheet,
            discardRemnants: @escaping @MainActor () -> Void = {
                MacSparkleRemnants.discard(bundleIdentifier: Bundle.main.bundleIdentifier)
            },
        ) {
            self.idleDelay = idleDelay
            self.after = after
            self.confirm = confirm
            self.explain = explain
            self.sheetIsOpen = sheetIsOpen
            self.discardRemnants = discardRemnants
        }

        internal var isAvailable: Bool { engine != nil }
        internal var readyVersion: String? { pending?.version }

        /// The update command for the menus and the General page; nil for a build without an engine.
        internal var command: MacUpdateCommand? {
            guard engine != nil else { return nil }
            if readyVersion != nil { return MacUpdateCommand(title: MacStrings.installUpdateAndRestartEllipsis, enabled: true) }
            if offeredVersion != nil { return MacUpdateCommand(title: MacStrings.installUpdateEllipsis, enabled: true) }
            return MacUpdateCommand(title: MacStrings.checkForUpdates, enabled: canCheckForUpdates)
        }

        /// Runs what ``command`` says. For an offered update a check brings up Sparkle's window with that update in it.
        internal func runCommand() {
            if readyVersion != nil { installReadyUpdate() } else { checkForUpdates() }
        }

        /// Creates the Sparkle engine when this build and bundle allow one, and wires the General switch.
        internal func configure(shell: MacShellModel, bundle: Bundle = .main) {
            guard engine == nil, !shell.hostGuarded, !shell.simulated,
                  let engine = MacUpdateEngineFactory.make(controller: self, bundle: bundle) else { return }
            self.engine = engine
            refreshCanCheck()
            shell.automaticUpdateChecks = engine.automaticChecks
            // The menu bar item and Settings show the command only for a build that got this far (an engine exists).
            shell.updateCommandProvider = { [weak self] in self?.command }
            shell.runUpdateCommand = { [weak self] in self?.runCommand() }
            shell.setAutomaticUpdateChecks = { [weak self, weak shell] value in
                self?.engine?.automaticChecks = value
                shell?.automaticUpdateChecks = self?.engine?.automaticChecks
            }
        }

        /// Re-evaluates on every change of the tunnel status or of the user's open work.
        internal func observe(shell: MacShellModel, isUserBusy: @escaping @MainActor () -> Bool) {
            guard engine != nil, observation == nil else { return }
            observation = Task { [weak self] in
                for await (status, busy) in Observations({ (shell.status, isUserBusy()) }) {
                    guard let self else { return }
                    receive(status: status, userIsBusy: busy)
                }
            }
        }

        /// The service's last status and whether the user has open work; installs a waiting update when that allows it.
        internal func receive(status: TunnelStatus, userIsBusy: Bool) {
            lastStatus = status
            userIsMidEdit = userIsBusy
            if userIsBusy || UpdateInstallPolicy.decision(for: status) != .install { installAttempted = false }
            installIfAllowed()
        }

        internal func stop() {
            observation?.cancel()
            observation = nil
            withdrawSettle()
        }

        /// Uninstall: forgets every held install, removes the downloaded update and stops the installer that waits for WGEX
        /// to quit, so the quit that follows cannot replace the app being removed.
        internal func discardForUninstall() {
            stop()
            pending = nil
            offeredVersion = nil
            postponedRelaunch = nil
            discardRemnants()
        }

        internal func checkForUpdates() {
            engine?.checkForUpdates()
        }

        /// Sparkle finished downloading and extracting; the block installs and relaunches without further UI.
        internal func updateReady(version: String, install: @escaping () -> Void) {
            pending = Pending(version: version, install: install)
            installAttempted = false
            installIfAllowed()
        }

        /// Sparkle has an update it can only install through its window; the menu offers it and nothing opens by itself.
        internal func updateOffered(version: String) {
            offeredVersion = version
        }

        /// Sparkle's window is done with the offered update: installed, put off or failed. A later check offers it again.
        internal func updateOfferEnded() {
            offeredVersion = nil
        }

        internal func refreshCanCheck() {
            canCheckForUpdates = engine?.canCheckForUpdates ?? false
        }

        /// Sparkle's own window (its Install button is the user's OK) asks whether to relaunch now. Held while the policy still
        /// waits with the user's approval, which is only an armed trial; `installIfAllowed` releases it. Returns whether held.
        internal func postponeRelaunch(_ relaunch: @escaping () -> Void) -> Bool {
            guard UpdateInstallPolicy.decision(for: lastStatus, userApproved: true) != .install else { return false }
            postponedRelaunch = relaunch
            return true
        }

        /// Runs a held install when allowed. A relaunch Sparkle's window already approved needs only the policy's yes with the
        /// user's OK. The idle install of a downloaded update also needs no open edit, no connection request in progress, and
        /// that all of this has held for `idleDelay`, so it never fires right after a Connect click or a status flicker.
        internal func installIfAllowed() {
            if let relaunch = postponedRelaunch,
               UpdateInstallPolicy.decision(for: lastStatus, userApproved: true) == .install
            {
                postponedRelaunch = nil
                withdrawSettle()
                relaunch()
                return
            }
            guard pending != nil, idleInstallAllowed else { return withdrawSettle() }
            guard !settling else { return }
            settling = true
            settleToken += 1
            let token = settleToken
            after(idleDelay) { [weak self] in
                guard let self, token == settleToken else { return }
                settling = false
                // A sheet that no model state reports (a tunnel page's, the uninstall question) is open work too: wait again.
                if idleInstallAllowed, !sheetIsOpen() { run() } else { installIfAllowed() }
            }
        }

        private var idleInstallAllowed: Bool {
            pending != nil && !installAttempted && !userIsMidEdit && UpdateInstallPolicy.decision(for: lastStatus) == .install
        }

        private func withdrawSettle() {
            settleToken += 1
            settling = false
        }

        /// The menu command for a downloaded update: asks once, then installs over an active tunnel, never over a trial.
        internal func installReadyUpdate() {
            guard let pending else { return }
            guard UpdateInstallPolicy.decision(for: lastStatus, userApproved: true) == .install else {
                explain(MacStrings.updateWaitsForTrial)
                return
            }
            guard confirm(pending.version) else { return }
            run()
        }

        /// The update stays pending until WGEX really quits: a sheet can refuse the quit, and Sparkle allows a second try.
        private func run() {
            guard let pending else { return }
            installAttempted = true
            withdrawSettle()
            pending.install()
        }

        /// A sheet on any window, or a modal panel.
        private static func windowShowsSheet() -> Bool {
            let app = NSApplication.shared
            return app.modalWindow != nil || app.windows.contains { $0.attachedSheet != nil }
        }

        private static func afterDelay(_ delay: Duration, _ work: @escaping @MainActor () -> Void) {
            Task { @MainActor in
                try? await Task.sleep(for: delay)
                work()
            }
        }

        private static func confirmInstall(_ version: String) -> Bool {
            let alert = NSAlert()
            alert.messageText = MacStrings.updateReadyTitle(version)
            alert.informativeText = MacStrings.updateInstallExplanation
            alert.addButton(withTitle: MacStrings.installAndRestart)
            alert.addButton(withTitle: MacStrings.later)
            return alert.runModal() == .alertFirstButtonReturn
        }

        private static func explainWait(_ text: String) {
            let alert = NSAlert()
            alert.messageText = text
            alert.addButton(withTitle: MacStrings.done)
            alert.runModal()
        }
    }
#endif
