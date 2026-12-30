// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal
#if os(macOS)
    import AppKit
    import Foundation
    import Observation
    import os
    import UniformTypeIdentifiers
    import WGEXCore
    import WGEXDaemonClient
    import WGEXDaemonProtocol
    import WGEXProfileStore
    #if DEBUG || WGEX_LAB_BUILD
        import WGEXTesting
    #endif
    import WGEXUI

    /// Application composition only. Testable presentation and actions live in WGEXUI.
    @MainActor @Observable
    public final class MacAppModel {
        public let shell: MacShellModel
        public let profileStore: ProfileStore
        public private(set) var windowEntryPoint: MacWindowEntryPoint?
        public var importing = false
        #if DEBUG
            public var showsDebug = false
        #endif
        public internal(set) var importErrorMessage: String?
        public internal(set) var importSaving = false
        public var importReviews: [ImportReviewModel] = []
        /// Unread items, what was already added, the files behind the reviews and preparation progress (no keys).
        public internal(set) var importSession = ImportSession()
        /// Moves one file to the Trash, never deletes it. A test seam; only ever called after the user's click.
        @ObservationIgnored internal var trashItem: (URL) throws -> Void = MacAppModel.moveToTrash
        /// Test seam: runs once a chosen folder has been listed and before any of its files is read.
        @ObservationIgnored internal var folderListed: (() -> Void)?
        /// Create Empty Tunnel was chosen in the Add sheet; the editor opens once that sheet has gone.
        public internal(set) var pendingEmptyTunnel = false
        /// Files opened while a result sheet awaited its Keep or Move to Trash choice; read after that sheet has gone.
        public internal(set) var deferredImportFiles: [URL] = []
        /// A setup step 3 action waiting for the setup sheet to go; the main window then runs it (never a sheet on a sheet).
        public internal(set) var pendingSetupAction: MacSetupAddAction?
        /// Setup's "Bring your WireGuard tunnels" step handed the window to the import sheet; setup comes back when it has gone.
        public internal(set) var setupResumesAfterImport = false
        /// Watches for the first connection after migration (the self-test seam, kill-switch choice and suggestion).
        @ObservationIgnored internal var migrationTask: Task<Void, Never>?
        /// Protection saves that are writing right now, and the editor saves waiting for them to finish.
        @ObservationIgnored internal var protectionSavesInFlight = 0
        @ObservationIgnored internal var protectionSaveWaiters: [CheckedContinuation<Void, Never>] = []

        public internal(set) var editor: ProfileEditorModel?
        public internal(set) var exportModel: ExportModel?
        /// Asks for the all-tunnels key warning; the archive is only written after the user confirms it.
        public var exportAllConfirming = false
        public internal(set) var exportAllRunning = false
        /// True from the all-tunnels save panel opening until the export it leads to has ended (or the panel was cancelled).
        public internal(set) var exportAllChoosingFile = false
        /// What the last all-tunnels export did: saved, cancelled or failed; nil before one and after it was acknowledged.
        public internal(set) var exportAllOutcome: ExportOutcome?
        /// Fixed copy for the all-tunnels export's alert (saved or failed); never a payload or system description. A
        /// cancelled export has nothing to say. Setting nil acknowledges the outcome.
        public var exportAllMessage: String? {
            get {
                guard let exportAllOutcome, exportAllOutcome != .cancelled else { return nil }
                return exportAllOutcome.message
            }
            set { if newValue == nil { exportAllOutcome = nil } }
        }

        @ObservationIgnored internal let persistence: MacPersistence
        /// Sparkle updates (ADR-020); inert in Debug and Lab builds and without a configured feed.
        @ObservationIgnored internal let updates = MacUpdateController()
        #if DEBUG || WGEX_LAB_BUILD
            @ObservationIgnored private let fakeService: FakeServiceController?
        #endif
        @ObservationIgnored internal let daemon: MacDaemonComposition?
        /// Relays the Wi-Fi network name to the daemon for on-demand rules (ADR-030 section 3).
        @ObservationIgnored internal let onDemandRelay: MacOnDemandRelay?
        /// One store for the editor, import, export and the daemon composition: the Keychain with the
        /// real backend, memory with the fake one (lab run, 26 Oct 2026: a separate in-memory store left
        /// the daemon composition reading a Keychain that never held the imported keys).
        // swiftformat:disable:next redundantInternal
        @ObservationIgnored internal let secretStore: any SecretStore
        @ObservationIgnored private let preferencesLoader: () async throws -> MacPreferences
        @ObservationIgnored private let applyDockPolicy: (Bool) -> Void
        /// Ordered profile and secret transactions shared by import, editor and deletion.
        // swiftformat:disable:next redundantInternal
        @ObservationIgnored internal let repository: MacProfileRepository
        @ObservationIgnored private var loadTask: Task<Void, Never>?
        /// The launch has not finished its first read of the saved tunnels. A review opened by then is compared with a list that is
        /// not known yet, so nothing can be added until it is. It stays false where nothing was launched or started (tests).
        public private(set) var awaitsSavedTunnels = false
        @ObservationIgnored private var savedTunnelsRead = false
        @ObservationIgnored private var observation: Task<Void, Never>?
        /// The launch read of the daemon's uninstall record; tests await it.
        @ObservationIgnored internal private(set) var uninstallCheck: Task<Void, Never>?
        /// Visibility-gated UI work; the backend protocol is unchanged.
        public private(set) var uiWork: MacUIWork?
        /// Login launches stay silent until the user opens the window (setup does not open by itself then); the main scene reads this.
        public private(set) var launchPresentation = MacLaunchPresentation.unlaunched
        /// The launch was decided as a login launch (the login profile connects); kept after the window opens.
        public private(set) var launchedAtLogin = false
        /// The Dock preference is known (loaded, or the load failed and defaults apply).
        @ObservationIgnored private var preferencesLoaded = false
        /// What the Dock policy was last set to, so an unchanged policy is not set again.
        @ObservationIgnored private var appliedHidesDock: Bool?
        /// First-run setup asked for the window once; later launches and loads never ask again.
        @ObservationIgnored private var setupWindowRequested = false
        /// Explicit main-window opens waiting for a scene to perform them (the window scene never opens itself).
        public private(set) var pendingWindowOpens = 0
        /// The main window's open action, installed by a SwiftUI view that is live from launch (the app commands).
        /// Until it exists, opens stay queued in `pendingWindowOpens`.
        @ObservationIgnored private var windowOpener: (() -> Void)?
        /// Whether the main window, which carries the app's sheets, is on screen; its view reports it.
        @ObservationIgnored internal private(set) var mainWindowVisible = false
        /// Read once per composition, never from Settings.body.
        public let acknowledgements: String = AcknowledgementsText.load() ?? MacStrings.acknowledgementsUnavailable

        /// Takes ownership of the platform adapters and the shared profile transaction store.
        internal init(
            composition: MacAppComposition,
            preferencesLoader: (() async throws -> MacPreferences)?,
            applyDockPolicy: @escaping (Bool) -> Void,
        ) {
            persistence = composition.persistence
            profileStore = composition.persistence.store
            secretStore = composition.secretStore
            repository = composition.repository
            daemon = composition.daemon
            onDemandRelay = composition.onDemandRelay
            shell = composition.shell
            // The Mac's store admits tunnels saved without an address or a server (DEC-088); the shell refuses to start them.
            shell.refusesIncompleteTunnels = true
            self.preferencesLoader = preferencesLoader ?? { try await composition.persistence.load() }
            self.applyDockPolicy = applyDockPolicy
            #if DEBUG || WGEX_LAB_BUILD
                fakeService = composition.fakeService
            #endif
            MacDaemonBridge.configure(daemon, shell: shell)
            uiWork = MacUIWork(shell: shell)
            installShellHooks()
            takeUpRestoredPreferences()
            // After an uninstall nothing may write preferences or profiles back on the way out.
            shell.uninstall.beforeQuit = { [weak self] in self?.stopObserving(); self?.updates.discardForUninstall() }
        }

        /// Decides the launch kind from the launch Apple event at will-finish-launching. No launch opens the window by
        /// itself and the Dock icon stays hidden unless the user turned it on; first-run setup asks for the window once the
        /// preferences are known. A login launch also keeps setup from opening. Returns whether it is a login launch.
        @discardableResult
        public func willFinishLaunching(event: NSAppleEventDescriptor?) -> Bool {
            // A file that launches WGEX arrives after this and before `start()`.
            awaitsSavedTunnels = !savedTunnelsRead
            apply(.launch(MacLoginLaunch.signals(event)))
            return launchedAtLogin
        }

        /// Settles a launch still undecided at will-finish-launching from the event AppKit makes current at
        /// did-finish-launching; a decided launch is left alone. Returns whether it is a login launch.
        @discardableResult
        public func didFinishLaunching(event: NSAppleEventDescriptor?) -> Bool {
            if !launchPresentation.settled {
                apply(.launch(MacLoginLaunch.signals(event) ?? Self.noEventSignals))
            }
            return launchedAtLogin
        }

        /// No event even at did-finish-launching: nothing marks a login launch, so it is an ordinary one.
        private nonisolated static func moveToTrash(_ url: URL) throws {
            try FileManager.default.trashItem(at: url, resultingItemURL: nil)
        }

        private static let noEventSignals = MacLaunchSignals(isOpenApplication: false, loginItemFlag: false, sender: nil)

        /// Records how the app was launched. The main window scene is suppressed at launch and no launch queues an open.
        public func beginLaunch(isLoginLaunch: Bool) {
            let signals = MacLaunchSignals(isOpenApplication: true, loginItemFlag: isLoginLaunch, sender: nil)
            launchPresentation = .unlaunched
            launchedAtLogin = false
            pendingWindowOpens = 0
            apply(.launch(signals))
        }

        /// A reopen (Finder, Spotlight, the Dock icon when shown) is the user asking for the window: end the silent launch
        /// and, when no window is showing, queue an explicit open.
        public func reopenRequested(hasVisibleWindows: Bool) {
            shell.routeWindow(.reopen)
            apply(.reopen(hasVisibleWindows: hasVisibleWindows))
        }

        /// Runs the pure launch decision and carries out its Dock and window outcome. Hiding the Dock applies at once;
        /// showing it waits until the preference is known, so the icon never flashes for a user who keeps it off.
        private func apply(_ request: MacLaunchRequest) {
            let decision = MacLaunchPresentation.decide(request, from: launchPresentation, showDockIcon: shell.preferences.showDockIcon)
            if case .launch = request, !launchPresentation.settled, decision.presentation.settled {
                launchedAtLogin = decision.presentation.silent
            }
            launchPresentation = decision.presentation
            if decision.opensWindow {
                pendingWindowOpens += 1
            }
            applyLaunchDock(hidesDock: decision.hidesDock)
            // A reopen has its window, the one queued above or one already showing, so setup asks for no other.
            if case .reopen = request {
                setupWindowRequested = true
            }
            requestSetupWindowIfNeeded()
        }

        private func applyLaunchDock(hidesDock: Bool) {
            guard hidesDock || preferencesLoaded, appliedHidesDock != hidesDock else { return }
            appliedHidesDock = hidesDock
            applyDockPolicy(hidesDock)
        }

        /// First launch: setup is the one reason the window opens by itself. Never at login, never before the launch kind
        /// and the preferences are known, and only once.
        private func requestSetupWindowIfNeeded() {
            guard !setupWindowRequested, preferencesLoaded, launchPresentation.settled, !launchPresentation.silent,
                  !shell.preferences.onboardingComplete else { return }
            setupWindowRequested = true
            pendingWindowOpens += 1
        }

        /// Every scene joins the same load task before it can inspect preferences.
        public func start() async {
            if let loadTask {
                await loadTask.value
                guard !loadTask.isCancelled else { return }
                beginObserving()
                return
            }
            awaitsSavedTunnels = !savedTunnelsRead
            let task = Task { await self.loadPreferencesAndProfiles() }
            loadTask = task
            await task.value
            guard !task.isCancelled else { return }
            beginObserving()
        }

        private func loadPreferencesAndProfiles() async {
            do {
                let preferences = try await preferencesLoader()
                guard !Task.isCancelled else { return }
                shell.preferences = preferences
            } catch { shell.reportError(error) }
            guard !Task.isCancelled else { return }
            preferencesLoaded = true
            applyDock()
            requestSetupWindowIfNeeded()
            do {
                let profiles = try await profileStore.list()
                guard !Task.isCancelled else { return }
                shell.profiles = profiles
                shell.applyInitialTunnel()
                if await !profileStore.takeQuarantinedProfiles().isEmpty {
                    shell.reportQuarantinedProfiles()
                }
            } catch { shell.reportError(error) }
            if shell.simulated, shell.profiles.isEmpty {
                await loadFixture(name: "Example · Mac")
            }
            guard !Task.isCancelled else { return }
            // Also after a failed read, which is reported above: importing stays possible.
            savedTunnelsRead = true
            awaitsSavedTunnels = false
            uninstallCheck = Task { await self.offerToFinishUninstall() }
        }

        /// An uninstall the daemon already holds (started from the CLI) is offered for finishing in the main window, which
        /// opens for it even after a login launch. Runs beside launch so a slow daemon never delays it.
        private func offerToFinishUninstall() async {
            await shell.uninstall.checkAtLaunch()
            guard shell.uninstall.finishOffered else { return }
            windowRequested()
            pendingWindowOpens += 1
        }

        private func beginObserving() {
            guard observation == nil else { return }
            if uiWork == nil {
                uiWork = MacUIWork(shell: shell)
            }
            uiWork?.observePreferences()
            startMigrationWatching()
            observation = Task { [shell, daemon, onDemandRelay] in
                async let tunnel: Void = shell.observeTunnel()
                async let service: Void = shell.observeService()
                async let connection: Void = MacDaemonBridge.observeConnection(daemon?.client, shell: shell)
                async let relay: Void = onDemandRelay?.run() ?? ()
                // Approval in System Settings is seen without a relaunch, even if WGEX is never brought to the front. Reads the
                // registration only while the service is not enabled.
                async let approval: Void = shell.watchServiceApproval()
                _ = await (tunnel, service, connection, relay, approval)
            }
        }

        /// The application delegate calls this on return from System Settings as well as activation.
        public func applicationActivated() async {
            await shell.applicationActivated()
            guard shell.serviceState == .enabled, !repository.isBusy else { return }
            do { try await repository.reconcile() }
            catch { shell.reportError(error) }
            refreshPendingRepairs()
            do {
                let baseline = shell.profiles
                let loaded = try await profileStore.list()
                guard !repository.isBusy else { return }
                shell.profiles = Self.mergeProfiles(loaded: loaded, baseline: baseline, current: shell.profiles)
                shell.reselectAfterReload()
                if await !profileStore.takeQuarantinedProfiles().isEmpty {
                    shell.reportQuarantinedProfiles()
                }
            } catch { shell.reportError(error) }
        }

        public func stopObserving() {
            uiWork?.stop()
            uiWork = nil
            observation?.cancel()
            observation = nil
            migrationTask?.cancel()
            migrationTask = nil
            loadTask?.cancel()
            loadTask = nil
        }

        public func simulateApproval() {
            #if DEBUG || WGEX_LAB_BUILD
                fakeService?.transition(to: .enabled)
            #endif
        }

        /// Fixed test material only; no arbitrary configuration String is accepted by the harness.
        public func loadFixture(name: String) async {
            #if DEBUG || WGEX_LAB_BUILD
                guard shell.simulated else { shell.reportError(ServiceError.unsupported); return }
                do {
                    guard let url = Self.exampleFixtureURL else {
                        throw MacWorkflowError.fixtureUnavailable
                    }
                    var bytes = try Array(Data(contentsOf: url))
                    let parsed = try parseWgQuick(&bytes, name: name.isEmpty ? "Example · Mac" : name)
                    guard !parsed.diagnostics.contains(where: { $0.severity == .error }) else { throw ServiceError.unsupported }
                    let profile = try await repository.save(parsed.profile, secrets: parsed.secrets, previous: nil)
                    shell.profiles.append(profile)
                    if shell.canSelectProfile {
                        shell.selectByAction(profile.id)
                    }
                } catch { shell.reportError(error) }
            #endif
        }
    }

    /// Main-window routing: every entry point lands in the one window through an open action from a live view.
    public extension MacAppModel {
        /// Consumed by the scene that holds `openWindow`; true once per queued request.
        func takePendingWindowOpen() -> Bool {
            guard pendingWindowOpens > 0 else { return false }
            pendingWindowOpens -= 1
            return true
        }

        /// Performs every queued open through the scene's open-window action; the one place the queue is consumed.
        func dispatchPendingWindowOpens(_ open: () -> Void) {
            while takePendingWindowOpen() {
                open()
            }
        }

        /// The user asked for the window (menu Open, import, reopen): a silent launch ends. The Dock does not change.
        func windowRequested() {
            launchPresentation.windowRequested()
        }

        /// Applies the Dock policy from "Show WGEX in the Dock".
        func applyDock() {
            applyLaunchDock(hidesDock: launchPresentation.hidesDock(showDockIcon: shell.preferences.showDockIcon))
        }

        /// The main window appeared, disappeared or became occluded.
        func mainWindowVisibility(_ visible: Bool) {
            mainWindowVisible = visible
            uiWork?.visibility(visible, surface: "main", measures: false)
        }

        /// Installs the open action from a live view and, after the current view update, performs any opens
        /// queued before it existed (the launch window, an uninstall offer, a menu click during launch).
        func installWindowOpener(_ open: @escaping () -> Void) {
            let first = windowOpener == nil
            windowOpener = open
            if first, pendingWindowOpens > 0 {
                Task { @MainActor [weak self] in self?.dispatchPendingWindowOpens() }
            }
        }

        /// Performs queued opens through the installed action; without one the queue is left untouched.
        func dispatchPendingWindowOpens() {
            guard let windowOpener else { return }
            dispatchPendingWindowOpens(windowOpener)
        }

        /// All user entry points use the sole main scene's open action.
        func requestWindow(_ entry: MacWindowEntryPoint, open: () -> Void) {
            routeWindow(entry)
            open()
        }

        /// Entry points outside SwiftUI (the status item menu) open through the installed action, or queue the open
        /// until a live view installs it.
        func requestWindow(_ entry: MacWindowEntryPoint) {
            routeWindow(entry)
            if let windowOpener {
                windowOpener()
            } else {
                pendingWindowOpens += 1
            }
        }

        /// .conf and .zip files the user opened with WGEX (Finder, Open With, a drop on the app icon): the window opens on the
        /// import, which reads them. The window opens even though no launch opens it by itself.
        func openFiles(_ urls: [URL]) {
            let files = urls.filter(\.isFileURL)
            guard !files.isEmpty else { return }
            requestWindow(.importTunnel)
            openWith(files)
        }

        /// Help > Report a Problem…: opens the project's GitHub issues page in the browser. Nothing is attached or sent.
        func reportProblem(open: (URL) -> Void = { NSWorkspace.shared.open($0) }) {
            if let url = MacHelp.issuesURL { open(url) }
        }

        /// Help > Privacy Policy: opens the policy page in the browser.
        func showPrivacyPolicy(open: (URL) -> Void = { NSWorkspace.shared.open($0) }) {
            open(MacHelp.privacyURL)
        }

        /// Help > Export Diagnostics…: the window opens on the Log page with the existing export sheet.
        func showDiagnosticsExport() {
            requestWindow(.settings)
            shell.showDiagnosticsExport()
        }

        /// An entry received by the existing window also suppresses automatic setup for that explicit action.
        func routeWindow(_ entry: MacWindowEntryPoint) {
            windowEntryPoint = entry
            shell.routeWindow(entry)
            windowRequested()
        }

        /// First-run setup stays inside the main window and never overrides an explicit destination.
        func presentInitialOnboarding() {
            guard windowEntryPoint == nil, !launchPresentation.silent else { return }
            // A migration left unfinished does not open by itself: the window's "Finish setting up" banner and the menu row do.
            guard !shell.preferences.onboardingComplete else { return }
            shell.showsOnboarding = true
        }
    }

    #if DEBUG || WGEX_LAB_BUILD
        public extension MacAppModel {
            /// The harness's example configuration; nil when the bundle holds none, as in the project's own targets.
            static var exampleFixtureURL: URL? {
                Bundle.main.url(forResource: "ipv6-dual-stack", withExtension: "conf")
            }
        }
    #endif
#endif
