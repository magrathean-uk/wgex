// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import Observation
    import os
    import WGEXCore

    /// Shared state for the menu, main window, Settings and onboarding. No platform mutations.
    @MainActor @Observable
    public final class MacShellModel {
        /// A compatible older daemon needs an explicitly authorised update.
        /// A compatible older daemon can be replaced through the explicit update action.
        public internal(set) var updateAvailable = false
        /// The window has already been taken to the Background Service page for this pending update.
        package var updatePageShown = false
        public private(set) var traffic = MacSessionTraffic()
        public var profiles: [TunnelProfile]
        public var selectedProfileID: UUID?
        /// The user picked a tunnel in the sidebar; later window opens keep it instead of the SPEC 5.1 destination.
        public internal(set) var tunnelChosen = false
        /// The first daemon report has applied the SPEC 5.1 destination, so the active tunnel is known.
        @ObservationIgnored package var initialReportApplied = false
        /// The selection the SPEC 5.1 rule last made; any other selection (sidebar, selectByAction) is kept.
        @ObservationIgnored package var ruleSelectedProfileID: UUID?
        public private(set) var activeProfileID: UUID?
        public var preferences: MacPreferences
        public var settingsTab: MacSettingsTab = .general
        public var showsSettings = false
        public var showsOnboarding = false
        public var onboardingStep: MacOnboardingStep = .welcome
        /// Setup step 2 tried to register the background service and macOS left it unregistered or could not find it.
        public internal(set) var setupRegistrationFailed = false
        public private(set) var status: TunnelStatus
        public private(set) var serviceState: ServiceState = .notRegistered
        public private(set) var daemonRunning = false
        public private(set) var daemonConnection: MacDaemonConnectionState = .disconnected(lastError: nil)
        public internal(set) var secureInstall: SecureInstallState = .notReporting
        /// Registration progress, independent of measured protection.
        public internal(set) var updateHandoff: MacUpdateHandoffState = .idle
        public private(set) var downgradeDetected = false
        /// The service refused this app as older than itself; the Service page says to update the app.
        public private(set) var appTooOld = false
        public internal(set) var operationMessage: String?
        /// Tunnels whose save was interrupted and has not been finished or undone yet (`MacProfileRepository.pendingRepairs`).
        public internal(set) var pendingRepairs: [UUID] = []
        /// Set while a retry runs, and holds the reason the last retry left a repair pending.
        public internal(set) var repairRetrying = false
        public internal(set) var repairFailure: String?
        /// Resolves the pending saves and returns the ones still pending; installed by the app.
        @ObservationIgnored public var retryRepairs: (@MainActor () async throws -> [UUID])?
        /// Re-reads what is pending without running a pass; used when a retry throws.
        @ObservationIgnored public var readRepairs: (@MainActor () -> [UUID]?)?
        public internal(set) var busy = false
        /// The control command awaiting the daemon's acknowledgement, if any (DEC-008 serialises them).
        public internal(set) var pendingAction: MacPendingAction?
        /// Which command set `pendingAction` last (`beginPending`): only that one clears it.
        @ObservationIgnored package var pendingToken = 0
        package var connectionRequestInFlight = false
        /// Read-only for the app target, which is outside this package.
        public var isConnectionRequestInFlight: Bool { connectionRequestInFlight }
        /// When the connection that is up (or coming up) was first seen; nil with none. A handshake counts as that
        /// connection's own only when it is newer than this.
        package private(set) var connectionStartedAt: Date?
        public private(set) var lastStatusAt: Date?
        /// Daemon measurement time retained for last-known evidence when reachability clears the freshness timestamp.
        public private(set) var lastReceivedReportAt: Date?
        public private(set) var statistics: TunnelStatistics?
        public private(set) var now: Date
        public let simulated: Bool
        public let hostGuarded: Bool
        /// The automatic update check switch (ADR-020), or nil where this build never checks (Debug, Lab, no configured feed,
        /// simulation); the General page then shows no row. The app keeps the value in the updater and calls back on change.
        public var automaticUpdateChecks: Bool?
        @ObservationIgnored public var setAutomaticUpdateChecks: ((Bool) -> Void)?
        /// The "Check for Updates…" command of a build that has an update feed; nil provider in Debug and Lab builds and
        /// without a feed, so the menu bar item and Settings never show the command there. The app installs both.
        @ObservationIgnored public var updateCommandProvider: (@MainActor () -> MacUpdateCommand?)?
        @ObservationIgnored public var runUpdateCommand: (@MainActor () -> Void)?
        /// "Report a Problem…" and "Export Diagnostics…" in the Help menu and the menu bar item ask the window for the export
        /// sheet; the Log page hosts it.
        public var presentsDiagnosticsExport = false
        /// App adapters for measured refresh, cancellation, approval and visibility.
        @ObservationIgnored public var daemonHooks = MacDaemonHooks()
        @ObservationIgnored package var secureInstallTask: Task<Void, Never>?
        @ObservationIgnored package var connectionRevision = 0
        @ObservationIgnored package var requestedProfileID: UUID?
        @ObservationIgnored package let backend: any TunnelBackend
        /// Service adapter shared with the application update handoff.
        @ObservationIgnored public let service: any ServiceControlling
        @ObservationIgnored package let operations: MacShellOperations
        @ObservationIgnored package var flushPreferences: (() async -> Void)?
        /// Set by `MacUIWork`: a view showing live traffic declares (or withdraws) itself as a consumer of a surface.
        @ObservationIgnored package var measurementConsumer: ((Bool, String) -> Void)?
        /// The uninstall sequence shared by Settings > Service and the launch offer to finish one (M05-T10).
        public let uninstall: MacUninstall
        /// Guided migration off the official WireGuard app: setup steps, the "on again" watcher and the first-connect seam.
        public let migration = MacMigrationModel()
        /// DEC-088: tunnels saved without an address or a server cannot be activated, armed or chosen for start-up. The Mac app
        /// turns this on with the store opt-in that admits such tunnels; shell fixtures and previews that never save leave it off.
        public var refusesIncompleteTunnels = false
        /// M04-T34: asked before an app action ends an armed cutover trial (the daemon turns a stop of the trial into its
        /// rollback); true ends it. The app installs a dialog whose default keeps the trial. Unset (previews, tests): the
        /// action is refused and the CLI commands are named instead.
        @ObservationIgnored public var confirmEndingTrial: (@MainActor (_ deadline: Date?) async -> Bool)?
        /// M04-T37 fix round 1: Register Again when WGEX can reach its service for neither the unregister lease nor a status
        /// read, so cannot tell whether a trial is armed; true registers again. M04-T38: also when a granted lease could not
        /// be renewed or asked for again, or End Trial did not end the trial a read showed. The app installs a dialog whose
        /// default cancels. Unset (previews, tests): refused, with the warning shown.
        @ObservationIgnored public var confirmRegisterAgainUnreached: (@MainActor () async -> Bool)?
        /// Asked before Register Again restarts the service under an active tunnel, with that tunnel's name; true goes on. The
        /// app installs a dialog whose default cancels. Unset (previews, tests): nobody can be asked, and it goes on.
        @ObservationIgnored public var confirmServiceRestart: (@MainActor (_ tunnel: String) async -> Bool)?
        /// Wakes `watchServiceApproval` when the service is no longer enabled; set while it runs.
        @ObservationIgnored package var serviceLapsed: AsyncStream<Void>.Continuation?

        public init(
            dependencies: MacShellDependencies,
            profiles: [TunnelProfile] = [],
            preferences: MacPreferences = MacPreferences(),
            status: TunnelStatus? = nil,
            now: Date = Date(),
        ) {
            backend = dependencies.backend; service = dependencies.service
            operations = dependencies.operations
            uninstall = MacUninstall(operations: dependencies.operations)
            simulated = dependencies.simulated; hostGuarded = dependencies.hostGuarded
            self.profiles = profiles
            selectedProfileID = profiles.first?.id
            activeProfileID = status?.activeProfileID
            self.preferences = preferences
            self.now = now
            self.status = status ?? TunnelStatus(phase: .idle, protection: .unknown, transport: nil, health: .idle, recentEvents: [])
            lastStatusAt = status?.measuredAt ?? (dependencies.simulated && status != nil ? now : nil)
            lastReceivedReportAt = lastStatusAt
            migration.tunnelWanted = { [unowned self] in wgexTunnelWanted }
        }

        /// Called by the app's single observation owner, never by each transient menu window.
        public func observeTunnel() async {
            for await update in backend.statusUpdates() {
                guard !Task.isCancelled else { return }
                receive(update, at: Date())
            }
            #if WGEX_LAB_BUILD
                Logger(subsystem: "com.magrathean.WGEXApp.lab", category: "app").log("observeTunnel ended")
            #endif
            lastStatusAt = nil
        }

        public func observeService() async {
            for await update in service.state {
                guard !Task.isCancelled else { return }
                receiveService(update)
            }
            daemonRunning = false
        }

        public func receive(_ update: TunnelStatus, at date: Date) {
            if case .idle = update.phase, update.protection == .unprotected {
                traffic = MacSessionTraffic()
                statistics = nil
                activeProfileID = nil
            }
            activeProfileID = update.activeProfileID
            if simulated, update.phase.generation != nil, activeProfileID == nil {
                activeProfileID = requestedProfileID ?? selectedProfileID
            }
            // A connection starts when a generation appears or changes (or another tunnel takes over); it ends with no generation.
            if let generation = update.phase.generation {
                if generation != status.phase.generation || update.activeProfileID != status.activeProfileID {
                    connectionStartedAt = date
                }
            } else {
                connectionStartedAt = nil
            }
            status = update
            // The daemon's acknowledged Lockdown is authoritative: an always-on tunnel can arm it without the app asking, and
            // a later settings change must not send the stale cached value (which would disarm it).
            // An absent field (an older daemon) leaves the cache alone.
            if update.measuredAt != nil, !update.reportingUnavailable, let lockdown = update.lockdownActive,
               preferences.global.lockdown != lockdown
            {
                preferences.global.lockdown = lockdown
            }
            now = date
            applyInitialTunnelOnFirstReport(update)
            lastStatusAt = update.measuredAt ?? (simulated ? date : nil)
            if let measuredAt = update.measuredAt ?? update.lastReportedAt {
                lastReceivedReportAt = measuredAt
            } else if simulated {
                lastReceivedReportAt = date
            }
        }

        public func tick(at date: Date) {
            now = date
        }

        public func closeExpiredCaptiveWindow() async {
            guard simulated, case let .captiveWindow(expires) = status.protection, now >= expires else { return }
            await closeCaptiveWindow()
        }

        public func dismissMessage() {
            operationMessage = nil
        }

        public func receiveService(_ update: ServiceState) {
            serviceState = update
            if update != .enabled {
                if simulated {
                    daemonRunning = false
                }
                secureInstall = .notReporting
                serviceLapsed?.yield()
            }
        }

        /// The trial the last report shows has been asked about; one armed since is the service's refusal (M04-T37).
        private func disconnectActiveProfile() async {
            requestedProfileID = nil
            let pending = beginPending(.disconnecting)
            defer { endPending(pending) }
            do {
                _ = try await stopAskingAboutTrial(applies: false, guarded: daemonHooks.stopCurrentUnlessTrial) {
                    try await self.stopActiveProfile()
                }
            } catch { reportError(error) }
        }

        package func stopForCancel() async {
            await disconnectActiveProfile()
        }

        private func checkStatusAgain() async {
            do {
                if let refresh = daemonHooks.refreshStatus {
                    try await refresh()
                } else if simulated {
                    for await update in backend.statusUpdates() {
                        receive(update, at: Date()); break
                    }
                }
            } catch { reportError(error) }
        }

        private func stopActiveProfile() async throws {
            if let stop = daemonHooks.stopCurrent {
                try await stop()
            } else if let id = activeProfileID ?? selectedProfileID {
                try await backend.stop(id)
            }
        }

        /// Starts the tunnel it is given, never the window's selection, which may change while the start waits.
        private func start(_ profile: TunnelProfile) async {
            // DEC-088: an incomplete tunnel is never sent to the daemon; the menu and window say why instead.
            guard !hostGuarded, !busy, admitsActivation(profile) else { return }
            connectionRequestInFlight = true
            let pending = beginPending(.connecting(profile.id))
            defer { connectionRequestInFlight = false; endPending(pending) }
            await perform {
                self.requestedProfileID = profile.id
                // The callers asked about the trial the last report shows; one armed since is the service's refusal (M04-T37).
                if let active = self.activeProfileID, active != profile.id {
                    let stopped = try await self.stopAskingAboutTrial(applies: false, guarded: self.daemonHooks.stopCurrentUnlessTrial) {
                        if let stop = self.daemonHooks.stopCurrent {
                            try await stop()
                        } else {
                            try await self.backend.stop(active)
                        }
                    }
                    guard stopped else { return }
                }
                try await self.backend.install(profile)
                // Cancel may have arrived while installation was awaiting XPC.
                guard self.requestedProfileID == profile.id else { return }
                try await self.backend.start(profile.id, transport: nil)
            }
        }

        public func openApproval() {
            guard !hostGuarded else { operationMessage = MacShellCopy.hostGuard; return }
            service.openApproval()
        }

        public func refreshService() async {
            guard !hostGuarded else { operationMessage = MacShellCopy.hostGuard; return }
            daemonHooks.refreshServiceApproval?()
            for await update in service.state {
                receiveService(update); break
            }
            guard serviceState == .enabled else { return }
            do { daemonRunning = try await operations.refreshDaemon() }
            catch {
                daemonRunning = false
                reportError(error)
            }
        }

        public func reportSecureInstallRequired() {
            secureInstall = .needsAttention(.bundleWritable)
            operationMessage = MacStrings.secureInstallNeededSecureThe
        }

        /// A failed write stays pending in the UI coordinator for a later explicit flush.
        @discardableResult
        public func savePreferences() async -> Bool {
            let snapshot = preferences
            do { try await operations.savePreferences(snapshot); return true }
            catch { reportError(error); return false }
        }

        public func openCaptiveWindow() async {
            guard signInOffered else { return }
            await perform { try await self.operations.openCaptiveWindow(self.preferences.global.captiveWindowSeconds) }
        }
    }

    public extension MacShellModel {
        /// Asks for the one extension of the open sign-in window, as long as the window is the one the service says has not used
        /// it. The length is the sign-in window's own; the service clamps it, and the page then shows the time it granted.
        func extendCaptiveWindow() async {
            guard signInExtension == .offered else { return }
            await perform { try await self.operations.extendCaptiveWindow(self.preferences.global.captiveWindowSeconds) }
        }

        /// What the open sign-in window offers: More Time, or nothing but a note that it was used. From the service's status
        /// alone (never app memory), so it survives a relaunch; nil with no window, or when the service does not say.
        var signInExtension: MacSignInExtension? {
            guard case .captiveWindow = status.protection, let extended = status.captiveWindowExtended else { return nil }
            return extended ? .used : .offered
        }

        func closeCaptiveWindow() async {
            await perform { try await self.operations.closeCaptiveWindow() }
        }

        func revisit(_ step: MacOnboardingStep) {
            onboardingStep = step
        }

        func reportImportFailure(saving: Bool = false) {
            operationMessage = MacErrorCopy(saving ? .store : .importSource).message
        }

        func reportAppTooOld() {
            appTooOld = true; operationMessage = MacErrorCopy(.appTooOld).message
        }

        func reportDowngrade() {
            downgradeDetected = true; operationMessage = UserStrings.downgradeDetected
        }

        /// UI termination never owns tunnel lifetime (ADR-026).
        func quit(terminate: () -> Void) {
            terminate()
        }

        package func perform(_ action: () async throws -> Void) async {
            guard !busy else { return }
            busy = true
            operationMessage = nil
            defer { busy = false }
            do { try await action() }
            catch { reportError(error) }
        }
    }

    public extension MacShellModel {
        func toggleConnection() async {
            guard !hostGuarded else { return }
            if case let .connecting(id) = pendingAction, id == selectedProfileID {
                guard await admitsReportedTrial() else { return }
                await disconnectActiveProfile()
                return
            }
            await run(windowPrimaryControl, on: selectedProfile)
        }

        /// Runs a primary control on the tunnel it was resolved for. The window's selection may change while it runs, so it is
        /// neither read nor written here.
        private func run(_ control: MacPrimaryControl, on profile: TunnelProfile?) async {
            // A profile with an on-demand rule arms and disarms (ADR-030 section 6 rule 1) instead of starting by hand.
            guard case let .action(action) = control else {
                if let profile {
                    await setOnDemand(control == .enableOnDemand, for: profile)
                }
                return
            }
            switch action {
            case .disconnect, .cancel:
                // No status read first (REV-M04-T34b): the service refuses the stop while a trial is armed (M04-T37), so a
                // tunnel that is not in a trial can always be stopped.
                guard await admitsReportedTrial() else { return }
                await disconnectActiveProfile()
            case .checkAgain: await checkStatusAgain()
            case .endCaptiveWindow: await closeCaptiveWindow()
            case .connect, .reconnect: await connect(profile)
            }
        }

        private func connect(_ profile: TunnelProfile?) async {
            guard let profile else { return }
            // Starting another tunnel stops the active one first, which ends a trial.
            if let active = activeProfileID, active != profile.id {
                guard await admitsReportedTrial() else { return }
            }
            await start(profile)
        }

        /// M04-T34 (rc9 sitting): one activation of the menu row ended an armed trial and the network went back to the state
        /// before it, without the tunnel. Every app action that would stop the trial's tunnel asks first; the dialog's default
        /// keeps the trial. True when no trial is armed, or the user chose to end it.
        package func admitsEndingTrial() async -> Bool {
            await admitsEndingTrial(reported: status.cutover)
        }

        /// As above for a trial state read now (a fresh reply or the service's refusal), never the last report: a fresh reply
        /// without a trial is not replaced by an older armed report (REV-M04-T34b).
        package func admitsEndingTrial(reported: CutoverState?) async -> Bool {
            guard case let .armed(deadline) = reported else { return true }
            guard let confirm = confirmEndingTrial else {
                operationMessage = MacStrings.trialRunning
                return false
            }
            return await confirm(deadline)
        }

        /// Standard menu rows toggle the named tunnel, independently of the window's selection.
        func toggleMenuTunnel(_ id: UUID) async {
            guard !hostGuarded, let profile = profiles.first(where: { $0.id == id }) else { return }
            let stopping = activeProfileID == id || pendingAction == .connecting(id)
            let cancellingStart = pendingAction == .connecting(id)
            guard (!busy && pendingAction == nil) || cancellingStart,
                  stopping || ![ProtectionVerdict.unknown, .stale].contains(presentation.verdict) else { return }
            // Disarming asks itself before it stops the trial's tunnel.
            if !cancellingStart, activeProfileID == id, isOnDemandArmed(id) {
                await setOnDemand(false, for: profile)
                return
            }
            // Disconnecting the trial's tunnel, or starting another one (which stops it first), ends the trial; one armed since
            // the last report is the service's refusal of the stop (M04-T37).
            guard await admitsReportedTrial(), (!busy && pendingAction == nil) || pendingAction == .connecting(id) else { return }
            if stopping {
                await disconnectActiveProfile()
            } else {
                selectByAction(profile.id)
                await start(profile)
            }
        }

        /// The Tunnel menu's shortcut: runs the command `tunnelMenuCommand` names, on the tunnel it names. A start in flight
        /// is cancelled, never turned into an on-demand change.
        func toggleActiveConnection() async {
            let command = tunnelMenuCommand
            guard command.enabled else { return }
            switch command.operation {
            case .cancelActivation: await cancelOperation()
            case let .control(control): await run(control, on: connectionCommandTarget)
            case .none: break
            }
        }

        func sampleStatistics() async {
            guard !hostGuarded, simulated || daemonRunning else { return }
            do { try await receiveStatistics(backend.statistics()) }
            catch { statistics = nil }
        }

        /// Stores measured counters only. The chart never synthesises traffic.
        func receiveStatistics(_ sample: TunnelStatistics) {
            guard sample.generation == status.phase.generation?.rawValue, traffic.accepts(sample) else { return }
            traffic.append(sample)
            statistics = sample
        }

        var backendDescription: String {
            if simulated {
                return MacStrings.simulationNoVPNOrSystem
            }
            if hostGuarded {
                return MacShellCopy.hostGuard
            }
            switch daemonConnection {
            case let .connected(build): return MacStrings.daemonConnectedWithBuild(String(build))
            case .connecting: return MacStrings.connectingToTheDaemon
            case let .disconnected(error):
                return error.map { MacStrings.daemonDisconnected(String($0)) } ?? MacStrings.daemonDisconnectedStatus
            }
        }

        func receiveConnection(_ update: MacDaemonConnectionState) {
            guard !hostGuarded else { return }
            connectionRevision += 1
            daemonConnection = update
            secureInstallTask?.cancel()
            if case .connected = update {
                daemonRunning = true
                downgradeDetected = false
                appTooOld = false
                endUpdateApproval()
                secureInstallTask = Task { await self.refreshSecureInstall() }
            } else {
                daemonRunning = false
                secureInstall = .notReporting
                lastStatusAt = nil
            }
            if case .disconnected(lastError: "downgradeDetected") = update {
                reportDowngrade()
            }
            if case .disconnected(lastError: "appTooOld") = update {
                reportAppTooOld()
            }
        }

        func reportDaemonFailure() {
            guard serviceState == .enabled else { return }
            operationMessage = MacErrorCopy(.service).message
        }

        var canSelectProfile: Bool {
            !busy
        }

        var canConnect: Bool {
            guard !hostGuarded else { return false }
            if windowPrimaryControl.armsOrDisarms {
                return canChangeOnDemand
            }
            switch detailPresentation.action {
            case .disconnect, .cancel, .checkAgain: return true
            default: return selectedProfile != nil && !busy && activationBlocker == nil
            }
        }

        /// Setup step 2 holds Continue until macOS reports the background service running (SPEC 7) and the app is secured, since
        /// no tunnel can connect before that; step 3 has no Continue.
        var canAdvance: Bool {
            switch onboardingStep {
            case .welcome: true
            case .backgroundService: serviceState == .enabled && daemonRunning && setupInstall == .verified
            case .bringTunnels: migration.importedCount > 0
            case .turnOffWireGuard: migration.canContinueFromTurnOff
            case .killSwitch: true
            case .addTunnel: false
            }
        }
    }

    public extension MacShellModel {
        var selectedProfile: TunnelProfile? {
            profiles.first { $0.id == selectedProfileID }
        }

        var startupOption: MacStartupOption {
            selectedProfile.map { MacStartupOption(options: $0.macOptions) } ?? .off
        }

        /// Connects the explicitly configured login profile after service registration has been confirmed.
        func connectAtLogin(wait: MacIdleWait = .standard) async {
            guard !hostGuarded, !busy, pendingAction == nil, serviceState == .enabled, daemonRunning, activeProfileID == nil,
                  let profile = profiles.first(where: { $0.macOptions.autoConnectAtLogin && canActivate($0) }) else { return }
            // While a tunnel is armed its rules decide (as at boot, ADR-030 section 7): a start here would disarm it for good.
            guard await loginStartIsFree(wait: wait), !busy, pendingAction == nil, activeProfileID == nil else { return }
            selectByAction(profile.id)
            await start(profile)
        }

        /// Presentation-only session origin, observed by the single UI coordinator.
        func recordSessionStart(at date: Date?) {
            traffic.startSession(at: date)
        }

        /// The shared presenter owns v2 colours and copy.
        var designPresentation: ProtectionPresentation {
            presentation
        }
    }
#endif
