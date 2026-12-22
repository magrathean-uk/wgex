// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import WGEXCore

    /// What the app's kill-switch save reports for one tunnel.
    public enum MigrationKillSwitchSave: Sendable, Equatable {
        /// Saved, or nothing left to save (the tunnel is gone or already blocks).
        case saved
        case failed
        /// An editor is open on that tunnel; the save waits until it closes.
        case deferred
    }

    /// The next step the migration owes after setup: a tunnel's first connection, or its kill-switch save.
    public enum MigrationWork: Sendable, Equatable {
        case firstConnect(UUID)
        case applyKillSwitch(UUID)
    }

    /// The parts of the guided migration that touch the shell: setup steps, the persisted record and the first connection.
    public extension MacShellModel {
        /// A WGEX tunnel is running or starting, or one is set to start by itself. Only then is an official WireGuard tunnel
        /// coming back a conflict worth a warning.
        var wgexTunnelWanted: Bool {
            if activeProfileID != nil || status.phase != .idle { return true }
            return profiles.contains { $0.macOptions.autoConnectAtLogin || $0.macOptions.startBeforeLogin || isOnDemandConfigured($0) }
        }

        // MARK: Setup run (saved in the preferences)

        /// A run of the migration steps is open: it began at the service step and Done or Skip has not closed it. While it is
        /// open nothing a setup import saves may connect (the official tunnel may still be on).
        var migrationRunActive: Bool {
            preferences.migration.setupStep != nil
        }

        /// An open run that has gone past an empty first step: relaunching, or routing the window elsewhere, comes back to it.
        var migrationSetupUnfinished: Bool {
            guard let step = MacOnboardingStep(storedName: preferences.migration.setupStep) else { return false }
            return step != .bringTunnels || !preferences.migration.setupImportedIDs.isEmpty
        }

        /// Setup leaves the service step: a new run starts from nothing, unless one is still open.
        func beginMigrationRun() {
            if !migrationRunActive {
                migration.resetForSetup()
                preferences.migration.setupStep = MacOnboardingStep.bringTunnels.storedName
            }
            moveSetup(to: .bringTunnels)
        }

        /// A migration step is shown, and the run remembers it.
        func moveSetup(to step: MacOnboardingStep) {
            // Arriving at "Turn off WireGuard" never shows an earlier look: Continue waits for the new one.
            if step == .turnOffWireGuard { migration.invalidateTurnOffCheck() }
            onboardingStep = step
            persistSetupProgress()
        }

        /// Writes the run's step, imports and choice to the record. Nothing while no run is open.
        func persistSetupProgress() {
            guard migrationRunActive else { return }
            if let name = onboardingStep.storedName { preferences.migration.setupStep = name }
            preferences.migration.setupImportedIDs = migration.importedIDs
            preferences.migration.setupImportedNames = migration.importedNames
            preferences.migration.setupKillSwitchChoice = migration.killSwitchChoice
        }

        /// A tunnel the import saved during the run.
        func recordMigrationImport(id: UUID, name: String) {
            migration.recordImported(id: id, name: name)
            persistSetupProgress()
        }

        /// The protection step's toggle.
        func setKillSwitchChoice(_ on: Bool) {
            migration.killSwitchChoice = on
            persistSetupProgress()
        }

        private func closeMigrationRun() {
            preferences.migration.setupStep = nil
            preferences.migration.setupImportedIDs = []
            preferences.migration.setupImportedNames = []
            preferences.migration.setupKillSwitchChoice = false
        }

        /// Shows setup again on the saved step when a run is unfinished (after a relaunch, or when the window was sent
        /// elsewhere). False when there is nothing to resume.
        @discardableResult
        func resumeMigrationSetup() -> Bool {
            guard migrationSetupUnfinished, let step = MacOnboardingStep(storedName: preferences.migration.setupStep) else { return false }
            if migration.importedIDs.isEmpty {
                migration.restore(
                    ids: preferences.migration.setupImportedIDs, names: preferences.migration.setupImportedNames,
                    killSwitch: preferences.migration.setupKillSwitchChoice,
                )
            }
            // The protection step is only reached through a clear look at WireGuard, and a look is never reused: a resumed
            // run lands on "Turn off WireGuard" and scans again.
            moveSetup(to: step == .killSwitch ? .turnOffWireGuard : step)
            showsOnboarding = true
            return true
        }

        // MARK: Leaving the migration

        /// "Finish Later", Esc, or the window's close button: setup goes away and an unfinished run stays resumable (banner and
        /// menu row). A run with nothing imported has nothing to resume and is closed, so later imports are ordinary ones.
        func finishSetupLater() {
            showsOnboarding = false
            migration.confirmingContinueAnyway = false
            if migrationRunActive, !migrationSetupUnfinished {
                closeMigrationRun()
                migration.resetForSetup()
            }
        }

        /// "Stop Migration": the run ends. What was imported stays; the in-progress record is cleared, so nothing resumes and
        /// later imports are ordinary ones.
        func stopMigration() {
            closeMigrationRun()
            migration.resetForSetup()
            migration.confirmingContinueAnyway = false
            onboardingStep = .addTunnel
            showsOnboarding = false
        }

        /// "Back" on "Turn off WireGuard".
        func goBackFromTurnOff() {
            guard onboardingStep == .turnOffWireGuard else { return }
            migration.confirmingContinueAnyway = false
            moveSetup(to: .bringTunnels)
        }

        /// "Continue Anyway…" asks first; only `confirmContinueAnyway` moves on.
        func askToContinueAnyway() {
            guard onboardingStep == .turnOffWireGuard, migration.turnOffState != .checking else { return }
            migration.confirmingContinueAnyway = true
        }

        func confirmContinueAnyway() {
            guard migration.confirmingContinueAnyway, onboardingStep == .turnOffWireGuard else { return }
            migration.confirmingContinueAnyway = false
            moveSetup(to: .killSwitch)
        }

        /// Setup step "Bring your WireGuard tunnels": skipping goes to the last step, which only offers the other ways to add.
        func skipBringingTunnels() {
            guard onboardingStep == .bringTunnels else { return }
            closeMigrationRun()
            onboardingStep = .addTunnel
        }

        /// Setup step "Choose your protection", Done: stores what the later steps need. The kill-switch choice waits for each
        /// tunnel's own first successful connection (design section 4.4): a failing first connection with blocking armed would
        /// cut the Mac off.
        func finishMigrationSetup() {
            guard !migration.importedIDs.isEmpty else { return }
            // A tunnel that cannot run yet (`canActivate`) has no first connection to wait for and nothing to arm the kill
            // switch for: it is left out, and is finished in the editor like any other tunnel.
            let ids = migration.importedIDs.filter { id in profiles.first { $0.id == id }.map(canActivate) ?? true }
            let known = preferences.migration.firstConnectIDs
            preferences.migration.firstConnectIDs += ids.filter { !known.contains($0) }
            if migration.killSwitchChoice {
                let pending = preferences.migration.killSwitchPending
                preferences.migration.killSwitchPending += ids.filter { !pending.contains($0) }
            }
            preferences.migration.suggestionPending = false
            preferences.migration.killSwitchNotApplied = false
            preferences.migration.killSwitchOffered = true
            migration.selfTestFailure = nil
            migration.applyAttempted = []
            closeMigrationRun()
        }

        // MARK: First connection

        /// The kill-switch save failed and the user has not dismissed the notice. Survives a relaunch.
        var killSwitchNotApplied: Bool {
            preferences.migration.killSwitchNotApplied
        }

        func dismissKillSwitchNotApplied() {
            preferences.migration.killSwitchNotApplied = false
        }

        /// What the migration owes next. Only while nothing else is changing the tunnel (a connect in flight, a restart), so a
        /// kill-switch save never restarts a tunnel that is still starting. `editorOpenOn` is the tunnel an open editor is on.
        ///
        /// - A first connection is a migrated tunnel that is active and still in `firstConnectIDs`.
        /// - The kill switch goes only to a migrated tunnel whose own first connection has been handled and passed; never to a
        ///   tunnel that has not connected, and never to one the migration did not import.
        func migrationWork(editorOpenOn: UUID? = nil) -> MigrationWork? {
            let record = preferences.migration
            guard !migration.workInProgress, !busy, pendingAction == nil, !connectionRequestInFlight else { return nil }
            if migration.selfTestFailure == nil, case .active = status.phase, let id = activeProfileID,
               record.firstConnectIDs.contains(id), firstConnectProven(id) { return .firstConnect(id) }
            let next = record.killSwitchPending.first { id in
                !record.firstConnectIDs.contains(id) && id != editorOpenOn && !migration.applyAttempted.contains(id)
            }
            return next.map(MigrationWork.applyKillSwitch)
        }

        /// No connect, switch or restart is changing the tunnel, and `id` is the tunnel that is up. A kill-switch save restarts
        /// a running tunnel, so it never starts while one of these is in flight.
        func connectionSettled(_ id: UUID) -> Bool {
            guard !busy, pendingAction == nil, !connectionRequestInFlight, activeProfileID == id, case .active = status.phase else {
                return false
            }
            return true
        }

        /// The tunnel completed a handshake after its connection began. `.active` only says the settings were verified and the
        /// engine runs: a wrong endpoint or key reaches it too.
        func handshakeSinceStart(_ id: UUID) -> Bool {
            guard activeProfileID == id, let start = connectionStartedAt, let handshake = status.health.lastHandshake else { return false }
            return handshake > start
        }

        /// While no real self-test exists (`.notRun`), the tunnel's own handshake stands in for it.
        private func firstConnectProven(_ id: UUID) -> Bool {
            (migration.selfTest.performsTest && !preferences.migration.plainFirstConnectIDs.contains(id)) || handshakeSinceStart(id)
        }

        /// The tunnel that just came up, while its first connection after migration is still to be handled.
        var firstConnectCandidate: UUID? {
            if case let .firstConnect(id)? = migrationWork() { id } else { nil }
        }

        /// Runs one piece of migration work. Re-entry is refused while one runs.
        func performMigrationWork(_ work: MigrationWork, applyKillSwitch: (UUID) async -> MigrationKillSwitchSave) async {
            switch work {
            case let .firstConnect(id): await firstConnectReached(id, applyKillSwitch: applyKillSwitch)
            case let .applyKillSwitch(id):
                guard !migration.workInProgress else { return }
                migration.workInProgress = true
                defer { migration.workInProgress = false }
                await applyPending(id, applyKillSwitch)
            }
        }

        /// A migrated tunnel is up: runs the self-test seam, then queues the "remove the old setup" suggestion and saves the
        /// kill-switch choice on this tunnel. A failed test applies nothing and says why; the tunnel stays waiting.
        /// `applyKillSwitch` saves the choice on one tunnel.
        func firstConnectReached(_ id: UUID, applyKillSwitch: (UUID) async -> MigrationKillSwitchSave) async {
            // Claimed before the first await, so a second report of the same connection does nothing.
            guard preferences.migration.firstConnectIDs.contains(id), !migration.workInProgress else { return }
            migration.workInProgress = true
            defer { migration.workInProgress = false }
            // A tunnel that did not come from the migration has no WireGuard to go back to: no self-test, just its own handshake.
            let plain = preferences.migration.plainFirstConnectIDs.contains(id)
            if !plain, migration.selfTest.performsTest {
                migration.firstConnect = FirstConnectProgress(profileID: id, startedAt: Date())
            }
            // A tunnel that is already up (the service started it) is never dropped to be tested.
            let outcome: FirstConnectSelfTestOutcome = if plain {
                .notRun
            } else {
                await perform(test: id) { await $0.run(profileID: id) }
            }
            migration.firstConnect = nil
            if let notice = Self.verdictNotice(outcome) {
                migration.selfTestFailure = notice
                return
            }
            // The test can take minutes: the connection must still be this one, settled and (without a real test) proven.
            // Otherwise nothing is applied and the tunnel keeps waiting for its first connection.
            guard connectionSettled(id), outcome == .passed || handshakeSinceStart(id) else { return }
            markFirstConnectDone(id, plain: plain)
            if preferences.migration.killSwitchPending.contains(id) {
                await applyPending(id, applyKillSwitch)
            }
        }

        /// Runs `call` on the seam in a task of its own, so Cancel Test can cancel exactly this run, and keeps the progress rows
        /// while it runs.
        private func perform(
            test id: UUID, _ call: @escaping @Sendable (any FirstConnectSelfTesting) async -> FirstConnectSelfTestOutcome,
        ) async -> FirstConnectSelfTestOutcome {
            let test = migration.selfTest
            let task = Task { await call(test) }
            migration.firstConnectTask = task
            let outcome = await task.value
            migration.firstConnectTask = nil
            return outcome
        }

        /// The tunnel's first connection is handled: it leaves the list, and the "remove the old setup" suggestion is queued.
        private func markFirstConnectDone(_ id: UUID, plain: Bool) {
            preferences.migration.firstConnectIDs.removeAll { $0 == id }
            preferences.migration.plainFirstConnectIDs.removeAll { $0 == id }
            if !plain, !preferences.migration.suggestionDismissed {
                preferences.migration.suggestionPending = true
            }
        }

        /// The tunnel is still waiting for its first connection and a real test exists: activating it starts it as the trial.
        /// A tunnel not brought in by the setup guide (plain) keeps the ordinary start.
        func awaitsFirstConnectTest(_ id: UUID) -> Bool {
            migration.selfTest.performsTest && preferences.migration.firstConnectIDs.contains(id)
                && !preferences.migration.plainFirstConnectIDs.contains(id)
        }

        /// The app's own start of a tunnel awaiting its test: the trial is the first and only connection. The app installed the
        /// tunnel already. A pass confirms it and queues the kill-switch save (which the observer applies once the connection is
        /// settled); a failure leaves the Mac disconnected, as it was, with the cause said, and is never retried here.
        func startAsFirstConnectTrial(_ id: UUID) async throws {
            guard !migration.workInProgress else { throw MacWorkflowError.operationInProgress }
            migration.workInProgress = true
            defer { migration.workInProgress = false }
            migration.selfTestFailure = nil
            migration.firstConnect = FirstConnectProgress(profileID: id, startedAt: Date())
            let outcome = await perform(test: id) { await $0.start(profileID: id) }
            migration.firstConnect = nil
            if let notice = Self.verdictNotice(outcome) {
                migration.selfTestFailure = notice
                return
            }
            guard outcome == .passed else { return }
            markFirstConnectDone(id, plain: false)
        }

        /// One tunnel leaves the pending list only once its own save worked. A failure keeps it pending, is said, and is not
        /// retried until the next launch.
        private func applyPending(_ id: UUID, _ save: (UUID) async -> MigrationKillSwitchSave) async {
            switch await save(id) {
            case .saved:
                preferences.migration.killSwitchPending.removeAll { $0 == id }
                if preferences.migration.killSwitchPending.isEmpty { preferences.migration.killSwitchNotApplied = false }
            case .failed:
                migration.applyAttempted.insert(id)
                preferences.migration.killSwitchNotApplied = true
            case .deferred: break
            }
        }

        /// What the notice says when the test did not pass; nil for a pass and for no test (the flow goes on).
        private static func verdictNotice(_ outcome: FirstConnectSelfTestOutcome) -> String? {
            switch outcome {
            case .cancelled: MigrationCopy.selfTestCancelled
            case .anotherVPNActive: MigrationCopy.selfTestAnotherVPN
            case let .failed(reason): MigrationCopy.selfTestFailed(reason)
            case let .interrupted(reason): MigrationCopy.selfTestInterrupted(reason)
            case .passed, .notRun: nil
            }
        }

        /// "Cancel Test": the running first-connection test ends, the tunnel is disconnected and left saved. Asked once; the
        /// answer comes through `run`, which then reports `.cancelled`.
        func cancelFirstConnectTest() async {
            guard let run = migration.firstConnect, !run.cancelling else { return }
            migration.firstConnect?.cancelling = true
            migration.firstConnectTask?.cancel()
            await migration.selfTest.cancel(profileID: run.profileID)
        }

        /// The rows of the test as they stand now; nil while no test runs.
        var firstConnectRows: [FirstConnectProgress.Row]? {
            migration.firstConnect?.rows(lastHandshake: status.health.lastHandshake)
        }

        /// "Dismiss" on the suggestion: it does not come back.
        func dismissOldSetupSuggestion() {
            preferences.migration.suggestionPending = false
            preferences.migration.suggestionDismissed = true
        }

        /// A setup step came on screen. "Turn off WireGuard" looks on every arrival, also a resume, and never reuses an earlier look; the
        /// button looks again. "Bring your WireGuard tunnels" looks once so it can list what WireGuard has.
        func enteredOnboardingStep(_ step: MacOnboardingStep) async {
            switch step {
            case .turnOffWireGuard: await migration.checkWireGuard()
            case .bringTunnels: await migration.refreshWatch()
            case .welcome, .backgroundService, .killSwitch, .addTunnel: break
            }
        }

        /// The network changed or the Mac woke while a tunnel runs: one look at the VPN services, unless setup is open (it has
        /// its own check). The reason comes from the status the engine already reports; WGEX adds no monitor of its own.
        func networkOrWakeObserved() async {
            guard !showsOnboarding else { return }
            await migration.refreshWatch()
        }

        /// The reassertion the engine is reporting for the running tunnel, when it is a network change or a wake. Each new
        /// reassertion is a new value, so an observer of this fires once per event.
        var watchTrigger: WatchTrigger? {
            guard case let .reasserting(generation, reason) = status.phase, reason == .pathChanged || reason == .wake else { return nil }
            return WatchTrigger(generation: generation, reason: reason)
        }

        struct WatchTrigger: Equatable, Sendable {
            package var generation: Generation
            package var reason: ReassertReason
        }

        /// Runs when the menu opens: one look at the Mac's VPN services, never a timer.
        func menuOpened() async {
            guard !showsOnboarding else { return }
            await migration.refreshWatch()
        }
    }
#endif
