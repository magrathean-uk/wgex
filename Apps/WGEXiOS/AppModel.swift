// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal
import Foundation
import NetworkExtension
import Observation
import SwiftUI
import WGEXAppComposition
import WGEXCore
import WGEXNEClient
import WGEXProfileStore
import WGEXUI
#if DEBUG || WGEX_LAB_BUILD
    import WGEXTesting
#endif
/// A backend whose tunnel keeps a statistics subscription only while a caller shows the numbers (M06-T02).
internal nonisolated protocol LiveStatisticsSource: Sendable {
    func startStatistics(interval: TimeInterval) async throws(TunnelError)
    func stopStatistics() async
}

extension NEManagerClient: LiveStatisticsSource {}

/// UI state is main-actor owned; ProfileStore serialises public document writes.
@MainActor @Observable
internal final class AppModel: IOSAppState {
    internal private(set) var profiles: [TunnelProfile] = []
    internal var selectedProfileID: UUID? {
        willSet {
            if let index = profiles.firstIndex(where: { $0.id == selectedProfileID }) {
                profiles[index].protection = protection
            }
        }
        didSet {
            settings.app.selectedProfileID = selectedProfileID
            if let profile = selectedProfile {
                protection = profile.protection
                if case .automatic = profile.transport.selection {
                    automaticFailover = true
                } else {
                    automaticFailover = false
                }
            }
        }
    }

    internal private(set) var status = TunnelStatus.idle {
        didSet { noteStatisticsOwner() }
    }

    /// The profile this app last asked to start; stands in for a backend that names no profile in its status.
    internal private(set) var requestedProfileID: UUID? {
        didSet { noteStatisticsOwner() }
    }

    internal private(set) var applyingProfileID: UUID?
    internal private(set) var statistics: TunnelStatistics?
    /// The tunnel `statistics` was read from; a sample never outlives a change of the active tunnel.
    internal private(set) var statisticsProfileID: UUID?
    /// Sampling period of `watchStatistics`; tests shorten it.
    @ObservationIgnored internal var statisticsInterval: Duration = .seconds(1)
    /// Reads one sample for `watchStatistics`; tests substitute a delayed reader.
    @ObservationIgnored internal var readStatistics: @Sendable () async throws -> TunnelStatistics
    /// The backend's statistics subscription, when it has one; tests substitute a recording source.
    @ObservationIgnored internal var liveStatistics: any LiveStatisticsSource?
    /// Bumped whenever the active tunnel changes, so a read started for the previous tunnel is dropped.
    @ObservationIgnored private var statisticsEpoch = 0
    /// The running tunnel the current epoch belongs to.
    @ObservationIgnored private var statisticsOwnerSeen = StatisticsOwner(profileID: nil, generation: nil)
    @ObservationIgnored private var apply = ApplyProgress()
    /// The save the open editor is waiting on; the deadline or a switch ends the wait without ending the save.
    @ObservationIgnored private var editGate: EditGate?
    /// Edits whose wait ended before their save returned, by apply token. `isBusy` stays set until the save itself returns.
    @ObservationIgnored private var abandonedEdits: Set<Int> = []
    /// The running tunnel whose saved protection change still needs a restart to reach the system's VPN settings.
    internal private(set) var protectionRestartID: UUID?
    /// Tunnels whose stored profile must be installed again before they next start from this app.
    @ObservationIgnored private var needsReinstall: Set<UUID> = []
    /// An edit's safety deadline reports an unconfirmed outcome. Tests shorten it.
    @ObservationIgnored internal var applyDeadline: Duration = .seconds(45)
    /// Hands a saved profile to the backend; tests substitute a delayed installer.
    @ObservationIgnored internal var installProfile: @Sendable (TunnelProfile) async throws -> Void
    internal var activeProfileID: UUID? {
        if let id = status.activeProfileID {
            return id
        }
        switch status.phase {
        case .idle, .failed: return nil
        default: return requestedProfileID
        }
    }

    internal var featureFlags: FeatureFlags = .defaults
    internal var protection = ProtectionPolicy(ipv6Policy: .tunnel)
    /// The policy a new tunnel starts with; on-demand is edited per tunnel (M06-T06), never app-wide.
    internal let onDemand: OnDemandPolicy = .off

    internal var automaticFailover = true
    /// Legacy `ios-shell.json` policy and profile, retained until saved and installed so failed migrations retry on launch.
    @ObservationIgnored internal var pendingLegacyOnDemand: OnDemandPolicy?
    @ObservationIgnored internal var pendingLegacyProfileID: UUID?
    /// Saved policies whose manager activation still needs to finish, retried on save or launch.
    @ObservationIgnored internal var pendingOnDemandActivation: Set<UUID> = []
    internal var notifications = true
    internal var onboardingComplete = false
    /// The guided migration's saved progress (see `ShellPreferences.migration`).
    internal var migration: IOSMigrationProgress?
    /// True until one launch has read the stored profiles and preferences; the first-run flow waits instead of asking again.
    internal private(set) var restorationPending = true
    internal var operationMessage: String?
    /// Set while the stored profiles cannot be trusted (locked Keychain or store, unreadable journal). The list is then not
    /// "empty": it is unknown, saves and deletions are refused and no preference is written until a retry succeeds.
    internal private(set) var profilesUnavailable: MobileProfileRepository.Unavailable?
    /// Work a launch could not finish (old Keychain items, a manager removal); retried by the next `restoreProfiles()`.
    internal private(set) var pendingCleanup = MobileProfileRepository.Pending()
    internal private(set) var isBusy = false
    /// Pending reviews in order: one for a single source, one per configuration for an archive.
    internal var reviewQueue: [ImportReviewModel] = []
    internal var review: ImportReviewModel? {
        reviewQueue.first
    }

    internal var pendingReviewCount: Int {
        reviewQueue.count
    }

    internal var editor: ProfileEditorModel?
    /// Add and Activate while another tunnel runs: named for confirmation before anything is saved or stopped.
    internal var switchRequest: IOSSwitchRequest?
    @ObservationIgnored internal var stagedSwitch: ProfileEditorModel?
    /// The review the staged switch was prepared from, so its save is reported on that review.
    @ObservationIgnored internal var stagedSwitchReview: ImportReviewModel?
    /// The saved and started results of the last Add and Activate, shown until dismissed.
    internal var importOutcome: IOSImportOutcome?
    internal var importDiagnostics: [ConfigDiagnostic] = []
    internal private(set) var statusHistory: [String] = []
    internal private(set) var settings = SettingsDocument()
    internal let backend: any TunnelBackend?
    internal let store: ProfileStore
    internal let secrets: any SecretStore
    @ObservationIgnored internal let secretComposition: ProfileComposition
    /// Journalled profile transactions on the real (Keychain) path; nil with the fake backend's identity store.
    @ObservationIgnored internal let profileRepository: MobileProfileRepository?
    internal let container: URL
    internal let log: IOSLogState
    internal let usesFakeBackend: Bool
    internal let vpnUnavailableOnSimulator: Bool
    internal let appearanceOverride: ColorScheme?
    #if DEBUG || WGEX_LAB_BUILD
        private let scenario: FakeScenario?
    #endif
    @ObservationIgnored private var started = false
    /// Waiting, current or interrupted, from the status loop's own lifecycle (#31).
    internal private(set) var reportState: IOSReportState = .waiting
    @ObservationIgnored internal private(set) var lastReportAt: Date?
    private var manualStopRequested = false
    internal var userInitiated: Bool {
        manualStopRequested && status.protection == .unprotected
    }

    internal var preferenceSnapshot: ShellPreferences {
        ShellPreferences(
            onboardingComplete: onboardingComplete,
            profileOrder: profiles.map(\.id),
            protection: protection,
            legacyOnDemand: pendingLegacyOnDemand,
            legacyOnDemandProfileID: pendingLegacyProfileID,
            onDemandActivation: pendingOnDemandActivation.isEmpty ? nil : pendingOnDemandActivation
                .sorted { $0.uuidString < $1.uuidString },
            automaticFailover: automaticFailover,
            migration: migration,
        )
    }

    internal init(composition: IOSAppComposition) {
        usesFakeBackend = composition.usesFakeBackend
        vpnUnavailableOnSimulator = composition.vpnUnavailableOnSimulator
        secretComposition = composition.secretComposition
        appearanceOverride = composition.appearanceOverride
        backend = composition.backend
        if let backend = composition.backend {
            readStatistics = { try await backend.statistics() }
            installProfile = { try await backend.install($0) }
        } else {
            readStatistics = { throw TunnelError.backendUnavailable }
            installProfile = { _ in }
        }
        liveStatistics = composition.backend as? any LiveStatisticsSource
        secrets = composition.secrets
        container = composition.container
        log = IOSLogState(file: composition.logFile)
        let profileStore = ProfileStore(container: composition.container)
        store = profileStore
        profileRepository = composition.persistentKeychain.map {
            MobileProfileRepository(container: composition.container, store: profileStore, keychain: $0)
        }
        #if DEBUG || WGEX_LAB_BUILD
            scenario = composition.scenario
        #endif
        if vpnUnavailableOnSimulator {
            operationMessage = Self.simulatorUnavailableMessage
        }
        if !usesFakeBackend {
            status.protection = .unknown
        }
    }

    /// Called by the root's structured task; cancellation ends the status subscription.
    internal func run() async {
        guard !started else { return }
        started = true
        logLifecycle(.started)
        defer { started = false; logLifecycle(.stopped) }
        await loadStoredState()
        await watchBackend()
    }

    /// Resolves interrupted transactions, then lists the profiles. When the stored state cannot be trusted (locked Keychain
    /// or store) nothing is listed, deleted or written and `profilesUnavailable` says so; calling this again retries.
    internal func loadStoredState() async {
        do {
            settings = try await store.loadSettings()
            guard await restoreProfiles() else { return }
            let preferencesURL = container.appendingPathComponent("ios-shell.json")
            var legacyOnDemand: OnDemandPolicy?
            var legacyProfileID: UUID?
            if FileManager.default.fileExists(atPath: preferencesURL.path) {
                let preferences = try JSONDecoder().decode(ShellPreferences.self, from: Data(contentsOf: preferencesURL))
                onboardingComplete = preferences.onboardingComplete
                migration = preferences.migration
                // A run that was left for later, or interrupted, comes back at the step it was on.
                if migration?.resumesOnLaunch == true { onboardingComplete = false }
                protection = preferences.protection
                legacyOnDemand = preferences.legacyOnDemand
                legacyProfileID = preferences.legacyOnDemandProfileID
                pendingOnDemandActivation = Set(preferences.onDemandActivation ?? [])
                automaticFailover = preferences.automaticFailover
                let order = preferences.profileOrder
                profiles.sort { (order.firstIndex(of: $0.id) ?? Int.max) < (order.firstIndex(of: $1.id) ?? Int.max) }
            }
            // Parked transports stay hidden even when an older shell saved their experimental flag.
            featureFlags = .defaults
            notifications = settings.macGlobal.notifications
            selectedProfileID = settings.app.selectedProfileID ?? profiles.first?.id
            if let legacyOnDemand {
                await migrateOnDemand(legacyOnDemand, to: legacyProfileID ?? selectedProfileID)
            }
            await retryOnDemandActivations()
            restorationPending = false
            #if DEBUG || WGEX_LAB_BUILD
                if let scenario {
                    prepareFixture()
                    await confirmImport()
                    onboardingComplete = true
                    // The fake names no profile in its status; the scenario's tunnel is the imported one.
                    requestedProfileID = selectedProfileID
                    (backend as? FakeTunnelBackend)?.publish(scenario.status)
                }
            #endif
        } catch {
            profilesUnavailable = profilesUnavailable ?? .profilesUnreadable
            operationMessage = Self.profilesUnavailableMessage
        }
    }

    static let profilesUnavailableMessage = "Profiles are unavailable. Unlock the device and reopen the app; nothing was changed."
    static let cleanupPendingMessage = "Some earlier changes could not be finished. They are kept and retried on the next launch."

    /// The profile list, only after interrupted saves and deletions are resolved. False when it cannot be trusted.
    private func restoreProfiles() async -> Bool {
        guard let repository = profileRepository else {
            // The fake backend's in-memory identity store keeps the unjournalled shared path.
            do { profiles = try await store.list(); profilesUnavailable = nil; return true }
            catch {
                profilesUnavailable = .profilesUnreadable
                operationMessage = Self.profilesUnavailableMessage
                return false
            }
        }
        switch await repository.restore(manager: profileManager) {
        case let .ready(listed, unreadable, pending):
            profiles = listed
            profilesUnavailable = nil
            pendingCleanup = pending
            if !pending.isEmpty || !unreadable.isEmpty {
                operationMessage = Self.cleanupPendingMessage
            } else if operationMessage == Self.profilesUnavailableMessage {
                operationMessage = nil
            }
            return true
        case let .unavailable(reason):
            profilesUnavailable = reason
            operationMessage = Self.profilesUnavailableMessage
            return false
        }
    }

    /// The backend side of a journalled transaction: the profile's NETunnelProviderManager. Keys are never purged here.
    internal var profileManager: MobileProfileRepository.Manager {
        .init(
            install: { try await self.installProfile($0) },
            remove: { id in try await self.backend?.remove(id, purgeSecrets: false) },
        )
    }

    private func watchBackend() async {
        // Without a backend nothing is ever reported: the state stays waiting, never a settled connection.
        guard let backend else { return }
        reportState = .waiting
        for await update in backend.statusUpdates() {
            if Task.isCancelled {
                break
            }
            receive(update)
            lastReportAt = Date()
            reportState = .current
            statusHistory.append(EventDescription.protectionText(update.protection))
            statusHistory = Array(statusHistory.suffix(32))
        }
        // A stream that ends without cancellation withdraws the last confirmation (#31).
        if !Task.isCancelled {
            reportState = .interrupted(lastReport: lastReportAt)
        }
    }

    /// The next step after an interruption: the status loop starts again. Does nothing unless the report is interrupted,
    /// so a second call cannot run a second loop.
    internal func checkStatusAgain() async {
        guard case .interrupted = reportState else { return }
        await watchBackend()
    }
}

internal extension AppModel {
    /// The list follows the system: a tunnel started or stopped in Settings > VPN or by on-demand names its profile here.
    func receive(_ update: TunnelStatus) {
        if update.phase != status.phase {
            logPhase(update.phase)
        }
        // An idle or failed phase already names no tunnel; the last request is kept, as a late idle from the tunnel
        // stopped for a switch can arrive after the next start was asked for.
        status = update
        trackApply(update)
        observeImportOutcome(update)
        if let id = update.activeProfileID, id != selectedProfileID, profiles.contains(where: { $0.id == id }) {
            selectedProfileID = id
        }
    }

    static func isSettled(_ phase: TunnelPhase) -> Bool {
        switch phase {
        case .idle, .active, .failed: true
        default: false
        }
    }

    static func isActive(_ phase: TunnelPhase) -> Bool {
        if case .active = phase {
            return true
        }
        return false
    }

    /// A sample belongs to one running tunnel: its profile and the generation the backend gave that run.
    private var statisticsOwner: StatisticsOwner {
        StatisticsOwner(profileID: activeProfileID, generation: status.phase.generation)
    }

    /// An active tunnel change drops the shown sample and in-flight reads, including a switch away and back.
    private func noteStatisticsOwner() {
        let owner = statisticsOwner
        guard owner != statisticsOwnerSeen else { return }
        statisticsOwnerSeen = owner
        statisticsEpoch &+= 1
        statistics = nil
        statisticsProfileID = nil
    }

    /// A tunnel switch interrupts an edit; restarting the edited tunnel waits for its own install result.
    private func trackApply(_ update: TunnelStatus) {
        guard let applying = applyingProfileID else { return }
        if let other = update.activeProfileID, other != applying {
            abandonApply(message: IOSEditFeedback.interrupted(profileName(applying)))
        }
    }

    private func profileName(_ id: UUID) -> String {
        profiles.first { $0.id == id }?.name ?? "this tunnel"
    }

    /// Starts an active tunnel edit's progress; only its install confirms success, while the deadline reports unconfirmed.
    private func beginApply(_ id: UUID) -> Int {
        apply.deadline?.cancel()
        let token = apply.token &+ 1
        apply = ApplyProgress(token: token)
        applyingProfileID = id
        let deadline = applyDeadline
        apply.deadline = Task { [weak self] in
            guard await (try? Task.sleep(for: deadline)) != nil, let self, apply.token == token else { return }
            abandonApply(message: IOSEditFeedback.unconfirmed(profileName(id)))
        }
        return token
    }

    /// Ends the current apply with an outcome: nil for success, otherwise the message shown.
    private func endApply(message: String?) {
        apply.deadline?.cancel()
        apply = ApplyProgress(token: apply.token &+ 1)
        applyingProfileID = nil
        operationMessage = message
    }

    /// Stops waiting for the edit in flight while its save is unresolved. Only the progress ends: `isBusy` is the one
    /// edit-in-flight flag and stays set until the save returns, so no second save, protection save, deletion or import
    /// can overlap it. The open editor is told the outcome is not confirmed, and `commitEdit` still reports the late
    /// result, naming the tunnel and whether the edit was saved.
    private func abandonApply(message: String) {
        let token = apply.token
        endApply(message: message)
        abandonedEdits.insert(token)
        editGate?.resolve(.unconfirmed(message))
        editGate = nil
    }

    /// The install of edit `token` returned: it ends the progress only while that edit is still the current one, so a
    /// late completion never clears a newer edit, a switch or a deadline already reported.
    private func finishApply(_ token: Int, message: String?) {
        guard apply.token == token, applyingProfileID != nil else { return }
        endApply(message: message)
    }


    /// Saves the reviewed profile, then (when asked) starts that profile. Saving and starting are separate outcomes: a failed
    /// start leaves the saved profile in the list and `importOutcome` says what is connected now.
    /// `source` is the review being saved: it reports saving, failed (with the reason, kept for a retry) and saved, and
    /// is removed from the queue only once saved, so an item already added is never submitted again.
    func commitImport(_ prepared: ProfileEditorModel, connect: Bool, source: ImportReviewModel? = nil) async {
        guard !isBusy else { return }
        isBusy = true
        defer { isBusy = false }
        importOutcome = nil
        let source = source ?? review
        source?.markSaving()
        let saved: TunnelProfile
        do {
            let profile = try prepared.validatedProfile()
            saved = try await persist(profile, model: prepared)
        } catch {
            source?.markFailed(Self.importSaveFailed)
            operationMessage = Self.importSaveFailed
            return
        }
        source?.markSaved()
        let previous = activeProfileID.flatMap { isTunnelOn($0) ? $0 : nil }.map(profileName)
        // Set before the list changes, so the Add sheet shows the outcome instead of closing on the new row.
        if connect {
            importOutcome = IOSImportOutcome(profileID: saved.id, name: saved.name, start: .starting, previousName: previous)
        }
        profiles.append(saved)
        selectedProfileID = saved.id
        advanceReview()
        operationMessage = nil
        await savePreferences()
        guard connect else { return }
        guard let backend else {
            importOutcome?.start = .failed(connection: IOSImportOutcome.connectionNote(previous: previous, stoppedPrevious: false, stopFailed: false))
            operationMessage = backendMessage
            return
        }
        switch await startTunnel(saved.id, using: backend) {
        case .started:
            // Only the request was accepted; live status decides whether the tunnel came up.
            importOutcome?.start = .connecting
            observeImportOutcome(status)
        case let .failed(stoppedPrevious, stopFailed):
            let note = IOSImportOutcome.connectionNote(previous: previous, stoppedPrevious: stoppedPrevious, stopFailed: stopFailed)
            importOutcome?.start = .failed(connection: note)
        }
    }

    /// Follows live status for the tunnel an Add and Activate asked to start.
    static let importSaveFailed = "The profile could not be saved. Try again."

    func observeImportOutcome(_ update: TunnelStatus) {
        guard let outcome = importOutcome, outcome.start == .connecting else { return }
        let names = update.activeProfileID.map { $0 == outcome.profileID } ?? (requestedProfileID == outcome.profileID)
        guard names else { return }
        importOutcome?.observe(update.phase)
    }

    func confirmSwitch() async {
        guard let prepared = stagedSwitch else { return }
        let source = stagedSwitchReview
        stagedSwitch = nil
        stagedSwitchReview = nil
        switchRequest = nil
        guard !isBusy else {
            operationMessage = IOSEditFeedback.busy
            return
        }
        await commitImport(prepared, connect: true, source: source)
    }

    func cancelSwitch() {
        stagedSwitch = nil
        stagedSwitchReview = nil
        switchRequest = nil
    }

    func dismissImportOutcome() {
        importOutcome = nil
    }

    /// Secret references and document commit are shared; the backend remains platform wiring. An edit of the on-demand
    /// options alone keeps the stored Keychain items and references, so the provider revision does not change and the
    /// running tunnel is neither reloaded nor restarted.
    func persist(_ profile: TunnelProfile, model: ProfileEditorModel) async throws -> TunnelProfile {
        guard profilesUnavailable == nil else { throw StorageUnavailable.profiles }
        let previous = try await storedProfile(profile.id)
        let packed = try model.makeSecrets()
        if let previous, Self.differsOnlyInOnDemand(profile, from: previous) {
            let storedKeys = try await secretComposition.load(previous)
            if try Self.keysMatch(packed, stored: storedKeys) {
                return try await saveKeepingKeys(profile, previous: previous)
            }
        }
        if let profileRepository {
            // Journalled: an interrupted save is resolved by the next launch (MobileProfileRepository).
            return try await profileRepository.save(profile, secrets: packed, previous: previous, manager: profileManager)
        }
        return try await secretComposition.commit(
            profile, secrets: packed, to: store, previous: previous,
            install: { try await self.installProfile($0) },
            rollback: {
                if let previous {
                    try? await self.installProfile(previous)
                }
            },
        )
    }

    func toggleConnection() async {
        guard !isBusy else { return }
        guard backend != nil else {
            operationMessage = backendMessage
            return
        }
        guard let id = selectedProfileID else { return }
        switch status.phase {
        case .active, .preparing, .configuring, .reasserting, .stopping, .captiveWindow:
            await setTunnel(activeProfileID ?? id, on: false)
        case .idle, .failed:
            await setTunnel(id, on: true)
        }
    }

    /// One VPN at a time on iOS: turning a tunnel on stops whichever other one is up before starting it.
    func setTunnel(_ id: UUID, on: Bool) async {
        guard !isBusy else { return }
        guard let backend else {
            operationMessage = backendMessage
            return
        }
        isBusy = true
        defer { isBusy = false }
        if on {
            if case .failed = await startTunnel(id, using: backend) {
                operationMessage = "The connection request failed. Protection cannot be assumed."
            } else {
                operationMessage = nil
            }
            return
        }
        do {
            manualStopRequested = true
            try await backend.stop(id)
            operationMessage = nil
        } catch { operationMessage = "The connection request failed. Protection cannot be assumed." }
    }

    /// What `startTunnel` did; a failure says whether the running tunnel was already turned off or could not be.
    enum StartResult {
        case started
        case failed(stoppedPrevious: Bool, stopFailed: Bool)
    }

    /// Stops a different running tunnel, then starts `id` and nothing else. The caller owns `isBusy`.
    private func startTunnel(_ id: UUID, using backend: any TunnelBackend) async -> StartResult {
        var stopped = false
        if let running = activeProfileID, running != id {
            manualStopRequested = true
            do { try await backend.stop(running) }
            catch { return .failed(stoppedPrevious: false, stopFailed: true) }
            stopped = true
        }
        if selectedProfileID != id {
            selectedProfileID = id
        }
        manualStopRequested = false
        requestedProfileID = id
        do {
            // A protection change saved while this tunnel ran reaches the system's VPN settings only by installing again.
            if needsReinstall.contains(id), let profile = profiles.first(where: { $0.id == id }) {
                try await installProfile(profile)
                needsReinstall.remove(id)
                if protectionRestartID == id {
                    protectionRestartID = nil
                }
            }
            try await backend.start(id, transport: nil)
            return .started
        } catch { return .failed(stoppedPrevious: stopped, stopFailed: false) }
    }

    /// The provider's subscription accepts 2 to 3600 seconds; the detail still reads a fresh sample every second.
    static let statisticsSubscriptionInterval: TimeInterval = 2

    /// Polls only while a caller's task runs: a detail view on screen. Cancellation ends the loop and the subscription.
    /// The subscription is asked for once per tunnel; a rejection is not repeated, and reads go on without it.
    func watchStatistics() async {
        let live = liveStatistics
        var asked: UUID?
        var subscribed = false
        while !Task.isCancelled {
            if backend != nil, let active = activeProfileID, isTunnelOn(active) {
                if asked != active, let live {
                    asked = active
                    do {
                        try await live.startStatistics(interval: Self.statisticsSubscriptionInterval)
                        subscribed = true
                    } catch { /* Rejected or unknown: the source keeps what it had; reads continue. */ }
                }
                let epoch = statisticsEpoch
                let sample = try? await readStatistics()
                // A read that outlived its tunnel (a switch, an external start, a restart) is dropped.
                if epoch == statisticsEpoch, activeProfileID == active, !Task.isCancelled {
                    statistics = sample
                    statisticsProfileID = sample == nil ? nil : active
                }
            } else {
                clearStatistics()
                asked = nil
                if subscribed {
                    subscribed = false
                    await live?.stopStatistics()
                }
            }
            do { try await Task.sleep(for: statisticsInterval) }
            catch { break }
        }
        clearStatistics()
        if subscribed {
            await live?.stopStatistics()
        }
    }

    private func clearStatistics() {
        statistics = nil
        statisticsProfileID = nil
    }

    func deleteProfile(_ id: UUID) async {
        guard let index = profiles.firstIndex(where: { $0.id == id }) else { return }
        await deleteProfiles(at: IndexSet(integer: index))
    }

    func deleteProfiles(at offsets: IndexSet) async {
        let deleting = offsets.compactMap { profiles.indices.contains($0) ? profiles[$0] : nil }
        guard !isBusy else {
            operationMessage = IOSDeletionRequest.failureMessage(names: deleting.map(\.name), reason: IOSEditFeedback.busy)
            return
        }
        guard profilesUnavailable == nil else {
            operationMessage = IOSDeletionRequest.failureMessage(names: deleting.map(\.name), reason: Self.deletionReason(StorageUnavailable.profiles))
            return
        }
        isBusy = true
        defer { isBusy = false }
        var failure: (any Error)?
        do {
            for profile in deleting {
                // One VPN at a time on iOS: a tunnel known to run elsewhere means this one is down. Otherwise the app
                // cannot rule out that this profile runs (unknown, idle or failed status), so it is stopped first.
                if activeProfileID == nil || activeProfileID == profile.id {
                    if activeProfileID == profile.id {
                        manualStopRequested = true
                    }
                    // Tolerated like remove: with the iOS VPN configuration gone there is nothing to stop, and the
                    // profile must still be deletable. Any other failure still blocks, as the tunnel may be running.
                    do { try await backend?.stop(profile.id) }
                    catch TunnelError.profileNotFound { /* No manager: nothing is running. */ }
                }
                if let profileRepository {
                    // Journalled intent, then manager, items and finally the document; a failure or termination is retried
                    // by the next launch and never leaves a manager or items without a document that names them.
                    try await profileRepository.delete(profile, manager: profileManager)
                } else {
                    do { try await backend?.remove(profile.id, purgeSecrets: true) }
                    catch TunnelError.profileNotFound { /* Never installed in the backend: nothing to remove there. */ }
                    // Secrets before the document: a failure here keeps the document, so a retry still knows every
                    // reference; absent items are not an error. No single failure can strand items without a document.
                    try await secretComposition.deleteSecrets(of: profile)
                    try await store.delete(profile.id)
                }
                profiles.removeAll { $0.id == profile.id }
                pendingOnDemandActivation.remove(profile.id)
                if requestedProfileID == profile.id {
                    requestedProfileID = nil
                }
                needsReinstall.remove(profile.id)
                if protectionRestartID == profile.id {
                    protectionRestartID = nil
                }
                if applyingProfileID == profile.id {
                    endApply(message: IOSEditFeedback.interrupted(profile.name))
                }
            }
        } catch { failure = error }
        // Whatever was removed before a failure stays removed; the selection never points at a deleted profile.
        if !profiles.contains(where: { $0.id == selectedProfileID }) {
            selectedProfileID = profiles.first?.id
        }
        await savePreferences()
        if let failure {
            let remaining = deleting.filter { gone in profiles.contains { $0.id == gone.id } }.map(\.name)
            operationMessage = IOSDeletionRequest.failureMessage(names: remaining, reason: Self.deletionReason(failure))
        }
    }

    /// The reason shown beside a failed deletion; no message carries a path or configuration text.
    static func deletionReason(_ error: any Error) -> String {
        switch error {
        case StorageUnavailable.profiles:
            "Profiles are unavailable. Unlock the device and reopen the app."
        case is TunnelError:
            "The tunnel could not be stopped or removed from the device's VPN settings, so it may still be running."
        default:
            "Its saved data could not be removed. Try again."
        }
    }

    func moveProfiles(from offsets: IndexSet, to destination: Int) {
        guard destination >= 0, destination <= profiles.count, offsets.allSatisfy({ profiles.indices.contains($0) }) else { return }
        profiles.move(fromOffsets: offsets, toOffset: destination)
    }

    func openEditor(_ profile: TunnelProfile) async {
        do {
            let packed = try await secretComposition.load(profile)
            editor = try ProfileEditorModel(profile: profile, secrets: packed, featureFlags: featureFlags)
        } catch SecretStoreError.notFound where usesFakeBackend {
            operationMessage = "Profile keys are unavailable. Import the profile again."
        } catch { operationMessage = "Profile keys are unavailable." }
    }

    func saveEditor(_ profile: TunnelProfile, secrets: borrowing ParsedSecrets) async throws {
        let saved = try ProfileEditorModel(profile: profile, secrets: secrets, featureFlags: featureFlags)
        guard !isBusy else {
            throw EditorSaveRejected(message: IOSEditFeedback.busy)
        }
        // The editor waits for the real outcome, so its draft is marked saved only after persistence succeeded.
        let outcome: EditOutcome = await withCheckedContinuation { continuation in
            let gate = EditGate(continuation)
            editGate = gate
            Task { gate.resolve(await commitEdit(profile, model: saved)) }
        }
        editGate = nil
        switch outcome {
        case .saved:
            return
        case let .notSaved(message):
            // The editor shows this; the page behind it need not repeat it.
            operationMessage = nil
            throw EditorSaveRejected(message: message)
        case let .unconfirmed(message):
            throw EditorSaveUnconfirmed(message: message)
        }
    }

    /// Saves an edit and waits for the backend to apply it. Progress on a running tunnel ends only on installation,
    /// a reported failure or interruption, or the safety deadline. Failed on-demand activation remains pending for retry.
    /// A save that is still unresolved when the deadline passes is reported again, naming the tunnel, when it returns.
    @discardableResult
    func commitEdit(_ profile: TunnelProfile, model saved: ProfileEditorModel) async -> EditOutcome {
        isBusy = true
        operationMessage = nil
        // The name the list shows, which the saved profile still has if this edit fails; the new name only once it is saved.
        let listedName = profiles.first { $0.id == profile.id }?.name ?? profile.name
        let submitting = editor
        let token = isTunnelOn(profile.id) ? beginApply(profile.id) : nil
        if token != nil {
            editor?.noteApplying()
        }
        defer {
            if let token {
                abandonedEdits.remove(token)
            }
            isBusy = false
        }
        do {
            let previous = try await storedProfile(profile.id)
            let stored = try await persist(profile, model: saved)
            // A new policy arms or disarms the manager. Existing policies only retry pending activation, so an ordinary
            // save never re-arms a tunnel the user turned off.
            let policyEdited = previous.map { $0.onDemand != stored.onDemand } ?? IOSOnDemandForm(policy: stored.onDemand).isEnabled
            if let index = profiles.firstIndex(where: { $0.id == profile.id }) {
                profiles[index] = stored
            } else {
                // Create from scratch: the first save adds the new profile.
                profiles.append(stored)
                selectedProfileID = stored.id
                await savePreferences()
            }
            if selectedProfileID == profile.id {
                protection = stored.protection
            }
            let abandoned = token.map { abandonedEdits.contains($0) } ?? false
            // Only the editor that submitted this edit closes, and only while its wait is still open; a newer draft or
            // another tunnel's editor stays as it is.
            if !abandoned, editor === submitting {
                editor = nil
            }
            let needsActivation = policyEdited || pendingOnDemandActivation.contains(stored.id)
            let followed = needsActivation ? await settleOnDemandEdit(stored.id) : true
            if let token {
                if abandonedEdits.contains(token) {
                    operationMessage = IOSEditFeedback.savedAfterWaiting(stored.name)
                } else {
                    finishApply(token, message: nil)
                }
            }
            if !followed {
                operationMessage = Self.onDemandFailedMessage
            }
            return .saved
        } catch {
            // The journalled repository rolls back on every error it throws, cancellation included, so none of them
            // leaves an edit saved: the outcome is "not saved", named by the list.
            let rolledBack = profileRepository != nil
            let message = Self.editFailureMessage(for: error, name: listedName, rolledBack: rolledBack)
            let outcome: EditOutcome = rolledBack || Self.isRejection(error) ? .notSaved(message) : .unconfirmed(message)
            if let token {
                let abandoned = abandonedEdits.contains(token)
                finishApply(token, message: message)
                if abandoned, case .notSaved = outcome {
                    // The wait already reported "not confirmed"; the late result now says what became of the edit.
                    operationMessage = message
                }
            } else {
                operationMessage = message
            }
            return outcome
        }
    }

    /// The message for a failed edit, naming the tunnel by its list name. On the repository path a cancelled or timed-out
    /// install was rolled back, so it says "not saved"; elsewhere it stays "not confirmed". A reconnect failure and other
    /// rejections keep their own text.
    static func editFailureMessage(for error: any Error, name: String, rolledBack: Bool) -> String {
        if rolledBack, !isRejection(error) {
            return IOSEditFeedback.notSavedAfterWaiting(name, reason: IOSEditFeedback.rolledBack)
        }
        return applyMessage(for: error, name: name)
    }

    /// An error that is a plain failure to save, not an interruption of the install.
    static func isRejection(_ error: any Error) -> Bool {
        switch error {
        case TunnelError.cancelled, is CancellationError, TunnelError.timedOut: false
        default: true
        }
    }

    /// Saves one tunnel's protection policy by its own identity; the selected or running tunnel is not involved. The
    /// change goes through the journalled save that keeps the keys. An idle tunnel is installed straight away; a running
    /// one keeps its settings until it restarts, which `restartTunnel` does on request.
    func saveProtection(_ policy: ProtectionPolicy, for id: UUID) async -> Bool {
        guard !isBusy else {
            operationMessage = IOSEditFeedback.busy
            return false
        }
        guard profilesUnavailable == nil, let listed = profiles.first(where: { $0.id == id }) else {
            operationMessage = "Protection settings could not be saved."
            return false
        }
        isBusy = true
        defer { isBusy = false }
        let running = isTunnelOn(id)
        do {
            // The stored document is the base, so nothing the in-memory copy lacks is written back.
            guard let previous = try await storedProfile(id) else { throw ProfileStoreError.notFound }
            var updated = previous
            updated.protection = policy
            let stored = try await persistProtection(updated, previous: previous, install: !running)
            if let index = profiles.firstIndex(where: { $0.id == id }) {
                profiles[index].protection = stored.protection
            }
            if selectedProfileID == id {
                protection = stored.protection
            }
        } catch {
            operationMessage = "Protection settings for “\(listed.name)” could not be saved."
            return false
        }
        if running {
            needsReinstall.insert(id)
            protectionRestartID = id
        } else {
            needsReinstall.remove(id)
            if protectionRestartID == id {
                protectionRestartID = nil
            }
        }
        operationMessage = nil
        return true
    }

    private func persistProtection(_ updated: TunnelProfile, previous: TunnelProfile, install: Bool) async throws -> TunnelProfile {
        if let profileRepository {
            let manager = install ? profileManager : MobileProfileRepository.Manager(install: { _ in }, remove: profileManager.remove)
            return try await profileRepository.saveKeepingKeys(updated, previous: previous, manager: manager)
        }
        if install {
            return try await saveKeepingKeys(updated, previous: previous)
        }
        try await store.save(updated)
        return updated
    }

    /// Restarts a running tunnel so a saved protection change reaches the system: it is stopped, installed again and started.
    func restartTunnel(_ id: UUID) async {
        guard !isBusy else {
            operationMessage = IOSEditFeedback.busy
            return
        }
        guard let backend else {
            operationMessage = backendMessage
            return
        }
        isBusy = true
        defer { isBusy = false }
        let name = profileName(id)
        manualStopRequested = true
        do { try await backend.stop(id) }
        catch {
            operationMessage = IOSEditFeedback.restartFailed(name)
            return
        }
        if case .failed = await startTunnel(id, using: backend) {
            operationMessage = IOSEditFeedback.restartFailed(name)
        } else {
            operationMessage = nil
        }
    }

    func closeEditor() {
        editor = nil
    }

    func savePreferences() async {
        // An untrusted (empty) list must never overwrite the stored order or selection.
        guard profilesUnavailable == nil else { return }
        settings.app.featureFlags = featureFlags
        settings.app.selectedProfileID = selectedProfileID
        settings.macGlobal.notifications = notifications
        do {
            if let index = profiles.firstIndex(where: { $0.id == selectedProfileID }) {
                profiles[index].protection = protection
                setFailover(&profiles[index])
                try await store.save(profiles[index])
            }
            try await store.saveSettings(settings)
            try writeShellPreferences()
        } catch { operationMessage = "Settings could not be saved." }
    }

    /// Replaces the listed copy of a stored profile (the on-demand migration in ShellPreferences.swift).
    func replaceProfile(_ profile: TunnelProfile) {
        if let index = profiles.firstIndex(where: { $0.id == profile.id }) {
            profiles[index] = profile
        }
    }

    func setFailover(_ profile: inout TunnelProfile) {
        let order = profile.transport.candidates.map(\.id)
        if automaticFailover {
            profile.transport.selection = .automatic(.defaults(order: order))
        } else if let first = order.first {
            profile.transport.selection = .manual(first)
        }
    }
}

/// How an editor save ended, as the open editor needs to know it.
internal enum EditOutcome: Equatable {
    case saved
    case notSaved(String)
    case unconfirmed(String)
}

/// Resumes the editor's wait once, by whichever comes first: the save's own result, or the end of the wait.
@MainActor
private final class EditGate {
    private var continuation: CheckedContinuation<EditOutcome, Never>?

    init(_ continuation: CheckedContinuation<EditOutcome, Never>) {
        self.continuation = continuation
    }

    func resolve(_ outcome: EditOutcome) {
        continuation?.resume(returning: outcome)
        continuation = nil
    }
}

/// A write was refused because the stored profiles could not be read; see `AppModel.profilesUnavailable`.
internal enum StorageUnavailable: Error { case profiles }

/// The running tunnel a statistics sample belongs to.
private struct StatisticsOwner: Equatable {
    let profileID: UUID?
    let generation: Generation?
}

/// The saved edit of the running tunnel whose apply is shown; a newer edit, outcome or interruption advances the token.
private struct ApplyProgress {
    var token = 0
    var deadline: Task<Void, Never>?
}
