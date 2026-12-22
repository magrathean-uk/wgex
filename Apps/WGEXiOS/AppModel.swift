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
    internal var profiles: [TunnelProfile] = []
    internal var selectedProfileID: UUID? {
        didSet {
            settings.app.selectedProfileID = selectedProfileID
            if let profile = selectedProfile {
                protection = profile.protection
                automaticFailover = if case .automatic = profile.transport.selection { true } else { false }
            }
        }
    }

    internal private(set) var status = TunnelStatus.idle {
        didSet { noteStatisticsOwner() }
    }

    /// The profile this app last asked to start; stands in for a backend that names no profile in its status.
    internal var requestedProfileID: UUID? {
        didSet { noteStatisticsOwner() }
    }

    internal var applyingProfileID: UUID?
    internal var statistics: TunnelStatistics?
    /// The tunnel `statistics` was read from; a sample never outlives a change of the active tunnel.
    internal var statisticsProfileID: UUID?
    /// Sampling period of `watchStatistics`; tests shorten it.
    @ObservationIgnored internal var statisticsInterval: Duration = .seconds(1)
    /// Reads one sample for `watchStatistics`; tests substitute a delayed reader.
    @ObservationIgnored internal var readStatistics: @Sendable () async throws -> TunnelStatistics
    /// The backend's statistics subscription, when it has one; tests substitute a recording source.
    @ObservationIgnored internal var liveStatistics: any LiveStatisticsSource?
    /// Bumped whenever the active tunnel changes, so a read started for the previous tunnel is dropped.
    @ObservationIgnored internal var statisticsEpoch = 0
    /// The running tunnel the current epoch belongs to.
    @ObservationIgnored internal var statisticsOwnerSeen = StatisticsOwner(profileID: nil, generation: nil)
    @ObservationIgnored internal var apply = ApplyProgress()
    /// The save the open editor is waiting on; the deadline or a switch ends the wait without ending the save.
    @ObservationIgnored internal var editGate: EditGate?
    /// Edits whose wait ended before their save returned, by apply token. `isBusy` stays set until the save itself returns.
    @ObservationIgnored internal var abandonedEdits: Set<Int> = []
    /// The tunnels whose running session started before a saved protection change (AppModel+Protection.swift).
    internal let applied = ProtectionApplyState()
    /// The files picked or dropped for import and the offer to delete them (AppModel+PickedFiles.swift).
    internal let picked = PickedFileState()
    /// True on a device build that cannot open the app group: nothing is read or written, and a blocking page is shown.
    internal let storageUnavailable: Bool
    /// Listed tunnels whose private-key item is not in the Keychain; they cannot be started (AppModel+KeyCleanup.swift).
    internal var keysMissing: Set<UUID> = []
    /// Deletes every WGEX Keychain item; nil where there is no Keychain (fake backend, simulator).
    @ObservationIgnored internal let wipeKeychain: (@Sendable () async throws -> Void)?
    /// Tells the first launch after an install; tests substitute it.
    @ObservationIgnored internal var launchMarker = LaunchMarker.system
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
    /// The self-test's and the takeover watcher's state (AppModel+SelfTest.swift, AppModel+Takeover.swift).
    internal let watch = FirstConnectState()
    /// True until one launch has read the stored profiles and preferences; the first-run flow waits instead of asking again.
    internal private(set) var restorationPending = true
    internal var operationMessage: String?
    /// Set while the stored profiles cannot be trusted (locked Keychain or store, unreadable journal). The list is then not
    /// "empty": it is unknown, saves and deletions are refused and no preference is written until a retry succeeds.
    internal private(set) var profilesUnavailable: MobileProfileRepository.Unavailable?
    /// Work a launch could not finish (old Keychain items, a manager removal); retried by the next `restoreProfiles()`.
    internal private(set) var pendingCleanup = MobileProfileRepository.Pending()
    internal var isBusy = false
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
    /// Files of an archive that were not tunnels, named for the review; empty for any other source.
    internal var importSkipped: [ImportSkipped] = []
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
    internal var manualStopRequested = false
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
            firstTunnelOffer: watch.firstTunnelOffer,
            protectionPending: applied.pending.isEmpty ? nil : applied.pending.sorted { $0.uuidString < $1.uuidString },
            signInPause: applied.signInPause,
            protectionSessions: applied.markedSession.isEmpty ? nil : applied.markedSession
                .map { ShellPreferences.MarkedSession(profileID: $0.key, startedAt: $0.value) }
                .sorted { $0.profileID.uuidString < $1.profileID.uuidString },
        )
    }

    internal init(composition: IOSAppComposition) {
        usesFakeBackend = composition.usesFakeBackend
        storageUnavailable = composition.storageUnavailable
        wipeKeychain = composition.wipeKeychain
        applied.access = composition.savedConfiguration
        vpnUnavailableOnSimulator = composition.vpnUnavailableOnSimulator
        secretComposition = composition.secretComposition
        appearanceOverride = composition.appearanceOverride
        backend = composition.backend
        if let backend = composition.backend {
            readStatistics = { try await backend.statistics() }
            // A window open on a tunnel keeps its configuration paused through an edit; the saved setting is what changes.
            let pauseState = applied
            let install = composition.savedConfiguration.install
            installProfile = { profile in
                let configured = await pauseState.effective(profile)
                if let install {
                    // The system's answer about the running session is kept for the save that asked (AppModel+Session.swift).
                    try await pauseState.outcome.note(install(configured))
                } else {
                    try await backend.install(configured)
                }
            }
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
        profileRepository = composition.repository(store: profileStore)
        #if DEBUG || WGEX_LAB_BUILD
            scenario = composition.scenario
        #endif
        if vpnUnavailableOnSimulator {
            operationMessage = Self.simulatorUnavailableMessage
        }
        if !usesFakeBackend {
            status.protection = .unknown
        } else {
            applied.pauseNotices = NoSignInPauseNotices()
        }
    }

    /// Called by the root's structured task; cancellation ends the status subscription.
    internal func run() async {
        guard !started, !storageUnavailable else { return }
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
                watch.firstTunnelOffer = preferences.firstTunnelOffer
                applied.pending = Set(preferences.protectionPending ?? [])
                applied.signInPause = preferences.signInPause
                for marked in preferences.protectionSessions ?? [] where applied.pending.contains(marked.profileID) {
                    applied.markedSession[marked.profileID] = marked.startedAt
                }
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
            await finishRestoration()
            // A Pause for Sign-In window left open by the last run goes on or ends now, before the check below.
            await resumeSignInPause()
            // A configuration that no longer matches its saved profile is written back now, restarting nothing, so a start
            // by anyone (Settings, Control Centre, connect on demand, a restart of the phone) reads what the person saved.
            await reconcileInstalledConfigurations()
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

    internal static let profilesUnavailableMessage = "Profiles are locked or unavailable. Unlock the device and try again; nothing was changed."
    internal static let cleanupPendingMessage = "Some earlier changes could not be finished. They are kept and retried on the next launch."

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
        case let .ready(listed, unreadable, pending, keyMissing):
            keysMissing = Set(keyMissing)
            profiles = listed
            profilesUnavailable = nil
            await removeLeftoverKeysOnFirstLaunch()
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

    /// Ends the launch's read of the stored state. Two things are settled here, in this order and before anything can draw
    /// between them: whether the list was empty when it was read, and the saves that were refused until now.
    func finishRestoration() async {
        if restorationPending { watch.listWasEmptyWhenRead = profiles.isEmpty }
        restorationPending = false
        if watch.saveRefusedBeforeRead {
            watch.saveRefusedBeforeRead = false
            await savePreferences()
        }
    }

    /// A save asked for before the stored state was read is refused, not dropped: the read that is still to come makes it.
    func noteRefusedSave() {
        if restorationPending { watch.saveRefusedBeforeRead = true }
    }

    /// The list follows the system: a tunnel started or stopped in Settings > VPN or by on-demand names its profile here.
    func receive(_ update: TunnelStatus) {
        if update.phase != status.phase {
            logPhase(update.phase)
        }
        // A tunnel that went down before it came up says why, once, as the failed report arrives.
        if case let .failed(reason, _, _) = update.phase, status.phase != update.phase {
            operationMessage = IOSFailureCopy.startFailure(reason)
        }
        // An idle or failed phase already names no tunnel; the last request is kept, as a late idle from the tunnel
        // stopped for a switch can arrive after the next start was asked for.
        let previous = status.phase
        status = update
        noteSession(previous: previous, update: update)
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
        if on, keysMissing.contains(id) {
            operationMessage = PlatformStrings.keyMissing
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
            let mayRestart = try await stopReportingOnDemand(id, using: backend)
            operationMessage = mayRestart ? PlatformStrings.stoppedOnDemandMayRestart : nil
            endSignInPauseAfterStop(id)
        } catch { operationMessage = "The connection request failed. Protection cannot be assumed." }
    }

    /// What `startTunnel` did; a failure says whether the running tunnel was already turned off or could not be.
    enum StartResult {
        case started
        case failed(stoppedPrevious: Bool, stopFailed: Bool)
    }

    /// Stops a different running tunnel, then starts `id` and nothing else. The caller owns `isBusy`.
    func startTunnel(_ id: UUID, using backend: any TunnelBackend) async -> StartResult {
        // A tunnel whose key item is gone cannot start; nothing is stopped for it.
        if keysMissing.contains(id) { return .failed(stoppedPrevious: false, stopFailed: false) }
        var stopped = false
        if let running = activeProfileID, running != id {
            manualStopRequested = true
            do { try await backend.stop(running) }
            catch { return .failed(stoppedPrevious: false, stopFailed: true) }
            stopped = true
            // A window open on the tunnel that was switched away from ends as it does for Disconnect: nothing restarts.
            endSignInPauseAfterStop(running)
        }
        if selectedProfileID != id {
            selectedProfileID = id
        }
        manualStopRequested = false
        requestedProfileID = id
        do {
            // The saved configuration is always already in the system (saveProtection and the launch check write it), so a
            // start from here reads the same settings as one from Settings or connect on demand.
            try await backend.start(id, transport: nil)
            // A session the app starts after every write has completed reads all of them.
            applied.pending.remove(id)
            return .started
        } catch { return .failed(stoppedPrevious: stopped, stopFailed: false) }
    }

    func savePreferences() async {
        // An untrusted (empty) list must never overwrite the stored order or selection.
        // Nor may the defaults of a launch that has not read the stored state yet.
        guard profilesUnavailable == nil, !restorationPending else { return noteRefusedSave() }
        settings.app.featureFlags = featureFlags
        settings.app.selectedProfileID = selectedProfileID
        settings.macGlobal.notifications = notifications
        do {
            try await saveSelectedProfilePreferences()
            try await store.saveSettings(settings)
            try writeShellPreferences()
        } catch { operationMessage = "Settings could not be saved." }
    }

    /// Writes the failover choice onto the selected profile, and sends a protection change made on the shared `protection` value
    /// down the one path that changes protection (`saveProtection`), which also writes the VPN configuration and the pending
    /// mark; nothing here copies protection onto a document. With the journalled repository the in-memory copy can hold
    /// Keychain references an in-flight save is about to retire, so the stored document is the base and the write goes
    /// through the repository; while a save or deletion is running it is skipped (the next change writes it).
    private func saveSelectedProfilePreferences() async throws {
        guard let id = profiles.first(where: { $0.id == selectedProfileID })?.id else { return }
        if let stored = try await storedProfile(id), stored.protection != protection {
            // What the person sees must be what is saved: a change that is refused is shown undone.
            let saved = isBusy ? false : await saveProtection(protection, for: id)
            if !saved {
                protection = stored.protection
            }
        }
        // The list can change while those awaits ran (a deletion, a reorder): the tunnel is found again by its identity.
        guard let index = profiles.firstIndex(where: { $0.id == id }) else { return }
        guard let profileRepository else {
            setFailover(&profiles[index])
            try await store.save(profiles[index])
            return
        }
        guard !profileRepository.isBusy else { return }
        let stored = try await store.load(id)
        var updated = stored
        setFailover(&updated)
        guard updated != stored else { return }
        let manager = MobileProfileRepository.Manager(install: { _ in }, remove: profileManager.remove)
        let saved = try await profileRepository.saveKeepingKeys(updated, previous: stored, manager: manager)
        replaceProfile(saved)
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

/// Resumes the editor's wait once, by whichever comes first: the save's own result, or the end of the wait.
/// A write was refused because the stored profiles could not be read; see `AppModel.profilesUnavailable`.
@MainActor

internal enum StorageUnavailable: Error { case profiles }

/// The saved edit of the running tunnel whose apply is shown; a newer edit, outcome or interruption advances the token.
internal struct ApplyProgress {
    internal var token = 0
    internal var deadline: Task<Void, Never>?
}
