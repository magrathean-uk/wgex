// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal
import Foundation
import NetworkExtension
import WGEXAppComposition
import WGEXCore
import WGEXNEClient
import WGEXProfileStore
import WGEXUI

/// A backend whose manager arms on-demand from a profile's saved rules without starting or stopping its tunnel (M06-T06).
internal nonisolated protocol OnDemandActivation: Sendable {
    func followOnDemandRules(_ id: UUID) async throws(TunnelError) -> OnDemandOutcome
}

extension NEManagerClient: OnDemandActivation {}

/// Shell-only metadata, separate from the source-compatible SettingsDocument envelope.
internal struct ShellPreferences: Codable, Hashable {
    internal var onboardingComplete = false
    internal var profileOrder: [UUID] = []
    internal var protection = ProtectionPolicy(ipv6Policy: .tunnel)
    /// The app-wide on-demand policy of earlier versions. It stays here, pending, until it has been moved onto the profile
    /// it was applied to and that profile's installation succeeded (M06-T06); on-demand is per tunnel now.
    internal var legacyOnDemand: OnDemandPolicy?
    /// The profile the pending policy moves onto: the one selected when the earlier file was first read.
    internal var legacyOnDemandProfileID: UUID?
    /// Profiles whose saved policy has not yet been confirmed as armed or disarmed in their manager.
    internal var onDemandActivation: [UUID]?
    /// The failover choice of earlier versions. UDP is the only transport, so nothing reads it; it is still written, because an
    /// older version does not open this file without it.
    internal var automaticFailover = true
    /// The guided migration's progress, so a relaunch resumes the run.
    internal var migration: IOSMigrationProgress?
    /// The kill switch answer given at the first tunnel added outside the migration, so it is asked once.
    internal var firstTunnelOffer: IOSFirstTunnelOffer?
    /// The tunnels whose session started before a saved protection change, kept until that session ends, so a relaunch of the
    /// app while the tunnel runs still tells that a restart is waiting.
    internal var protectionPending: [UUID]?
    /// The open Pause for Sign-In window, so a relaunch during it goes on with it or ends it (AppModel+SignInPause.swift).
    internal var signInPause: IOSSignInPause?
    /// When the provider says the session a mark was set under began, stored with the mark so a relaunch still knows which
    /// session the mark stands for.
    internal var protectionSessions: [MarkedSession]?

    internal struct MarkedSession: Codable, Hashable {
        internal let profileID: UUID
        internal let startedAt: Date
    }

    private enum CodingKeys: String, CodingKey {
        case onboardingComplete, profileOrder, protection, automaticFailover, migration, firstTunnelOffer, protectionPending
        case signInPause, protectionSessions
        case legacyOnDemand = "onDemand"
        case legacyOnDemandProfileID = "onDemandProfile"
        case onDemandActivation
    }
}

/// What a launch found in the two preferences files.
internal struct StoredPreferences {
    internal var settings: SettingsDocument
    /// Nil when there is no `ios-shell.json`, or when it was set aside.
    internal var shell: ShellPreferences?
    internal var shellWasReset = false
    /// At least one file was set aside because this version cannot use it.
    internal var wereReset = false
}

internal extension AppModel {
    private var shellPreferencesURL: URL { container.appendingPathComponent("ios-shell.json") }

    /// Reads the preferences, apart from the tunnels: a file that was read but does not decode (damaged, or written by a newer
    /// version) must not hide tunnels that were read, so it is set aside, kept beside the new one, and the defaults are used.
    /// Only while the device is unlocked. A file that cannot be read at all still throws, and the launch is retried.
    func readPreferences() async throws -> StoredPreferences {
        let unlocked = launchMarker.protectedDataAvailable()
        var result = StoredPreferences(settings: SettingsDocument())
        if unlocked {
            let loaded = try await store.loadSettingsOrSetAside()
            result.settings = loaded.settings
            result.wereReset = loaded.reset
        } else {
            result.settings = try await store.loadSettings()
        }
        guard FileManager.default.fileExists(atPath: shellPreferencesURL.path) else { return result }
        let data = try Data(contentsOf: shellPreferencesURL)
        do { result.shell = try JSONDecoder().decode(ShellPreferences.self, from: data) }
        catch {
            guard unlocked else { throw error }
            try ProfileStore.setAside(shellPreferencesURL)
            result.shellWasReset = true
            result.wereReset = true
        }
        return result
    }

    /// Takes over what the shell file held; the tunnels are already listed.
    func adoptPreferences(_ stored: StoredPreferences) {
        if stored.shellWasReset {
            // A person who has tunnels has been through setup. Whether a running session took the saved protection is no longer
            // known, so a restart is offered until the system says that the tunnel is idle.
            onboardingComplete = !profiles.isEmpty || !unreadableTunnels.isEmpty
            applied.pending = Set(profiles.map(\.id))
            // The file is written again when the restoration ends.
            watch.saveRefusedBeforeRead = true
        }
        guard let preferences = stored.shell else { return }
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
        pendingOnDemandActivation = Set(preferences.onDemandActivation ?? [])
        let order = preferences.profileOrder
        profiles.sort { (order.firstIndex(of: $0.id) ?? Int.max) < (order.firstIndex(of: $1.id) ?? Int.max) }
    }

    /// Moves the app-wide on-demand policy of an earlier `ios-shell.json` onto the profile it was applied to (`target`,
    /// the one the old app saved it into). It stays pending in the preferences until that profile is stored with it and
    /// installed, so a failed save or install is reported and retried on the next launch; a profile that is gone ends it.
    func migrateOnDemand(_ legacy: OnDemandPolicy, to target: UUID?) async {
        pendingLegacyOnDemand = legacy
        pendingLegacyProfileID = target
        guard let index = profiles.firstIndex(where: { $0.id == target }) else {
            clearLegacyOnDemand()
            do { try writeShellPreferences() }
            catch { operationMessage = Self.migrationFailedMessage }
            return
        }
        do {
            var profile = profiles[index]
            if profile.onDemand != legacy {
                profile.onDemand = legacy
                try await store.save(profile)
                replaceProfile(profile)
            }
            try await installProfile(profile)
            clearLegacyOnDemand()
            try writeShellPreferences()
        } catch {
            // Records the target for the retry when the file can be written; the policy stays pending either way.
            try? writeShellPreferences()
            operationMessage = Self.migrationFailedMessage
        }
    }

    static let migrationFailedMessage = "Settings could not be migrated. They are kept for the next launch."

    func writeShellPreferences() throws {
        let shellData = try JSONEncoder().encode(preferenceSnapshot)
        try shellData.write(to: shellPreferencesURL, options: .atomic)
    }

    /// The message for a save that threw, naming the tunnel and whether the edit was saved.
    static func applyMessage(for error: any Error, name: String) -> String {
        switch error {
        case let error as TunnelError where error == NEManagerClient.reconnectFailure:
            IOSEditFeedback.reconnectFailed(name)
        case TunnelError.cancelled, is CancellationError:
            IOSEditFeedback.interrupted(name)
        case TunnelError.timedOut:
            IOSEditFeedback.unconfirmed(name)
        default:
            IOSEditFeedback.notSaved(name)
        }
    }

    static let onDemandFailedMessage = "On-demand could not be updated for this tunnel. Save it again to retry."

    func storedProfile(_ id: UUID) async throws -> TunnelProfile? {
        do { return try await store.load(id) }
        catch ProfileStoreError.notFound { return nil }
    }

    /// The callback snapshots submitted keys into a new editor, so its baseline cannot establish that stored keys match.
    static func keysMatch(_ submitted: borrowing ParsedSecrets, stored: borrowing ParsedSecrets) throws -> Bool {
        guard submitted.references.keys == stored.references.keys else { return false }
        for reference in submitted.references.keys {
            var before = try SecretBytes(zeroedCount: 32), after = try SecretBytes(zeroedCount: 32)
            try stored.withKey(reference) { key in before.withUnsafeMutableBytes { $0.copyMemory(from: key) } }
            try submitted.withKey(reference) { key in after.withUnsafeMutableBytes { $0.copyMemory(from: key) } }
            guard before.constantTimeEquals(after) else { return false }
        }
        return true
    }

    /// True when only on-demand options, the edit timestamp or retained import text may differ. An unchanged retry also
    /// keeps the keys, so retrying manager activation does not reload the running tunnel.
    static func differsOnlyInOnDemand(_ profile: TunnelProfile, from previous: TunnelProfile) -> Bool {
        var comparable = profile
        comparable.onDemand = previous.onDemand
        comparable.updatedAt = previous.updatedAt
        comparable.original = previous.original
        return comparable == previous
    }

    /// The document is saved, then installed, as the shared commit orders them; a failed install restores the previous
    /// document and installation. No key item is written or retired.
    func saveKeepingKeys(_ profile: TunnelProfile, previous: TunnelProfile) async throws -> TunnelProfile {
        if let profileRepository {
            return try await profileRepository.saveKeepingKeys(profile, previous: previous, manager: profileManager)
        }
        try await store.save(profile)
        do { try await installProfile(profile) }
        catch {
            try? await store.save(previous)
            try? await installProfile(previous)
            throw error
        }
        return profile
    }

    /// Records activation before asking the manager, so a failure or interrupted launch is retried. The user's own choice
    /// replaces any app-wide policy still waiting to move onto this tunnel. Only confirmed activation clears the intent.
    /// Returns what the person must be told: the activation failed, or the rules wait because another tunnel is in use (the
    /// next start of this one arms them, so nothing is left to retry). Nil when the rules are in force.
    func settleOnDemandEdit(_ id: UUID) async -> String? {
        pendingOnDemandActivation.insert(id)
        if pendingLegacyProfileID == id {
            clearLegacyOnDemand()
        }
        do { try writeShellPreferences() }
        catch { return Self.onDemandFailedMessage }
        guard let outcome = await followOnDemandRules(id) else { return Self.onDemandFailedMessage }
        pendingOnDemandActivation.remove(id)
        do { try writeShellPreferences() }
        catch {
            pendingOnDemandActivation.insert(id)
            return Self.onDemandFailedMessage
        }
        return outcome == .waitsForStart ? IOSEditFeedback.onDemandWaits(profileName(id)) : nil
    }

    /// Only unfinished activation is retried at launch; a manager the user switched off remains off otherwise.
    func retryOnDemandActivations() async {
        for id in pendingOnDemandActivation.sorted(by: { $0.uuidString < $1.uuidString }) {
            guard let profile = profiles.first(where: { $0.id == id }) else {
                pendingOnDemandActivation.remove(id)
                do { try writeShellPreferences() }
                catch { operationMessage = Self.onDemandFailedMessage }
                continue
            }
            // A tunnel to finish has nothing to arm yet; it stays noted for after.
            guard profile.isComplete else { continue }
            do {
                try await installProfile(profile)
                if let message = await settleOnDemandEdit(id) {
                    report(message, about: id)
                }
            } catch { report(Self.onDemandFailedMessage, about: id) }
        }
    }

    /// Arms the tunnel's manager when its saved on-demand options hold any rule and disarms it otherwise, never starting
    /// or stopping any tunnel. Nil when the backend could not update it; a backend without managers has nothing to do.
    func followOnDemandRules(_ id: UUID) async -> OnDemandOutcome? {
        guard let activation = backend as? any OnDemandActivation else { return .followed }
        return try? await activation.followOnDemandRules(id)
    }

    /// Reads the current SSID for "Add current network". iOS answers an app whose VPN configuration is installed, with no
    /// location prompt; the fake backend installs none, so it offers nothing.
    var connectedNetwork: (() async -> ConnectedNetworkReading)? {
        guard backend != nil, !usesFakeBackend else { return nil }
        return {
            await withCheckedContinuation { continuation in
                NEHotspotNetwork.fetchCurrent { network in
                    let ssid = network?.ssid ?? ""
                    continuation.resume(returning: ssid.isEmpty ? .unreadable : .ssid(ssid))
                }
            }
        }
    }

    /// Ends a pending move of the earlier app-wide on-demand policy; the next preferences write leaves it out.
    func clearLegacyOnDemand() {
        pendingLegacyOnDemand = nil
        pendingLegacyProfileID = nil
    }
}
