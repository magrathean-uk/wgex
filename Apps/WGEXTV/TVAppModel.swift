// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal
import Foundation
import Observation
import WGEXAppComposition
import WGEXCore
import WGEXProfileStore
import WGEXUI
#if DEBUG || WGEX_LAB_BUILD
    import WGEXTesting
#endif

@MainActor @Observable
internal final class TVAppModel {
    internal private(set) var profiles: [TunnelProfile] = []
    internal var selectedID: UUID?
    internal var settings = TVSettings()
    internal var flags: FeatureFlags = .defaults
    internal private(set) var status = TunnelStatus.idle
    internal private(set) var sampledAt: Date?
    internal private(set) var message: String?
    internal private(set) var busy = false
    internal var editor: ProfileEditorModel?
    internal let paste = TVPasteImportModel()
    internal let backend: any TunnelBackend
    internal let store: ProfileStore
    internal let secrets: any SecretStore
    internal let usesTemporaryStore: Bool
    /// What this build can do; the screens word and offer their actions by it.
    internal let capability: TVCapability
    #if DEBUG || WGEX_LAB_BUILD
        internal let service = FakeServiceController()
    #endif
    private var secretComposition: ProfileComposition {
        ProfileComposition(strategy: .identities(secrets))
    }

    private let container: URL
    private let storageAvailable: Bool
    @ObservationIgnored private var started = false
    @ObservationIgnored private var pendingSave: ProfileEditorModel?
    @ObservationIgnored private var pendingConnect = false

    internal static var simulator: Bool {
        #if targetEnvironment(simulator)
            true
        #else
            false
        #endif
    }

    internal static var buildCapability: TVCapability {
        #if DEBUG || WGEX_LAB_BUILD
            .simulated
        #else
            .unavailable
        #endif
    }

    internal init(
        arguments: [String] = ProcessInfo.processInfo.arguments, capability: TVCapability = TVAppModel.buildCapability,
    ) {
        self.capability = capability
        #if DEBUG || WGEX_LAB_BUILD
            usesTemporaryStore = Self.simulator || arguments.contains("-WGEXFakeBackend")
            if capability.canUseTunnels {
                let fake = FakeTunnelBackend(capabilities: [.allowLAN])
                fake.scriptStart([
                    .init(phase: .preparing(Generation(rawValue: 1)), protection: .unsupported),
                    .init(phase: .configuring(Generation(rawValue: 1)), protection: .unsupported),
                    .init(phase: .active(Generation(rawValue: 1)), protection: .unsupported),
                ])
                fake.scriptStop([.init(phase: .idle, protection: .unprotected)])
                backend = fake
            } else {
                backend = TVUnwiredTunnelBackend()
            }
        #else
            usesTemporaryStore = false
            backend = TVUnwiredTunnelBackend()
        #endif
        let group = usesTemporaryStore ? nil : FileManager.default
            .containerURL(forSecurityApplicationGroupIdentifier: BuildIdentifiers.current.appGroup)
        storageAvailable = usesTemporaryStore || group != nil
        container = usesTemporaryStore ? FileManager.default.temporaryDirectory.appendingPathComponent("WGEX-TV-\(UUID().uuidString)") :
            group ?? FileManager.default.temporaryDirectory.appendingPathComponent("WGEX-TV-unavailable")
        store = ProfileStore(container: container)
        #if DEBUG || WGEX_LAB_BUILD
            secrets = usesTemporaryStore ? InMemorySecretStore() : KeychainSecretStore()
        #else
            secrets = KeychainSecretStore()
        #endif
        if !capability.canUseTunnels {
            status = TVUnwiredTunnelBackend.status
        }
    }

    internal var selected: TunnelProfile? {
        profiles.first { $0.id == selectedID }
    }

    internal func run() async {
        guard !started else { return }; started = true
        defer { started = false }
        do {
            guard storageAvailable else { throw TunnelError.backendUnavailable }
            profiles = try await store.list()
            let saved = try await store.loadSettings()
            selectedID = profiles.first { $0.id == saved.app.selectedProfileID }?.id ?? profiles.first?.id
            flags = saved.app.featureFlags
            let url = container.appendingPathComponent("tv-shell.json")
            if FileManager.default.fileExists(atPath: url.path) {
                settings = try JSONDecoder().decode(TVSettings.self, from: Data(contentsOf: url))
            }
            if let selected {
                adoptPolicy(selected)
            }
            if capability.canUseTunnels {
                for profile in profiles {
                    try await backend.install(profile)
                }
            }
        } catch {
            message = "Stored profiles could not be loaded. No VPN configuration has been installed."
        }
        for await update in backend.statusUpdates() {
            if Task.isCancelled {
                break
            }
            status = update; sampledAt = Date()
        }
    }
}

internal extension TVAppModel {
    func saveSettings() async {
        guard storageAvailable, !busy else { return }
        busy = true; defer { busy = false }
        do {
            if capability.canUseTunnels, let selected {
                let updated = settings.applying(to: selected)
                try await backend.install(updated)
                try await store.save(updated)
                profiles = profiles.map { $0.id == updated.id ? updated : $0 }
            }
            try await store.saveSettings(SettingsDocument(app: AppSettings(selectedProfileID: selectedID, featureFlags: flags)))
            try FileManager.default.createDirectory(at: container, withIntermediateDirectories: true)
            try JSONEncoder().encode(settings).write(to: container.appendingPathComponent("tv-shell.json"), options: .atomic)
        } catch { message = "Settings could not be saved. Try again." }
    }

    func refreshStatus() async {
        for await update in backend.statusUpdates() {
            status = update; sampledAt = Date(); break
        }
    }

    /// Does what the pressed button said. Connecting and disconnecting are separate requests, so a late press of Connect
    /// never stops a tunnel that has come up meanwhile.
    func perform(_ action: ProtectionAction, on profile: TunnelProfile? = nil) async {
        switch action {
        case .checkAgain: await refreshStatus()
        case .connect, .reconnect: await connect(profile)
        case .disconnect, .cancel, .endCaptiveWindow: await disconnect()
        }
    }

    func disconnect() async {
        guard capability.canUseTunnels, !busy, let selectedID else { return }
        busy = true; defer { busy = false }
        do {
            try await backend.stop(selectedID)
            message = nil
        } catch { message = "The tunnel could not be disconnected. Try again." }
    }

    func connect(_ profile: TunnelProfile? = nil) async {
        guard capability.canUseTunnels, !busy, let target = profile ?? selected else { return }
        let running = TVConnectionState.isRunning(status.phase)
        guard !running || target.id != selectedID else { return }
        busy = true; defer { busy = false }
        do {
            if running, let selectedID {
                try await backend.stop(selectedID)
            }
            if target.id != selectedID {
                adoptPolicy(target)
            }
            selectedID = target.id
            let updated = settings.applying(to: target)
            try await backend.install(updated)
            try await store.save(updated)
            profiles = profiles.map { $0.id == updated.id ? updated : $0 }
            try await store.saveSettings(SettingsDocument(app: AppSettings(selectedProfileID: selectedID, featureFlags: flags)))
            try await backend.start(target.id, transport: nil)
            message = nil
        } catch { message = "The connection request failed. Protection cannot be assumed." }
    }

    /// The shared review callback is synchronous. Copy into an owned editor, then save in the sheet's task.
    func stageImport(_ profile: TunnelProfile, keys: borrowing ParsedSecrets, connect: Bool, applyDefaults: Bool = true) throws {
        guard !busy, pendingSave == nil else { throw TunnelError.cancelled }
        pendingSave = try ProfileEditorModel(
            profile: applyDefaults ? settings.applying(to: profile) : profile,
            secrets: keys,
            featureFlags: flags,
        )
        pendingConnect = connect
    }

    func finishStagedImport() async -> Bool {
        guard let pendingSave else { return false }
        let connectAfter = pendingConnect
        self.pendingSave = nil
        busy = true
        do {
            let profile = try pendingSave.validatedProfile()
            try await persist(profile, editor: pendingSave)
            if !TVConnectionState.isRunning(status.phase) || selectedID == profile.id {
                selectedID = profile.id; adoptPolicy(profile)
            }
            paste.clear(); editor = nil; message = nil
            busy = false
            await saveSettings()
            if connectAfter {
                await connect(profile)
            }
            return true
        } catch { busy = false; message = "The profile could not be saved. Review it and try again."; return false }
    }

    func acceptPairing(_ parsed: consuming ParsedConfiguration) async throws {
        guard capability.canUseTunnels, !busy, storageAvailable else { throw TunnelError.cancelled }
        let profile = pairedProfile(parsed.profile.droppingSenderProtection())
        let prepared = try ProfileEditorModel(profile: profile, secrets: parsed.secrets, featureFlags: flags)
        busy = true
        do { try await persist(profile, editor: prepared) } catch { busy = false; throw error }
        if !TVConnectionState.isRunning(status.phase) || selectedID == profile.id {
            selectedID = profile.id; adoptPolicy(profile)
        }
        busy = false
        await saveSettings()
    }

    /// A profile received for a tunnel that is already here brings new keys, addresses and servers; the tunnel keeps its
    /// identifier, name, always-on, Allow LAN and DNS policy. A new tunnel starts with the current settings and a free name.
    private func pairedProfile(_ incoming: TunnelProfile) -> TunnelProfile {
        guard let existing = profiles.first(where: { $0.interface.publicKey == incoming.interface.publicKey }) else {
            var added = settings.applying(to: incoming)
            added.name = ImportRules.uniqueName(incoming.name, among: profiles)
            return added
        }
        var replacement = incoming.importedCopy(id: existing.id, macOptions: incoming.macOptions)
        replacement.name = existing.name
        replacement.onDemand = existing.onDemand
        replacement.protection.tv = existing.protection.tv
        replacement.protection.dnsPolicy = existing.protection.dnsPolicy
        return replacement
    }

    private func adoptPolicy(_ profile: TunnelProfile) {
        settings.alwaysOn = profile.onDemand != .off
        settings.allowLAN = profile.protection.tv.allowLAN
        settings.dnsPolicy = profile.protection.dnsPolicy
    }

    private func persist(_ profile: TunnelProfile, editor: ProfileEditorModel) async throws {
        guard storageAvailable else { throw TunnelError.backendUnavailable }
        let packed = try editor.makeSecrets()
        let previous = profiles.first { $0.id == profile.id }
        let saved = try await secretComposition.commit(
            profile, secrets: packed, to: store, previous: previous, installOrder: .beforeDocument,
            install: { try await self.backend.install($0) },
            rollback: {
                if let previous {
                    try? await self.backend.install(previous)
                } else {
                    try? await self.backend.remove(profile.id, purgeSecrets: false)
                }
            },
        )
        profiles.removeAll { $0.id == saved.id }; profiles.append(saved)
    }

    func openEditor(_ profile: TunnelProfile) async {
        guard !busy else { return }
        do {
            let packed = try await secretComposition.load(profile)
            editor = try ProfileEditorModel(profile: profile, secrets: packed, featureFlags: flags)
        } catch { message = "Profile keys are unavailable. Import the configuration again." }
    }

    func delete(_ profile: TunnelProfile) async {
        guard !busy else { return }; busy = true
        do {
            if selectedID == profile.id {
                try await backend.stop(profile.id)
            }
            try await backend.remove(profile.id, purgeSecrets: true)
            try await store.delete(profile.id)
            try? await secretComposition.deleteSecrets(of: profile, bestEffort: true)
            profiles.removeAll { $0.id == profile.id }
            if selectedID == profile.id {
                selectedID = profiles.first?.id
                // The settings mirror the selected tunnel; without this the next save writes the deleted one's into it.
                if let selected {
                    adoptPolicy(selected)
                }
            }
            message = nil
        } catch { message = "The profile could not be deleted. Try again." }
        busy = false; await saveSettings()
    }
}

/// M2-01 owns NetworkExtension composition. This placeholder never reports protection.
private struct TVUnwiredTunnelBackend: TunnelBackend {
    static let status = TunnelStatus(phase: .idle, protection: .unknown, transport: nil, health: .idle, recentEvents: [])
    let capabilities: BackendCapabilities = []
    func install(_ profile: TunnelProfile) async throws(TunnelError) {
        throw .backendUnavailable
    }

    func remove(_ id: UUID, purgeSecrets: Bool) async throws(TunnelError) {
        throw .backendUnavailable
    }

    func start(_ id: UUID, transport: TransportID?) async throws(TunnelError) {
        throw .backendUnavailable
    }

    func stop(_ id: UUID) async throws(TunnelError) {
        throw .backendUnavailable
    }

    func statistics() async throws(TunnelError) -> TunnelStatistics {
        throw .backendUnavailable
    }

    func statusUpdates() -> AsyncStream<TunnelStatus> {
        AsyncStream { continuation in
            continuation.yield(Self.status)
            continuation.finish()
        }
    }
}
