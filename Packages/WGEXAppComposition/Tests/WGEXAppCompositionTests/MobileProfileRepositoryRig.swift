// SPDX-License-Identifier: MIT
// swiftformat:disable redundantInternal
import Foundation
import Synchronization
import Testing
import WGEXAppComposition
import WGEXCore
import WGEXProfileStore

/// Fake Keychain: FakeSecrets plus a lock (every load and store answers `.locked`) and refusable deletions.
internal final class TestKeychain: PersistentReferenceSecretStore {
    internal let inner = FakeSecrets()
    private let locked = Mutex(false)
    private let refuseDelete = Mutex(false)

    internal var count: Int {
        inner.count
    }

    internal func setLocked(_ value: Bool) {
        locked.withLock { $0 = value }
    }

    internal func setRefuseDeletes(_ value: Bool) {
        refuseDelete.withLock { $0 = value }
    }

    private func check() throws(SecretStoreError) {
        if locked.withLock({ $0 }) { throw .locked }
    }

    private func checkDelete() throws(SecretStoreError) {
        try check()
        if refuseDelete.withLock({ $0 }) { throw .locked }
    }

    internal func store(_ secret: consuming SecretBytes, for id: SecretID) async throws(SecretStoreError) {
        try check(); try await inner.store(secret, for: id)
    }

    internal func load(_ id: SecretID) async throws(SecretStoreError) -> SecretBytes {
        try check(); return try await inner.load(id)
    }

    internal func delete(_ id: SecretID) async throws(SecretStoreError) {
        try checkDelete(); try await inner.delete(id)
    }

    internal func replace(_ id: SecretID, with secret: consuming SecretBytes) async throws(SecretStoreError) {
        try check(); try await inner.replace(id, with: secret)
    }

    internal func exists(_ id: SecretID) async throws(SecretStoreError) -> Bool {
        try check(); return try await inner.exists(id)
    }

    internal func persistentReference(for id: SecretID) async throws(SecretStoreError) -> Data {
        try check(); return try await inner.persistentReference(for: id)
    }

    internal func load(persistentReference: Data) async throws(SecretStoreError) -> SecretBytes {
        try check(); return try await inner.load(persistentReference: persistentReference)
    }

    internal func delete(persistentReference: Data) async throws(SecretStoreError) {
        try checkDelete(); try await inner.delete(persistentReference: persistentReference)
    }
}

/// Fake NETunnelProviderManager adapter: one installed revision per profile.
@MainActor
internal final class FakeManager {
    internal var installed: [UUID: TunnelProfile] = [:]
    internal var failInstall = false
    /// The failed install still left its manager behind (a partial NE save).
    internal var leaveManagerOnFailure = false
    internal var failRemove = false
    internal var cancelInstall = false
    internal var installs = 0
    /// Runs at the start of every install, before it can fail.
    internal var onInstall: (() -> Void)?

    internal var adapter: MobileProfileRepository.Manager {
        .init(
            install: { profile in
                self.installs += 1
                self.onInstall?()
                let stored = profile
                if self.cancelInstall {
                    self.cancelInstall = false // the undo runs in its own task and is not cancelled
                    throw CancellationError()
                }
                if self.failInstall {
                    if self.leaveManagerOnFailure { self.installed[profile.id] = stored }
                    throw TunnelError.backendUnavailable
                }
                self.installed[profile.id] = stored
            },
            remove: { id in
                if self.failRemove { throw TunnelError.backendUnavailable }
                guard self.installed.removeValue(forKey: id) != nil else { throw TunnelError.profileNotFound(id) }
            },
        )
    }
}

@MainActor
internal final class Rig {
    internal let root = FileManager.default.temporaryDirectory.appendingPathComponent("wgex-mobile-\(UUID().uuidString)")
    internal let keychain = TestKeychain()
    internal let manager = FakeManager()

    deinit { try? FileManager.default.removeItem(at: root) }

    /// A fresh process on the same persisted stores.
    internal func launch(crash: ((MobileProfileRepository.SavePoint) throws -> Void)? = nil) -> MobileProfileRepository {
        MobileProfileRepository(container: root, store: ProfileStore(container: root), keychain: keychain, crashPoint: crash)
    }

    internal func stored() async throws -> [TunnelProfile] {
        try await ProfileStore(container: root).list()
    }

    /// Saves a fixture profile through `repository` (a fresh launch by default). With `previous` it is an edit of that stored
    /// profile, as the editor submits it: the stored references with replacement key bytes. Without, a new profile.
    internal func save(
        _ name: String, previous: TunnelProfile? = nil, via repository: MobileProfileRepository? = nil,
    ) async throws -> TunnelProfile {
        let repository = repository ?? launch()
        guard var edited = previous else {
            let parsed = try fixture(name)
            return try await repository.save(parsed.profile, secrets: parsed.secrets, previous: nil, manager: manager.adapter)
        }
        edited.name = name
        var references = [edited.secrets.privateKey: 0 ..< 32]
        for reference in edited.secrets.presharedKeys.values { references[reference] = 32 ..< 64 }
        let secrets = try ParsedSecrets(bytes: SecretBytes(zeroedCount: 64), references: references)
        return try await repository.save(edited, secrets: secrets, previous: previous, manager: manager.adapter)
    }

    internal func create(_ name: String = "Mobile") async throws -> TunnelProfile {
        try await save(name)
    }

    internal func onDemandEdit(_ previous: TunnelProfile, via repository: MobileProfileRepository? = nil) async throws -> TunnelProfile {
        var edited = previous
        edited.onDemand = previous.onDemand == .off ? .cellularOnly : .off
        return try await (repository ?? launch()).saveKeepingKeys(edited, previous: previous, manager: manager.adapter)
    }

    /// Profile, manager and Keychain agree, and nothing is orphaned: every item belongs to a listed document.
    internal func expectAgreement(items: Int, sourceLocation: SourceLocation = #_sourceLocation) async throws {
        let profiles = try await stored()
        let composition = ProfileComposition(strategy: .persistentReferences(keychain))
        #expect(Set(manager.installed.keys) == Set(profiles.map(\.id)), "manager set", sourceLocation: sourceLocation)
        for profile in profiles {
            // The manager is handed the stored document without the kept original, which the rig no longer strips itself. That
            // the system configuration has no field for it either is asserted where it is built (`ProtocolGoldenTests`).
            var wire = profile
            wire.original = nil
            #expect(manager.installed[profile.id] == wire, "manager revision", sourceLocation: sourceLocation)
            #expect(manager.installed[profile.id]?.original == nil, "no original reaches the manager", sourceLocation: sourceLocation)
            #expect(await (try? composition.load(profile)) != nil, "keys load", sourceLocation: sourceLocation)
        }
        #expect(keychain.count == items, "no orphaned items", sourceLocation: sourceLocation)
    }

    internal func restoreTwice(_ repository: MobileProfileRepository? = nil) async -> MobileProfileRepository.Restoration {
        let first = repository ?? launch()
        _ = await first.restore(manager: manager.adapter)
        return await launch().restore(manager: manager.adapter)
    }
}

internal func fixture(_ name: String) throws -> ParsedConfiguration {
    let root = URL(filePath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
        .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
    var bytes = try Array(Data(contentsOf: root.appendingPathComponent("Tests/Fixtures/conf/single-peer-full-tunnel.conf")))
    defer { _ = bytes.withUnsafeMutableBytes { $0.initializeMemory(as: UInt8.self, repeating: 0) } }
    var parsed = try parseWgQuick(&bytes, name: name)
    parsed.profile.protection.ipv6Policy = .blockOutside
    return parsed
}

internal typealias SavePoint = MobileProfileRepository.SavePoint

/// What a new tunnel passes; an edit that replaces the keys also retires the old ones.
internal let firstSavePoints: [SavePoint] = [.intentWritten, .keysStored, .documentSaved, .installed, .committed]

/// Runs `operation` in a process that ends at `point`. An operation that never gets there would prove nothing, so that fails.
@MainActor
internal func terminate(
    _ rig: Rig, at point: SavePoint, sourceLocation: SourceLocation = #_sourceLocation,
    _ operation: (MobileProfileRepository) async throws -> Void,
) async {
    var reached = false
    let doomed = rig.launch { if $0 == point { reached = true; throw MobileProfileRepository.SimulatedTermination() } }
    try? await operation(doomed)
    #expect(reached, "\(point) was never reached", sourceLocation: sourceLocation)
}

internal func isReady(
    _ restoration: MobileProfileRepository.Restoration,
) -> (profiles: [TunnelProfile], pending: MobileProfileRepository.Pending)? {
    if case let .ready(profiles, _, pending, _) = restoration { return (profiles, pending) }
    return nil
}
