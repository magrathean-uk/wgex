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
    internal var admitsIncomplete = false // Stores read unfinished tunnels, as the app's do.

    deinit { try? FileManager.default.removeItem(at: root) }

    /// A fresh process on the same persisted stores.
    internal func launch(crash: ((MobileProfileRepository.SavePoint) throws -> Void)? = nil) -> MobileProfileRepository {
        MobileProfileRepository(
            container: root, store: ProfileStore(container: root, admitsIncomplete: admitsIncomplete), keychain: keychain,
            crashPoint: crash,
        )
    }

    internal func stored() async throws -> [TunnelProfile] {
        try await ProfileStore(container: root, admitsIncomplete: admitsIncomplete).list()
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

private let points: [MobileProfileRepository.SavePoint] = [.intentWritten, .keysStored, .documentSaved, .installed, .committed, .retired]

internal func terminate(at point: MobileProfileRepository.SavePoint) -> (MobileProfileRepository.SavePoint) throws -> Void {
    { if $0 == point { throw MobileProfileRepository.SimulatedTermination() } }
}

internal func isReady(
    _ restoration: MobileProfileRepository
        .Restoration,
) -> (profiles: [TunnelProfile], pending: MobileProfileRepository.Pending)? {
    if case let .ready(profiles, _, pending, _) = restoration { return (profiles, pending) }
    return nil
}

@MainActor
@Suite(.timeLimit(.minutes(1)))
private struct MobileProfileRepositoryTests {
    // MARK: Termination after each durable step

    @Test(arguments: points)
    func `terminated edit of existing profile reconciles to one complete revision`(
        _ point: MobileProfileRepository
            .SavePoint,
    ) async throws {
        let rig = Rig()
        let unrelated = try await rig.create("Unrelated")
        let previous = try await rig.create("Edited")
        #expect(rig.keychain.count == 4)
        _ = try? await rig.save("Edited again", previous: previous, via: rig.launch(crash: terminate(at: point)))
        // Fresh composition on the same stores, twice: idempotent.
        let ready = try #require(await isReady(rig.restoreTwice()))
        #expect(ready.pending.isEmpty)
        let survivor = try #require(ready.profiles.first { $0.id == previous.id })
        let forward = ![.intentWritten, .keysStored].contains(point)
        #expect(survivor.name == (forward ? "Edited again" : "Edited"))
        #expect(forward || survivor == previous)
        #expect(ready.profiles.contains(unrelated))
        try await rig.expectAgreement(items: 4)
        // A third launch changes nothing.
        let again = try #require(await isReady(rig.launch().restore(manager: rig.manager.adapter)))
        #expect(again.profiles == ready.profiles)
        try await rig.expectAgreement(items: 4)
    }

    @Test(arguments: points)
    func `terminated first save leaves a complete profile or none`(_ point: MobileProfileRepository.SavePoint) async throws {
        let rig = Rig()
        let unrelated = try await rig.create("Unrelated")
        let parsed = try fixture("Fresh")
        _ = try? await rig.launch(crash: terminate(at: point)).save(
            parsed.profile, secrets: parsed.secrets, previous: nil, manager: rig.manager.adapter,
        )
        let ready = try #require(await isReady(rig.restoreTwice()))
        #expect(ready.pending.isEmpty)
        let forward = ![.intentWritten, .keysStored].contains(point)
        #expect(ready.profiles.contains { $0.id == parsed.profile.id } == forward)
        #expect(ready.profiles.contains(unrelated))
        try await rig.expectAgreement(items: forward ? 4 : 2)
    }

    @Test(arguments: [MobileProfileRepository.SavePoint.intentWritten, .documentSaved, .installed])
    func `terminated on-demand-only edit keeps the keys and agrees with the manager`(
        _ point: MobileProfileRepository
            .SavePoint,
    ) async throws {
        let rig = Rig()
        let previous = try await rig.create()
        let doomed = rig.launch(crash: terminate(at: point))
        var edited = previous
        edited.onDemand = .cellularOnly
        _ = try? await doomed.saveKeepingKeys(edited, previous: previous, manager: rig.manager.adapter)
        let ready = try #require(await isReady(rig.restoreTwice()))
        #expect(ready.pending.isEmpty)
        let survivor = try #require(ready.profiles.first)
        #expect((survivor == edited) == (point != .intentWritten))
        #expect(survivor == previous || survivor == edited)
        try await rig.expectAgreement(items: 2)
        // Stored references never changed identity.
        #expect(survivor.secrets == previous.secrets)
    }

    @Test
    func `on-demand-only edit writes no items and is undone when the install fails`() async throws {
        let rig = Rig()
        let previous = try await rig.create()
        rig.manager.failInstall = true
        await #expect(throws: TunnelError.backendUnavailable) { _ = try await rig.onDemandEdit(previous) }
        rig.manager.failInstall = false
        #expect(try await rig.stored() == [previous])
        let ready = try #require(await isReady(rig.restoreTwice()))
        #expect(ready.pending.isEmpty)
        try await rig.expectAgreement(items: 2)
        let edited = try await rig.onDemandEdit(previous)
        #expect(edited.secrets == previous.secrets)
        try await rig.expectAgreement(items: 2)
    }

    @Test
    func `termination while deleting finishes the deletion and spares other profiles`() async throws {
        let rig = Rig()
        let kept = try await rig.create("Kept")
        let doomed = try await rig.create("Doomed")
        _ = try? await rig.launch(crash: terminate(at: .deletionIntentWritten)).delete(doomed, manager: rig.manager.adapter)
        #expect(rig.keychain.count == 4)
        let ready = try #require(await isReady(rig.restoreTwice()))
        #expect(ready.profiles == [kept])
        try await rig.expectAgreement(items: 2)
    }

    // MARK: Failure paths

    @Test
    func `duplicate edits keep exactly one revision and no extra items`() async throws {
        let rig = Rig()
        let first = try await rig.create()
        let repository = rig.launch()
        let second = try await rig.save("Second", previous: first, via: repository)
        let third = try await rig.save("Third", previous: second, via: repository)
        #expect(Set([first.secrets.privateKey, second.secrets.privateKey, third.secrets.privateKey]).count == 3)
        try await rig.expectAgreement(items: 2)
        #expect(try await rig.stored() == [third])
        // A stale caller holding the first revision is refused instead of overwriting the newer one.
        await #expect(throws: MobileProfileRepository.Failure.revisionChanged) {
            _ = try await rig.save("Stale", previous: first, via: repository)
        }
        try await rig.expectAgreement(items: 2)
        #expect(try await rig.stored() == [third])
    }

    @Test
    func `cancelled install restores the previous revision and manager`() async throws {
        let rig = Rig()
        let previous = try await rig.create()
        rig.manager.cancelInstall = true
        await #expect(throws: CancellationError.self) { _ = try await rig.save("Cancelled", previous: previous) }
        rig.manager.cancelInstall = false
        #expect(try await rig.stored() == [previous])
        try await rig.expectAgreement(items: 2)
        #expect(try #require(await isReady(rig.launch().restore(manager: rig.manager.adapter))).pending.isEmpty)
    }

    @Test
    func `failed install of a new profile leaves no document, key or manager`() async throws {
        let rig = Rig()
        let kept = try await rig.create("Kept")
        rig.manager.failInstall = true
        rig.manager.leaveManagerOnFailure = true
        await #expect(throws: TunnelError.backendUnavailable) { _ = try await rig.create("New") }
        rig.manager.failInstall = false
        #expect(try await rig.stored() == [kept])
        try await rig.expectAgreement(items: 2)
    }

    @Test
    func `failed manager rollback stays pending and the next launch reinstalls the previous revision`() async throws {
        let rig = Rig()
        let previous = try await rig.create()
        rig.manager.failInstall = true
        rig.manager.leaveManagerOnFailure = true
        await #expect(throws: TunnelError.backendUnavailable) { _ = try await rig.save("Edited", previous: previous) }
        #expect(try await rig.stored() == [previous])
        #expect(rig.manager.installed[previous.id]?.name == previous.name) // reinstall of the previous revision failed too
        let stillFailing = try #require(await isReady(rig.launch().restore(manager: rig.manager.adapter)))
        #expect(stillFailing.pending.saves == [previous.id])
        rig.manager.failInstall = false
        let ready = try #require(await isReady(rig.restoreTwice()))
        #expect(ready.pending.isEmpty)
        try await rig.expectAgreement(items: 2)
    }

    @Test
    func `failed key storage leaves the old revision and no new items`() async throws {
        let rig = Rig()
        let previous = try await rig.create()
        rig.keychain.inner.refuseStore(afterSuccessfulStores: 1)
        await #expect(throws: SecretStoreError.locked) { _ = try await rig.save("Edited", previous: previous) }
        #expect(try await rig.stored() == [previous])
        try await rig.expectAgreement(items: 2)
    }

    @Test
    func `failed retirement is retried after access returns`() async throws {
        let rig = Rig()
        let previous = try await rig.create()
        rig.keychain.setRefuseDeletes(true)
        let saved = try await rig.save("Edited", previous: previous)
        #expect(rig.keychain.count == 4) // old items linger, journalled
        let stillLocked = try #require(await isReady(rig.launch().restore(manager: rig.manager.adapter)))
        #expect(stillLocked.pending.retiringItems == 2)
        #expect(stillLocked.profiles == [saved])
        rig.keychain.setRefuseDeletes(false)
        let ready = try #require(await isReady(rig.restoreTwice()))
        #expect(ready.pending.isEmpty)
        try await rig.expectAgreement(items: 2)
    }

    @Test
    func `removing the active profile retries a refused manager removal and spares the others`() async throws {
        let rig = Rig()
        let kept = try await rig.create("Kept")
        let active = try await rig.create("Active")
        rig.manager.failRemove = true
        await #expect(throws: TunnelError.backendUnavailable) {
            try await rig.launch().delete(active, manager: rig.manager.adapter)
        }
        #expect(try await Set(rig.stored().map(\.id)) == [kept.id, active.id]) // nothing deleted behind the user's back
        let pending = try #require(await isReady(rig.launch().restore(manager: rig.manager.adapter)))
        #expect(pending.pending.deletions == [active.id])
        rig.manager.failRemove = false
        let ready = try #require(await isReady(rig.restoreTwice()))
        #expect(ready.profiles == [kept])
        #expect(ready.pending.isEmpty)
        try await rig.expectAgreement(items: 2)
    }

    @Test
    func `deleting with refused keychain deletion keeps the document for retry`() async throws {
        let rig = Rig()
        let doomed = try await rig.create()
        rig.keychain.setRefuseDeletes(true)
        await #expect(throws: SecretStoreError.locked) {
            try await rig.launch().delete(doomed, manager: rig.manager.adapter)
        }
        #expect(try await rig.stored() == [doomed])
        rig.keychain.setRefuseDeletes(false)
        let ready = try #require(await isReady(rig.restoreTwice()))
        #expect(ready.profiles.isEmpty)
        try await rig.expectAgreement(items: 0)
    }

    @Test
    func `a newer revision is never overwritten and its items are never deleted`() async throws {
        let rig = Rig()
        let previous = try await rig.create()
        _ = try? await rig.save("Edited", previous: previous, via: rig.launch(crash: terminate(at: .documentSaved)))
        // Another writer moved the document on, keeping the interrupted save's items.
        var newer = try #require(try await rig.stored().first)
        newer.name = "Newer"
        try await ProfileStore(container: rig.root).save(newer)
        let ready = try #require(await isReady(rig.restoreTwice()))
        #expect(ready.profiles == [newer])
        _ = try await ProfileComposition(strategy: .persistentReferences(rig.keychain)).load(newer)
        #expect(rig.keychain.count == 4) // the old revision's items are retired only on commit, never by a rollback
    }

    // MARK: Unavailable, never empty

    @Test
    func `a locked keychain at launch reports unavailable and deletes nothing`() async throws {
        let rig = Rig()
        let previous = try await rig.create()
        _ = try? await rig.save("Edited", previous: previous, via: rig.launch(crash: terminate(at: .keysStored)))
        rig.keychain.setLocked(true)
        let locked = await rig.launch().restore(manager: rig.manager.adapter)
        guard case .unavailable(.keychainUnavailable) = locked else {
            Issue.record("expected unavailable, got \(locked)"); return
        }
        #expect(rig.keychain.count == 4)
        #expect(try await rig.stored() == [previous])
        rig.keychain.setLocked(false)
        let ready = try #require(await isReady(rig.restoreTwice()))
        #expect(ready.profiles == [previous])
        try await rig.expectAgreement(items: 2)
    }

    @Test
    func `an unreadable journal or document store is unavailable and untouched`() async throws {
        let rig = Rig()
        let profile = try await rig.create()
        let journal = rig.root.appendingPathComponent("mobile-profile-transactions.json")
        try Data("not json".utf8).write(to: journal)
        guard case .unavailable(.journalUnreadable) = await rig.launch().restore(manager: rig.manager.adapter) else {
            Issue.record("journal"); return
        }
        #expect(try String(contentsOf: journal, encoding: .utf8) == "not json")
        try FileManager.default.removeItem(at: journal)
        // Every stored document unreadable: the empty result is not trusted.
        let document = rig.root.appendingPathComponent("profiles/\(profile.id.uuidString).json")
        let original = try Data(contentsOf: document)
        try Data("garbage".utf8).write(to: document)
        guard case .unavailable(.profilesUnreadable) = await rig.launch().restore(manager: rig.manager.adapter) else {
            Issue.record("documents"); return
        }
        try original.write(to: document)
        let ready = try #require(await isReady(rig.launch().restore(manager: rig.manager.adapter)))
        #expect(ready.profiles == [profile])
        #expect(rig.keychain.count == 2)
    }
}

private extension MobileProfileRepositoryTests {
    @Test
    func `a failed install journals the manager as out of date before the undo touches anything`() async throws {
        let rig = Rig()
        let previous = try await rig.create()
        rig.manager.failInstall = true
        rig.manager.leaveManagerOnFailure = true
        let journal = rig.root.appendingPathComponent("mobile-profile-transactions.json")
        var atUndo: [Bool] = []
        rig.manager.onInstall = {
            // The third install (after create and the failing edit) is the undo reinstalling the previous revision; a crash here must still
            // repair the manager.
            guard rig.manager.installs == 3, let data = try? Data(contentsOf: journal),
                  let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                  let saves = object["pendingSaves"] as? [[String: Any]] else { return }
            atUndo = saves.compactMap { $0["managerPending"] as? Bool }
        }
        await #expect(throws: TunnelError.backendUnavailable) { _ = try await rig.save("Edited", previous: previous) }
        #expect(atUndo == [true])
    }

    @Test
    func `unreadable documents stay unavailable on every restore, not only the first`() async throws {
        let rig = Rig()
        let profile = try await rig.create()
        let document = rig.root.appendingPathComponent("profiles/\(profile.id.uuidString).json")
        let original = try Data(contentsOf: document)
        try Data("garbage".utf8).write(to: document)
        let repository = rig.launch()
        for _ in 0 ..< 3 {
            guard case .unavailable(.profilesUnreadable) = await repository.restore(manager: rig.manager.adapter) else {
                Issue.record("a later restore reported the list as ready"); return
            }
        }
        try original.write(to: document)
        let ready = try #require(await isReady(repository.restore(manager: rig.manager.adapter)))
        #expect(ready.profiles == [profile])
    }

    @Test(arguments: [false, true])
    func `a tunnel whose failed edit could not be undone is deleted without installing it again`(crash: Bool) async throws {
        let rig = Rig()
        let previous = try await rig.create()
        rig.manager.failInstall = true
        await #expect(throws: TunnelError.backendUnavailable) { _ = try await rig.save("Edited", previous: previous) }
        let journal = try Data(contentsOf: rig.root.appendingPathComponent("mobile-profile-transactions.json"))
        let entries = try #require(JSONSerialization.jsonObject(with: journal) as? [String: Any])
        let saves = try #require(entries["pendingSaves"] as? [[String: Any]])
        #expect(saves.compactMap { $0["profileID"] as? String } == [previous.id.uuidString], "the failed edit stays journalled")
        let installs = rig.manager.installs
        if crash {
            _ = try? await rig.launch(crash: terminate(at: .deletionIntentWritten)).delete(previous, manager: rig.manager.adapter)
        } else {
            try await rig.launch().delete(previous, manager: rig.manager.adapter)
        }
        let ready = try #require(await isReady(rig.restoreTwice()))
        #expect(ready.profiles.isEmpty && ready.pending.isEmpty)
        #expect(rig.manager.installs == installs)
        try await rig.expectAgreement(items: 0)
    }

    @Test
    func `an unreadable document is named on an unlocked device, and can be deleted with everything stored for it`() async throws {
        let rig = Rig()
        let profile = try await rig.create()
        let document = rig.root.appendingPathComponent("profiles/\(profile.id.uuidString).json")
        try Data("garbage".utf8).write(to: document)
        let repository = rig.launch()
        guard case let .ready(profiles, unreadable, _, _) = await repository.restore(
            manager: rig.manager.adapter, protectedDataAvailable: true,
        ) else { Issue.record("an unlocked device is not locked"); return }
        #expect(profiles.isEmpty && unreadable == [profile.id])
        #expect(FileManager.default.fileExists(atPath: document.path) && rig.keychain.count == 2)
        rig.manager.failRemove = true
        await #expect(throws: TunnelError.backendUnavailable) {
            try await repository.deleteUnreadable(profile.id, manager: rig.manager.adapter) { _ in Issue.record("too early") }
        }
        #expect(FileManager.default.fileExists(atPath: document.path))
        rig.manager.failRemove = false
        try await repository.deleteUnreadable(profile.id, manager: rig.manager.adapter) { id in
            #expect(id == profile.id)
            try await rig.keychain.inner.removeAll()
        }
        try await rig.expectAgreement(items: 0)
        #expect(!FileManager.default.fileExists(atPath: document.path))
    }

    @Test
    func `retirement never deletes an item a stored document still references`() async throws {
        let rig = Rig()
        let profile = try await rig.create()
        guard case let .keychain(reference) = profile.secrets.privateKey else { Issue.record("no reference"); return }
        let journal = rig.root.appendingPathComponent("mobile-profile-transactions.json")
        try Data(#"{"retiring":["\#(reference.base64EncodedString())"]}"#.utf8).write(to: journal)
        let ready = try #require(await isReady(rig.restoreTwice()))
        #expect(ready.pending.isEmpty)
        try await rig.expectAgreement(items: 2)
    }
}

@MainActor
extension MobileProfileRepositoryTests {
    /// Near the parse limit, escape-heavy hook text doubles in size when encoded; the original is dropped so the document stays readable.
    @Test
    private func `an original that would take the document over the store's bound is not kept, and the tunnel stays loadable`(
    ) async throws {
        let rig = Rig()
        let parsed = try fixture("Heavy")
        var profile = parsed.profile
        let quotes = String(repeating: "\"", count: OriginalText.maximumStoredBytes - 128)
        profile.hooks = [HookLine(phase: .postUp, text: quotes, classification: HookClassification(category: .notConvertible))]
        let header = "[Interface]\nPrivateKey = \(profile.secrets.privateKey.placeholder)\n# "
        profile.original = OriginalText(text: header + quotes, sha256OfOriginal: Data())
        let saved = try await rig.launch().save(profile, secrets: parsed.secrets, previous: nil, manager: rig.manager.adapter)
        #expect(saved.original == nil && saved.hooks == profile.hooks)
        #expect(try await rig.stored() == [saved], "listed, not quarantined")
        try await rig.expectAgreement(items: 1 + saved.secrets.presharedKeys.count)
        // The same file without the escape-heavy hook keeps its original.
        let ordinary = try await rig.save("Ordinary")
        #expect(ordinary.original != nil)
    }
}
