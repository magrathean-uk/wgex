// SPDX-License-Identifier: MIT
import Foundation
import Synchronization
import Testing
import WGEXAppComposition
import WGEXCore
import WGEXProfileStore

/// iOS Keychain items outlive the app. WGEX removes its own leftovers on the first launch after an install, only when the
/// store proves none is live, and flags a tunnel whose key item is gone.
@MainActor
private struct LeftoverKeyTests {
    private let root = FileManager.default.temporaryDirectory.appendingPathComponent("wgex-leftover-\(UUID().uuidString)")
    private let keychain = FakeSecrets()
    private let manager = MobileProfileRepository.Manager(install: { _ in }, remove: { _ in })

    private func repository(crash: ((MobileProfileRepository.SavePoint) throws -> Void)? = nil) -> MobileProfileRepository {
        MobileProfileRepository(container: root, store: ProfileStore(container: root), keychain: keychain, crashPoint: crash)
    }

    private func save(via repository: MobileProfileRepository) async throws -> TunnelProfile {
        let source = URL(filePath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("Tests/Fixtures/conf/single-peer-full-tunnel.conf")
        var bytes = try Array(Data(contentsOf: source))
        defer { _ = bytes.withUnsafeMutableBytes { $0.initializeMemory(as: UInt8.self, repeating: 0) } }
        var parsed = try parseWgQuick(&bytes, name: "Leftover")
        parsed.profile.protection.ipv6Policy = .blockOutside
        return try await repository.save(parsed.profile, secrets: parsed.secrets, previous: nil, manager: manager)
    }

    private struct WipeRefused: Error {}

    private func clean(
        _ repository: MobileProfileRepository,
        protectedData: Bool = true,
        failing: Bool = false,
    ) async -> (MobileProfileRepository.LeftoverKeyCleanup, Int) {
        let wiped = Mutex(0)
        let result = await repository.removeLeftoverKeys(protectedDataAvailable: protectedData) {
            wiped.withLock { $0 += 1 }
            if failing { throw WipeRefused() }
        }
        return (result, wiped.withLock { $0 })
    }

    @Test
    func `an empty store on the first launch removes the leftover items`() async {
        defer { try? FileManager.default.removeItem(at: root) }
        let (result, wipes) = await clean(repository())
        #expect(result == .removed && wipes == 1)
    }

    @Test
    func `a live tunnel, an unfinished save or locked protected data never lets the items go`() async throws {
        defer { try? FileManager.default.removeItem(at: root) }
        let (locked, lockedWipes) = await clean(repository(), protectedData: false)
        #expect(locked == .undecided && lockedWipes == 0)
        // An intention journalled before the document exists: nothing is stored yet, but the items are about to be live.
        await #expect(throws: MobileProfileRepository.SimulatedTermination.self) {
            try await save(via: repository(crash: { if $0 == .intentWritten { throw MobileProfileRepository.SimulatedTermination() } }))
        }
        let (pending, pendingWipes) = await clean(repository())
        #expect(pending == .notEmpty && pendingWipes == 0)
        _ = await repository().restore(manager: manager)
        _ = try await save(via: repository())
        let (live, liveWipes) = await clean(repository())
        #expect(live == .notEmpty && liveWipes == 0, "\(live)")
        #expect(keychain.count > 0)
    }

    @Test
    func `a store that cannot be read decides nothing, and nothing is deleted`() async throws {
        defer { try? FileManager.default.removeItem(at: root) }
        let saved = try await save(via: repository())
        let items = keychain.count
        // The store cannot be listed (locked or damaged): it must not be taken for an empty one.
        let profiles = root.appendingPathComponent("profiles", isDirectory: true)
        try FileManager.default.setAttributes([.posixPermissions: 0], ofItemAtPath: profiles.path)
        defer { try? FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: profiles.path) }
        let (result, wipes) = await clean(repository())
        #expect(result == .undecided && wipes == 0 && keychain.count == items)
        // Readable again: the tunnel is there, so the items are kept for good.
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: profiles.path)
        let (later, laterWipes) = await clean(repository())
        #expect(later == .notEmpty && laterWipes == 0 && keychain.count == items)
        #expect(saved.name == "Leftover")
    }

    @Test
    func `a container that cannot be looked up restores as unavailable, not as empty, and nothing is cleaned up`() async throws {
        defer { try? FileManager.default.removeItem(at: root) }
        let saved = try await save(via: repository())
        let items = keychain.count
        try FileManager.default.setAttributes([.posixPermissions: 0], ofItemAtPath: root.path)
        defer { try? FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: root.path) }
        let denied = await repository().restore(manager: manager, protectedDataAvailable: true)
        guard case .unavailable = denied else {
            Issue.record("expected unavailable, got \(denied)"); return
        }
        let (result, wipes) = await clean(repository())
        #expect(result == .undecided && wipes == 0 && keychain.count == items)
        // Looked up again: the tunnel and its items are as they were.
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: root.path)
        guard case let .ready(profiles, unreadable, _, _) = await repository().restore(manager: manager) else {
            Issue.record("expected ready"); return
        }
        #expect(profiles == [saved] && unreadable.isEmpty && keychain.count == items)
    }

    @Test
    func `a document that cannot be read keeps every item`() async throws {
        defer { try? FileManager.default.removeItem(at: root) }
        let saved = try await save(via: repository())
        let items = keychain.count
        try Data("not a profile".utf8).write(to: root.appendingPathComponent("profiles/\(saved.id.uuidString).json"))
        let reader = repository()
        _ = await reader.restore(manager: manager)
        let (result, wipes) = await clean(reader)
        #expect(result == .notEmpty && wipes == 0 && keychain.count == items)
    }

    @Test
    func `a wipe that fails deletes nothing it was not asked to and is tried again`() async {
        defer { try? FileManager.default.removeItem(at: root) }
        let (failed, attempts) = await clean(repository(), failing: true)
        #expect(failed == .undecided && attempts == 1)
        // Undecided leaves the caller's marker unset, so the next launch asks again and this time it goes through.
        let (retried, retries) = await clean(repository())
        #expect(retried == .removed && retries == 1)
    }

    @Test
    func `a tunnel whose private key item is gone is flagged and one with its key is not`() async throws {
        defer { try? FileManager.default.removeItem(at: root) }
        let saved = try await save(via: repository())
        let first = await repository().restore(manager: manager)
        guard case let .ready(_, _, _, keyMissing) = first else {
            Issue.record("the store should be readable: \(first)")
            return
        }
        #expect(keyMissing.isEmpty)
        guard case let .keychain(reference) = saved.secrets.privateKey else {
            Issue.record("the key should be a Keychain item: \(saved.secrets.privateKey)")
            return
        }
        try await keychain.delete(persistentReference: reference)
        guard case let .ready(profiles, _, _, missing) = await repository().restore(manager: manager) else {
            Issue.record("the store should be readable")
            return
        }
        #expect(missing == [saved.id] && profiles.map(\.id) == [saved.id])
    }
}
