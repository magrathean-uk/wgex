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

    private func clean(
        _ repository: MobileProfileRepository,
        protectedData: Bool = true,
    ) async -> (MobileProfileRepository.LeftoverKeyCleanup, Int) {
        let wiped = Mutex(0)
        let result = await repository.removeLeftoverKeys(protectedDataAvailable: protectedData) { wiped.withLock { $0 += 1 } }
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
        _ = try? await save(via: repository(crash: { if $0 == .intentWritten { throw MobileProfileRepository.SimulatedTermination() } }))
        let (pending, pendingWipes) = await clean(repository())
        #expect(pending == .notEmpty && pendingWipes == 0)
        _ = await repository().restore(manager: manager)
        _ = try await save(via: repository())
        let (live, liveWipes) = await clean(repository())
        #expect(live == .notEmpty && liveWipes == 0, "\(live)")
        #expect(keychain.count > 0)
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
