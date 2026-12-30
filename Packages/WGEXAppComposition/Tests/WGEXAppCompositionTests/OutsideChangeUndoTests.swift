// SPDX-License-Identifier: MIT
import Foundation
import Testing
import WGEXAppComposition
import WGEXCore
import WGEXProfileStore

/// The system's VPN configurations: one marker per tunnel, so that a test sees every write.
@MainActor
private final class Configurations {
    var held: [UUID: String] = [:]
    /// What the next install meets: someone else's change, and the error it ends with.
    var next: (change: (inout [UUID: String]) -> Void, error: TunnelError)?

    var adapter: MobileProfileRepository.Manager {
        .init(
            install: { profile in
                if let next = self.next {
                    self.next = nil
                    next.change(&self.held)
                    throw next.error
                }
                self.held[profile.id] = profile.name
            },
            remove: { self.held[$0] = nil },
        )
    }
}

/// An edit whose save met a configuration that someone else had changed or deleted. The edit is undone in the app; the system stays
/// as they left it.
@MainActor
private struct OutsideChangeUndoTests {
    private let root = FileManager.default.temporaryDirectory.appendingPathComponent("wgex-outside-\(UUID().uuidString)")
    private let keychain = FakeSecrets()
    private let configurations = Configurations()

    private func repository() -> MobileProfileRepository {
        MobileProfileRepository(container: root, store: ProfileStore(container: root), keychain: keychain)
    }

    private func create() async throws -> TunnelProfile {
        let source = URL(filePath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("Tests/Fixtures/conf/single-peer-full-tunnel.conf")
        var bytes = try Array(Data(contentsOf: source))
        var parsed = try parseWgQuick(&bytes, name: "Saved")
        parsed.profile.protection.ipv6Policy = .blockOutside
        return try await repository().save(parsed.profile, secrets: parsed.secrets, previous: nil, manager: configurations.adapter)
    }

    private func edit(_ previous: TunnelProfile) async throws {
        var edited = previous
        edited.name = "Edited"
        _ = try await repository().saveKeepingKeys(edited, previous: previous, manager: configurations.adapter)
    }

    /// Whatever the undo left behind would be repeated by the next launch.
    private func expect(_ saved: TunnelProfile, configurations expected: [UUID: String]) async throws {
        #expect(configurations.held == expected)
        guard case let .ready(profiles, _, pending, _) = await repository().restore(manager: configurations.adapter) else {
            Issue.record("not ready"); return
        }
        #expect(profiles == [saved] && pending.isEmpty)
        #expect(configurations.held == expected && keychain.count == 2)
    }

    @Test
    func `a configuration deleted meanwhile is not created again by the undo`() async throws {
        defer { try? FileManager.default.removeItem(at: root) }
        let saved = try await create()
        configurations.next = ({ $0 = [:] }, .profileNotFound(saved.id))
        await #expect(throws: TunnelError.profileNotFound(saved.id)) { try await edit(saved) }
        try await expect(saved, configurations: [:])
    }

    @Test
    func `a configuration changed meanwhile is not replaced by the undo`() async throws {
        defer { try? FileManager.default.removeItem(at: root) }
        let saved = try await create()
        configurations.next = ({ $0[saved.id] = "Theirs" }, .revisionConflict)
        await #expect(throws: TunnelError.revisionConflict) { try await edit(saved) }
        try await expect(saved, configurations: [saved.id: "Theirs"])
    }

    /// The undo cannot write the document, as when the process ends before it does. The next launch finishes it from the journal.
    @Test(arguments: [true, false])
    func `an undo left to the next launch does not touch their configuration either`(deleted: Bool) async throws {
        defer { try? FileManager.default.removeItem(at: root) }
        let saved = try await create()
        let documents = root.appendingPathComponent("profiles").path
        let theirs = deleted ? [:] : [saved.id: "Theirs"]
        let error = deleted ? TunnelError.profileNotFound(saved.id) : .revisionConflict
        configurations.next = ({
            $0 = theirs
            try? FileManager.default.setAttributes([.posixPermissions: 0o500], ofItemAtPath: documents)
        }, error)
        await #expect(throws: error) { try await edit(saved) }
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: documents)
        // The undo did fail: the edit is still the stored document.
        #expect(try await ProfileStore(container: root).load(saved.id).name == "Edited")
        try await expect(saved, configurations: theirs)
    }

    /// A journal written before `leavesManager` existed has no such key.
    @Test
    func `a journal without the newer field is still finished`() async throws {
        defer { try? FileManager.default.removeItem(at: root) }
        let saved = try await create()
        let documents = root.appendingPathComponent("profiles").path
        configurations.next = ({
            $0[saved.id] = "Edited"
            try? FileManager.default.setAttributes([.posixPermissions: 0o500], ofItemAtPath: documents)
        }, .backendUnavailable)
        await #expect(throws: TunnelError.backendUnavailable) { try await edit(saved) }
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: documents)
        let journal = try Data(contentsOf: root.appendingPathComponent("mobile-profile-transactions.json"))
        #expect(!String(decoding: journal, as: UTF8.self).contains("leavesManager"))
        #expect(configurations.held == [saved.id: "Edited"])
        _ = await repository().restore(manager: configurations.adapter)
        try await expect(saved, configurations: [saved.id: "Saved"])
    }

    @Test
    func `any other failure still puts the previous version back`() async throws {
        defer { try? FileManager.default.removeItem(at: root) }
        let saved = try await create()
        configurations.next = ({ $0[saved.id] = "Edited" }, .backendUnavailable)
        await #expect(throws: TunnelError.backendUnavailable) { try await edit(saved) }
        try await expect(saved, configurations: [saved.id: "Saved"])
    }
}
