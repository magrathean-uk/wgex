// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import Testing
    import WGEXCore
    import WGEXProfileStore
    import WGEXTesting
    import WGEXUI

    /// The only part of the journal these tests read: the identities a pending save wrote.
    private struct JournalNames: Decodable {
        let pendingSaves: [PendingNames]
    }

    private struct PendingNames: Decodable {
        let newSecrets: [SecretID]
    }

    /// Issue #6: the purge promise of "Also remove tunnels and settings". `removeAll()` deletes the keys of every tunnel the
    /// store lists or the journal names, then the whole container, and nothing outside it. A retry finishes the job.
    @MainActor
    @Suite("R06 removeAll", .timeLimit(.minutes(2)))
    private struct MacProfileRemoveAllTests {
        private final class Keys: SecretStore, @unchecked Sendable {
            let base = InMemorySecretStore()
            var deleteError: SecretStoreError?
            func store(_ secret: consuming SecretBytes, for id: SecretID) async throws(SecretStoreError) {
                try await base.store(secret, for: id)
            }

            func load(_ id: SecretID) async throws(SecretStoreError) -> SecretBytes {
                try await base.load(id)
            }

            func delete(_ id: SecretID) async throws(SecretStoreError) {
                if let deleteError { throw deleteError }
                try await base.delete(id)
            }

            func replace(_ id: SecretID, with secret: consuming SecretBytes) async throws(SecretStoreError) {
                try await base.replace(id, with: secret)
            }

            func exists(_ id: SecretID) async throws(SecretStoreError) -> Bool {
                try await base.exists(id)
            }
        }

        private struct Rig {
            /// The container sits inside `parent`, which also holds a file that is not the app's.
            let parent = MacWorkflowTests.scratch()
            let secrets = Keys()
            var container: URL {
                parent.appendingPathComponent("container", isDirectory: true)
            }

            var journal: URL {
                container.appendingPathComponent("mac-profile-transactions.json")
            }

            func repository(crashAt: MacProfileRepository.SavePoint? = nil) -> MacProfileRepository {
                MacProfileRepository(
                    container: container, store: ProfileStore(container: container, admitsIncomplete: true), secrets: secrets,
                    crashPoint: { point in
                        if point == crashAt { throw MacProfileRepository.SimulatedTermination() }
                    },
                )
            }

            func accounts(_ profile: TunnelProfile) -> Set<SecretID> {
                var result: Set<SecretID> = []
                if case let .daemonStore(id) = profile.secrets.privateKey {
                    result.insert(SecretID(profileID: profile.id, kind: .privateKey, id: id))
                }
                for case let .daemonStore(id) in profile.secrets.presharedKeys.values {
                    result.insert(SecretID(profileID: profile.id, kind: .presharedKey, id: id))
                }
                return result
            }

            func exist(_ ids: Set<SecretID>) async throws -> [Bool] {
                var result: [Bool] = []
                for id in ids.sorted(by: { $0.account < $1.account }) {
                    try await result.append(secrets.base.exists(id))
                }
                return result
            }

            func saveComplete() async throws -> TunnelProfile {
                let parsed = try EditorFixtures.parsed("multi-peer-split")
                return try await repository().save(parsed.profile, secrets: parsed.secrets, previous: nil)
            }

            func saveDraft() async throws -> TunnelProfile {
                let parsed = try EditorFixtures.parsed()
                var empty = parsed.profile
                empty.interface.addresses = []
                empty.peers = []
                empty.secrets.presharedKeys = [:]
                let draft = try await repository().save(empty, secrets: parsed.secrets, previous: nil)
                #expect(!draft.isComplete)
                return draft
            }
        }

        @Test func `a saved tunnel and a draft lose their keys and the container goes`() async throws {
            let rig = Rig()
            defer { try? FileManager.default.removeItem(at: rig.parent) }
            let saved = try await rig.saveComplete(), draft = try await rig.saveDraft()
            let ids = rig.accounts(saved).union(rig.accounts(draft))
            #expect(rig.accounts(saved).count == 2 && rig.accounts(draft).count == 1)
            #expect(try await rig.exist(ids).allSatisfy(\.self))
            try await rig.repository().removeAll()
            #expect(try await rig.exist(ids).allSatisfy { !$0 })
            #expect(!FileManager.default.fileExists(atPath: rig.container.path))
        }

        @Test func `a key named only by a pending save is deleted`() async throws {
            let rig = Rig()
            defer { try? FileManager.default.removeItem(at: rig.parent) }
            let parsed = try EditorFixtures.parsed()
            await #expect(throws: MacProfileRepository.SimulatedTermination.self) {
                try await rig.repository(crashAt: .keyStored(0)).save(parsed.profile, secrets: parsed.secrets, previous: nil)
            }
            // The key is stored, but no document references it: only the journal knows its name.
            let pending = try rig.repository().pendingRepairs()
            #expect(pending == [parsed.profile.id])
            let named = try JSONDecoder().decode(JournalNames.self, from: Data(contentsOf: rig.journal))
            let orphan = try #require(named.pendingSaves.first?.newSecrets.first)
            #expect(try await rig.secrets.base.exists(orphan))
            try await rig.repository().removeAll()
            #expect(try await !rig.secrets.base.exists(orphan))
            #expect(!FileManager.default.fileExists(atPath: rig.container.path))
        }

        @Test func `a key named only by the retiring list is deleted`() async throws {
            let rig = Rig()
            defer { try? FileManager.default.removeItem(at: rig.parent) }
            let parsed = try EditorFixtures.parsed()
            let original = try await rig.repository().save(parsed.profile, secrets: parsed.secrets, previous: nil)
            let alternative = try EditorFixtures.parsed("server-two-peers")
            var replacement = original
            replacement.secrets.privateKey = alternative.profile.secrets.privateKey
            // The old key stays stored because its delete fails; the saved document now names the new one.
            rig.secrets.deleteError = .locked
            let saved = try await rig.repository().save(replacement, secrets: alternative.secrets, previous: original)
            let retiring = rig.accounts(original).subtracting(rig.accounts(saved))
            #expect(!retiring.isEmpty)
            #expect(try await rig.exist(retiring).allSatisfy(\.self))
            #expect(try String(contentsOf: rig.journal, encoding: .utf8).contains("retiring"))
            rig.secrets.deleteError = nil
            try await rig.repository().removeAll()
            #expect(try await rig.exist(retiring.union(rig.accounts(saved))).allSatisfy { !$0 })
        }

        @Test func `a retry after a failed key delete finishes the job and missing keys count as done`() async throws {
            let rig = Rig()
            defer { try? FileManager.default.removeItem(at: rig.parent) }
            let saved = try await rig.saveComplete()
            let ids = rig.accounts(saved).sorted { $0.account < $1.account }
            // One key is already gone: that is success, not a failure.
            try await rig.secrets.base.delete(ids[0])
            rig.secrets.deleteError = .locked
            await #expect(throws: SecretStoreError.locked) { try await rig.repository().removeAll() }
            #expect(FileManager.default.fileExists(atPath: rig.container.path), "a failed removal keeps what the retry needs")
            #expect(try await rig.secrets.base.exists(ids[1]))
            rig.secrets.deleteError = nil
            try await rig.repository().removeAll()
            #expect(try await rig.exist(Set(ids)).allSatisfy { !$0 })
            #expect(!FileManager.default.fileExists(atPath: rig.container.path))
            // A second run, with the container already gone, is success too.
            try await rig.repository().removeAll()
        }

        @Test func `a container that cannot be looked up is not taken for one that is already gone`() async throws {
            let rig = Rig()
            defer { try? FileManager.default.removeItem(at: rig.parent) }
            let ids = try await rig.accounts(rig.saveComplete())
            try FileManager.default.setAttributes([.posixPermissions: 0], ofItemAtPath: rig.parent.path)
            defer { try? FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: rig.parent.path) }
            await #expect(throws: (any Error).self) { try await rig.repository().removeAll() }
            #expect(try await rig.exist(ids).allSatisfy(\.self))
            try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: rig.parent.path)
            try await rig.repository().removeAll()
            #expect(try await rig.exist(ids).allSatisfy { !$0 })
            #expect(!FileManager.default.fileExists(atPath: rig.container.path))
        }

        @Test func `a file outside the container is left untouched`() async throws {
            let rig = Rig()
            defer { try? FileManager.default.removeItem(at: rig.parent) }
            _ = try await rig.saveComplete()
            let sibling = rig.parent.appendingPathComponent("unrelated.txt")
            try Data("not ours".utf8).write(to: sibling)
            try await rig.repository().removeAll()
            #expect(try Data(contentsOf: sibling) == Data("not ours".utf8))
            #expect(!FileManager.default.fileExists(atPath: rig.container.path))
        }
    }
#endif
