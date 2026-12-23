// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import Testing
    import WGEXCore
    import WGEXProfileStore
    import WGEXUI

    /// A deletion that failed is replayed later only while the tunnel is still the one the person deleted.
    @MainActor
    @Suite("Mac deletion replay", .timeLimit(.minutes(1)))
    private struct MacDeletionReplayTests {
        private final class Daemon {
            var installed: Set<UUID> = []
            var failsRemoval = false
        }

        private struct Rig {
            let root = MacWorkflowTests.scratch()
            let secrets = InMemorySecretStore()
            let daemon = Daemon()
            let store: ProfileStore

            init() {
                store = ProfileStore(container: root)
            }

            func repository(crashAt: MacProfileRepository.SavePoint? = nil) -> MacProfileRepository {
                let daemon = daemon
                return MacProfileRepository(
                    container: root, store: store, secrets: secrets,
                    installProfile: { daemon.installed.insert($0.id) },
                    removeProfile: { id, _ in
                        if daemon.failsRemoval { throw TunnelError.timedOut }
                        daemon.installed.remove(id)
                    },
                    crashPoint: { point in
                        if point == crashAt { throw MacProfileRepository.SimulatedTermination() }
                    },
                )
            }

            func privateKey(_ profile: TunnelProfile) throws -> SecretID {
                guard case let .daemonStore(id) = profile.secrets.privateKey else { throw SecretStoreError.notFound }
                return SecretID(profileID: profile.id, kind: .privateKey, id: id)
            }

            func hasPrivateKey(_ profile: TunnelProfile) async throws -> Bool {
                try await secrets.exists(privateKey(profile))
            }
        }

        /// A saved tunnel whose deletion the daemon did not answer in time.
        private func failedDeletion(_ rig: Rig) async throws -> TunnelProfile {
            let parsed = try EditorFixtures.parsed()
            let saved = try await rig.repository().save(parsed.profile, secrets: parsed.secrets, previous: nil)
            rig.daemon.failsRemoval = true
            await #expect(throws: TunnelError.timedOut) { try await rig.repository().delete(saved) }
            rig.daemon.failsRemoval = false
            return saved
        }

        @Test(arguments: [true, false])
        func `a tunnel saved after its deletion failed is kept with its key`(edited: Bool) async throws {
            let rig = Rig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            let original = try await failedDeletion(rig)
            let parsed = try EditorFixtures.parsed()
            var kept = parsed.profile.importedCopy(id: original.id, macOptions: original.macOptions)
            if edited { kept.name = "Kept" }
            let saved = try await rig.repository().save(kept, secrets: parsed.secrets, previous: original)
            try await rig.repository().reconcile()
            #expect(try await rig.store.load(original.id) == saved)
            #expect(try await rig.hasPrivateKey(saved))
            #expect(rig.daemon.installed == [original.id])
        }

        /// The startup picker writes the document without a repository save, so the journal still holds the deletion.
        @Test func `a deletion is dropped when the stored tunnel is no longer the recorded one`() async throws {
            let rig = Rig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            var changed = try await failedDeletion(rig)
            changed.macOptions.autoConnectAtLogin = true
            try await rig.store.save(changed)
            for _ in 0 ..< 2 {
                try await rig.repository().reconcile()
                #expect(try await rig.store.load(changed.id) == changed)
                #expect(try await rig.hasPrivateKey(changed))
            }
            // Deleted again and failed again, it is the changed tunnel that is recorded, so the replay finishes.
            rig.daemon.failsRemoval = true
            await #expect(throws: TunnelError.timedOut) { try await rig.repository().delete(changed) }
            rig.daemon.failsRemoval = false
            try await rig.repository().reconcile()
            #expect(try await rig.store.list().isEmpty)
            #expect(try await !rig.hasPrivateKey(changed))
        }

        /// The keys go before the document. Ended between the two, a deletion leaves a tunnel that is still listed, and a startup
        /// choice made there writes its document without needing a key.
        @Test func `a deletion that already took the key is finished, whatever was written since`() async throws {
            let rig = Rig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            var changed = try await failedDeletion(rig)
            try await rig.secrets.delete(rig.privateKey(changed))
            changed.macOptions.autoConnectAtLogin = true
            try await rig.store.save(changed)
            try await rig.repository().reconcile()
            #expect(try await rig.store.list().isEmpty)
            #expect(rig.daemon.installed.isEmpty)
        }

        @Test func `a deletion whose document cannot be read is replayed once it can be`() async throws {
            let rig = Rig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            let deleted = try await failedDeletion(rig)
            let document = rig.root.appendingPathComponent("profiles/\(deleted.id.uuidString).json")
            let aside = rig.root.appendingPathComponent("aside.json")
            // A directory in the document's place exists but cannot be read as a file, whoever runs the test.
            try FileManager.default.moveItem(at: document, to: aside)
            try FileManager.default.createDirectory(at: document, withIntermediateDirectories: false)
            try await rig.repository().reconcile()
            #expect(try await rig.hasPrivateKey(deleted))
            #expect(rig.daemon.installed == [deleted.id])

            try FileManager.default.removeItem(at: document)
            try FileManager.default.moveItem(at: aside, to: document)
            #expect(try await rig.store.load(deleted.id) == deleted)
            try await rig.repository().reconcile()
            #expect(try await rig.store.list().isEmpty)
            #expect(try await !rig.hasPrivateKey(deleted))
            #expect(rig.daemon.installed.isEmpty)
        }

        @Test func `deleting a tunnel settles its unfinished save, which cannot register it again`() async throws {
            let rig = Rig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            let parsed = try EditorFixtures.parsed()
            let original = try await rig.repository().save(parsed.profile, secrets: parsed.secrets, previous: nil)
            var edit = original
            edit.name = "Edited"
            let again = try EditorFixtures.parsed()
            edit.secrets = again.profile.secrets
            await #expect(throws: MacProfileRepository.SimulatedTermination.self) {
                try await rig.repository(crashAt: .documentSaved).save(edit, secrets: again.secrets, previous: original)
            }
            #expect(try rig.repository().pendingRepairs() == [original.id])
            try await rig.repository().delete(original)
            #expect(try rig.repository().pendingRepairs().isEmpty)
            try await rig.repository().reconcile()
            #expect(try await rig.store.list().isEmpty)
            #expect(rig.daemon.installed.isEmpty)
            #expect(try await !rig.hasPrivateKey(original))
        }
    }
#endif
