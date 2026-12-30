// SPDX-License-Identifier: MIT
// swiftformat:disable redundantInternal

#if os(macOS)
    import Foundation
    import Testing
    import WGEXCore
    import WGEXProfileStore
    import WGEXTesting
    import WGEXUI

    /// One profile directory with its stores and a recording daemon, for the save recovery tests.
    @MainActor
    internal struct MacProfileRecoveryRig {
        /// A real in-memory store with switchable faults.
        internal final class FaultySecrets: SecretStore, @unchecked Sendable {
            internal let base = InMemorySecretStore()
            internal var storeError: SecretStoreError?
            internal var accessError: SecretStoreError?
            internal var deleteError: SecretStoreError?
            /// Every identity a save ever tried to write, so that a key no document names any more is still looked for.
            private var written: Set<SecretID> = []

            /// The written identities that still hold a key.
            internal func remaining() async throws -> Set<SecretID> {
                var result: Set<SecretID> = []
                for id in written {
                    if try await base.exists(id) { result.insert(id) }
                }
                return result
            }

            internal func store(_ secret: consuming SecretBytes, for id: SecretID) async throws(SecretStoreError) {
                written.insert(id)
                if let storeError { throw storeError }
                try await base.store(secret, for: id)
            }

            internal func load(_ id: SecretID) async throws(SecretStoreError) -> SecretBytes {
                if let accessError { throw accessError }
                return try await base.load(id)
            }

            internal func delete(_ id: SecretID) async throws(SecretStoreError) {
                if let deleteError { throw deleteError }
                try await base.delete(id)
            }

            internal func replace(_ id: SecretID, with secret: consuming SecretBytes) async throws(SecretStoreError) {
                written.insert(id)
                try await base.replace(id, with: secret)
            }

            internal func exists(_ id: SecretID) async throws(SecretStoreError) -> Bool {
                if let accessError { throw accessError }
                return try await base.exists(id)
            }
        }

        internal final class Daemon {
            internal var profiles: [UUID: TunnelProfile] = [:]
            internal var failInstall: any Error?
            internal var failRemoval = false
            /// The points at which the crash hook ended a save, also where the repository absorbed the termination.
            internal var terminations: [MacProfileRepository.SavePoint] = []
        }

        internal let root = MacWorkflowTests.scratch()
        internal let store: ProfileStore
        internal let secrets = FaultySecrets()
        internal let daemon = Daemon()
        internal let journal: URL
        internal init() {
            store = ProfileStore(container: root, admitsIncomplete: true)
            journal = root.appendingPathComponent("mac-profile-transactions.json")
        }

        internal func repository(crashAt: MacProfileRepository.SavePoint? = nil) -> MacProfileRepository {
            let daemon = daemon
            return MacProfileRepository(
                container: root, store: ProfileStore(container: root, admitsIncomplete: true), secrets: secrets,
                installProfile: {
                    if let error = daemon.failInstall { throw error }
                    daemon.profiles[$0.id] = $0
                },
                removeProfile: { id, _ in
                    if daemon.failRemoval { throw TunnelError.backendUnavailable }
                    daemon.profiles[id] = nil
                },
                crashPoint: { point in
                    guard point == crashAt else { return }
                    daemon.terminations.append(point)
                    throw MacProfileRepository.SimulatedTermination()
                },
            )
        }

        internal func accounts(_ profile: TunnelProfile) -> Set<SecretID> {
            var result: Set<SecretID> = []
            if case let .daemonStore(id) = profile.secrets.privateKey {
                result.insert(SecretID(profileID: profile.id, kind: .privateKey, id: id))
            }
            for case let .daemonStore(id) in profile.secrets.presharedKeys.values {
                result.insert(SecretID(profileID: profile.id, kind: .presharedKey, id: id))
            }
            return result
        }

        /// The stored document is one of the expected revisions and every key it references loads.
        internal func expectIntact(_ expected: [TunnelProfile], sourceLocation: SourceLocation = #_sourceLocation) async throws {
            let stored = try await store.load(expected[0].id)
            #expect(expected.contains { $0 == stored }, "neither the old nor the new revision", sourceLocation: sourceLocation)
            for id in accounts(stored) {
                let key = try await secrets.base.load(id)
                #expect(key.count > 0, sourceLocation: sourceLocation)
            }
        }

        /// Of all keys ever written, exactly those of the surviving document are left: none when no document survived.
        internal func expectOnlyKeys(of survivor: TunnelProfile?, sourceLocation: SourceLocation = #_sourceLocation) async throws {
            let left = try await secrets.remaining()
            let named = survivor.map { accounts($0) } ?? []
            #expect(left.subtracting(named).map(\.account) == [], "orphan keys", sourceLocation: sourceLocation)
            #expect(named.subtracting(left).map(\.account) == [], "missing keys", sourceLocation: sourceLocation)
        }

        /// Two restarts (new store and repository on the same directory): each reconciles, leaves nothing pending, and the
        /// stored document is one of the complete revisions with loadable keys, no other key and no key bytes in the journal.
        internal func restartTwice(_ expected: [TunnelProfile], sourceLocation: SourceLocation = #_sourceLocation) async throws {
            for _ in 0 ..< 2 {
                let fresh = repository()
                try await fresh.reconcile()
                #expect(try fresh.pendingRepairs().isEmpty, sourceLocation: sourceLocation)
                try await expectIntact(expected, sourceLocation: sourceLocation)
                try await expectOnlyKeys(of: store.load(expected[0].id), sourceLocation: sourceLocation)
                try noKeyBytes()
            }
        }

        internal func noKeyBytes() throws {
            guard FileManager.default.fileExists(atPath: journal.path) else { return }
            let text = try String(contentsOf: journal, encoding: .utf8)
            #expect(try !EditorFixtures.containsSecret(text, others: Self.generatedKeys))
        }

        /// The preshared key `edited` gives the peer at `index`.
        internal nonisolated static func generatedKey(_ index: Int) -> [UInt8] {
            (0 ..< 32).map { UInt8(truncatingIfNeeded: $0 &* 3 &+ index &+ 90) }
        }

        /// The generated keys in Base64, for more peers than any fixture here has.
        internal nonisolated static var generatedKeys: [String] {
            (0 ..< 4).map { Data(generatedKey($0)).base64EncodedString() }
        }
    }
#endif
