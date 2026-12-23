// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import Testing
    import WGEXCore
    import WGEXDaemonProtocol
    import WGEXProfileStore
    import WGEXTesting
    import WGEXUI

    private nonisolated let crashPoints: [MacProfileRepository.SavePoint] = [
        .planned, .intentWritten, .keyStored(0), .documentSaved, .installed, .configured, .committed, .retired,
    ]

    /// One run of the crash matrix: a kill point, on a profile with one key or with a private key and two preshared keys
    /// (so the kills after the second and the third key write exist).
    private nonisolated struct CrashCase: CustomTestStringConvertible, Sendable {
        let point: MacProfileRepository.SavePoint
        let presharedKeys: Bool
        var testDescription: String {
            "\(point)\(presharedKeys ? " with preshared keys" : "")"
        }
    }

    /// Create and edit write the private key and both preshared keys; draft completion writes only the two preshared keys,
    /// because the draft already holds the private key.
    private nonisolated let crashCases: [CrashCase] = crashPoints.map { CrashCase(point: $0, presharedKeys: false) }
        + (crashPoints + [.keyStored(1), .keyStored(2)]).map { CrashCase(point: $0, presharedKeys: true) }
    private nonisolated let draftCrashCases: [CrashCase] = crashPoints.map { CrashCase(point: $0, presharedKeys: false) }
        + (crashPoints + [.keyStored(1)]).map { CrashCase(point: $0, presharedKeys: true) }

    /// Issue #2: a profile replacement is copy-on-write and journalled, so a process killed at any step leaves either the old
    /// or the new complete revision, with keys that load. Termination is simulated by abandoning the repository instance
    /// through the injected crash point; a fresh repository on the same stores then reconciles.
    @MainActor
    @Suite("R02 save recovery", .timeLimit(.minutes(2)))
    private struct MacProfileCrashRecoveryTests {
        /// A real in-memory store with switchable faults.
        private final class FaultySecrets: SecretStore, @unchecked Sendable {
            let base = InMemorySecretStore()
            var storeError: SecretStoreError?
            var accessError: SecretStoreError?
            var deleteError: SecretStoreError?
            /// Every identity a save ever tried to write, so that a key no document names any more is still looked for.
            private var written: Set<SecretID> = []

            /// The written identities that still hold a key.
            func remaining() async throws -> Set<SecretID> {
                var result: Set<SecretID> = []
                for id in written {
                    if try await base.exists(id) { result.insert(id) }
                }
                return result
            }

            func store(_ secret: consuming SecretBytes, for id: SecretID) async throws(SecretStoreError) {
                written.insert(id)
                if let storeError { throw storeError }
                try await base.store(secret, for: id)
            }

            func load(_ id: SecretID) async throws(SecretStoreError) -> SecretBytes {
                if let accessError { throw accessError }
                return try await base.load(id)
            }

            func delete(_ id: SecretID) async throws(SecretStoreError) {
                if let deleteError { throw deleteError }
                try await base.delete(id)
            }

            func replace(_ id: SecretID, with secret: consuming SecretBytes) async throws(SecretStoreError) {
                written.insert(id)
                try await base.replace(id, with: secret)
            }

            func exists(_ id: SecretID) async throws(SecretStoreError) -> Bool {
                if let accessError { throw accessError }
                return try await base.exists(id)
            }
        }

        private final class Daemon {
            var profiles: [UUID: TunnelProfile] = [:]
            var failInstall: any Error?
            var failRemoval = false
        }

        private struct Rig {
            let root = MacWorkflowTests.scratch()
            let store: ProfileStore
            let secrets = FaultySecrets()
            let daemon = Daemon()
            let journal: URL
            init() {
                store = ProfileStore(container: root, admitsIncomplete: true)
                journal = root.appendingPathComponent("mac-profile-transactions.json")
            }

            func repository(crashAt: MacProfileRepository.SavePoint? = nil) -> MacProfileRepository {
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

            /// The stored document is one of the expected revisions and every key it references loads.
            func expectIntact(_ expected: [TunnelProfile], sourceLocation: SourceLocation = #_sourceLocation) async throws {
                let stored = try await store.load(expected[0].id)
                #expect(expected.contains { $0 == stored }, "neither the old nor the new revision", sourceLocation: sourceLocation)
                for id in accounts(stored) {
                    let key = try await secrets.base.load(id)
                    #expect(key.count > 0, sourceLocation: sourceLocation)
                }
            }

            /// Of all keys ever written, exactly those of the surviving document are left: none when no document survived.
            func expectOnlyKeys(of survivor: TunnelProfile?, sourceLocation: SourceLocation = #_sourceLocation) async throws {
                let left = try await secrets.remaining()
                let named = survivor.map { accounts($0) } ?? []
                #expect(left.subtracting(named).map(\.account) == [], "orphan keys", sourceLocation: sourceLocation)
                #expect(named.subtracting(left).map(\.account) == [], "missing keys", sourceLocation: sourceLocation)
            }

            /// Two restarts (new store and repository on the same directory): each reconciles, leaves nothing pending, and the
            /// stored document is one of the complete revisions with loadable keys, no other key and no key bytes in the journal.
            func restartTwice(_ expected: [TunnelProfile], sourceLocation: SourceLocation = #_sourceLocation) async throws {
                for _ in 0 ..< 2 {
                    let fresh = repository()
                    try await fresh.reconcile()
                    #expect(try fresh.pendingRepairs().isEmpty, sourceLocation: sourceLocation)
                    try await expectIntact(expected, sourceLocation: sourceLocation)
                    try await expectOnlyKeys(of: store.load(expected[0].id), sourceLocation: sourceLocation)
                    try noKeyBytes()
                }
            }

            func noKeyBytes() throws {
                guard FileManager.default.fileExists(atPath: journal.path) else { return }
                let text = try String(contentsOf: journal, encoding: .utf8)
                #expect(try !EditorFixtures.containsSecret(text, others: MacProfileCrashRecoveryTests.generatedKeys))
            }
        }

        /// `multi-peer-split` (one preshared key), or that profile with a second preshared key on its other peer.
        private static func fixture(presharedKeys: Bool) throws -> ParsedConfiguration {
            guard presharedKeys else { return try EditorFixtures.parsed("multi-peer-split") }
            let text = try String(decoding: EditorFixtures.bytes("multi-peer-split"), as: UTF8.self)
            let lines = text.components(separatedBy: "\n")
            let preshared = try #require(lines.first { $0.hasPrefix("PresharedKey") })
            let secondPeer = try #require(lines.indices.last { lines[$0].hasPrefix("PublicKey") })
            var changed = lines
            changed.insert(preshared, at: secondPeer + 1)
            var input = Array(changed.joined(separator: "\n").utf8)
            let parsed = try parseWgQuick(&input, name: "Home")
            #expect(parsed.profile.secrets.presharedKeys.count == 2)
            return parsed
        }

        /// A second revision of `profile` with a different private key, built the way the editor does.
        private struct Edit: ~Copyable {
            let profile: TunnelProfile
            let secrets: ParsedSecrets
        }

        private func edited(_ parsed: borrowing ParsedConfiguration, of _: TunnelProfile) throws -> Edit {
            let editor = try ProfileEditorModel(profile: parsed.profile, secrets: parsed.secrets)
            editor.draft.name = "Edited"
            let alternative = try EditorFixtures.parsed("server-two-peers")
            var replacement = try SecretBytes(zeroedCount: 44)
            try alternative.secrets.withKey(alternative.profile.secrets.privateKey) { raw in
                try replacement.withUnsafeMutableBytes { try ByteCodec.encode(raw, into: $0, encoding: .base64) }
            }
            try editor.setPrivateKey(replacement)
            // Every preshared key changes too, so the edit writes a key per slot and can be killed between them.
            for (index, peer) in editor.draft.peers.enumerated() where peer.presharedReference != nil {
                let raw = Self.generatedKey(index)
                var encoded = try SecretBytes(zeroedCount: 44)
                try raw.withUnsafeBytes { source in
                    try encoded.withUnsafeMutableBytes { try ByteCodec.encode(source, into: $0, encoding: .base64) }
                }
                try editor.setPresharedKey(encoded, peerID: peer.id)
            }
            return try Edit(profile: editor.validatedProfile(), secrets: editor.makeSecrets())
        }

        // MARK: Edit (also covers same-key import replacement, which passes the stored document as previous)

        @Test(arguments: crashCases)
        func `edit survives termination at every step`(_ run: CrashCase) async throws {
            let point = run.point
            let rig = Rig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            let parsed = try run.presharedKeys ? Self.fixture(presharedKeys: true) : EditorFixtures.parsed()
            let original = try await rig.repository().save(parsed.profile, secrets: parsed.secrets, previous: nil)
            let edit = try edited(parsed, of: original)
            let oldKey = try await rig.secrets.base.load(#require(rig.accounts(original).first { $0.kind == .privateKey }))
            do {
                _ = try await rig.repository(crashAt: point).save(edit.profile, secrets: edit.secrets, previous: original)
                Self.expectTerminated(point)
            } catch is MacProfileRepository.SimulatedTermination {}
            let atCrash = try await rig.store.load(original.id)
            let asExpected = Self.precedesDocument(point) ? atCrash == original : Self.sameContent(atCrash, edit.profile)
            #expect(asExpected, "the document at the termination is neither the original nor the edit")
            // Before the document commit the old document must still match the key it was written with.
            for id in rig.accounts(atCrash) where id.kind == .privateKey && atCrash == original {
                let still = try await rig.secrets.base.load(id)
                let same = oldKey.constantTimeEquals(still)
                #expect(same)
            }
            try rig.noKeyBytes()
            for _ in 0 ..< 2 {
                let fresh = rig.repository()
                try await fresh.reconcile()
                try await rig.expectIntact([atCrash])
                // After recovery only the surviving revision's keys remain.
                try await rig.expectOnlyKeys(of: atCrash)
                try rig.noKeyBytes()
                #expect(try fresh.pendingRepairs().isEmpty)
            }
            if atCrash != original {
                #expect(rig.daemon.profiles[atCrash.id] == Self.wire(atCrash), "daemon registration follows the committed revision")
            }
        }

        /// The document of a file near the parse limit: quotes in the hook line and in the kept original double when encoded.
        @Test
        func `an original that would take the document over the store's bound is not kept, and the daemon never holds one`() async throws {
            let rig = Rig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            let parsed = try EditorFixtures.parsed()
            let kept = try await rig.repository().save(parsed.profile, secrets: parsed.secrets, previous: nil)
            #expect(try await rig.store.load(kept.id).original != nil, "a document that fits keeps its original")
            #expect(rig.daemon.profiles[kept.id]?.original == nil)
            let heavy = try EditorFixtures.parsed("server-two-peers")
            var profile = heavy.profile
            let quotes = String(repeating: "\"", count: OriginalText.maximumStoredBytes - 128)
            profile.hooks = [HookLine(phase: .postUp, text: quotes, classification: HookClassification(category: .notConvertible))]
            let header = "[Interface]\nPrivateKey = \(profile.secrets.privateKey.placeholder)\n# "
            profile.original = OriginalText(text: header + quotes, sha256OfOriginal: Data())
            let saved = try await rig.repository().save(profile, secrets: heavy.secrets, previous: nil)
            #expect(saved.original == nil && saved.hooks == profile.hooks)
            #expect(try await rig.store.load(saved.id) == saved, "the tunnel is stored in a document the store reads back")
            #expect(rig.daemon.profiles[saved.id]?.original == nil)
        }

        // MARK: Create and draft completion

        @Test(arguments: crashCases)
        func `create survives termination at every step`(_ run: CrashCase) async throws {
            let point = run.point
            let rig = Rig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            let parsed = try run.presharedKeys ? Self.fixture(presharedKeys: true) : EditorFixtures.parsed()
            do {
                _ = try await rig.repository(crashAt: point).save(parsed.profile, secrets: parsed.secrets, previous: nil)
                Self.expectTerminated(point)
            } catch is MacProfileRepository.SimulatedTermination {}
            let requested = parsed.profile
            for _ in 0 ..< 2 {
                try await rig.repository().reconcile()
                let id = requested.id
                let stored = try? await rig.store.load(id)
                #expect((stored == nil) == Self.precedesDocument(point), "a create survives only once its document is written")
                try await rig.expectOnlyKeys(of: stored)
                if let stored {
                    #expect(stored.isComplete)
                    #expect(Self.sameContent(stored, requested))
                    #expect(rig.daemon.profiles[id] == Self.wire(stored), "a complete tunnel is registered")
                } else {
                    #expect(rig.daemon.profiles[id] == nil, "a rolled-back create leaves no registration")
                }
                try rig.noKeyBytes()
            }
        }

        @Test(arguments: draftCrashCases)
        func `draft completion survives termination at every step`(_ run: CrashCase) async throws {
            let point = run.point
            let rig = Rig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            let parsed = try Self.fixture(presharedKeys: run.presharedKeys)
            var empty = parsed.profile
            empty.interface.addresses = []
            empty.peers = []
            empty.secrets.presharedKeys = [:]
            let draft = try await rig.repository().save(empty, secrets: parsed.secrets, previous: nil)
            #expect(!draft.isComplete)
            var complete = parsed.profile
            complete.secrets.privateKey = draft.secrets.privateKey
            do {
                _ = try await rig.repository(crashAt: point).save(complete, secrets: parsed.secrets, previous: draft)
                Self.expectTerminated(point)
            } catch is MacProfileRepository.SimulatedTermination {}
            for _ in 0 ..< 2 {
                try await rig.repository().reconcile()
                let stored = try await rig.store.load(draft.id)
                #expect(Self.precedesDocument(point) ? stored == draft : Self.sameContent(stored, complete))
                try await rig.expectOnlyKeys(of: stored)
                #expect(stored.isComplete == (rig.daemon.profiles[draft.id] != nil), "registration matches the document")
                try rig.noKeyBytes()
            }
        }
    }

    private extension MacProfileCrashRecoveryTests {
        /// Termination after the commit is swallowed (the save already reported success); every earlier point must surface.
        static func expectTerminated(_ point: MacProfileRepository.SavePoint) {
            #expect(point == .committed || point == .retired, "save finished although it should have been terminated at \(point)")
        }

        /// What the daemon holds of a stored document: the same, without the kept original text, which never leaves the app.
        static func wire(_ profile: TunnelProfile) -> TunnelProfile {
            var copy = profile
            copy.original = nil
            return copy
        }

        /// The preshared key `edited` gives the peer at `index`.
        nonisolated static func generatedKey(_ index: Int) -> [UInt8] {
            (0 ..< 32).map { UInt8(truncatingIfNeeded: $0 &* 3 &+ index &+ 90) }
        }

        /// The generated keys in Base64, for more peers than any fixture here has.
        nonisolated static var generatedKeys: [String] {
            (0 ..< 4).map { Data(generatedKey($0)).base64EncodedString() }
        }

        /// Whether a termination at this point comes before the document is written, so that the old state must survive.
        static func precedesDocument(_ point: MacProfileRepository.SavePoint) -> Bool {
            switch point {
            case .planned, .intentWritten, .keyStored: true
            case .documentSaved, .installed, .configured, .committed, .retired: false
            }
        }

        /// The same tunnel apart from what a save assigns itself: the key references and the original text that names them.
        static func sameContent(_ stored: TunnelProfile, _ requested: TunnelProfile) -> Bool {
            var stored = stored, requested = requested
            stored.original = nil; requested.original = nil
            stored.secrets = requested.secrets
            return stored == requested
        }

        /// The positive control of `noKeyBytes`: a key in a JSON file is found, also one whose slash the encoder escapes.
        @Test func `the key search finds every key as JSONEncoder writes it`() throws {
            let fixtures = try EditorFixtures.keys()
            #expect(fixtures.count == 4 && fixtures.contains { $0.contains("/") })
            for key in fixtures + Self.generatedKeys {
                let json = try String(decoding: JSONEncoder().encode(["value": key]), as: UTF8.self)
                let found = try EditorFixtures.containsSecret(json, others: Self.generatedKeys)
                #expect(found, "a key was not found in its JSON form")
            }
            #expect(try !EditorFixtures.containsSecret("{\"value\":\"no key\"}", others: Self.generatedKeys))
        }

        // MARK: Faults

        @Test func `denied key access fails the save before anything changes`() async throws {
            let rig = Rig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            let parsed = try EditorFixtures.parsed()
            let original = try await rig.repository().save(parsed.profile, secrets: parsed.secrets, previous: nil)
            let edit = try edited(parsed, of: original)
            rig.secrets.accessError = .locked
            await #expect(throws: SecretStoreError.locked) {
                try await rig.repository().save(edit.profile, secrets: edit.secrets, previous: original)
            }
            rig.secrets.accessError = nil
            #expect(try await rig.store.load(original.id) == original)
            try await rig.restartTwice([original])
        }

        @Test func `a startup choice written over an interrupted edit does not leave the replaced key behind`() async throws {
            let rig = Rig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            let parsed = try EditorFixtures.parsed()
            let original = try await rig.repository().save(parsed.profile, secrets: parsed.secrets, previous: nil)
            let edit = try edited(parsed, of: original)
            await #expect(throws: MacProfileRepository.SimulatedTermination.self) {
                try await rig.repository(crashAt: .documentSaved).save(edit.profile, secrets: edit.secrets, previous: original)
            }
            var newer = try await rig.store.load(original.id)
            newer.macOptions.autoConnectAtLogin = true
            try await rig.store.save(newer)
            try await rig.restartTwice([newer])
        }

        @Test func `a removal the service refuses while a new tunnel is undone is asked for again`() async throws {
            let rig = Rig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            let parsed = try EditorFixtures.parsed()
            rig.daemon.failRemoval = true; rig.secrets.deleteError = .locked
            let refused = TunnelError.permissionDenied
            await #expect(throws: refused) {
                try await rig.repository().save(parsed.profile, secrets: parsed.secrets, previous: nil) { _ in throw refused }
            }
            rig.secrets.deleteError = nil
            await #expect(throws: TunnelError.backendUnavailable) { try await rig.repository().reconcile() }
            rig.daemon.failRemoval = false; try await rig.repository().reconcile()
            #expect(rig.daemon.profiles.isEmpty)
            #expect(try await rig.store.list().isEmpty)
            try await rig.expectOnlyKeys(of: nil)
        }

        @Test func `storage full while writing a key rolls back and leaves the old revision`() async throws {
            let rig = Rig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            let parsed = try EditorFixtures.parsed()
            let original = try await rig.repository().save(parsed.profile, secrets: parsed.secrets, previous: nil)
            let edit = try edited(parsed, of: original)
            rig.secrets.storeError = .system(28)
            await #expect(throws: SecretStoreError.system(28)) {
                try await rig.repository().save(edit.profile, secrets: edit.secrets, previous: original)
            }
            rig.secrets.storeError = nil
            #expect(try await rig.store.load(original.id) == original)
            try await rig.restartTwice([original])
        }

        @Test func `storage full for the document keeps the old revision and its key`() async throws {
            let rig = Rig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            let parsed = try EditorFixtures.parsed()
            let original = try await rig.repository().save(parsed.profile, secrets: parsed.secrets, previous: nil)
            let edit = try edited(parsed, of: original)
            let full = MacProfileRepository(
                container: rig.root, store: ProfileStore(container: rig.root, writeHook: { _, _ in throw ProfileStoreError.system(28) }),
                secrets: rig.secrets,
            )
            await #expect(throws: ProfileStoreError.system(28)) { try await full.save(
                edit.profile,
                secrets: edit.secrets,
                previous: original,
            ) }
            try await rig.restartTwice([original])
            #expect(try await rig.store.load(original.id) == original)
        }

        @Test func `journal that cannot be written stops the save before any durable step`() async throws {
            let rig = Rig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            let parsed = try EditorFixtures.parsed()
            let original = try await rig.repository().save(parsed.profile, secrets: parsed.secrets, previous: nil)
            let edit = try edited(parsed, of: original)
            try? FileManager.default.removeItem(at: rig.journal)
            try FileManager.default.createDirectory(at: rig.journal, withIntermediateDirectories: false)
            await #expect(throws: (any Error).self) { try await rig.repository().save(
                edit.profile,
                secrets: edit.secrets,
                previous: original,
            ) }
            try FileManager.default.removeItem(at: rig.journal)
            #expect(try await rig.store.load(original.id) == original)
            try await rig.expectIntact([original])
            // No key was written before the journal either: nothing would name it, so no restart could remove it.
            try await rig.expectOnlyKeys(of: original)
        }

        @Test func `failed rollback stays pending and is finished by reconcile without rolling forward`() async throws {
            let rig = Rig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            let parsed = try EditorFixtures.parsed()
            let original = try await rig.repository().save(parsed.profile, secrets: parsed.secrets, previous: nil)
            let edit = try edited(parsed, of: original)
            let requested = edit.profile
            rig.daemon.failInstall = TunnelError.backendUnavailable
            // The rollback cannot delete the fresh key either.
            let repository = rig.repository()
            rig.secrets.deleteError = .locked
            await #expect(throws: TunnelError.backendUnavailable) { try await repository.save(
                edit.profile,
                secrets: edit.secrets,
                previous: original,
            ) }
            #expect(try repository.pendingRepairs() == [original.id], "the pending repair is explicit")
            try rig.noKeyBytes()
            // A restart while the fault persists: still pending, still explicit, and a complete revision still loads.
            await #expect(throws: (any Error).self) { try await rig.repository().reconcile() }
            #expect(try rig.repository().pendingRepairs() == [original.id])
            let pending = try await rig.store.load(original.id)
            let isKnown = pending == original || Self.sameContent(pending, requested)
            #expect(isKnown, "the document of the pending repair is neither the original nor the edit")
            try await rig.expectIntact([pending])
            rig.secrets.deleteError = nil
            rig.daemon.failInstall = nil
            try await rig.restartTwice([original])
            #expect(try await rig.store.load(original.id) == original, "a failed save is never rolled forward")
            for id in rig.accounts(original) {
                #expect(try await rig.secrets.base.exists(id))
            }
        }

        @Test func `a rollback that broke part-way puts the original back in the daemon on restart`() async throws {
            let rig = Rig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            let parsed = try EditorFixtures.parsed()
            let original = try await rig.repository().save(parsed.profile, secrets: parsed.secrets, previous: nil)
            let edit = try edited(parsed, of: original)
            // The edit reaches the daemon, then the follow-up step fails and the rollback cannot delete the fresh key.
            rig.secrets.deleteError = .locked
            let repository = rig.repository()
            await #expect(throws: TunnelError.backendUnavailable) {
                try await repository.save(edit.profile, secrets: edit.secrets, previous: original) { _ in
                    throw TunnelError.backendUnavailable
                }
            }
            rig.secrets.deleteError = nil
            try await rig.restartTwice([original])
            #expect(rig.daemon.profiles[original.id] == Self.wire(original), "the daemon is back on the original revision and its keys")
            for id in rig.accounts(original) {
                #expect(try await rig.secrets.base.exists(id))
            }
        }

        @Test func `retirement retries safely after a failed delete`() async throws {
            let rig = Rig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            let parsed = try EditorFixtures.parsed()
            let original = try await rig.repository().save(parsed.profile, secrets: parsed.secrets, previous: nil)
            let edit = try edited(parsed, of: original)
            rig.secrets.deleteError = .locked
            let saved = try await rig.repository().save(edit.profile, secrets: edit.secrets, previous: original)
            #expect(saved.secrets.privateKey != original.secrets.privateKey, "the key was written under a fresh identity")
            let text = try String(contentsOf: rig.journal, encoding: .utf8)
            #expect(text.contains("retiring"))
            try rig.noKeyBytes()
            for _ in 0 ..< 2 {
                await #expect(throws: SecretStoreError.locked) { try await rig.repository().reconcile() }
            }
            rig.secrets.deleteError = nil
            try await rig.repository().reconcile()
            try await rig.repository().reconcile()
            for id in rig.accounts(original).subtracting(rig.accounts(saved)) {
                #expect(try await !rig.secrets.base.exists(id))
            }
            try await rig.expectIntact([saved])
        }

        @Test func `cancellation during the save still rolls back completely`() async throws {
            let rig = Rig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            let parsed = try EditorFixtures.parsed()
            let original = try await rig.repository().save(parsed.profile, secrets: parsed.secrets, previous: nil)
            let edit = try edited(parsed, of: original)
            var calls = 0
            let repository = MacProfileRepository(container: rig.root, store: rig.store, secrets: rig.secrets, installProfile: { _ in
                calls += 1
                if calls == 1 { throw CancellationError() }
            })
            await #expect(throws: CancellationError.self) { try await repository.save(
                edit.profile,
                secrets: edit.secrets,
                previous: original,
            ) }
            #expect(try await rig.store.load(original.id) == original)
            try await rig.restartTwice([original])
        }

        @Test func `a newer revision is never overwritten by a pending repair`() async throws {
            let rig = Rig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            let parsed = try EditorFixtures.parsed()
            let original = try await rig.repository().save(parsed.profile, secrets: parsed.secrets, previous: nil)
            let edit = try edited(parsed, of: original)
            await #expect(throws: MacProfileRepository.SimulatedTermination.self) {
                try await rig.repository(crashAt: .documentSaved).save(edit.profile, secrets: edit.secrets, previous: original)
            }
            // Another writer replaces the document before the next launch.
            var newer = try await rig.store.load(original.id)
            newer.name = "Newer"
            try await rig.store.save(newer)
            try await rig.repository().reconcile()
            #expect(try await rig.store.load(original.id) == newer)
            #expect(try rig.repository().pendingRepairs().isEmpty)
        }
    }
#endif
