// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import WGEXCore
    import WGEXDaemonProtocol
    import WGEXProfileStore
    import WGEXUI

    fileprivate struct Journal: Codable {
        fileprivate var deleting: [TunnelProfile] = []
        fileprivate var retiring: [SecretID] = []
        fileprivate var failedDeletions: [TunnelProfile] = []
        /// Daemon registrations a failed save had created and could not remove at once; `reconcile` removes them.
        fileprivate var unregistering: [UUID] = []
        /// Saves that began and have not yet committed or been rolled back; `reconcile` resolves them after a termination.
        fileprivate var pendingSaves: [PendingSave] = []
        /// Saved tunnels whose current document the daemon has not acknowledged; the next verified connection sends them.
        fileprivate var unacknowledged: [UUID] = []

        fileprivate init() {}

        fileprivate init(from decoder: any Decoder) throws {
            let values = try decoder.container(keyedBy: CodingKeys.self)
            deleting = try values.decodeIfPresent([TunnelProfile].self, forKey: .deleting) ?? []
            retiring = try values.decodeIfPresent([SecretID].self, forKey: .retiring) ?? []
            failedDeletions = try values.decodeIfPresent([TunnelProfile].self, forKey: .failedDeletions) ?? []
            unregistering = try values.decodeIfPresent([UUID].self, forKey: .unregistering) ?? []
            pendingSaves = try values.decodeIfPresent([PendingSave].self, forKey: .pendingSaves) ?? []
            unacknowledged = try values.decodeIfPresent([UUID].self, forKey: .unacknowledged) ?? []
        }

        fileprivate mutating func mark(_ id: UUID, unacknowledged behind: Bool) {
            unacknowledged = unacknowledged.filter { $0 != id } + (behind ? [id] : [])
        }
    }

    /// Intent of one save, journalled before its first durable step. It holds public documents and secret identities
    /// only, never key material. Keys are copy-on-write: a save never overwrites a key the saved document references, so
    /// the document in the store always points at keys it was written with.
    fileprivate struct PendingSave: Codable {
        fileprivate var profileID: UUID
        /// Keys this save writes under fresh identities; unreferenced until the document commits.
        fileprivate var newSecrets: [SecretID]
        /// Keys the committed document no longer references; retired after the commit.
        fileprivate var retiredSecrets: [SecretID]
        /// The document before the save (nil for a new tunnel), whole so that a rollback restores its kept original, and the
        /// one this save writes, without it: the revision markers (compared with `publicCopy` on both sides).
        fileprivate var previous: TunnelProfile?
        fileprivate var saved: TunnelProfile
        /// Whether this save creates the daemon registration.
        fileprivate var registersNew: Bool
        /// Set once a failed save has begun undoing itself, so a later launch rolls back instead of forward.
        fileprivate var rollingBack = false
        /// The daemon holds a revision this save did not write; rollback leaves it alone.
        fileprivate var leaveDaemon = false
    }

    /// Serial app-side profile transactions. The journal contains public references only.
    @MainActor
    public final class MacProfileRepository {
        /// Test seam: a point in `save` at which a test simulates sudden termination.
        public enum SavePoint: Equatable, Sendable {
            case planned, intentWritten, keyStored(Int), documentSaved, installed, configured, committed, retired
        }

        /// Thrown by the crash hook; `save` abandons the transaction at once, as a killed process would.
        public struct SimulatedTermination: Error {
            public init() {}
        }

        private let store: ProfileStore
        private let secrets: any SecretStore
        private let installProfile: (TunnelProfile) async throws -> Void
        private let removeProfile: (UUID, Bool) async throws -> Void
        private let checkDeletion: (UUID) async throws -> Void
        private let isAcknowledged: (UUID) -> Bool
        private let journalURL: URL
        private let crashPoint: ((SavePoint) throws -> Void)?
        private var working = false {
            didSet {
                guard !working, let pass = deferredPass else { return }
                deferredPass = nil
                Task { [weak self] in await self?.whenIdle(pass) }
            }
        }

        /// The pass asked for while a transaction was in flight; it runs when that transaction ends (M04-T34).
        private var deferredPass: (@MainActor () async -> Void)?
        /// Called when a save or a delete has ended, however it ended, so the window re-reads what is still pending.
        public var operationEnded: (@MainActor () -> Void)?
        /// An in-flight transaction owns the store until its commit or rollback finishes.
        public var isBusy: Bool {
            working
        }

        /// Supplies guarded real operations or recording test closures.
        public init(
            container: URL, store: ProfileStore, secrets: any SecretStore,
            installProfile: @escaping (TunnelProfile) async throws -> Void = { _ in },
            removeProfile: @escaping (UUID, Bool) async throws -> Void = { _, _ in },
            checkDeletion: @escaping (UUID) async throws -> Void = { _ in },
            isAcknowledged: @escaping (UUID) -> Bool = { _ in true },
            crashPoint: ((SavePoint) throws -> Void)? = nil,
        ) {
            self.crashPoint = crashPoint
            self.store = store; self.secrets = secrets
            // The daemon never receives the kept original: its registry refuses a document that carries one.
            self.installProfile = { profile in
                var wire = profile
                wire.original = nil
                try await installProfile(wire)
            }
            self.removeProfile = removeProfile; self.checkDeletion = checkDeletion; self.isAcknowledged = isAcknowledged
            journalURL = container.appendingPathComponent("mac-profile-transactions.json")
        }

        /// Reuses existing account identities and retires references removed by an edit or replacement. A tunnel without an
        /// address or a server (DEC-088) is saved here only, never installed in the daemon; the first save that completes it
        /// installs it. A complete tunnel cannot be saved back to incomplete, so no stale daemon registration can remain.
        public func save(
            _ profile: TunnelProfile, secrets parsed: borrowing ParsedSecrets, previous: TunnelProfile?,
            configure: (TunnelProfile) async throws -> Void = { _ in },
        ) async throws -> TunnelProfile {
            guard !working else { throw MacWorkflowError.operationInProgress }
            working = true
            defer { working = false; operationEnded?() }
            let (keys, prepared) = try validatedKeys(profile, parsed: parsed, previous: previous)
            let complete = prepared.isComplete
            let (writes, planned) = try await planCopyOnWrite(keys, saved: prepared)
            // The kept original names its keys by placeholder: point them at the references the document now holds.
            // One over the stored bound, or with a placeholder off a key line, is not kept; nor is one that would take the encoded
            // document over the store's bound. The journal below carries the public copy without it.
            var saved = planned
            saved.original = profile.original?.retargeted(from: profile.secrets, to: planned.secrets)
            saved = ProfileStore.storable(saved)
            let retired = Set(previous.map(Self.accounts) ?? []).subtracting(Self.accounts(saved))
            if let pending = try readJournal().pendingSaves.first(where: { $0.profileID == saved.id }) {
                try await resolveBeforeSave(pending, previous: previous)
            }
            var intent = PendingSave(
                profileID: saved.id, newSecrets: writes.map(\.0), retiredSecrets: retired.sorted { $0.account < $1.account },
                previous: previous, saved: Self.publicCopy(saved) ?? saved,
                registersNew: complete && previous?.isComplete != true,
            )
            try crashPoint?(.planned)
            // The first durable step: if this cannot be written (storage full), nothing has changed.
            var journal = try readJournal()
            journal.pendingSaves.removeAll { $0.profileID == saved.id }
            journal.pendingSaves.append(intent)
            try writeJournal(journal)
            var installed = false
            do {
                try crashPoint?(.intentWritten)
                for (index, (id, key)) in writes.enumerated() {
                    try await secrets.store(key.copy(), for: id)
                    try crashPoint?(.keyStored(index))
                }
                try await store.save(saved)
                try crashPoint?(.documentSaved)
                if complete {
                    try await installProfile(saved)
                    installed = true
                    try crashPoint?(.installed)
                }
                try await configure(saved)
                try crashPoint?(.configured)
            } catch {
                if error is SimulatedTermination { throw error }
                let conflict = (error as? TunnelError) == .revisionConflict || (error as? DaemonError) == .tunnel(.revisionConflict)
                intent.leaveDaemon = conflict
                // Cancellation must not cut the undo short; a part that fails stays journalled for `reconcile`.
                await Task { await self.rollBack(intent, registered: installed && intent.registersNew) }.value
                throw error
            }
            // Committed: the intent is replaced by the retirement of the superseded keys in one journal write. Until then a
            // removal journalled by an earlier failed save stays pending, so any failed retry keeps the clean-up.
            await commit(intent)
            return saved
        }

        /// The save has committed (document, keys and daemon registration), so it must report success: a caller that saw it
        /// fail would treat the profile as rolled back. Superseded keys are no longer referenced; one that cannot be deleted now
        /// stays in the journal and `reconcile` retires it later. When the journal cannot be written the intent stays, and
        /// `reconcile` finds the committed document and completes the same bookkeeping.
        private func commit(_ intent: PendingSave) async {
            guard var journal = try? readJournal() else {
                for id in intent.retiredSecrets {
                    try? await deleteSecretIfPresent(id)
                }
                return
            }
            completeSave(intent, in: &journal)
            guard (try? writeJournal(journal)) != nil else {
                for id in intent.retiredSecrets {
                    try? await deleteSecretIfPresent(id)
                }
                return
            }
            guard !journal.retiring.isEmpty else { return }
            do {
                try crashPoint?(.committed)
                try await retire(&journal, afterEach: { try self.crashPoint?(.retired) })
                try writeJournal(journal)
            } catch { /* The journal keeps the remaining retirements for `reconcile`. */ }
        }

        private func completeSave(_ intent: PendingSave, in journal: inout Journal) {
            journal.pendingSaves.removeAll { $0.profileID == intent.profileID }
            journal.retiring.append(contentsOf: intent.retiredSecrets.filter { !journal.retiring.contains($0) })
            if intent.saved.isComplete {
                journal.unregistering.removeAll { $0 == intent.profileID }
            }
            journal.mark(intent.profileID, unacknowledged: !isAcknowledged(intent.profileID))
            // The person kept this tunnel: a deletion that failed earlier must not be carried out later.
            journal.deleting.removeAll { $0.id == intent.profileID }
            journal.failedDeletions.removeAll { $0.id == intent.profileID }
        }

        /// The shell must refuse a possibly active profile: daemon removal can stop its tunnel.
        public func delete(_ profile: TunnelProfile) async throws {
            guard !working else { throw MacWorkflowError.operationInProgress }
            working = true
            defer { working = false; operationEnded?() }
            // A status refusal is an unaccepted deletion, not an intent to replay silently later.
            try await checkDeletion(profile.id)
            var journal = try readJournal()
            var profile = profile
            // An unfinished save of this tunnel is completed or undone first: left behind, it could register the tunnel again.
            if let pending = journal.pendingSaves.first(where: { $0.profileID == profile.id }) {
                try await resolve(pending, in: &journal)
                try writeJournal(journal)
                profile = try await storedDocument(profile.id) ?? profile
            }
            journal.failedDeletions.removeAll { $0.id == profile.id }
            // An entry of an earlier attempt may hold an older document; a replay compares the entry with the stored one.
            journal.deleting.removeAll { $0.id == profile.id }
            journal.deleting.append(Self.publicCopy(profile) ?? profile)
            try writeJournal(journal)
            try await processDeletion(profile, journal: &journal)
        }

        /// Uninstall with "Also remove tunnels and settings" (M05-T10): deletes the keys of every profile the store lists or the
        /// journal names, then the whole container (profile documents, settings, preferences and this journal). The daemon's
        /// copies are already gone, so nothing is sent to it. A retry after a failure finishes the job: missing keys and a
        /// missing container are success.
        public func removeAll() async throws {
            guard !working else { throw MacWorkflowError.operationInProgress }
            working = true
            defer { working = false }
            let container = journalURL.deletingLastPathComponent()
            guard FileManager.default.fileExists(atPath: container.path) else { return }
            // A damaged journal must not keep the listed profiles' keys behind.
            let journal = (try? readJournal()) ?? Journal()
            var ids = journal.retiring
            for pending in journal.pendingSaves {
                ids.append(contentsOf: pending.newSecrets + pending.retiredSecrets)
            }
            for profile in try await store.list() + journal.deleting + journal.failedDeletions {
                ids.append(contentsOf: Self.accounts(profile))
            }
            for id in ids {
                try await deleteSecretIfPresent(id)
            }
            try FileManager.default.removeItem(at: container)
        }

        /// Profiles with a save that was interrupted and not yet completed or undone: an explicit pending state for the shell.
        public func pendingRepairs() throws -> [UUID] {
            try readJournal().pendingSaves.map(\.profileID)
        }

        /// Resumes interrupted deletion and secret retirement, retaining the journal on failure.
        public func reconcile() async throws {
            guard !working else { throw MacWorkflowError.operationInProgress }
            working = true
            defer { working = false }
            var journal = try readJournal()
            guard !journal.deleting.isEmpty || !journal.retiring.isEmpty || !journal.unregistering.isEmpty
                || !journal.pendingSaves.isEmpty else { return }
            // A save the process did not finish is completed or undone first, and stays pending if that fails.
            for intent in journal.pendingSaves {
                try await resolve(intent, in: &journal)
                try writeJournal(journal)
            }
            for profile in journal.deleting {
                // A document that cannot be read now proves nothing: its deletion stays recorded for a later pass.
                guard let unchanged = try? await isStillAsRecorded(profile) else { continue }
                guard unchanged else {
                    journal.deleting.removeAll { $0.id == profile.id }
                    try writeJournal(journal)
                    continue
                }
                try await processDeletion(profile, journal: &journal)
            }
            try await retire(&journal)
            try await finishUnregistering(&journal)
            try writeJournal(journal)
        }

        /// Whether a recorded deletion may be replayed: the stored document is the one the person deleted, is already gone, or has
        /// lost a key to the deletion, which leaves nothing to keep. One that was changed since is kept with its keys. Throws when
        /// the document or the key store cannot be read.
        private func isStillAsRecorded(_ profile: TunnelProfile) async throws -> Bool {
            guard let stored = try await storedDocument(profile.id) else { return true }
            for id in Self.accounts(stored) {
                guard try await secrets.exists(id) else { return true }
            }
            return Self.publicCopy(stored) == Self.publicCopy(profile)
        }

        private func processDeletion(_ profile: TunnelProfile, journal: inout Journal) async throws {
            do { try await finishDeletion(profile) }
            catch {
                if Self.requiresExplicitRetry(error) {
                    journal.deleting.removeAll { $0.id == profile.id }
                    var publicProfile = profile
                    publicProfile.original = nil
                    journal.failedDeletions.append(publicProfile)
                    try writeJournal(journal)
                }
                throw error
            }
            journal.deleting.removeAll { $0.id == profile.id }
            journal.mark(profile.id, unacknowledged: false)
            try writeJournal(journal)
        }

        private func finishDeletion(_ profile: TunnelProfile) async throws {
            do { try await removeProfile(profile.id, true) }
            catch DaemonError.profileNotFound { /* The daemon may already have purged this profile. */ }
            catch TunnelError.profileNotFound { /* An interrupted deletion may already have purged the daemon. */ }
            for id in Self.accounts(profile) {
                try await deleteSecretIfPresent(id)
            }
            do { try await store.delete(profile.id) }
            catch ProfileStoreError.notFound { /* A completed file removal is idempotent on journal replay. */ }
        }

        private func retire(_ journal: inout Journal, afterEach: () throws -> Void = {}) async throws {
            for id in journal.retiring {
                try await deleteSecretIfPresent(id)
                try afterEach()
            }
            journal.retiring = []
        }

        private func deleteSecretIfPresent(_ id: SecretID) async throws {
            do { try await secrets.delete(id) }
            catch SecretStoreError.notFound { /* Secret retirement is idempotent. */ }
        }

        private func readJournal() throws -> Journal {
            guard FileManager.default.fileExists(atPath: journalURL.path) else { return Journal() }
            return try JSONDecoder().decode(Journal.self, from: Data(contentsOf: journalURL))
        }

        private func writeJournal(_ journal: Journal) throws {
            try FileManager.default.createDirectory(at: journalURL.deletingLastPathComponent(), withIntermediateDirectories: true)
            try JSONEncoder().encode(journal).write(to: journalURL, options: .atomic)
        }
    }

    /// Rollback of a failed save, including a daemon registration the save created (DEC-088: the first complete save of an
    /// empty tunnel, or a new tunnel), with a journalled retry when the daemon refuses the removal.
    extension MacProfileRepository {
        fileprivate static func requiresExplicitRetry(_ error: any Error) -> Bool {
            if let error = error as? MacWorkflowError, case .deletionBlocked = error {
                return true
            }
            // Flattened permission errors cannot prove a permanent denial; secure install may be repairable.
            guard let error = error as? DaemonError else { return false }
            switch error {
            case .notAuthorised(.notOwner), .notAuthorised(.noRule), .unauthorised: return true
            default: return false
            }
        }

        /// Undoes a failed save: the fresh keys are deleted, the document is restored only if it is still the one this save
        /// wrote, and the daemon is put back. The old keys were never touched. When a part fails the intent stays journalled
        /// as `rollingBack`, so `reconcile` finishes the undo and never rolls the failed save forward.
        fileprivate func rollBack(_ intent: PendingSave, registered: Bool) async {
            var intent = intent
            intent.rollingBack = true
            if var journal = try? readJournal() {
                journal.pendingSaves.removeAll { $0.profileID == intent.profileID }
                journal.pendingSaves.append(intent)
                try? writeJournal(journal)
            }
            guard let refused = try? await undo(intent, registered: registered, touchDaemon: !intent.leaveDaemon),
                  var journal = try? readJournal() else { return }
            completeUndo(intent, removalRefused: refused, in: &journal)
            try? writeJournal(journal)
        }

        /// Ends an undo in the caller's one journal write; a registration the daemon would not remove yet is kept for `reconcile`.
        private func completeUndo(_ intent: PendingSave, removalRefused: Bool, in journal: inout Journal) {
            journal.pendingSaves.removeAll { $0.profileID == intent.profileID }
            if removalRefused, !journal.unregistering.contains(intent.profileID) {
                journal.unregistering.append(intent.profileID)
            }
            journal.mark(intent.profileID, unacknowledged: !isAcknowledged(intent.profileID))
        }

        /// Whether the stored document is the one this save wrote. A failed startup step puts it back, or, when it could not read
        /// it, writes it once more with the earlier options (`MacStartupController.save`); only a save that is rolling back takes
        /// that one for its own.
        private static func wrote(_ intent: PendingSave, _ stored: TunnelProfile?) -> Bool {
            guard let stored = publicCopy(stored), var saved = publicCopy(intent.saved) else { return false }
            if stored == saved { return true }
            saved.macOptions = intent.previous?.macOptions ?? MacProfileOptions()
            return intent.rollingBack && stored == saved && stored != publicCopy(intent.previous)
        }

        /// The common undo of a save, in-process or after a termination. A document this save did not write is a newer revision
        /// and is never overwritten. Returns whether the daemon refused the removal; throws when a part must be retried.
        private func undo(_ intent: PendingSave, registered: Bool, touchDaemon: Bool) async throws -> Bool {
            if try await Self.wrote(intent, storedDocument(intent.profileID)) {
                if let previous = intent.previous {
                    try await store.save(previous)
                } else {
                    do { try await store.delete(intent.profileID) }
                    catch ProfileStoreError.notFound { /* Already gone. */ }
                }
            }
            // The daemon goes back before the fresh keys are deleted: a part that fails after this point must never leave the
            // daemon pointing at keys that no longer exist. It gets the document that remains, which may be a newer one.
            var removalRefused = false
            if touchDaemon {
                if let remaining = try await storedDocument(intent.profileID), remaining.isComplete {
                    do { try await installProfile(remaining) }
                    catch TunnelError.revisionConflict { /* Another copy of WGEX changed it: that stands until it is reviewed. */ }
                } else if registered {
                    removalRefused = await (try? removeRegistration(intent.profileID)) == nil
                }
            }
            // Keys the surviving document still references are never deleted, whatever the intent says.
            let kept = try await Set(storedDocument(intent.profileID).map(Self.accounts) ?? [])
            var failure: any Error?
            for id in intent.newSecrets where !kept.contains(id) {
                do { try await deleteSecretIfPresent(id) } catch { failure = error }
            }
            if let failure { throw failure }
            return removalRefused
        }

        /// Completes or undoes a save found in the journal. The stored document decides: the one this save wrote finishes
        /// forward; anything else (the previous revision, or a newer one) is left as it is and only the orphan keys go.
        fileprivate func resolve(_ intent: PendingSave, in journal: inout Journal) async throws {
            if !intent.rollingBack, try await Self.wrote(intent, storedDocument(intent.profileID)) {
                if intent.saved.isComplete {
                    try await installProfile(intent.saved)
                }
                completeSave(intent, in: &journal)
            } else {
                // A rollback that broke part-way may have restored the document already; the daemon is put back regardless.
                let touchDaemon = intent.rollingBack && !intent.leaveDaemon
                let refused = try await undo(intent, registered: intent.registersNew, touchDaemon: touchDaemon)
                completeUndo(intent, removalRefused: refused, in: &journal)
                // The document may be a newer one that was written over the edit: a key it no longer names is retired after all.
                if let stored = try await storedDocument(intent.profileID) {
                    let kept = Self.accounts(stored)
                    journal.retiring += intent.retiredSecrets.filter { !kept.contains($0) && !journal.retiring.contains($0) }
                }
            }
        }

        /// A save found an unfinished earlier one for the same tunnel: it is resolved first, and this save proceeds only
        /// when that leaves the document the caller based its edit on (otherwise the caller holds a stale revision).
        fileprivate func resolveBeforeSave(_ intent: PendingSave, previous: TunnelProfile?) async throws {
            var journal = try readJournal()
            try await resolve(intent, in: &journal)
            try writeJournal(journal)
            let stored = try await storedDocument(intent.profileID)
            guard Self.publicCopy(stored) == Self.publicCopy(previous) else { throw MacWorkflowError.operationInProgress }
        }

        /// Copy-on-write key plan. A key whose stored bytes already equal the new ones is kept; any other change is written
        /// under a fresh identity and the saved document is pointed at it. Nothing is written here.
        fileprivate func planCopyOnWrite(
            _ keys: [(SecretID, MacKeyBuffer)], saved: TunnelProfile,
        ) async throws -> ([(SecretID, MacKeyBuffer)], TunnelProfile) {
            var mapping: [SecretID: SecretID] = [:]
            var writes: [(SecretID, MacKeyBuffer)] = []
            for (candidate, key) in keys where mapping[candidate] == nil {
                if try await secrets.exists(candidate) {
                    let current = try await secrets.load(candidate)
                    let incoming = try key.copy()
                    if current.constantTimeEquals(incoming) {
                        mapping[candidate] = candidate
                    } else {
                        let fresh = SecretID(profileID: candidate.profileID, kind: candidate.kind)
                        mapping[candidate] = fresh
                        writes.append((fresh, key))
                    }
                } else {
                    mapping[candidate] = candidate
                    writes.append((candidate, key))
                }
            }
            var result = saved
            func remap(_ reference: SecretRef, _ kind: SecretID.Kind) -> SecretRef {
                guard case let .daemonStore(id) = reference,
                      let target = mapping[SecretID(profileID: saved.id, kind: kind, id: id)] else { return reference }
                return .daemonStore(id: target.id)
            }
            result.secrets.privateKey = remap(saved.secrets.privateKey, .privateKey)
            for (peer, reference) in saved.secrets.presharedKeys {
                result.secrets.presharedKeys[peer] = remap(reference, .presharedKey)
            }
            return (writes, result)
        }

        /// The saved document, or nil when there is none; any other failure is not "absent" and is thrown.
        private func storedDocument(_ id: UUID) async throws -> TunnelProfile? {
            do { return try await store.load(id) }
            catch ProfileStoreError.notFound { return nil }
        }

        fileprivate static func publicCopy(_ profile: TunnelProfile?) -> TunnelProfile? {
            guard var profile else { return nil }
            profile.original = nil
            return profile
        }

        private func removeRegistration(_ id: UUID) async throws {
            do { try await removeProfile(id, true) }
            catch DaemonError.profileNotFound { /* Nothing registered: done. */ }
            catch TunnelError.profileNotFound { /* Nothing registered: done. */ }
        }

        /// Removes the registrations failed saves left behind, unless the tunnel has since been saved complete (and so
        /// registered on purpose); the journal keeps any the daemon still refuses.
        private func finishUnregistering(_ journal: inout Journal) async throws {
            for id in journal.unregistering {
                if let document = try? await store.load(id), document.isComplete {
                    journal.unregistering.removeAll { $0 == id }
                    continue
                }
                do { try await removeRegistration(id) }
                catch {
                    try writeJournal(journal)
                    throw error
                }
                journal.unregistering.removeAll { $0 == id }
            }
        }
    }

    public extension MacProfileRepository {
        /// M04-T34 (bug A): the daemon learns a tunnel only from a save, so after an uninstall that kept the tunnels a
        /// reinstalled daemon knew none of them, and `up` and `cutover start` failed profileNotFound until each was saved again.
        /// Offers every complete saved tunnel to `install`, which sends it only when the daemon does not have it and says
        /// whether it did: the secret references are bound again, and no key is written, replaced or deleted. A tunnel being
        /// deleted is left alone. A failure does not stop the rest and is tried again on the next connection. Returns the ids sent.
        @discardableResult
        func registerMissing(install: (TunnelProfile) async throws -> Bool) async throws -> [UUID] {
            guard !working else { throw MacWorkflowError.operationInProgress }
            working = true
            defer { working = false }
            let journal = try readJournal()
            let deleting = Set((journal.deleting + journal.failedDeletions).map(\.id) + journal.pendingSaves.map(\.profileID))
            var sent: [UUID] = []
            for profile in try await store.list() where !deleting.contains(profile.id) {
                // A saved tunnel that is no longer complete loses a registration an earlier version made (it would fail
                // the service's check for ever); the tunnel and its keys stay. Refused now: tried on the next connection.
                guard profile.isComplete else { try? await removeProfile(profile.id, false); continue }
                do {
                    if try await install(profile) {
                        sent.append(profile.id)
                    }
                    try setUnacknowledged(profile.id, false)
                } catch { /* Left for the next connection; a save installs it as before. */ }
            }
            return sent
        }

        /// Whether the daemon still has to take the tunnel's current document, by the durable record. One that cannot be read
        /// marks none: the pass then sends only what the daemon does not have at all.
        func isUnacknowledged(_ id: UUID) -> Bool {
            (try? readJournal())?.unacknowledged.contains(id) ?? false
        }

        /// Sets or clears that record; used by a pass between its install and what has to follow it.
        func setUnacknowledged(_ id: UUID, _ behind: Bool) throws {
            var journal = try readJournal()
            guard journal.unacknowledged.contains(id) != behind else { return }
            journal.mark(id, unacknowledged: behind)
            try writeJournal(journal)
        }

        /// Runs `pass` now, or when the transaction in flight ends: a pass asked for during one is deferred, never dropped
        /// (M04-T34 review: a verified reconnect during a save left the lost tunnels missing). A later pass replaces a
        /// deferred one.
        func whenIdle(_ pass: @escaping @MainActor () async -> Void) async {
            guard working else { await pass(); return }
            deferredPass = pass
        }
    }
#endif
