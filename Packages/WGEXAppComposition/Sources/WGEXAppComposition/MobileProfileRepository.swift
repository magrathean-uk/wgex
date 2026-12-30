// SPDX-License-Identifier: MIT
// swiftformat:disable redundantInternal
import Foundation
import WGEXCore
import WGEXProfileStore

/// Journalled mobile profile transactions (iOS: Keychain persistent references, one NETunnelProfile manager per profile).
///
/// The same idea as the Mac repository: keys are copy-on-write (every save writes fresh Keychain items; the stored document
/// always points at items it was written with), and each save, on-demand-only edit and deletion is announced in a public-only
/// journal before its first durable step. `restore()` resolves what a terminated process left: a save whose document reached
/// the store rolls forward, anything else rolls back and deletes only the orphan new items; a newer revision is never
/// overwritten. The journal holds public documents, secret identities and opaque persistent references, never key material.
///
/// Not used for tvOS (identity strategy, `ProfileComposition.commit`), nor for the fake backend's in-memory store.
@MainActor
public final class MobileProfileRepository {
    /// What the platform backend must do for a profile; on a real device this is the NETunnelProviderManager.
    public struct Manager {
        public var install: (TunnelProfile) async throws -> Void
        public var remove: (UUID) async throws -> Void

        public init(install: @escaping (TunnelProfile) async throws -> Void, remove: @escaping (UUID) async throws -> Void) {
            self.install = install; self.remove = remove
        }
    }

    public enum Failure: Error, Equatable, Sendable {
        case operationInProgress
        /// An unfinished earlier save was resolved and the stored document is no longer the revision the caller edited.
        case revisionChanged
        /// The transaction journal cannot be read; nothing is changed until it can be.
        case journalUnreadable
    }

    /// Why the profile list cannot be trusted. Never shown as an empty list, and nothing is deleted while it holds.
    public enum Unavailable: Equatable, Sendable {
        case journalUnreadable, profilesUnreadable, keychainUnavailable
    }

    /// Work that could not finish yet; each item is retried by the next `restore()`.
    public struct Pending: Equatable, Sendable {
        public var saves: [UUID] = []
        public var deletions: [UUID] = []
        public var retiringItems = 0
        public init() {}
        public var isEmpty: Bool {
            saves.isEmpty && deletions.isEmpty && retiringItems == 0
        }
    }

    public enum Restoration {
        /// `unreadable` names stored documents that could not be read (kept on disk, never deleted). `keyMissing` names listed
        /// profiles whose private-key item is not in the Keychain (a backup restored to another device, where keys that are
        /// bound to the old device do not come along): they are listed, and cannot be started until their file is imported again.
        case ready(profiles: [TunnelProfile], unreadable: [UUID], pending: Pending, keyMissing: [UUID])
        case unavailable(Unavailable)
    }

    /// Test seam: a point at which a test simulates sudden termination. A save passes them in this order, `retired` once for each
    /// replaced item, so not for a new tunnel; a deletion passes `deletionIntentWritten`, then `retired` once all its items are gone.
    public enum SavePoint: Equatable, Sendable {
        case intentWritten, keysStored, documentSaved, installed, committed, retired, deletionIntentWritten
    }

    /// Thrown by the crash hook; the operation is abandoned at once, as a killed process would.
    public struct SimulatedTermination: Error {
        public init() {}
    }

    fileprivate struct Journal: Codable {
        var pendingSaves: [PendingSave] = []
        /// Persistent references of superseded items, retired after the commit that replaced them.
        var retiring: [Data] = []
        var deleting: [TunnelProfile] = []

        init() {}
        init(from decoder: any Decoder) throws {
            let values = try decoder.container(keyedBy: CodingKeys.self)
            pendingSaves = try values.decodeIfPresent([PendingSave].self, forKey: .pendingSaves) ?? []
            retiring = try values.decodeIfPresent([Data].self, forKey: .retiring) ?? []
            deleting = try values.decodeIfPresent([TunnelProfile].self, forKey: .deleting) ?? []
        }

        var isEmpty: Bool {
            pendingSaves.isEmpty && retiring.isEmpty && deleting.isEmpty
        }
    }

    fileprivate struct PendingSave: Codable {
        var profileID: UUID
        /// Items this save writes, chosen before the first write; unreferenced until the document commits.
        var newKeys: [SecretID]
        /// The document before the save (nil for a new profile) and the one this save writes (nil until its keys exist).
        var previous: TunnelProfile?
        var saved: TunnelProfile?
        /// References the committed document no longer holds; retired after the commit.
        var retired: [Data] = []
        /// Set once an undo began, so a later launch rolls back instead of forward.
        var rollingBack = false
        /// The manager may still hold the failed revision; the next undo reinstalls the previous one (or removes it).
        var managerPending = false
        /// True when the save failed because someone else had changed or deleted the system's configuration: no undo touches the
        /// manager then, in this process or a later one. Optional, so that a journal written before this field existed still decodes.
        var leavesManager: Bool?
    }

    private let store: ProfileStore
    private let keychain: any PersistentReferenceSecretStore
    private let composition: ProfileComposition
    private let journalURL: URL
    private let crashPoint: ((SavePoint) throws -> Void)?
    private var working = false
    /// Documents found unreadable. `ProfileStore.takeQuarantinedProfiles` drains, so a later restore would otherwise see an
    /// empty list and report it as trustworthy.
    private var quarantined: Set<UUID> = []

    public init(
        container: URL, store: ProfileStore, keychain: any PersistentReferenceSecretStore,
        crashPoint: ((SavePoint) throws -> Void)? = nil,
    ) {
        self.store = store; self.keychain = keychain; self.crashPoint = crashPoint
        composition = ProfileComposition(strategy: .persistentReferences(keychain))
        journalURL = container.appendingPathComponent("mobile-profile-transactions.json")
    }

    public var isBusy: Bool {
        working
    }

    // MARK: Save

    /// Stores new items, writes the document and installs it; any thrown error (cancellation included) undoes the save. Old
    /// items retire only after the commit, and a failed retirement stays journalled for `restore()`.
    public func save(
        _ profile: TunnelProfile, secrets: borrowing ParsedSecrets, previous: TunnelProfile?, manager: Manager,
    ) async throws -> TunnelProfile {
        try begin()
        defer { working = false }
        try await settlePending(profile.id, previous: previous, manager: manager)
        var plan: [SecretRef: SecretID] = [:]
        for reference in [profile.secrets.privateKey] + Array(profile.secrets.presharedKeys.values) where plan[reference] == nil {
            let kind: SecretID.Kind = reference == profile.secrets.privateKey ? .privateKey : .presharedKey
            plan[reference] = SecretID(profileID: profile.id, kind: kind)
        }
        var intent = PendingSave(
            profileID: profile.id,
            newKeys: plan.values.sorted { $0.account < $1.account },
            previous: previous,
        )
        try record(intent)
        do {
            try crashPoint?(.intentWritten)
            let saved = try await SecretTransaction(strategy: .persistentReferences(keychain), planned: plan)
                .store(profile, secrets: secrets)
            intent.saved = Self.publicCopy(saved)
            intent.retired = Self.retired(previous: previous, saved: saved)
            try record(intent)
            try crashPoint?(.keysStored)
            return try await finish(saved, intent: &intent, previous: previous, manager: manager)
        } catch {
            try await abandon(error, intent: intent, previous: previous, manager: manager)
        }
    }

    /// An edit of the on-demand options alone: no item is written or retired, so the provider revision is unchanged.
    public func saveKeepingKeys(_ profile: TunnelProfile, previous: TunnelProfile, manager: Manager) async throws -> TunnelProfile {
        try begin()
        defer { working = false }
        try await settlePending(profile.id, previous: previous, manager: manager)
        var intent = PendingSave(profileID: profile.id, newKeys: [], previous: previous, saved: Self.publicCopy(profile))
        try record(intent)
        do {
            try crashPoint?(.intentWritten)
            return try await finish(profile, intent: &intent, previous: previous, manager: manager)
        } catch {
            try await abandon(error, intent: intent, previous: previous, manager: manager)
        }
    }

    private func finish(
        _ saved: TunnelProfile, intent: inout PendingSave, previous _: TunnelProfile?, manager: Manager,
    ) async throws -> TunnelProfile {
        try await store.save(saved)
        try crashPoint?(.documentSaved)
        try await manager.install(Self.wire(saved))
        try crashPoint?(.installed)
        // Committed. From here the save reports success whatever happens to the journal or the retirement.
        await commit(intent)
        return saved
    }

    private func abandon(
        _ error: any Error, intent: PendingSave, previous: TunnelProfile?, manager: Manager,
    ) async throws -> Never {
        if error is SimulatedTermination { throw error }
        // Cancellation must not cut the undo short; a part that fails stays journalled for `restore()`.
        await Task { await self.rollBack(intent, previous: previous, manager: manager, after: error) }.value
        throw error
    }

    private func commit(_ intent: PendingSave) async {
        guard var journal = try? readJournal() else {
            await retireDirectly(intent.retired)
            return
        }
        complete(intent, in: &journal)
        guard (try? writeJournal(journal)) != nil else {
            await retireDirectly(intent.retired)
            return
        }
        do {
            try crashPoint?(.committed)
            guard !journal.retiring.isEmpty else { return }
            try await retire(&journal)
            try writeJournal(journal)
        } catch { /* The journal keeps what remains for `restore()`. */ }
    }

    private func complete(_ intent: PendingSave, in journal: inout Journal) {
        journal.pendingSaves.removeAll { $0.profileID == intent.profileID }
        journal.retiring.append(contentsOf: intent.retired.filter { !journal.retiring.contains($0) })
    }

    /// The journal cannot be written; the committed save must still report success, so retirement is attempted at once.
    private func retireDirectly(_ references: [Data]) async {
        for reference in references {
            try? await deleteItem(reference)
        }
    }

    // MARK: Delete

    /// The caller has already stopped a tunnel that may be running. The intent is journalled before the manager, the items or
    /// the document are touched; a failure leaves it for `restore()`, and the document goes last so the references survive.
    /// An unfinished save of the tunnel is not resolved first: that would install its VPN configuration again, and a person who
    /// refuses the system's prompt could never delete the tunnel. The items it wrote go with the tunnel's.
    public func delete(_ profile: TunnelProfile, manager: Manager) async throws {
        try begin()
        defer { working = false }
        var journal = try readJournal()
        if !journal.deleting.contains(where: { $0.id == profile.id }) {
            journal.deleting.append(Self.publicCopy(profile) ?? profile)
            try writeJournal(journal)
        }
        try crashPoint?(.deletionIntentWritten)
        try await finishDeletion(profile, in: &journal, manager: manager) { try self.crashPoint?(.retired) }
        try writeJournal(journal)
    }

    // MARK: Restore

    /// Resolves what an earlier process left, then lists the profiles: the visible profile, its manager and its items agree
    /// before the list is shown. A locked Keychain, an unreadable store or journal is reported as unavailable instead of an
    /// empty list, and nothing is deleted while it holds. Safe to run again; unfinished work stays pending.
    /// `protectedDataAvailable` is true only when the caller knows that the device is unlocked: a document that cannot be read
    /// then is at fault itself, so it is named in `unreadable` even when no other can be read. Otherwise the store counts as locked.
    public func restore(manager: Manager, protectedDataAvailable: Bool = false) async -> Restoration {
        guard !working else { return .unavailable(.journalUnreadable) }
        working = true
        defer { working = false }
        guard var journal = try? readJournal() else { return .unavailable(.journalUnreadable) }
        let listed: [TunnelProfile]
        do { listed = try await store.list() }
        catch { return .unavailable(.profilesUnreadable) }
        await quarantined.formUnion(store.takeQuarantinedProfiles())
        quarantined.subtract(listed.map(\.id))
        if listed.isEmpty, !quarantined.isEmpty, !protectedDataAvailable { return .unavailable(.profilesUnreadable) }
        if !(listed.isEmpty && journal.isEmpty), await keychainDenied(listed) { return .unavailable(.keychainUnavailable) }
        var pending = Pending()
        // A save of a tunnel that is being deleted ends with the deletion.
        for intent in journal.pendingSaves where !journal.deleting.contains(where: { $0.id == intent.profileID }) {
            do { try await resolve(intent, in: &journal, manager: manager) }
            catch { pending.saves.append(intent.profileID) }
            try? writeJournal(journal)
        }
        for profile in journal.deleting {
            do {
                try await finishDeletion(profile, in: &journal, manager: manager)
                quarantined.remove(profile.id)
            } catch { pending.deletions.append(profile.id) }
            try? writeJournal(journal)
        }
        try? await retire(&journal)
        try? writeJournal(journal)
        pending.retiringItems = journal.retiring.count
        guard let visible = try? await store.list() else { return .unavailable(.profilesUnreadable) }
        let unreadable = quarantined.sorted { $0.uuidString < $1.uuidString }
        return await .ready(profiles: visible, unreadable: unreadable, pending: pending, keyMissing: keysMissing(visible))
    }

    /// A locked or denied Keychain answers `.locked`, `.system` or `.unavailable`; a missing item is just a missing key.
    private func keychainDenied(_ profiles: [TunnelProfile]) async -> Bool {
        for profile in profiles {
            guard case let .keychain(reference) = profile.secrets.privateKey else { continue }
            do { _ = try await keychain.load(persistentReference: reference) }
            catch SecretStoreError.notFound { continue }
            catch { return true }
        }
        return false
    }

    // MARK: Resolution
}

extension MobileProfileRepository {
    /// Everything of the tunnel goes, the document last: its manager, the items of the document the caller holds and of the
    /// stored one, and those an unfinished save wrote or was to replace. On success the journal holds nothing about it; the
    /// caller writes it. `itemsDeleted` runs before the document goes.
    private func finishDeletion(
        _ profile: TunnelProfile, in journal: inout Journal, manager: Manager, itemsDeleted: () throws -> Void = {},
    ) async throws {
        try await removeManager(profile.id, manager)
        let saves = journal.pendingSaves.filter { $0.profileID == profile.id }
        let stored = try? await storedDocument(profile.id)
        let documents = [profile, stored].compactMap(\.self) + saves.flatMap { [$0.previous, $0.saved].compactMap(\.self) }
        for document in documents {
            try await composition.deleteSecrets(of: document)
        }
        for id in saves.flatMap(\.newKeys) {
            do { try await keychain.delete(id) }
            catch SecretStoreError.notFound { /* Already gone. */ }
        }
        try itemsDeleted()
        do { try await store.delete(profile.id) }
        catch ProfileStoreError.notFound { /* Idempotent on replay. */ }
        journal.pendingSaves.removeAll { $0.profileID == profile.id }
        journal.deleting.removeAll { $0.id == profile.id }
    }

    /// Deletes a tunnel whose document cannot be read (`unreadable` of a restoration). The caller has stopped a tunnel that may be
    /// running. The document cannot name its items, so `purgeKeys` deletes every item stored for the identity. The document goes
    /// last: until then a failure leaves the tunnel reported, and the deletion can be asked for again.
    public func deleteUnreadable(_ id: UUID, manager: Manager, purgeKeys: (UUID) async throws -> Void) async throws {
        try begin()
        defer { working = false }
        var journal = try readJournal()
        let readable = try? await store.load(id)
        guard quarantined.contains(id), readable == nil else { throw Failure.revisionChanged }
        try await removeManager(id, manager)
        try await purgeKeys(id)
        // Before the document goes, so no later launch finishes or undoes a save of a tunnel that is gone.
        journal.pendingSaves.removeAll { $0.profileID == id }
        journal.deleting.removeAll { $0.id == id }
        try writeJournal(journal)
        do { try await store.delete(id) }
        catch ProfileStoreError.notFound { /* Already gone. */ }
        quarantined.remove(id)
    }

    /// The listed profiles whose private-key item does not exist. Only a plain "not found" counts: any other answer (locked,
    /// denied, unavailable) says nothing about the item, and the profile is not flagged.
    private func keysMissing(_ profiles: [TunnelProfile]) async -> [UUID] {
        var missing: [UUID] = []
        for profile in profiles {
            guard case let .keychain(reference) = profile.secrets.privateKey else { continue }
            do { _ = try await keychain.load(persistentReference: reference) }
            catch SecretStoreError.notFound { missing.append(profile.id) }
            catch { continue }
        }
        return missing
    }

    /// What `removeLeftoverKeys` did.
    public enum LeftoverKeyCleanup: Equatable, Sendable {
        /// Every WGEX Keychain item was deleted: the store held nothing, so none of them could be live.
        case removed
        /// The store holds a tunnel, an unreadable document or unfinished work: nothing is deleted, ever, on this launch.
        case notEmpty
        /// Protected data is not available yet, another operation is running, the store or journal could not be read, or the
        /// deletion failed: nothing was decided, try again at the next launch.
        case undecided
    }

    /// Keychain items survive deleting the app, so a reinstall starts with the old keys still stored. For the first launch
    /// after an install (the caller's marker is absent) this deletes WGEX's leftover items, and only when it is certain none
    /// is live: protected data is available, the store was read, and it holds no tunnel, no unreadable document and no
    /// journal entry. It holds the repository's operation lock, so no save can start in the meantime. Never called at other
    /// times, and never a sweep of "unreferenced" items.
    public func removeLeftoverKeys(
        protectedDataAvailable: Bool, wipe: () async throws -> Void,
    ) async -> LeftoverKeyCleanup {
        guard protectedDataAvailable, !working else { return .undecided }
        working = true
        defer { working = false }
        guard let journal = try? readJournal(), let listed = try? await store.list() else { return .undecided }
        guard listed.isEmpty, quarantined.isEmpty, journal.isEmpty else { return .notEmpty }
        do { try await wipe() } catch { return .undecided }
        return .removed
    }

    /// The stored document decides. The one this save wrote finishes forward; anything else (the previous revision, or a
    /// newer one) is left as it is and only this save's orphan items go.
    private func resolve(_ intent: PendingSave, in journal: inout Journal, manager: Manager) async throws {
        let stored = try await storedDocument(intent.profileID)
        let wroteIt = Self.wrote(intent, stored)
        if wroteIt, !intent.rollingBack {
            if let saved = intent.saved {
                try await manager.install(Self.wire(saved))
            }
            complete(intent, in: &journal)
        } else {
            var undoing = intent
            do { try await undo(&undoing, restoring: nil, manager: manager) }
            catch {
                if let index = journal.pendingSaves.firstIndex(where: { $0.profileID == intent.profileID }) {
                    journal.pendingSaves[index] = undoing
                }
                throw error
            }
            journal.pendingSaves.removeAll { $0.profileID == intent.profileID }
        }
    }

    /// The common undo. The document is written only when the stored one is exactly what this save wrote. The manager goes
    /// back before the new items are deleted, so it never points at an item that is gone. Throws when a part must be retried.
    private func undo(
        _ intent: inout PendingSave, restoring: TunnelProfile?, manager: Manager,
    ) async throws {
        intent.rollingBack = true
        let target = restoring ?? intent.previous
        let wrote = try await Self.wrote(intent, storedDocument(intent.profileID))
        if wrote {
            if let target {
                try await store.save(target)
            } else {
                do { try await store.delete(intent.profileID) }
                catch ProfileStoreError.notFound { /* Already gone. */ }
            }
            intent.managerPending = intent.leavesManager != true
        }
        let now = try await storedDocument(intent.profileID)
        if intent.managerPending {
            if let target {
                try await manager.install(Self.wire(target))
            } else {
                try await removeManager(intent.profileID, manager)
            }
            intent.managerPending = false
        }
        // Items a surviving (newer) document still references are never deleted, whatever the intent says.
        let held = Set(now.map(Self.references) ?? [])
        let added = Set(intent.saved.map(Self.references) ?? []).subtracting(intent.previous.map(Self.references) ?? [])
        guard held.isDisjoint(with: added) else { return }
        var failure: any Error?
        for id in intent.newKeys {
            do { try await keychain.delete(id) }
            catch SecretStoreError.notFound { /* Already gone. */ }
            catch { failure = error }
        }
        if let failure { throw failure }
    }

    /// Whether an install saved nothing because the system's configuration was changed or deleted by someone else meanwhile, the
    /// only case in which the client's `install` throws these. The undo then leaves the manager as it is: the previous revision
    /// would replace that change, or create what was deleted.
    private static func leftToOthers(_ error: any Error) -> Bool {
        switch error as? TunnelError {
        case .revisionConflict?, .profileNotFound?: true
        default: false
        }
    }

    private func rollBack(_ intent: PendingSave, previous: TunnelProfile?, manager: Manager, after error: any Error) async {
        var intent = intent
        intent.rollingBack = true
        // The failed save may already have changed the manager, so the undo must put the previous state back; this is
        // journalled before the first write so a crash in between still repairs the manager.
        let leavesManager = Self.leftToOthers(error)
        intent.leavesManager = leavesManager ? true : nil
        intent.managerPending = intent.saved != nil && !leavesManager
        if var journal = try? readJournal() {
            journal.pendingSaves.removeAll { $0.profileID == intent.profileID }
            journal.pendingSaves.append(intent)
            try? writeJournal(journal)
        }
        do { try await undo(&intent, restoring: previous, manager: manager) }
        catch {
            if var journal = try? readJournal() {
                journal.pendingSaves.removeAll { $0.profileID == intent.profileID }
                journal.pendingSaves.append(intent)
                try? writeJournal(journal)
            }
            return
        }
        if var journal = try? readJournal() {
            journal.pendingSaves.removeAll { $0.profileID == intent.profileID }
            try? writeJournal(journal)
        }
    }

    /// A new save found an unfinished earlier one for the same profile: it is resolved first, and this save proceeds only when
    /// that leaves the document the caller based its edit on.
    private func settlePending(_ id: UUID, previous: TunnelProfile?, manager: Manager) async throws {
        var journal = try readJournal()
        if journal.deleting.contains(where: { $0.id == id }) { throw Failure.operationInProgress }
        if let intent = journal.pendingSaves.first(where: { $0.profileID == id }) {
            try await resolve(intent, in: &journal, manager: manager)
            try writeJournal(journal)
        }
        let stored = try await storedDocument(id)
        guard Self.publicCopy(stored) == Self.publicCopy(previous) else { throw Failure.revisionChanged }
    }

    // MARK: Helpers

    private func begin() throws {
        guard !working else { throw Failure.operationInProgress }
        working = true
    }

    private func removeManager(_ id: UUID, _ manager: Manager) async throws {
        do { try await manager.remove(id) }
        catch TunnelError.profileNotFound { /* No manager: nothing to remove. */ }
    }
}

extension MobileProfileRepository {
    private func retire(_ journal: inout Journal) async throws {
        var remaining: [Data] = []
        var failure: any Error?
        // An item a stored document still points at is never deleted, whatever the journal says.
        let inUse = try await Set(store.list().flatMap(Self.references))
        for reference in journal.retiring {
            if inUse.contains(reference) { continue }
            do {
                try await deleteItem(reference)
                try crashPoint?(.retired)
            } catch {
                if error is SimulatedTermination { throw error }
                remaining.append(reference)
                failure = error
            }
        }
        journal.retiring = remaining
        if let failure { throw failure }
    }

    private func deleteItem(_ reference: Data) async throws {
        do { try await keychain.delete(persistentReference: reference) }
        catch SecretStoreError.notFound { /* Retirement is idempotent. */ }
    }

    private func storedDocument(_ id: UUID) async throws -> TunnelProfile? {
        do { return try await store.load(id) }
        catch ProfileStoreError.notFound { return nil }
    }

    private func record(_ intent: PendingSave) throws {
        var journal = try readJournal()
        journal.pendingSaves.removeAll { $0.profileID == intent.profileID }
        journal.pendingSaves.append(intent)
        try writeJournal(journal)
    }

    private func readJournal() throws -> Journal {
        do {
            guard let data = try ProfileStore.ifPresent({ try Data(contentsOf: journalURL) }) else { return Journal() }
            return try JSONDecoder().decode(Journal.self, from: data)
        } catch { throw Failure.journalUnreadable }
    }

    private func writeJournal(_ journal: Journal) throws {
        try FileManager.default.createDirectory(at: journalURL.deletingLastPathComponent(), withIntermediateDirectories: true)
        try JSONEncoder().encode(journal).write(to: journalURL, options: .atomic)
    }

    private static func wrote(_ intent: PendingSave, _ stored: TunnelProfile?) -> Bool {
        guard let saved = intent.saved, let stored else { return false }
        return publicCopy(stored) == saved
    }

    /// What the system manager is handed: the profile without its kept original text, which stays in the app's own document.
    private static func wire(_ profile: TunnelProfile) -> TunnelProfile {
        var copy = profile
        copy.original = nil
        return copy
    }

    fileprivate static func publicCopy(_ profile: TunnelProfile?) -> TunnelProfile? {
        guard var profile else { return nil }
        profile.original = nil
        return profile
    }

    private static func references(_ profile: TunnelProfile) -> [Data] {
        var result: [Data] = []
        let all = [profile.secrets.privateKey] + Array(profile.secrets.presharedKeys.values)
            + Array(profile.secrets.carrierCredentials.values)
        for case let .keychain(reference) in all where !result.contains(reference) {
            result.append(reference)
        }
        return result
    }

    private static func retired(previous: TunnelProfile?, saved: TunnelProfile) -> [Data] {
        let kept = Set(references(saved))
        return (previous.map(references) ?? []).filter { !kept.contains($0) }
    }
}
