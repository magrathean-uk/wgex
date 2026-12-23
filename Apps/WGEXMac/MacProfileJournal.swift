// SPDX-License-Identifier: MIT
// swiftformat:disable redundantInternal

#if os(macOS)
    import Foundation
    import WGEXCore
    import WGEXProfileStore

    /// What `MacProfileRepository` still owes, kept in its transaction file. Public documents and key identities only.
    internal struct MacProfileJournal: Codable {
        internal var deleting: [TunnelProfile] = []
        internal var retiring: [SecretID] = []
        internal var failedDeletions: [TunnelProfile] = []
        /// Daemon registrations a failed save had created and could not remove at once; `reconcile` removes them.
        internal var unregistering: [UUID] = []
        /// Saves that began and have not yet committed or been rolled back; `reconcile` resolves them after a termination.
        internal var pendingSaves: [MacPendingSave] = []
        /// Saved tunnels whose current document the daemon has not acknowledged; the next verified connection sends them.
        internal var unacknowledged: [UUID] = []
        /// Whether the file could not be read, or an entry in it could not. Never written.
        internal var damaged = false

        internal enum CodingKeys: String, CodingKey {
            case deleting, retiring, failedDeletions, unregistering, pendingSaves, unacknowledged
        }

        internal init(damaged: Bool = false) {
            self.damaged = damaged
        }

        /// Reads the entries one by one, so that one that cannot be read does not take the others with it.
        internal init(from decoder: any Decoder) throws {
            let values = try decoder.container(keyedBy: CodingKeys.self)
            var lost = false
            deleting = Self.entries(.deleting, in: values, lost: &lost)
            retiring = Self.entries(.retiring, in: values, lost: &lost)
            failedDeletions = Self.entries(.failedDeletions, in: values, lost: &lost)
            unregistering = Self.entries(.unregistering, in: values, lost: &lost)
            pendingSaves = Self.entries(.pendingSaves, in: values, lost: &lost)
            unacknowledged = Self.entries(.unacknowledged, in: values, lost: &lost)
            damaged = lost
        }

        /// Whether a save of the tunnel is still unfinished.
        internal func isSaving(_ id: UUID) -> Bool {
            pendingSaves.contains { $0.profileID == id }
        }

        internal mutating func mark(_ id: UUID, unacknowledged behind: Bool) {
            unacknowledged = unacknowledged.filter { $0 != id } + (behind ? [id] : [])
        }

        private static func entries<Value: Decodable>(
            _ key: CodingKeys, in values: KeyedDecodingContainer<CodingKeys>, lost: inout Bool,
        ) -> [Value] {
            guard values.contains(key) else { return [] }
            guard let read = try? values.decode([SalvagedEntry<Value>].self, forKey: key) else { lost = true; return [] }
            let kept = read.compactMap(\.value)
            lost = lost || kept.count != read.count
            return kept
        }

        /// What a damaged file may still ask for. It never deletes a tunnel or a key: its deletions wait until the person deletes
        /// the tunnel again, and its list of keys to retire is dropped. An unfinished save stays, because it is settled against
        /// the stored document, whose keys are never deleted.
        internal func withoutDeletions() -> MacProfileJournal {
            var kept = self
            let recorded = Set(failedDeletions.map(\.id))
            kept.failedDeletions += deleting.filter { !recorded.contains($0.id) }
            kept.deleting = []
            kept.retiring = []
            kept.damaged = false
            return kept
        }
    }

    /// One entry of a journal list, or nil when it cannot be read.
    internal struct SalvagedEntry<Value: Decodable>: Decodable {
        internal let value: Value?

        internal init(from decoder: any Decoder) throws {
            value = try? Value(from: decoder)
        }
    }

    /// Intent of one save, journalled before its first durable step. It holds public documents and secret identities
    /// only, never key material. Keys are copy-on-write: a save never overwrites a key the saved document references, so
    /// the document in the store always points at keys it was written with.
    internal struct MacPendingSave: Codable {
        internal var profileID: UUID
        /// Keys this save writes under fresh identities; unreferenced until the document commits.
        internal var newSecrets: [SecretID]
        /// Keys the committed document no longer references; retired after the commit.
        internal var retiredSecrets: [SecretID]
        /// The document before the save (nil for a new tunnel), whole so that a rollback restores its kept original, and the
        /// one this save writes, without it: the revision markers (compared with `publicCopy` on both sides).
        internal var previous: TunnelProfile?
        internal var saved: TunnelProfile
        /// Whether this save creates the daemon registration.
        internal var registersNew: Bool
        /// Set once a failed save has begun undoing itself, so a later launch rolls back instead of forward.
        internal var rollingBack = false
        /// The daemon holds a revision this save did not write; rollback leaves it alone.
        internal var leaveDaemon = false
    }
#endif
