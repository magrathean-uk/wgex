// SPDX-License-Identifier: MIT
// swiftformat:disable redundantInternal
import Foundation
import Synchronization
import WGEXCore
import WGEXDaemonProtocol

/// The daemon's own copy of the hook text a user consented to, pinned by its hash. It is the only text the daemon ever runs:
/// the hooks in the profile document are what the owner can edit, so they are never executed directly.
public struct HookConsentRecord: Codable, Sendable, Hashable {
    public struct Entry: Codable, Sendable, Hashable {
        public var phase: HookPhase
        public var text: String
        public init(phase: HookPhase, text: String) {
            self.phase = phase; self.text = text
        }

        /// See ``HookLine/hasUnsafeCharacters``.
        internal var hasUnsafeCharacters: Bool {
            HookLine(phase: phase, text: text, classification: .init(category: .notConvertible)).hasUnsafeCharacters
        }
    }

    public var profileID: UUID
    /// ``HookLine/consentHash(of:)`` of `hooks`, as the user saw it when consenting.
    public var hash: String
    /// Retained hooks in phase order, file order within a phase.
    public var hooks: [Entry]

    public init(profileID: UUID, hash: String, hooks: [Entry]) {
        self.profileID = profileID; self.hash = hash; self.hooks = hooks
    }

    /// The record for `profile`'s retained hooks, or nil when it has none.
    public init?(profile: TunnelProfile) {
        guard let hash = profile.hooksConsentHash else { return nil }
        let kept = HookPhase.allCases.flatMap { phase in profile.hooks.filter { $0.phase == phase && $0.retained } }
        self.init(profileID: profile.id, hash: hash, hooks: kept.map { Entry(phase: $0.phase, text: $0.text) })
    }

    /// True when the stored text still hashes to the stored hash (the file was not altered or corrupted).
    public var isIntact: Bool {
        HookLine.consentHash(of: hooks.map { HookLine(phase: $0.phase, text: $0.text, classification: .init(category: .notConvertible)) })
            == hash
    }
}

public protocol HookConsentStoring: Sendable {
    func load(_ profileID: UUID) throws -> HookConsentRecord?
    func save(_ record: HookConsentRecord) throws
    func remove(_ profileID: UUID) throws
    func removeAll() throws
}

/// Root-owned, mode 0600 files below the daemon's state directory (`StateDirectory` refuses any other owner, mode or link).
public final class DirectoryHookConsentStore: HookConsentStoring {
    private let directory: StateDirectory

    public init(directory: StateDirectory) throws {
        self.directory = try directory.directory("hooks")
    }

    private func name(_ id: UUID) -> String {
        id.uuidString.lowercased() + ".json"
    }

    public func load(_ profileID: UUID) throws -> HookConsentRecord? {
        guard let data = try directory.read(name(profileID)) else { return nil }
        let record = try JSONDecoder().decode(HookConsentRecord.self, from: data)
        guard record.profileID == profileID else { throw DaemonFailure.stateInvalidDocument }
        return record
    }

    public func save(_ record: HookConsentRecord) throws {
        try directory.replace(name(record.profileID), with: JSONEncoder().encode(record))
    }

    public func remove(_ profileID: UUID) throws {
        try directory.remove(name(profileID))
    }

    public func removeAll() throws {
        try directory.removeFiles()
    }
}

/// Keeps records in memory; tests and compositions without a state directory.
public final class InMemoryHookConsentStore: HookConsentStoring {
    private let values = Mutex<[UUID: HookConsentRecord]>([:])
    public init() {}

    public func load(_ profileID: UUID) throws -> HookConsentRecord? {
        values.withLock { $0[profileID] }
    }

    public func save(_ record: HookConsentRecord) throws {
        values.withLock { $0[record.profileID] = record }
    }

    public func remove(_ profileID: UUID) throws {
        values.withLock { _ = $0.removeValue(forKey: profileID) }
    }

    public func removeAll() throws {
        values.withLock { $0 = [:] }
    }
}
