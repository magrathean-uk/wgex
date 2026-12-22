// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal
import Foundation
import Synchronization
import WGEXCore
import WGEXProfileStore

/// An in-memory stand-in for the Keychain. Nothing here reaches the host or simulator Keychain; test keys are throwaway.
internal final class FakeKeychain: PersistentReferenceSecretStore, @unchecked Sendable {
    private let items = Mutex<[SecretID: [UInt8]]>([:])
    private let failStores = Mutex(false)
    private let failDeletes = Mutex(false)
    private let locked = Mutex(false)

    internal var count: Int {
        items.withLock { $0.count }
    }

    internal var accounts: Set<String> {
        items.withLock { Set($0.keys.map(\.account)) }
    }

    internal func failFurtherStores() {
        failStores.withLock { $0 = true }
    }

    /// While set, every delete throws `.locked` and removes nothing; clear it to let a retry through.
    internal func failDeletes(_ fail: Bool) {
        failDeletes.withLock { $0 = fail }
    }

    /// While set, reading an item by reference throws `.locked`, as before the first unlock.
    internal func lock(_ value: Bool) {
        locked.withLock { $0 = value }
    }

    internal func contains(_ reference: Data) -> Bool {
        guard let id = Self.id(reference) else { return false }
        return items.withLock { $0[id] != nil }
    }

    private static func bytes(of secret: borrowing SecretBytes) -> [UInt8] {
        secret.withUnsafeBytes { (raw: UnsafeRawBufferPointer) -> [UInt8] in Array(raw) }
    }

    private static func reference(_ id: SecretID) -> Data {
        Data("ref:\(id.profileID.uuidString):\(id.kind.rawValue):\(id.id.uuidString)".utf8)
    }

    private static func id(_ reference: Data) -> SecretID? {
        let parts = String(decoding: reference, as: UTF8.self).split(separator: ":").map(String.init)
        guard parts.count == 4, parts[0] == "ref", let profile = UUID(uuidString: parts[1]),
              let kind = SecretID.Kind(rawValue: parts[2]), let id = UUID(uuidString: parts[3]) else { return nil }
        return SecretID(profileID: profile, kind: kind, id: id)
    }

    internal func store(_ secret: consuming SecretBytes, for id: SecretID) async throws(SecretStoreError) {
        guard !failStores.withLock({ $0 }) else { throw .locked }
        let bytes = Self.bytes(of: secret)
        try items.withLock { items throws(SecretStoreError) in
            guard items[id] == nil else { throw .duplicate }
            items[id] = bytes
        }
    }

    internal func load(_ id: SecretID) async throws(SecretStoreError) -> SecretBytes {
        guard let bytes = items.withLock({ $0[id] }) else { throw .notFound }
        guard var buffer = try? SecretBytes(zeroedCount: bytes.count) else { throw .system(-1) }
        buffer.withUnsafeMutableBytes { destination in
            bytes.withUnsafeBytes { destination.copyMemory(from: $0) }
        }
        return buffer
    }

    internal func delete(_ id: SecretID) async throws(SecretStoreError) {
        guard !failDeletes.withLock({ $0 }) else { throw .locked }
        guard items.withLock({ $0.removeValue(forKey: id) }) != nil else { throw .notFound }
    }

    internal func replace(_ id: SecretID, with secret: consuming SecretBytes) async throws(SecretStoreError) {
        let bytes = Self.bytes(of: secret)
        try items.withLock { items throws(SecretStoreError) in
            guard items[id] != nil else { throw .notFound }
            items[id] = bytes
        }
    }

    internal func exists(_ id: SecretID) async throws(SecretStoreError) -> Bool {
        items.withLock { $0[id] != nil }
    }

    internal func persistentReference(for id: SecretID) async throws(SecretStoreError) -> Data {
        guard items.withLock({ $0[id] != nil }) else { throw .notFound }
        return Self.reference(id)
    }

    internal func load(persistentReference: Data) async throws(SecretStoreError) -> SecretBytes {
        guard !locked.withLock({ $0 }) else { throw .locked }
        guard let id = Self.id(persistentReference) else { throw .notFound }
        return try await load(id)
    }

    internal func delete(persistentReference: Data) async throws(SecretStoreError) {
        guard let id = Self.id(persistentReference) else { throw .notFound }
        try await delete(id)
    }
}
