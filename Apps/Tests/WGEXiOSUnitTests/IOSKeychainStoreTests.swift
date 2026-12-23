// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal
import Foundation
import Security
import Testing
import WGEXCore
import WGEXProfileStore

/// Where a test may use the real `KeychainSecretStore`: the simulator's own Keychain, never a device's or a Mac's. The test plan
/// sets `WGEX_HOSTED_TESTS`, which keeps the app that hosts the tests on its fakes, so its clean-up of the Keychain at a first
/// launch cannot run beside them.
internal enum HostedKeychain {
    internal static var isSimulator: Bool {
        #if targetEnvironment(simulator)
            true
        #else
            false
        #endif
    }

    internal static func requireQuietHost() throws {
        try #require(ProcessInfo.processInfo.environment["WGEX_HOSTED_TESTS"] == "1", "run with the WGEX-iOS test plan")
    }

    /// Unsigned simulator hosts have no application identifier, so the Keychain answers -34018.
    internal static var systemKeychainAvailable: Bool {
        guard isSimulator else { return false }
        let query: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: "wgex-keychain-probe",
            kSecAttrAccount: "probe",
            kSecReturnData: false,
        ]
        let status = SecItemCopyMatching(query as CFDictionary, nil)
        return status != errSecMissingEntitlement
    }
}

/// The store against the system: the stand-ins of the other tests accept any access group, protection class and reference.
@Suite(.enabled(if: HostedKeychain.systemKeychainAvailable, "Uses the simulator's Keychain only."))
private struct IOSKeychainStoreTests {
    private func key() throws -> SecretBytes {
        var bytes = try SecretBytes(zeroedCount: 32)
        try PrivateKey.generate().encode(into: &bytes)
        return bytes
    }

    @Test
    func `the system's Keychain stores, replaces and deletes a key, and says when it is gone`() async throws {
        try HostedKeychain.requireQuietHost()
        let store = KeychainSecretStore()
        let id = SecretID(profileID: UUID(), kind: .privateKey)
        let bytes = try key()
        try await store.store(SecretBytes(parsing: bytes), for: id)
        do {
            #expect(try await store.exists(id))
            let loaded = try await store.load(id)
            let isStored = loaded.constantTimeEquals(bytes)
            #expect(isStored)
            await #expect(throws: SecretStoreError.duplicate) { try await store.store(SecretBytes(zeroedCount: 32), for: id) }
            let next = try key()
            try await store.replace(id, with: SecretBytes(parsing: next))
            let replaced = try await store.load(id)
            let isReplaced = replaced.constantTimeEquals(next)
            #expect(isReplaced)
            try await store.delete(id)
            #expect(try await !store.exists(id))
            await #expect(throws: SecretStoreError.notFound) { _ = try await store.load(id) }
        } catch {
            try? await store.delete(id)
            throw error
        }
    }

    @Test
    func `a persistent reference from the system loads and deletes the item it names`() async throws {
        try HostedKeychain.requireQuietHost()
        let store = KeychainSecretStore()
        let id = SecretID(profileID: UUID(), kind: .presharedKey)
        let bytes = try key()
        try await store.store(SecretBytes(parsing: bytes), for: id)
        do {
            let reference = try await store.persistentReference(for: id)
            #expect(!reference.isEmpty)
            let loaded = try await store.load(persistentReference: reference)
            let isStored = loaded.constantTimeEquals(bytes)
            #expect(isStored)
            try await store.delete(persistentReference: reference)
            #expect(try await !store.exists(id))
            await #expect(throws: SecretStoreError.notFound) { _ = try await store.load(persistentReference: reference) }
        } catch {
            try? await store.delete(id)
            throw error
        }
    }
}
