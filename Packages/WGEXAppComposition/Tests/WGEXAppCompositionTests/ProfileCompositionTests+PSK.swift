// SPDX-License-Identifier: MIT
import Foundation
import Testing
import WGEXAppComposition
import WGEXCore
import WGEXProfileStore

package extension ProfileCompositionTests {
    @Test(arguments: Scheme.allCases)
    func `rotated PSK survives reload and retires old secret`(_ scheme: Scheme) async throws {
        let root = temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: root) }
        let secrets = FakeSecrets()
        let composition = scheme.composition(secrets)
        let parsed = try fixture()
        let store = ProfileStore(container: root)
        let previous = try await composition.commit(parsed.profile, secrets: parsed.secrets, to: store)
        var edited = parsed.profile
        edited.original = nil
        let peer = try #require(edited.peers.first)
        let newReference = SecretRef.daemonStore(id: UUID())
        edited.secrets.presharedKeys[peer.publicKey] = newReference
        var bytes = try SecretBytes(zeroedCount: 64)
        try parsed.secrets.withKey(edited.secrets.privateKey) { key in
            bytes.withUnsafeMutableBytes { UnsafeMutableRawBufferPointer(rebasing: $0[0 ..< 32]).copyMemory(from: key) }
        }
        bytes.withUnsafeMutableBytes { raw in
            for index in 32 ..< 64 {
                raw[index] = 0x42
            }
        }
        let replacement = try ParsedSecrets(bytes: bytes, references: [edited.secrets.privateKey: 0 ..< 32, newReference: 32 ..< 64])
        let saved = try await composition.commit(edited, secrets: replacement, to: store, previous: previous)
        let loaded = try await store.load(saved.id)
        let reloaded = try await scheme.composition(secrets).load(loaded)
        let savedReference = try #require(loaded.secrets.presharedKeys[peer.publicKey])
        #expect(try reloaded.withKey(savedReference) { Array($0) } == Array(repeating: UInt8(0x42), count: 32))
        #expect(secrets.count == 2)
        await #expect(throws: SecretStoreError.notFound) { _ = try await composition.load(previous) }
        let json = try JSONEncoder().encode(loaded)
        #expect(!String(decoding: json, as: UTF8.self).contains(Data(repeating: 0x42, count: 32).base64EncodedString()))
        #expect(json.range(of: Data(repeating: 0x42, count: 32)) == nil)
    }
}
