// SPDX-License-Identifier: MIT
import Foundation
import Testing
import WGEXCore
import WGEXProfileStore

/// #13: documents written by older versions, frozen as files (Tests/Fixtures/roundtrip/older-documents), still load with every
/// setting they held and are rewritten once at the current version. The existing store tests derive their old documents from
/// today's encoder, which cannot notice a renamed field; these files can.
private struct RoundTripOlderDocumentTests {
    private static let id = "5EED0001-0000-4000-8000-000000000013"

    @Test(arguments: [1, 2, 3])
    func `a frozen older document loads whole and is rewritten at the current version`(_ version: Int) async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("wgex-b7-old-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: root) }
        let folder = root.appendingPathComponent("profiles")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        let document = folder.appendingPathComponent("\(Self.id).json")
        try FileManager.default.copyItem(
            at: RoundTripSerialisationTests.fixtureURL("roundtrip/older-documents/v\(version)-tunnel.json"), to: document,
        )
        let profile = try #require(try await ProfileStore(container: root, admitsIncomplete: true).list().first)
        #expect(profile.id.uuidString == Self.id && profile.name == "Old tunnel")
        #expect(profile.interface.addresses.map(\.description) == ["10.77.2.2/32"] && profile.interface.dns.count == 1)
        #expect(profile.interface.installsNoRoutes, "Table = off was held in the old document")
        #expect(profile.peers.count == 1 && profile.peers[0].persistentKeepalive == 25 && profile.peers[0].hasPresharedKey)
        #expect(profile.exclusions == .empty)
        #expect(!profile.protection.killSwitch && profile.protection.alwaysOnLockdown == (version == 3))
        // Version 1 had no hook list; version 2 did, and its text comes back verbatim.
        #expect(profile.hooks.map(\.text) == (version == 1 ? [] : ["sysctl -w net.ipv4.ip_forward=1", "echo up", "echo down"]))
        let rewritten = try JSONDecoder().decode(ProfileDocument.self, from: Data(contentsOf: document))
        #expect(rewritten.schemaVersion == ProfileDocument.currentSchemaVersion && rewritten.profile == profile)
        #expect(try FileManager.default.contentsOfDirectory(atPath: folder.path) == [document.lastPathComponent])
        #expect(try await ProfileStore(container: root, admitsIncomplete: true).list() == [profile], "a second load changes nothing")
    }
}
