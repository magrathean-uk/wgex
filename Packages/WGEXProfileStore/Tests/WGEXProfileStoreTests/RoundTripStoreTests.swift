// SPDX-License-Identifier: MIT
import Darwin
import Foundation
import Testing
import WGEXCore
import WGEXProfileStore

/// #13: older documents load and export what they held, and a store that cannot finish a write keeps the previous document
/// and leaves nothing beside it.
private struct RoundTripStoreTests {
    private static func container() throws -> URL {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("wgex-b7-store-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        return url
    }

    private static func parsed(_ fixture: String) throws -> ParsedConfiguration {
        let text = try String(contentsOf: RoundTripSerialisationTests.fixtureURL("conf/\(fixture).conf"), encoding: .utf8)
        return try RoundTripSerialisationTests.parse(text, name: "Old tunnel")
    }

    private static func document(of parsed: borrowing ParsedConfiguration) -> TunnelProfile {
        var profile = parsed.profile
        profile.original = nil
        profile.protection.ipv6Policy = .blockOutside
        return profile
    }

    private static func profile(_ fixture: String = "hooks-classified") throws -> TunnelProfile {
        try document(of: parsed(fixture))
    }

    private static func write(_ profile: TunnelProfile, version: Int, removing keys: [String], in root: URL) throws -> URL {
        let url = root.appendingPathComponent("profiles").appendingPathComponent(profile.id.uuidString + ".json")
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        var object = try #require(JSONSerialization
            .jsonObject(with: ProfileDocument(profile: profile, schemaVersion: version).encoded()) as? [String: Any])
        var stored = try #require(object["profile"] as? [String: Any])
        for key in keys { stored.removeValue(forKey: key) }
        object["profile"] = stored
        try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys]).write(to: url)
        return url
    }

    @Test(arguments: [(1, ["exclusions", "hooks"]), (2, ["exclusions", "hooks"]), (2, ["exclusions"]), (3, [])])
    func `an older document loads, is rewritten once at the current version and exports the settings it held`(
        _ older: (Int, [String]),
    ) async throws {
        let root = try Self.container()
        defer { try? FileManager.default.removeItem(at: root) }
        let parsed = try Self.parsed("interop-ignored-fwmark")
        let profile = Self.document(of: parsed)
        let exported = try RoundTripSerialisationTests.export(parsed)
        let url = try Self.write(profile, version: older.0, removing: older.1, in: root)
        let loaded = try #require(try await ProfileStore(container: root, admitsIncomplete: true).list().first)
        #expect(loaded.interface == profile.interface && loaded.peers == profile.peers && loaded.name == profile.name)
        #expect(loaded.hooks.isEmpty && loaded.exclusions == .empty)
        let reexported = try RoundTripSerialisationTests.export(loaded, secrets: parsed.secrets)
        #expect(reexported == exported)
        let reread = try RoundTripSerialisationTests.parse(reexported)
        #expect(reread.profile.interface == loaded.interface && reread.profile.peers == loaded.peers)
        let rewritten = try JSONDecoder().decode(ProfileDocument.self, from: Data(contentsOf: url))
        #expect(rewritten.schemaVersion == ProfileDocument.currentSchemaVersion)
        #expect(try FileManager.default.contentsOfDirectory(atPath: url.deletingLastPathComponent().path) == [url.lastPathComponent])
    }

    @Test
    func `hooks and exclusions of a current document are not lost by the older-version path`() async throws {
        let root = try Self.container()
        defer { try? FileManager.default.removeItem(at: root) }
        var profile = try Self.profile()
        profile.exclusions = try TunnelExclusions(entries: ["198.51.100.0/24", "example.test", "6881/udp"])
        _ = try Self.write(profile, version: 2, removing: [], in: root)
        let loaded = try #require(try await ProfileStore(container: root, admitsIncomplete: true).list().first)
        #expect(loaded == profile)
        #expect(loaded.hooks.count == 6 && loaded.hooksConsentHash == profile.hooksConsentHash)
    }

    @Test
    func `a failed write keeps the previous document byte for byte and leaves no temporary file`() async throws {
        let root = try Self.container()
        defer {
            chmod(root.appendingPathComponent("profiles").path, 0o700)
            try? FileManager.default.removeItem(at: root)
        }
        var profile = try Self.profile()
        let store = ProfileStore(container: root, admitsIncomplete: true)
        try await store.save(profile)
        let folder = root.appendingPathComponent("profiles")
        let url = folder.appendingPathComponent(profile.id.uuidString + ".json")
        let previous = try Data(contentsOf: url)
        profile.name = "Edited"
        // A folder that takes no new file stands in for a full volume: the open of the temporary file fails.
        #expect(chmod(folder.path, 0o500) == 0)
        await #expect(throws: ProfileStoreError.self) { try await store.save(profile) }
        chmod(folder.path, 0o700)
        #expect(try Data(contentsOf: url) == previous)
        #expect(try FileManager.default.contentsOfDirectory(atPath: folder.path) == [url.lastPathComponent])
        try await store.save(profile)
        #expect(try await store.load(profile.id).name == "Edited")
    }

    @Test
    func `temporary files left by an interrupted write are reclaimed, and only old ones`() async throws {
        let root = try Self.container()
        defer { try? FileManager.default.removeItem(at: root) }
        let profile = try Self.profile()
        let store = ProfileStore(container: root, admitsIncomplete: true)
        try await store.save(profile)
        let folder = root.appendingPathComponent("profiles")
        let stale = folder.appendingPathComponent(".\(UUID().uuidString).tmp")
        let recent = folder.appendingPathComponent(".\(UUID().uuidString).tmp")
        let foreign = folder.appendingPathComponent(".notes.tmp")
        for url in [stale, recent, foreign] { try Data("{}".utf8).write(to: url) }
        let old = [
            timeval(tv_sec: Int(Date().timeIntervalSince1970) - 3600, tv_usec: 0),
            timeval(tv_sec: Int(Date().timeIntervalSince1970) - 3600, tv_usec: 0),
        ]
        #expect(utimes(stale.path, old) == 0)
        #expect(utimes(foreign.path, old) == 0)
        #expect(try await ProfileStore(container: root, admitsIncomplete: true).list() == [profile])
        #expect(!FileManager.default.fileExists(atPath: stale.path))
        #expect(FileManager.default.fileExists(atPath: recent.path), "a write in progress elsewhere is not disturbed")
        #expect(FileManager.default.fileExists(atPath: foreign.path), "only files this store names are removed")
    }
}
