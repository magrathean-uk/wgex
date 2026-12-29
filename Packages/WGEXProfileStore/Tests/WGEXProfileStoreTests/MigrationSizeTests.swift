// SPDX-License-Identifier: MIT

import Foundation
import Testing
import WGEXCore
import WGEXProfileStore

/// A migration writes every current field, also those the older document leaves out. The rewrite may then be over the limit that
/// every load applies, while the file on disk is not.
private struct MigrationSizeTests {
    @Test(arguments: [0, 1])
    func `an older document is rewritten only while the result fits the limit`(over: Int) async throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let (profile, source) = try Self.olderDocument(rewrittenSize: ProfileStore.maximumProfileBytes + over)
        let url = try Self.write(source, for: profile.id, in: directory)

        let store = ProfileStore(container: directory)
        #expect(try await store.load(profile.id) == profile)
        #expect(try await store.load(profile.id) == profile)
        let kept = try Data(contentsOf: url)
        if over == 0 {
            #expect(kept.count == ProfileStore.maximumProfileBytes)
            #expect(try JSONDecoder().decode(ProfileDocument.self, from: kept).schemaVersion == ProfileDocument.currentSchemaVersion)
        } else {
            #expect(kept == source)
        }
        // The next launch lists it as well, and nothing is reported as unreadable or left behind.
        let next = ProfileStore(container: directory)
        #expect(try await next.list() == [profile])
        #expect(await next.takeQuarantinedProfiles().isEmpty)
        #expect(try FileManager.default.contentsOfDirectory(atPath: url.deletingLastPathComponent().path) == [url.lastPathComponent])
    }

    @Test
    func `a migration that changes the tunnel and does not fit fails and leaves the file alone`() async throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let (profile, source) = try Self.olderDocument(rewrittenSize: ProfileStore.maximumProfileBytes)
        let url = try Self.write(source, for: profile.id, in: directory)
        let renaming = Migration(fromVersion: 3, toVersion: 4) { document in
            var result = document; result.schemaVersion = 4; result.profile.name += "+"; return result
        }
        let store = ProfileStore(container: directory, migrations: Migration.standard.filter { $0.fromVersion < 3 } + [renaming])
        await #expect(throws: ProfileStoreError.invalidDocument) { try await store.load(profile.id) }
        #expect(try Data(contentsOf: url) == source)
    }

    /// A version 2 document without the exclusions member, and the profile it holds. At the current version, with the member, it has
    /// `rewrittenSize` bytes.
    private static func olderDocument(rewrittenSize: Int) throws -> (TunnelProfile, Data) {
        var profile = try ProfileQuarantineTests.fixture(name: "Old")
        // One byte of this text is one byte of the document.
        func hook(_ length: Int) -> HookLine {
            HookLine(
                phase: .postUp, text: String(repeating: "a", count: length),
                classification: HookClassification(category: .notConvertible),
            )
        }
        profile.hooks = [hook(1)]
        let missing = try rewrittenSize - ProfileDocument(profile: profile).encoded().count
        profile.hooks = [hook(1 + missing)]
        #expect(try ProfileDocument(profile: profile).encoded().count == rewrittenSize)
        var object = try #require(JSONSerialization.jsonObject(with: ProfileDocument(profile: profile, schemaVersion: 2).encoded())
            as? [String: Any])
        var stored = try #require(object["profile"] as? [String: Any])
        #expect(stored.removeValue(forKey: "exclusions") != nil)
        object["profile"] = stored
        let source = try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys, .withoutEscapingSlashes])
        #expect(source.count < ProfileStore.maximumProfileBytes)
        return (profile, source)
    }

    private static func write(_ data: Data, for id: UUID, in directory: URL) throws -> URL {
        let url = directory.appendingPathComponent("profiles").appendingPathComponent(id.uuidString + ".json")
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try data.write(to: url)
        return url
    }

    private static func temporaryDirectory() throws -> URL {
        let root = ProcessInfo.processInfo.environment["TMPDIR"].map { URL(fileURLWithPath: $0, isDirectory: true) }
            ?? FileManager.default.temporaryDirectory
        let url = root.appendingPathComponent("wgex-migration-size-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        return url
    }
}
