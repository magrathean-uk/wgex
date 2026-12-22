// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import Testing
    import WGEXCore
    import WGEXProfileStore
    import WGEXTesting
    import WGEXUI

    /// #13 acceptance against the committed synthetic corpus (Tests/Fixtures/roundtrip, rebuilt by make-corpus.py): real
    /// files and archives go in the way a drop does, and what is saved, reported and exported is checked against them.
    @MainActor
    @Suite("B7 fixture corpus", .timeLimit(.minutes(2)))
    private struct RoundTripCorpusTests {
        private static func corpus(_ path: String) -> URL {
            EditorFixtures.root.appendingPathComponent("roundtrip/\(path)")
        }

        private static let conf = [
            "wgex-comments-multi-peer", "legacy-settings", "same-key-a", "same-key-b",
            "malformed-bad-key", "malformed-no-peer", "malformed-binary",
        ].map { corpus("conf/\($0).conf") }

        private func review(_ rig: MacRig, _ name: String) throws -> ImportReviewModel {
            try #require(rig.app.importReviews.first { $0.name == name })
        }

        @Test
        func `a drop of the whole corpus saves the valid files, keeps every setting and reports the rest`() async throws {
            let rig = try MacRig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            rig.app.importURLs(Self.conf)
            let byName = Dictionary(uniqueKeysWithValues: rig.app.importReviews.map { ($0.name, $0.canImport) })
            #expect(byName == [
                "wgex-comments-multi-peer": true, "legacy-settings": true, "same-key-a": true, "same-key-b": true,
                "malformed-bad-key": false, "malformed-no-peer": true, "malformed-binary": false,
            ], "\(byName)")
            #expect(try review(rig, "malformed-bad-key").errors.isEmpty == false)
            let legacy = try review(rig, "legacy-settings")
            #expect(legacy.warnings.contains { $0.code == .unsupportedSetting })
            #expect(legacy.warnings.filter { $0.code == .ignoredHook }.count == 3)
            // Two files with one private key are both offered; neither is called a duplicate of the other, which are not saved yet.
            #expect(try review(rig, "same-key-a").duplicates.isEmpty && review(rig, "same-key-b").duplicates.isEmpty)
            // Nothing is saved before Add, and one file that cannot be added stops no other.
            #expect(rig.app.shell.profiles.isEmpty)
            await rig.addAll()
            #expect(rig.app.shell.profiles.map(\.name).sorted() == [
                "legacy-settings",
                "malformed-no-peer",
                "same-key-a",
                "same-key-b",
                "wgex-comments-multi-peer",
            ])
            let multi = try #require(rig.app.shell.profiles.first { $0.name == "wgex-comments-multi-peer" })
            #expect(multi.peers.count == 4 && multi.interface.dns.count == 2)
            #expect(multi.interface.mtu == 1380 && multi.interface.listenPort == 51999)
            #expect(multi.peers[0].persistentKeepalive == 25 && multi.peers[0].hasPresharedKey && !multi.peers[1].hasPresharedKey)
            let exclusions = multi.exclusions
            #expect(exclusions.ranges.count == 1 && exclusions.hostNames == ["example.test"] && exclusions.ports.count == 1)
            // The export still carries the WGEX comment and the recognised settings, and the hook text is verbatim.
            let exports = try await rig.exports()
            let text = try #require(exports["wgex-comments-multi-peer"])
            #expect(text.contains("# WGEX-Exclude = ") && text.contains("MTU = 1380") && text.contains("ListenPort = 51999"))
            #expect(try #require(exports["legacy-settings"]).contains("PostUp = echo up"))
            // A file with an interface and no address or peer is valid: it is added as a tunnel to finish, not connectable yet.
            #expect(try #require(rig.app.shell.profiles.first { $0.name == "malformed-no-peer" }).isComplete == false)
            // The same private key under two names stays under two names and keeps its own peer.
            #expect(try await rig.app.profileStore.list().count == 5)
        }

        @Test
        func `a key already in the app is warned about, and a saved selection is exactly what was ticked`() async throws {
            let rig = try MacRig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            rig.app.importURLs([Self.corpus("conf/same-key-a.conf")])
            await rig.addAll()
            rig.app.importURLs([Self.corpus("conf/same-key-b.conf"), Self.corpus("conf/legacy-settings.conf")])
            let same = try review(rig, "same-key-b")
            #expect(same.canImport && same.keyInUseElsewhere && same.duplicates.map(\.samePublicKey) == [true])
            #expect(try !review(rig, "legacy-settings").keyInUseElsewhere)
            let legacy = try review(rig, "legacy-settings")
            await rig.addAll(only: [legacy])
            #expect(rig.app.shell.profiles.map(\.name).sorted() == ["legacy-settings", "same-key-a"])
            #expect(try await rig.app.profileStore.list().count == 2)
        }

        @Test
        func `a cancelled review of corpus files leaves the app and the files as they were`() async throws {
            let rig = try MacRig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            let before = try Self.conf.map { try Data(contentsOf: $0) }
            rig.app.importURLs(Self.conf)
            #expect(!rig.app.importReviews.isEmpty)
            rig.app.cancelImport()
            #expect(rig.app.importReviews.isEmpty && rig.app.importSession.sources.isEmpty)
            await rig.addAll()
            #expect(rig.app.shell.profiles.isEmpty)
            #expect(try await rig.app.profileStore.list().isEmpty)
            #expect(try Self.conf.map { try Data(contentsOf: $0) } == before)
        }

        @Test
        func `a mixed archive adds its valid tunnels, reports what it skipped and is not offered for the Trash`() async throws {
            let rig = try MacRig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            rig.app.importURLs([Self.corpus("archives/mixed.zip")])
            // Folder names are dropped, so Home and home are the same name in different case and both stay.
            #expect(rig.app.importReviews.map(\.name) == ["Home", "Office", "home", "broken"])
            #expect(rig.app.importReviews.map(\.canImport) == [true, true, true, false])
            // notes.txt is the one other file; the directory and the Finder metadata are not counted.
            #expect(rig.app.importSession.sources.map(\.otherEntries) == [1])
            await rig.addAll()
            #expect(rig.app.shell.profiles.count == 3)
            #expect(Set(rig.app.shell.profiles.map { $0.name.lowercased() }).count == 3, "names stay distinct")
            #expect(rig.app.shell.profiles.first { $0.name == "Home" }?.peers.count == 2)
            #expect(rig.app.importSession.trashOffers.isEmpty)
        }

        @Test
        func `a name of 128 characters is added and one of 129 is blocked, whatever the bytes`() async throws {
            let rig = try MacRig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            rig.app.importURLs([Self.corpus("archives/long-unicode-names.zip")])
            let reviews = rig.app.importReviews
            #expect(reviews.map(\.name.count) == [128, 129, 128])
            #expect(reviews.map(\.canImport) == [true, false, true])
            #expect(reviews[1].errors.contains { $0.code == .limitExceeded })
            await rig.addAll()
            #expect(rig.app.shell.profiles.count == 2)
            // The long names go out and come back as entries a file system and the reader both accept.
            let archive = rig.root.appendingPathComponent("long.zip")
            #expect(await rig.app.exportAll(to: archive))
            let entries = try ZipArchiveReader.archive(Data(contentsOf: archive)).map(\.0)
            #expect(entries.count == 2 && entries.allSatisfy { $0.utf8.count <= 255 })
        }

        // MARK: Both platform exports, from the corpus, into a fresh store

        private enum Platform: String, CaseIterable, CustomStringConvertible {
            case mac, ios
            var description: String { rawValue }

            func export(_ rig: MacRig, to url: URL) async throws {
                switch self {
                case .mac:
                    let done = await rig.app.exportAll(to: url)
                    #expect(done)
                case .ios:
                    let profiles = rig.app.shell.profiles
                    try await IOSTunnelArchive.write(names: profiles.map(\.name), to: url) { index in
                        let model = try await ExportModel(profile: profiles[index], secrets: rig.app.storedSecrets(profiles[index]))
                        model.request(.file); model.confirm()
                        return try model.confirmedFileText()
                    }
                }
            }
        }

        @Test(arguments: Platform.allCases)
        private func `an archive of the corpus tunnels from either platform restores into a fresh store unchanged`(
            _ platform: Platform,
        ) async throws {
            let source = try MacRig()
            defer { try? FileManager.default.removeItem(at: source.root) }
            source.app.importURLs(Array(Self.conf.prefix(4)) + [Self.corpus("archives/mixed.zip")])
            for review in source.app.importReviews where review.showsIPv6PolicyChoice { review.ipv6Policy = .blockOutside }
            await source.addAll()
            let before = source.app.shell.profiles.count
            #expect(before == 7)
            let archive = source.root.appendingPathComponent("\(platform).zip")
            try await platform.export(source, to: archive)
            let fresh = try MacRig()
            defer { try? FileManager.default.removeItem(at: fresh.root) }
            fresh.app.importURLs([archive])
            #expect(fresh.app.importReviews.count == before && fresh.app.importReviews.allSatisfy(\.canImport))
            for review in fresh.app.importReviews where review.showsIPv6PolicyChoice { review.ipv6Policy = .blockOutside }
            await fresh.addAll()
            #expect(try await fresh.exports() == source.exports())
            #expect(try await fresh.app.profileStore.list().count == before)
            // The hook warnings come back with the archive, not only with the first import.
            let again = try MacRig()
            defer { try? FileManager.default.removeItem(at: again.root) }
            again.app.importURLs([archive])
            #expect(try review(again, "legacy-settings").warnings.filter { $0.code == .ignoredHook }.count == 3)
        }
    }
#endif
