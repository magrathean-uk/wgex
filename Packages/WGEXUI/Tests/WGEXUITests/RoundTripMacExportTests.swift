// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import Testing
    import WGEXCore
    import WGEXProfileStore
    import WGEXTesting
    import WGEXUI

    /// #13: both platform exports read back into a fresh store with every recognised setting, WGEX comment, hook and warning,
    /// and a restored tunnel survives a restart and connects.
    @MainActor
    @Suite("B7 export and fresh store reimport", .timeLimit(.minutes(2)))
    private struct RoundTripMacExportTests {
        /// What an export must keep. Identity, timestamps, startup options and protection choices are not in the file format.
        struct Kept: Equatable {
            var name: String
            var interface: InterfaceConfiguration
            var peers: [PeerConfiguration]
            var hooks: [HookLine]
            var exclusions: TunnelExclusions
            var consent: String?
            init(_ profile: TunnelProfile) {
                name = profile.name; interface = profile.interface; peers = profile.peers; exclusions = profile.exclusions
                hooks = HookPhase.allCases.flatMap { phase in
                    profile.hooks.filter { $0.phase == phase }.map { var copy = $0; copy.line = nil; return copy }
                }
                consent = profile.hooksConsentHash
            }
        }

        private static let hooks = """
        PreUp = sysctl -w net.ipv4.ip_forward=1
        PostUp = resolvectl dns %i 10.77.0.1
        PostUp = ip route add 10.88.0.0/16 dev %i
        PostDown = /usr/local/bin/notify-admin --tunnel %i
        """

        /// Every recognised kind of input, each as one file: comments, hooks, legacy settings, WGEX comments, several peers.
        private static func sources() -> [(String, String)] {
            let bom = "\u{FEFF}" + RoundTripKit.config(seed: 6, comment: "# crlf").replacingOccurrences(of: "\n", with: "\r\n")
            return [
                ("Hooks.conf", RoundTripKit.config(seed: 1, extra: hooks + "\n")),
                (
                    "Legacy.conf",
                    RoundTripKit.config(seed: 2, extra: "FwMark = 51820\nSaveConfig = true\nTable = off\nMTU = 1380\nListenPort = 51999\n"),
                ),
                ("Excluded.conf", RoundTripKit.config(seed: 3, extra: "# WGEX-Exclude = 198.51.100.0/24, example.test, 6881/udp\n")),
                ("Six peers.conf", RoundTripKit.config(seed: 4, peers: 6, dns: 3)),
                ("名前 ✓ \u{1F1EF}\u{1F1F5}.conf", RoundTripKit.config(seed: 5, comment: "# \u{1F510} unicode comment")),
                ("Windows.conf", bom),
                ("No DNS.conf", RoundTripKit.config(seed: 7, dns: 0)),
            ]
        }

        /// A rig holding every source tunnel, with each v4-only full tunnel given a policy.
        private func populated(_ extra: [(String, String)] = []) async throws -> MacRig {
            let rig = try MacRig()
            try rig.importFiles(Self.sources() + extra)
            for review in rig.app.importReviews where review.showsIPv6PolicyChoice { review.ipv6Policy = .blockOutside }
            await rig.addAll()
            return rig
        }

        private func reimport(_ archive: URL) async throws -> MacRig {
            let fresh = try MacRig()
            fresh.app.importURLs([archive])
            for review in fresh.app.importReviews where review.showsIPv6PolicyChoice { review.ipv6Policy = .blockOutside }
            await fresh.addAll()
            return fresh
        }

        private func kept(_ rig: MacRig) -> [String: Kept] {
            Dictionary(uniqueKeysWithValues: rig.app.shell.profiles.map { ($0.name, Kept($0)) })
        }

        @Test
        func `the sources import with their warnings and every one is saved`() async throws {
            let rig = try MacRig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            try rig.importFiles(Self.sources())
            let reviews = rig.app.importReviews
            #expect(reviews.count == 7 && reviews.allSatisfy(\.canImport))
            let hooks = try #require(reviews.first { $0.name == "Hooks" })
            #expect(hooks.warnings.filter { $0.code == .ignoredHook }.count == 4)
            let legacy = try #require(reviews.first { $0.name == "Legacy" })
            #expect(legacy.warnings.contains { $0.code == .unsupportedSetting })
            let noDNS = try #require(reviews.first { $0.name == "No DNS" })
            #expect(noDNS.warnings.contains { $0.code == .missingDNS })
            await rig.addAll()
            #expect(rig.app.shell.profiles.count == 7)
            let excluded = try #require(rig.app.shell.profiles.first { $0.name == "Excluded" })
            #expect(excluded.exclusions.ranges.count == 1 && excluded.exclusions.hostNames == ["example.test"] && excluded.exclusions.ports
                .count == 1)
            #expect(try #require(rig.app.shell.profiles.first { $0.name == "Six peers" }).peers.count == 6)
        }

        @Test
        func `Mac Export All reads back into a fresh store with every setting, comment, hook and warning`() async throws {
            let source = try await populated()
            defer { try? FileManager.default.removeItem(at: source.root) }
            let archive = source.root.appendingPathComponent("all.zip")
            #expect(await source.app.exportAll(to: archive))
            #expect(source.app.exportAllOutcome == .archiveSaved(tunnels: 7, name: "all.zip"))
            let fresh = try await reimport(archive)
            defer { try? FileManager.default.removeItem(at: fresh.root) }
            #expect(fresh.app.shell.profiles.count == 7)
            #expect(kept(fresh) == kept(source))
            // The same text comes out of the restored store, keys included: nothing was lost or changed on the way.
            #expect(try await fresh.exports() == source.exports())
            // The hook warnings are still there on the second import, line for line.
            let again = try MacRig()
            defer { try? FileManager.default.removeItem(at: again.root) }
            again.app.importURLs([archive])
            let hooks = try #require(again.app.importReviews.first { $0.name == "Hooks" })
            #expect(hooks.warnings.filter { $0.code == .ignoredHook }.count == 4)
            #expect(try await fresh.app.profileStore.list().count == 7)
        }

        @Test
        func `iOS archive reads back into a fresh store with the same settings`() async throws {
            let source = try await populated()
            defer { try? FileManager.default.removeItem(at: source.root) }
            let archive = source.root.appendingPathComponent("WireGuard.zip")
            let profiles = source.app.shell.profiles
            // The same steps as AppModel.exportArchive: one tunnel's keys at a time, through the single-tunnel export.
            try await TunnelArchive.write(names: profiles.map(\.name), to: archive) { index in
                let model = try await ExportModel(profile: profiles[index], secrets: source.app.storedSecrets(profiles[index]))
                model.request(.file); model.confirm()
                return try model.confirmedFileText()
            }
            let fresh = try await reimport(archive)
            defer { try? FileManager.default.removeItem(at: fresh.root) }
            #expect(kept(fresh) == kept(source))
            #expect(try await fresh.exports() == source.exports())
        }

        /// Only the writer and the text of each tunnel are compared: Mac Export All sorts by name, while the iPhone and iPad app
        /// keeps the order of its list, which its own hosted test covers.
        @Test
        func `Mac Export All and single tunnel exports in the same order give the same archive`() async throws {
            let source = try await populated()
            defer { try? FileManager.default.removeItem(at: source.root) }
            let profiles = source.app.shell.profiles.sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
            let mac = source.root.appendingPathComponent("mac.zip")
            let ios = source.root.appendingPathComponent("ios.zip")
            #expect(await source.app.exportAll(to: mac))
            try await TunnelArchive.write(names: profiles.map(\.name), to: ios) { index in
                let model = try await ExportModel(profile: profiles[index], secrets: source.app.storedSecrets(profiles[index]))
                model.request(.file); model.confirm()
                return try model.confirmedFileText()
            }
            #expect(try Data(contentsOf: mac) == Data(contentsOf: ios))
        }

        @Test
        func `a hook that held key material is reported on import and never reaches the store or an export`() async throws {
            let leaked = RoundTripKit.key(777)
            let rig = try MacRig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            try rig.importFiles([(
                "Hooked.conf",
                RoundTripKit.config(seed: 1, extra: "PostUp = curl -H 'Authorization: \(leaked)' https://example.test\nPostUp = echo ok\n"),
            )])
            let review = try #require(rig.app.importReviews.first)
            #expect(review.removedKeyMaterialHook)
            #expect(review.warnings.contains { $0.code == .ignoredHook && $0.hookOutcome == .removedKeyMaterial })
            await rig.addAll()
            let saved = try #require(rig.app.shell.profiles.first)
            #expect(saved.hooks.filter(\.retained).map(\.text) == ["echo ok"])
            let exported = try #require(try await rig.exports()["Hooked"])
            #expect(!exported.contains(leaked) && exported.contains("PostUp = echo ok"))
            // Nothing under the container holds the string either.
            let files = FileManager.default.enumerator(at: rig.root, includingPropertiesForKeys: nil)?.compactMap { $0 as? URL } ?? []
            for file in files where (try? file.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile) == true
                && file.deletingLastPathComponent().lastPathComponent != "in"
            {
                #expect(try Data(contentsOf: file).range(of: Data(leaked.utf8)) == nil, "\(file.lastPathComponent)")
            }
        }

        @Test
        func `the official WireGuard export imports whole, offers the one IPv6 choice, and saves all three`() async throws {
            let rig = try MacRig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            rig.app.importURLs([RoundTripKit.officialExport])
            let reviews = rig.app.importReviews
            #expect(reviews.map(\.name) == ["home-full", "office split 2", "office split 10"])
            #expect(reviews.map(\.canImport) == [true, true, true])
            // Only the v4-only full tunnel asks which way IPv6 should go, and its default is the protective one.
            #expect(reviews.map(\.showsIPv6PolicyChoice) == [true, false, false])
            #expect(reviews[0].ipv6Policy != .allowOutside)
            reviews[0].ipv6Policy = .allowOutside
            await rig.addAll()
            #expect(rig.app.shell.profiles.count == 3)
            #expect(try #require(rig.app.shell.profiles.first { $0.name == "home-full" }).protection.ipv6Policy == .allowOutside)
            // Every tunnel of the file is in the app, so the file is offered for the Trash (never moved by this test).
            #expect(rig.app.importSession.trashOffers.map(\.name) == ["wireguard-export.zip"])
            #expect(FileManager.default.fileExists(atPath: RoundTripKit.officialExport.path))
        }

        @Test
        func `the official export survives our export and a second import`() async throws {
            let first = try MacRig()
            defer { try? FileManager.default.removeItem(at: first.root) }
            first.app.importURLs([RoundTripKit.officialExport])
            await first.addAll()
            let archive = first.root.appendingPathComponent("back.zip")
            #expect(await first.app.exportAll(to: archive))
            let names = try ZipArchiveReader.archive(Data(contentsOf: archive)).map(\.0)
            #expect(names == ["home-full", "office split 2", "office split 10"]
                .sorted { $0.localizedStandardCompare($1) == .orderedAscending })
            let fresh = try await reimport(archive)
            defer { try? FileManager.default.removeItem(at: fresh.root) }
            #expect(kept(fresh) == kept(first))
        }

        @Test
        func `a mixed archive adds the tunnels it can, one to finish among them, and lists each one it could not add`() async throws {
            let rig = try MacRig()
            defer { try? FileManager.default.removeItem(at: rig.root) }
            let entries: [(String, String)] = [
                ("Good", RoundTripKit.config(seed: 1)), ("Twin", RoundTripKit.config(seed: 2)), ("Twin", RoundTripKit.config(seed: 3)),
                ("Broken", "[Interface]\nPrivateKey = nope\n"), (
                    "No peers",
                    "[Interface]\nPrivateKey = \(RoundTripKit.key(8))\nAddress = 10.0.0.2/32\n",
                ),
                ("名前", RoundTripKit.config(seed: 4)),
            ]
            let archive = rig.root.appendingPathComponent("mixed.zip")
            try await TunnelArchive.write(names: entries.map(\.0), to: archive) { index in try RoundTripKit.secret(entries[index].1) }
            rig.app.importURLs([archive])
            let reviews = rig.app.importReviews
            #expect(reviews.count == 6)
            // "No peers" lacks a server, which is valid: it is added to be finished. Only the broken key is refused.
            #expect(reviews.map(\.canImport) == [true, true, true, false, true, true])
            #expect(!reviews[3].errors.isEmpty && reviews[4].needsFinishing)
            await rig.addAll()
            #expect(rig.app.shell.profiles.count == 5)
            #expect(Set(rig.app.shell.profiles.map { $0.name.lowercased() }).count == 5)
            // One tunnel did not come in, so the archive is not offered for the Trash.
            #expect(rig.app.importSession.trashOffers.isEmpty)
        }
    }
#endif
